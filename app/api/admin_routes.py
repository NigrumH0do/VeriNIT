"""Rutas administrativas protegidas por RBAC estricto (`require_admin` / `require_admin_html`).

Cubre:
- Consulta y verificacion de cadena criptografica SHA-256 de auditoria (RNF-07, RNF-16).
- Panel e ingesta de eventos de seguridad / WAF ModSecurity + IPs marcadas >10 eventos/5min (RNF-15, RNF-19, RNF-21).
- Desactivacion de usuarios con revocacion inmediata de tokens en Redis <5s (RNF-20).
- Sincronizacion manual de listas sancionatorias OFAC SDN con validacion de integridad (RNF-16).
"""

from __future__ import annotations

from typing import Any
import uuid

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
import jinja2
from sqlalchemy.orm import Session

from app.api.deps import build_context, render_template, templates, validate_html_csrf
from app.audit.service import list_audit_logs, log_event, verify_audit_chain
from app.auth.dependencies import AuthContext, get_client_ip, require_admin, require_admin_html
from app.auth.tokens import revoke_user_tokens
from app.core.config import get_settings
from app.core.database import get_db
from app.core.models import SecurityEvent, User
from app.core.validators import reject_control_and_nulls
from app.security.events import (
    get_flagged_ips,
    ingest_waf_events,
    list_security_events,
    record_security_event,
)
from app.sources.sync import sync_ofac_sdn_list

router = APIRouter()

_FALLBACK_SECURITY_EVENTS_TEMPLATE = """{% extends "base.html" %}
{% block title %}Eventos de Seguridad{% endblock %}
{% block content %}
<div class="section-stack">
  <div class="page-header">
    <div class="page-header-text">
      <span class="page-eyebrow">Administracion · Deteccion de Intrusion (RNF-15 / RNF-19)</span>
      <h1>Panel de Eventos de Seguridad y Alertas WAF</h1>
      <p class="page-subtitle">Monitoreo de intentos SSRF bloqueados, bloqueos de cuenta/IP, rafagas 429 y rechazos ModSecurity WAF.</p>
    </div>
    <div class="page-header-actions">
      <form method="post" action="/admin/security-events/sync-waf" class="inline-form">
        <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
        <button type="submit" class="btn btn-primary">Sincronizar logs WAF</button>
      </form>
      <a href="/admin/audit" class="btn btn-secondary">Ver Auditoria SHA-256</a>
    </div>
  </div>

  {% if flagged_ips %}
    <section class="verdict-banner verdict-invalid" role="alert">
      <div class="verdict-head">
        <div>
          <div class="verdict-title">IPs marcadas por actividad anomala (&gt;{{ alert_threshold }} eventos en {{ alert_window_minutes }} min)</div>
          <p class="verdict-reason">Se detectaron {{ flagged_ips|length }} direccion(es) IP superando el umbral de alerta critica.</p>
        </div>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>IP</th>
              <th>Eventos en ventana</th>
              <th>Alertas activadas</th>
              <th>Ultima actividad</th>
            </tr>
          </thead>
          <tbody>
            {% for item in flagged_ips %}
              <tr>
                <td class="mono"><strong>{{ item.ip_address }}</strong></td>
                <td class="mono tabular">{{ item.event_count }}</td>
                <td class="mono tabular">{{ item.alerts_count }}</td>
                <td class="mono tabular">{{ item.last_seen }}</td>
              </tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </section>
  {% endif %}

  <section class="card">
    <div class="card-header">
      <div class="card-header-title">
        <h2>Eventos Registrados</h2>
        <span class="badge badge-neutral tabular">{{ events|length }} eventos</span>
      </div>
      <span class="badge badge-info">WAF ingeridos: {{ waf_ingested }}</span>
    </div>
    {% if events %}
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>#ID</th>
              <th>Timestamp UTC</th>
              <th>Tipo</th>
              <th>Severidad</th>
              <th>IP</th>
              <th>Ruta</th>
              <th>Alerta</th>
            </tr>
          </thead>
          <tbody>
            {% for ev in events %}
              <tr>
                <td class="mono tabular">#{{ ev.id }}</td>
                <td class="mono tabular">{{ ev.created_at }}</td>
                <td><span class="hash-chip">{{ ev.event_type }}</span></td>
                <td><strong>{{ ev.severity }}</strong></td>
                <td class="mono">{{ ev.ip_address }}</td>
                <td class="mono">{{ ev.path or '—' }}</td>
                <td>{{ 'CRITICAL' if ev.alert_triggered else 'Normal' }}</td>
              </tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    {% else %}
      <div class="empty-state">
        <div class="empty-state-title">Sin eventos de seguridad registrados</div>
      </div>
    {% endif %}
  </section>
</div>
{% endblock %}
"""


def _validate_optional_filter(value: str | None, field_name: str, max_len: int) -> str | None:
    if value is None:
        return None
    try:
        cleaned = reject_control_and_nulls(value, field_name).strip()
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    if len(cleaned) > max_len:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"El filtro '{field_name}' excede la longitud maxima permitida.",
        )
    return cleaned or None


def _serialize_security_event(ev: SecurityEvent) -> dict[str, Any]:
    return {
        "id": int(ev.id),
        "event_type": ev.event_type,
        "severity": ev.severity,
        "ip_address": ev.ip_address,
        "user_id": str(ev.user_id) if ev.user_id is not None else None,
        "actor_email": ev.actor_email,
        "path": ev.path,
        "details": ev.details if isinstance(ev.details, dict) else {},
        "alert_triggered": bool(ev.alert_triggered),
        "created_at": ev.created_at.isoformat() if ev.created_at else None,
    }


# -----------------------------------------------------------------------------
# Bitacora de auditoria encadenada SHA-256 (HTML + API)
# -----------------------------------------------------------------------------


@router.get("/admin/audit", response_class=HTMLResponse)
def admin_audit_page(
    request: Request,
    action: str | None = Query(default=None),
    outcome: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    auth: AuthContext = Depends(require_admin_html),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    clean_action = _validate_optional_filter(action, "action", 64)
    clean_outcome = _validate_optional_filter(outcome, "outcome", 16)
    logs = list_audit_logs(
        db,
        limit=limit,
        action=clean_action,
        outcome=clean_outcome,
        decrypt_nit=True,
    )
    return render_template(
        request,
        "admin_audit.html",
        "admin_audit",
        current_user=auth.user,
        csrf_token=auth.claims["csrf"],
        db=db,
        logs=logs,
        chain_result=None,
        selected_action=clean_action,
        selected_outcome=clean_outcome,
    )


@router.post("/admin/audit/verify", response_class=HTMLResponse)
def admin_audit_verify_html(
    request: Request,
    csrf_token: str | None = Form(default=None),
    auth: AuthContext = Depends(require_admin_html),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    validate_html_csrf(request, auth, csrf_token, db)
    chain_result = verify_audit_chain(db)
    log_event(
        db,
        action="AUDIT_CHAIN_VERIFY",
        outcome="SUCCESS" if chain_result["valid"] else "FAILURE",
        ip_address=get_client_ip(request),
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource="/admin/audit/verify",
        details={
            "valid": chain_result["valid"],
            "total_records": chain_result["total_records"],
            "broken_at_id": chain_result["broken_at_id"],
        },
    )
    logs = list_audit_logs(db, limit=100, decrypt_nit=True)
    return render_template(
        request,
        "admin_audit.html",
        "admin_audit",
        current_user=auth.user,
        csrf_token=auth.claims["csrf"],
        db=db,
        logs=logs,
        chain_result=chain_result,
        selected_action=None,
        selected_outcome=None,
    )


@router.get("/api/admin/audit")
def api_admin_audit_list(
    limit: int = Query(default=100, ge=1, le=1000),
    action: str | None = Query(default=None),
    outcome: str | None = Query(default=None),
    decrypt_nit: bool = Query(default=False),
    _auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    clean_action = _validate_optional_filter(action, "action", 64)
    clean_outcome = _validate_optional_filter(outcome, "outcome", 16)
    logs = list_audit_logs(
        db,
        limit=limit,
        action=clean_action,
        outcome=clean_outcome,
        decrypt_nit=decrypt_nit,
    )
    return {
        "logs": logs,
        "total": len(logs),
    }


@router.post("/api/admin/audit/verify")
def api_admin_audit_verify(
    request: Request,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = verify_audit_chain(db)
    log_event(
        db,
        action="AUDIT_CHAIN_VERIFY",
        outcome="SUCCESS" if result["valid"] else "FAILURE",
        ip_address=get_client_ip(request),
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource="/api/admin/audit/verify",
        details={
            "valid": result["valid"],
            "total_records": result["total_records"],
            "broken_at_id": result["broken_at_id"],
        },
    )
    return result


# -----------------------------------------------------------------------------
# Eventos de seguridad, ingesta WAF y alertas de IPs anomalas (RNF-15, RNF-19)
# -----------------------------------------------------------------------------


@router.get("/admin/security-events", response_class=HTMLResponse)
def admin_security_events_page(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    alerts_only: bool = Query(default=False),
    synced: int | None = Query(default=None, ge=0),
    auth: AuthContext = Depends(require_admin_html),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    settings = get_settings()
    newly_ingested = ingest_waf_events(db)
    waf_ingested: int | None = (
        (synced + newly_ingested)
        if synced is not None
        else (newly_ingested if newly_ingested > 0 else None)
    )
    events = list_security_events(db, limit=limit, alerts_only=alerts_only)
    flagged_ips = get_flagged_ips(db)

    extra = {
        "events": events,
        "flagged_ips": flagged_ips,
        "waf_ingested": waf_ingested,
        "alerts_only": alerts_only,
        "alert_threshold": int(settings.security_event_alert_threshold),
        "alert_window_minutes": int(settings.security_event_alert_window_minutes),
    }
    try:
        templates.env.get_template("admin_security_events.html")
        return render_template(
            request,
            "admin_security_events.html",
            "security_events",
            current_user=auth.user,
            csrf_token=auth.claims["csrf"],
            db=db,
            **extra,
        )
    except jinja2.TemplateNotFound:
        fallback_tpl = templates.env.from_string(_FALLBACK_SECURITY_EVENTS_TEMPLATE)
        ctx = build_context(
            request,
            "security_events",
            current_user=auth.user,
            csrf_token=auth.claims["csrf"],
            db=db,
            **extra,
        )
        return HTMLResponse(content=fallback_tpl.render(ctx), status_code=status.HTTP_200_OK)


@router.post("/admin/security-events/sync-waf")
def admin_sync_waf_html(
    request: Request,
    csrf_token: str | None = Form(default=None),
    auth: AuthContext = Depends(require_admin_html),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    validate_html_csrf(request, auth, csrf_token, db)
    ingested = ingest_waf_events(db)
    log_event(
        db,
        action="WAF_EVENTS_SYNC",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource="/admin/security-events/sync-waf",
        details={"ingested": ingested},
    )
    return RedirectResponse(
        f"/admin/security-events?synced={ingested}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/api/admin/security-events")
def api_admin_security_events(
    limit: int = Query(default=100, ge=1, le=1000),
    alerts_only: bool = Query(default=False),
    sync_waf: bool = Query(default=True),
    _auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    waf_ingested = ingest_waf_events(db) if sync_waf else 0
    events = list_security_events(db, limit=limit, alerts_only=alerts_only)
    flagged_ips = get_flagged_ips(db)
    return {
        "waf_ingested": waf_ingested,
        "flagged_ips": flagged_ips,
        "alert_threshold": int(settings.security_event_alert_threshold),
        "alert_window_minutes": int(settings.security_event_alert_window_minutes),
        "events": [_serialize_security_event(ev) for ev in events],
        "total": len(events),
    }


# -----------------------------------------------------------------------------
# Revocacion inmediata de usuarios (RNF-20) y sincronizacion manual OFAC (RNF-16)
# -----------------------------------------------------------------------------


@router.post("/api/admin/users/{user_id}/deactivate")
def api_admin_deactivate_user(
    request: Request,
    user_id: uuid.UUID,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Usuario no encontrado.",
        )
    if target.id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No puedes desactivar tu propia cuenta administradora.",
        )

    target.is_active = False
    db.commit()
    revoke_user_tokens(target.id)

    ip = get_client_ip(request)
    log_event(
        db,
        action="USER_DEACTIVATED",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource=f"/api/admin/users/{target.id}/deactivate",
        details={
            "target_user_id": str(target.id),
            "target_email": target.email,
        },
    )
    record_security_event(
        db,
        event_type="USER_DEACTIVATED",
        severity="HIGH",
        ip_address=ip,
        user_id=auth.user.id,
        actor_email=auth.user.email,
        path=request.url.path,
        details={
            "target_user_id": str(target.id),
            "target_email": target.email,
        },
    )
    return {
        "status": "deactivated",
        "user_id": str(target.id),
        "email": target.email,
        "is_active": False,
    }


@router.post("/api/admin/sources/sync")
async def api_admin_sync_sources(
    request: Request,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    run = await sync_ofac_sdn_list(db)
    log_event(
        db,
        action="SOURCE_SYNC",
        outcome="SUCCESS" if run.status == "SUCCESS" else "FAILURE",
        ip_address=get_client_ip(request),
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource="/api/admin/sources/sync",
        details={
            "source_name": run.source_name,
            "status": run.status,
            "record_count": int(run.record_count),
            "byte_size": int(run.byte_size),
        },
    )
    return {
        "id": int(run.id),
        "source_name": run.source_name,
        "status": run.status,
        "record_count": int(run.record_count),
        "byte_size": int(run.byte_size),
        "checksum_sha256": run.checksum_sha256.strip() if run.checksum_sha256 else None,
        "reason": run.reason,
        "synced_at": run.synced_at.isoformat() if run.synced_at else None,
    }
