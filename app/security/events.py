"""Deteccion de intrusiones, regla >10 eventos/5min e ingesta de bloqueos WAF (RNF-15)."""

from __future__ import annotations

from datetime import timedelta
import json
import logging
import os
from pathlib import Path
import threading
from typing import Any
import uuid

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.auth.tokens import auth_clock
from app.core.config import get_settings
from app.core.models import SecurityEvent

logger = logging.getLogger("verinit.security.events")

_VALID_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
_WAF_OFFSET_LOCK = threading.Lock()
_WAF_LOG_OFFSETS: dict[tuple[str, int], int] = {}


def _normalize_severity(severity: str) -> str:
    upper = (severity or "MEDIUM").strip().upper()
    return upper if upper in _VALID_SEVERITIES else "MEDIUM"


def record_security_event(
    db: Session,
    *,
    event_type: str,
    severity: str,
    ip_address: str,
    user_id: uuid.UUID | None = None,
    actor_email: str | None = None,
    path: str | None = None,
    details: dict[str, Any] | None = None,
) -> SecurityEvent:
    """Registra un evento en `security_events` y dispara alerta CRITICAL si la IP supera el umbral en la ventana."""
    settings = get_settings()
    now = auth_clock.now()
    window_minutes = max(1, int(settings.security_event_alert_window_minutes))
    threshold = int(settings.security_event_alert_threshold)
    window_start = now - timedelta(minutes=window_minutes)

    norm_ip = (ip_address or "unknown").strip()[:64] or "unknown"
    norm_type = (event_type or "SECURITY_EVENT").strip()[:64] or "SECURITY_EVENT"
    norm_email = actor_email.strip().lower()[:255] if isinstance(actor_email, str) and actor_email.strip() else None
    norm_path = path.strip()[:255] if isinstance(path, str) and path.strip() else None

    prior_count = (
        db.scalar(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.ip_address == norm_ip,
                SecurityEvent.created_at >= window_start,
            )
        )
        or 0
    )
    total_in_window = int(prior_count) + 1
    alert_triggered = total_in_window > threshold
    final_severity = "CRITICAL" if alert_triggered else _normalize_severity(severity)

    event_details: dict[str, Any] = dict(details) if isinstance(details, dict) else {}
    if alert_triggered:
        event_details.setdefault("window_event_count", total_in_window)
        event_details.setdefault("window_minutes", window_minutes)
        event_details.setdefault("alert_threshold", threshold)

    event = SecurityEvent(
        event_type=norm_type,
        severity=final_severity,
        ip_address=norm_ip,
        user_id=user_id,
        actor_email=norm_email,
        path=norm_path,
        details=event_details,
        alert_triggered=alert_triggered,
        created_at=now,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


def list_security_events(
    db: Session,
    *,
    limit: int = 100,
    alerts_only: bool = False,
) -> list[SecurityEvent]:
    """Lista los eventos de seguridad mas recientes, con opcion de filtrar solo alertas activadas."""
    safe_limit = max(1, min(int(limit), 1000))
    stmt = select(SecurityEvent)
    if alerts_only:
        stmt = stmt.where(SecurityEvent.alert_triggered.is_(True))
    stmt = stmt.order_by(SecurityEvent.created_at.desc(), SecurityEvent.id.desc()).limit(safe_limit)
    return list(db.scalars(stmt).all())


def get_flagged_ips(db: Session) -> list[dict[str, Any]]:
    """Retorna las direcciones IP que superaron el umbral de eventos dentro de la ventana configurada."""
    settings = get_settings()
    window_minutes = max(1, int(settings.security_event_alert_window_minutes))
    threshold = int(settings.security_event_alert_threshold)
    window_start = auth_clock.now() - timedelta(minutes=window_minutes)

    stmt = (
        select(
            SecurityEvent.ip_address.label("ip_address"),
            func.count(SecurityEvent.id).label("event_count"),
            func.max(SecurityEvent.created_at).label("last_seen"),
            func.sum(case((SecurityEvent.alert_triggered.is_(True), 1), else_=0)).label("alerts_count"),
        )
        .where(SecurityEvent.created_at >= window_start)
        .group_by(SecurityEvent.ip_address)
        .having(func.count(SecurityEvent.id) > threshold)
        .order_by(func.count(SecurityEvent.id).desc())
    )

    rows = db.execute(stmt).all()
    return [
        {
            "ip_address": row.ip_address,
            "event_count": int(row.event_count),
            "alerts_count": int(row.alerts_count or 0),
            "last_seen": row.last_seen.isoformat() if row.last_seen is not None else None,
        }
        for row in rows
    ]


def _extract_waf_entry(parsed: dict[str, Any]) -> dict[str, Any] | None:
    """Normaliza una linea JSON de ModSecurity (formato Serial JSON) si corresponde a bloqueo 403."""
    tx = parsed.get("transaction") if isinstance(parsed.get("transaction"), dict) else parsed
    if not isinstance(tx, dict):
        return None

    response_obj = tx.get("response") if isinstance(tx.get("response"), dict) else {}
    raw_status = response_obj.get("http_code")
    if raw_status is None:
        raw_status = tx.get("http_code", tx.get("status"))
    try:
        http_code = int(raw_status)
    except (TypeError, ValueError):
        return None

    if http_code != 403:
        return None

    req_obj = tx.get("request") if isinstance(tx.get("request"), dict) else {}
    req_headers = req_obj.get("headers") if isinstance(req_obj.get("headers"), dict) else {}

    client_ip = (
        tx.get("client_ip")
        or req_headers.get("X-Real-IP")
        or req_headers.get("x-real-ip")
        or "0.0.0.0"
    )
    uri = req_obj.get("uri") or tx.get("uri") or tx.get("path") or "/"
    method = req_obj.get("method") or tx.get("method") or "UNKNOWN"
    unique_id = tx.get("unique_id") or tx.get("id")

    raw_messages = tx.get("messages") if isinstance(tx.get("messages"), list) else []
    rule_ids: list[str] = []
    summaries: list[str] = []
    for item in raw_messages:
        if not isinstance(item, dict):
            continue
        msg_text = item.get("message")
        if isinstance(msg_text, str) and msg_text.strip():
            summaries.append(msg_text.strip()[:200])
        item_details = item.get("details")
        if isinstance(item_details, dict):
            rule_id = item_details.get("ruleId") or item_details.get("rule_id")
            if rule_id is not None:
                rule_ids.append(str(rule_id))

    return {
        "ip_address": str(client_ip)[:64],
        "path": str(uri)[:255],
        "details": {
            "source": "modsecurity_waf",
            "http_code": http_code,
            "method": str(method)[:16],
            "unique_id": str(unique_id)[:64] if unique_id is not None else None,
            "rule_ids": rule_ids[:10],
            "messages": summaries[:5],
        },
    }


def ingest_waf_events(db: Session, log_path: str | None = None) -> int:
    """Parsea nuevas lineas JSON del log de auditoria de ModSecurity WAF (403) y las registra como WAF_BLOCKED."""
    target_str = log_path or get_settings().waf_audit_log_path
    if not target_str:
        return 0

    path_obj = Path(target_str)
    try:
        st = os.stat(path_obj)
    except OSError:
        return 0

    resolved_key = (str(path_obj.resolve()), int(st.st_ino))
    new_lines: list[str] = []

    with _WAF_OFFSET_LOCK:
        offset = _WAF_LOG_OFFSETS.get(resolved_key, 0)
        if st.st_size < offset:
            offset = 0
        try:
            with path_obj.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(offset)
                raw_chunk = fh.read()
                new_offset = fh.tell()
        except OSError as exc:
            logger.warning("No se pudo leer el log de auditoria WAF: %s", exc.__class__.__name__)
            return 0
        _WAF_LOG_OFFSETS[resolved_key] = new_offset

    if not raw_chunk:
        return 0

    new_lines = raw_chunk.splitlines()
    ingested = 0
    for line in new_lines:
        stripped = line.strip()
        if not stripped or not stripped.startswith("{"):
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        entry = _extract_waf_entry(parsed)
        if entry is None:
            continue
        record_security_event(
            db,
            event_type="WAF_BLOCKED",
            severity="HIGH",
            ip_address=entry["ip_address"],
            path=entry["path"],
            details=entry["details"],
        )
        ingested += 1

    return ingested
