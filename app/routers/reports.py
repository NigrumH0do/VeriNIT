"""Rutas de consulta de NIT, informes privados anti-IDOR, descarga y verificación Ed25519."""

import json
import re
from typing import Any
import uuid

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import Report, User
from app.routers.deps import (
    build_dashboard_extra,
    get_optional_session_and_user,
    render_template,
    require_active_session_api,
    require_active_session_html,
    resolve_csrf,
    validate_html_csrf,
)
from app.schemas import NitQueryRequest
from app.security.captcha import captcha_store
from app.security.ed25519 import get_public_key_fingerprint, verify_signed_report
from app.security.nit_validator import validate_nit
from app.security.rate_limit import rate_limiter
from app.security.session import get_client_ip
from app.services.audit_service import log_event
from app.services.report_service import (
    create_report,
    export_signed_envelope,
    get_report_for_user,
    list_user_reports,
)

router = APIRouter(tags=["reports"])


def _check_nit_query_rate_limit(
    request: Request,
    db: Session,
    user: User,
) -> tuple[bool, int]:
    """Aplica rate limiting dual por IP y por usuario autenticado en consultas de NIT."""
    cfg = get_settings()
    ip = get_client_ip(request)
    allowed_ip, retry_ip = rate_limiter.check(
        "nit_query_ip",
        ip,
        cfg.rate_limit_query_max,
        cfg.rate_limit_window_seconds,
    )
    if not allowed_ip:
        log_event(
            db,
            action="RATE_LIMITED",
            outcome="DENIED",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource=request.url.path,
            details={"bucket": "nit_query_ip", "retry_after": retry_ip},
        )
        return False, retry_ip

    allowed_user, retry_user = rate_limiter.check(
        "nit_query_user",
        str(user.id),
        cfg.rate_limit_query_max,
        cfg.rate_limit_window_seconds,
    )
    if not allowed_user:
        log_event(
            db,
            action="RATE_LIMITED",
            outcome="DENIED",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource=request.url.path,
            details={"bucket": "nit_query_user", "retry_after": retry_user},
        )
        return False, retry_user

    return True, 0


def _load_owned_report_or_raise(
    request: Request,
    db: Session,
    report_id: str,
    user: User,
) -> Report:
    """Resuelve UUID del informe y aplica control estricto de propiedad (anti-IDOR OWASP A01)."""
    try:
        report_uuid = uuid.UUID(report_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="Informe no encontrado.") from exc

    report, is_forbidden = get_report_for_user(db, report_uuid, user)
    if is_forbidden:
        log_event(
            db,
            action="ACCESS_DENIED",
            outcome="DENIED",
            ip_address=get_client_ip(request),
            user_id=user.id,
            actor_email=user.email,
            resource=f"report:{report_id}"[:255],
            details={"reason": "IDOR_ATTEMPT"},
        )
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado: no tienes permisos para consultar este informe.",
        )

    if report is None:
        raise HTTPException(status_code=404, detail="Informe no encontrado.")

    return report


def _build_download_response(report: Report) -> Response:
    envelope = export_signed_envelope(report)
    safe_nit = re.sub(r"[^0-9-]", "", report.nit) or "nit"
    filename = f"verinit-informe-{safe_nit}-{str(report.id)[:8]}.json"
    body = json.dumps(envelope, indent=2, ensure_ascii=False)
    return Response(
        content=body,
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )


# -----------------------------------------------------------------------------
# Consulta de NIT (HTML + JSON API)
# -----------------------------------------------------------------------------


@router.post("/reports/query")
def query_report_html(
    request: Request,
    nit: str = Form(default=""),
    captcha_id: str = Form(default=""),
    captcha_answer: str = Form(default=""),
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    session_obj, user = require_active_session_html(request, db)
    validate_html_csrf(request, session_obj, csrf_token, db)
    ip = get_client_ip(request)

    def _dashboard_error(
        message: str,
        status_code: int,
        headers: dict[str, str] | None = None,
    ) -> Response:
        extra = build_dashboard_extra(db, user, nit_input=nit)
        return render_template(
            request,
            "dashboard.html",
            "dashboard",
            status_code=status_code,
            current_user=user,
            csrf_token=session_obj.csrf_token,
            flash_error=message,
            headers=headers,
            **extra,
        )

    allowed, retry_after = _check_nit_query_rate_limit(request, db, user)
    if not allowed:
        return _dashboard_error(
            f"Has superado el límite de consultas por minuto. Intenta nuevamente en {retry_after} segundos.",
            status_code=429,
            headers={"Retry-After": str(retry_after)},
        )

    if not captcha_store.verify_and_consume(captcha_id, captcha_answer):
        log_event(
            db,
            action="ACCESS_DENIED",
            outcome="DENIED",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource="reports:query",
            details={"reason": "CAPTCHA_INVALID"},
        )
        return _dashboard_error("Verificación CAPTCHA inválida o expirada.", 400)

    try:
        normalized_nit = validate_nit(nit)
    except ValueError as exc:
        log_event(
            db,
            action="NIT_QUERY",
            outcome="FAILURE",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource=(nit or "")[:64],
            details={"reason": "INVALID_NIT", "error": str(exc)},
        )
        return _dashboard_error(str(exc), 400)

    report = create_report(db, user, normalized_nit)
    log_event(
        db,
        action="NIT_QUERY",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource=normalized_nit,
        details={
            "report_id": str(report.id),
            "risk_score": report.risk_score,
            "risk_level": report.risk_level,
        },
    )
    return RedirectResponse(url=f"/reports/{report.id}", status_code=303)


@router.post("/api/reports/query")
def api_query_report(
    request: Request,
    payload: NitQueryRequest,
    db: Session = Depends(get_db),
) -> JSONResponse:
    _session_obj, user = require_active_session_api(request, db)
    ip = get_client_ip(request)

    allowed, retry_after = _check_nit_query_rate_limit(request, db, user)
    if not allowed:
        return JSONResponse(
            content={
                "detail": "Límite de consultas por minuto excedido.",
                "retry_after": retry_after,
            },
            status_code=429,
            headers={"Retry-After": str(retry_after)},
        )

    if not captcha_store.verify_and_consume(payload.captcha_id, payload.captcha_answer):
        log_event(
            db,
            action="ACCESS_DENIED",
            outcome="DENIED",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource="reports:query",
            details={"reason": "CAPTCHA_INVALID"},
        )
        raise HTTPException(status_code=400, detail="Verificación CAPTCHA inválida o expirada.")

    try:
        normalized_nit = validate_nit(payload.nit)
    except ValueError as exc:
        log_event(
            db,
            action="NIT_QUERY",
            outcome="FAILURE",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource=payload.nit[:64],
            details={"reason": "INVALID_NIT", "error": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    report = create_report(db, user, normalized_nit)
    log_event(
        db,
        action="NIT_QUERY",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource=normalized_nit,
        details={
            "report_id": str(report.id),
            "risk_score": report.risk_score,
            "risk_level": report.risk_level,
        },
    )

    return JSONResponse(
        status_code=201,
        content={
            "report_id": str(report.id),
            "nit": report.nit,
            "company_name": report.company_name,
            "risk_score": report.risk_score,
            "risk_level": report.risk_level,
            "payload_sha256": report.payload_sha256,
            "signature_b64": report.signature_b64,
            "envelope": export_signed_envelope(report),
        },
    )


@router.get("/api/reports")
def api_list_reports(
    request: Request,
    db: Session = Depends(get_db),
) -> JSONResponse:
    _session_obj, user = require_active_session_api(request, db)
    reports = list_user_reports(db, user, 50)
    return JSONResponse(
        content=[
            {
                "report_id": str(r.id),
                "nit": r.nit,
                "company_name": r.company_name,
                "risk_score": r.risk_score,
                "risk_level": r.risk_level,
                "payload_sha256": r.payload_sha256,
                "created_at": r.created_at.isoformat(),
            }
            for r in reports
        ],
        status_code=200,
    )


# -----------------------------------------------------------------------------
# Verificación criptográfica de informes firmados (Ed25519 + SHA-256)
# Nota: registrada antes de /api/reports/{report_id} para evitar colisión de ruta.
# -----------------------------------------------------------------------------


@router.post("/verify")
async def verify_report_html(
    request: Request,
    report_json: str = Form(default=""),
    report_file: UploadFile | None = File(default=None),
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    session_obj, current_user = get_optional_session_and_user(request, db)
    validate_html_csrf(request, session_obj, csrf_token, db)
    next_csrf, should_set = resolve_csrf(request, session_obj)
    ip = get_client_ip(request)
    fingerprint = get_public_key_fingerprint()

    active_user = current_user if (session_obj and session_obj.status == "active") else None

    raw_text = report_json
    if report_file is not None and report_file.filename:
        max_bytes = get_settings().max_request_body_bytes
        raw_bytes = await report_file.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            raise HTTPException(
                status_code=413,
                detail="El archivo supera el tamaño máximo permitido (512 KB).",
            )
        if raw_bytes:
            try:
                raw_text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                raw_text = ""

    raw_stripped = (raw_text or "").strip()
    if not raw_stripped:
        result: dict[str, Any] = {
            "valid": False,
            "sha256_valid": False,
            "signature_valid": False,
            "expected_sha256": "",
            "computed_sha256": "",
            "public_key_fingerprint": fingerprint,
            "reason": "Debes cargar un archivo JSON o pegar el sobre firmado para verificar.",
        }
        log_event(
            db,
            action="REPORT_VERIFY",
            outcome="FAILURE",
            ip_address=ip,
            user_id=active_user.id if active_user else None,
            actor_email=active_user.email if active_user else None,
            resource="reports:verify",
            details={"reason": "EMPTY_INPUT"},
        )
        return render_template(
            request,
            "verify.html",
            "verify",
            status_code=400,
            current_user=active_user,
            csrf_token=next_csrf,
            should_set_csrf_cookie=should_set,
            public_key_fingerprint=fingerprint,
            result=result,
            raw_json=raw_text,
        )

    try:
        parsed = json.loads(raw_stripped)
    except json.JSONDecodeError:
        result = {
            "valid": False,
            "sha256_valid": False,
            "signature_valid": False,
            "expected_sha256": "",
            "computed_sha256": "",
            "public_key_fingerprint": fingerprint,
            "reason": "El contenido no es un JSON válido.",
        }
        log_event(
            db,
            action="REPORT_VERIFY",
            outcome="FAILURE",
            ip_address=ip,
            user_id=active_user.id if active_user else None,
            actor_email=active_user.email if active_user else None,
            resource="reports:verify",
            details={"reason": "INVALID_JSON"},
        )
        return render_template(
            request,
            "verify.html",
            "verify",
            status_code=400,
            current_user=active_user,
            csrf_token=next_csrf,
            should_set_csrf_cookie=should_set,
            public_key_fingerprint=fingerprint,
            result=result,
            raw_json=raw_text,
        )

    result = verify_signed_report(parsed)
    is_valid = bool(result.get("valid"))
    log_event(
        db,
        action="REPORT_VERIFY",
        outcome="SUCCESS" if is_valid else "FAILURE",
        ip_address=ip,
        user_id=active_user.id if active_user else None,
        actor_email=active_user.email if active_user else None,
        resource="reports:verify",
        details={"valid": is_valid, "reason": result.get("reason")},
    )
    return render_template(
        request,
        "verify.html",
        "verify",
        status_code=200,
        current_user=active_user,
        csrf_token=next_csrf,
        should_set_csrf_cookie=should_set,
        public_key_fingerprint=fingerprint,
        result=result,
        raw_json=raw_text,
    )


@router.post("/api/reports/verify")
def api_verify_report(
    request: Request,
    envelope: dict[str, Any],
    db: Session = Depends(get_db),
) -> JSONResponse:
    session_obj, current_user = get_optional_session_and_user(request, db)
    active_user = current_user if (session_obj and session_obj.status == "active") else None

    result = verify_signed_report(envelope)
    is_valid = bool(result.get("valid"))
    log_event(
        db,
        action="REPORT_VERIFY",
        outcome="SUCCESS" if is_valid else "FAILURE",
        ip_address=get_client_ip(request),
        user_id=active_user.id if active_user else None,
        actor_email=active_user.email if active_user else None,
        resource="reports:verify",
        details={"valid": is_valid, "reason": result.get("reason")},
    )
    return JSONResponse(content=result, status_code=200)


# -----------------------------------------------------------------------------
# Consulta individual y descarga de informes (anti-IDOR estricto)
# -----------------------------------------------------------------------------


@router.get("/reports/{report_id}")
def view_report_html(
    report_id: str,
    request: Request,
    db: Session = Depends(get_db),
) -> Response:
    session_obj, user = require_active_session_html(request, db)
    report = _load_owned_report_or_raise(request, db, report_id, user)

    log_event(
        db,
        action="REPORT_VIEW",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_id=user.id,
        actor_email=user.email,
        resource=f"report:{report.id}",
        details={"nit": report.nit},
    )

    envelope = export_signed_envelope(report)
    envelope_json = json.dumps(envelope, indent=2, ensure_ascii=False)
    print_mode = request.query_params.get("print") == "1"

    return render_template(
        request,
        "report.html",
        "dashboard",
        current_user=user,
        csrf_token=session_obj.csrf_token,
        report=report,
        envelope=envelope,
        envelope_json=envelope_json,
        print_mode=print_mode,
    )


@router.get("/reports/{report_id}/download")
def download_report_html(
    report_id: str,
    request: Request,
    db: Session = Depends(get_db),
) -> Response:
    _session_obj, user = require_active_session_html(request, db)
    report = _load_owned_report_or_raise(request, db, report_id, user)

    log_event(
        db,
        action="REPORT_DOWNLOAD",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_id=user.id,
        actor_email=user.email,
        resource=f"report:{report.id}",
        details={"nit": report.nit},
    )
    return _build_download_response(report)


@router.get("/api/reports/{report_id}")
def api_get_report(
    report_id: str,
    request: Request,
    db: Session = Depends(get_db),
) -> JSONResponse:
    _session_obj, user = require_active_session_api(request, db)
    report = _load_owned_report_or_raise(request, db, report_id, user)

    log_event(
        db,
        action="REPORT_VIEW",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_id=user.id,
        actor_email=user.email,
        resource=f"report:{report.id}",
        details={"nit": report.nit},
    )
    return JSONResponse(content=export_signed_envelope(report), status_code=200)


@router.get("/api/reports/{report_id}/download")
def api_download_report(
    report_id: str,
    request: Request,
    db: Session = Depends(get_db),
) -> Response:
    _session_obj, user = require_active_session_api(request, db)
    report = _load_owned_report_or_raise(request, db, report_id, user)

    log_event(
        db,
        action="REPORT_DOWNLOAD",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_id=user.id,
        actor_email=user.email,
        resource=f"report:{report.id}",
        details={"nit": report.nit},
    )
    return _build_download_response(report)
