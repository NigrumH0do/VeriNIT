"""Rutas de consulta OSINT por NIT, informes cifrados, PDF seguro, polling asincrono y verificador Ed25519."""

from __future__ import annotations

from dataclasses import replace
import json
import logging
import re
from typing import Any
import uuid

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.api.deps import render_template, validate_html_csrf
from app.audit.service import log_event
from app.auth.captcha import captcha_store
from app.auth.csrf import get_or_create_preauth_csrf, set_preauth_csrf_cookie
from app.auth.dependencies import (
    AuthContext,
    get_client_ip,
    get_optional_auth,
    require_auth,
    require_auth_html,
)
from app.core.config import get_settings
from app.core.crypto import (
    compute_blind_index,
    decrypt_field,
    encrypt_field,
    get_public_key_fingerprint,
    verify_signed_report,
)
from app.core.database import SessionLocal, get_db
from app.core.models import QueryJob, User
from app.core.schemas import NitQueryRequest, ReportVerifyRequest
from app.core.validators import validate_nit
from app.scoring.engine import generate_report_pdf
from app.security.events import record_security_event
from app.security.rate_limit import check_rate_limit
from app.services.report_service import (
    DecryptedReport,
    create_report,
    export_signed_envelope,
    get_report_for_user,
    list_user_reports,
)

logger = logging.getLogger("verinit.api.query")
router = APIRouter()

_SAFE_FILENAME_RE = re.compile(r"[^0-9-]")


def _enforce_user_query_rate_limit(
    db: Session,
    request: Request,
    auth: AuthContext,
) -> None:
    """Aplica limite por usuario (>10 consultas/min -> 429 + Retry-After + evento RNF-15)."""
    settings = get_settings()
    allowed, retry_after = check_rate_limit(
        "user_query",
        str(auth.user.id),
        settings.rate_limit_user_queries_per_min,
        settings.rate_limit_window_seconds,
    )
    if allowed:
        return

    ip = get_client_ip(request)
    record_security_event(
        db,
        event_type="RATE_LIMIT_EXCEEDED",
        severity="MEDIUM",
        ip_address=ip,
        user_id=auth.user.id,
        actor_email=auth.user.email,
        path=request.url.path,
        details={
            "scope": "user_query",
            "limit_per_min": settings.rate_limit_user_queries_per_min,
            "retry_after": retry_after,
        },
    )
    log_event(
        db,
        action="RATE_LIMIT_EXCEEDED",
        outcome="DENIED",
        ip_address=ip,
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource=request.url.path,
        details={"scope": "user_query", "retry_after": retry_after},
    )
    raise HTTPException(
        status_code=429,
        detail=f"Limite de consultas por minuto excedido. Intenta nuevamente en {retry_after} segundos.",
        headers={"Retry-After": str(retry_after)},
    )


def _safe_nit_filename(nit: str, report_id: uuid.UUID) -> str:
    cleaned = _SAFE_FILENAME_RE.sub("", nit or "")
    return cleaned if cleaned else str(report_id)


def _build_template_report_view(rep: DecryptedReport) -> DecryptedReport:
    """Enriquece una copia en memoria de `sources` para compatibilidad con vistas HTML sin alterar la firma."""
    payload_copy = dict(rep.payload_json) if isinstance(rep.payload_json, dict) else {}
    raw_sources = payload_copy.get("sources")
    if isinstance(raw_sources, list):
        enriched_sources: list[dict[str, Any]] = []
        for item in raw_sources:
            if not isinstance(item, dict):
                continue
            src = dict(item)
            estado = str(src.get("estado") or "no_disponible")
            alertas = src.get("alertas") if isinstance(src.get("alertas"), list) else []
            has_high = any(
                isinstance(a, dict) and str(a.get("severidad", "")).upper() == "HIGH"
                for a in alertas
            )
            if estado == "ok":
                compat_status = "CRITICAL" if has_high else "ALERT"
            elif estado == "sin_hallazgos":
                compat_status = "OK"
            else:
                compat_status = estado.upper()

            detail_parts: list[str] = []
            if src.get("detalle_estado"):
                detail_parts.append(str(src["detalle_estado"]))
            for a in alertas:
                if isinstance(a, dict):
                    titulo = str(a.get("titulo") or "").strip()
                    detalle = str(a.get("detalle") or "").strip()
                    if titulo:
                        detail_parts.append(f"{titulo}: {detalle}" if detalle else titulo)
            first_ref = None
            for a in alertas:
                if isinstance(a, dict) and a.get("referencia"):
                    first_ref = str(a["referencia"])
                    break

            src.setdefault("source", src.get("fuente") or src.get("codigo") or "Fuente OSINT")
            src.setdefault("status", compat_status)
            src.setdefault("detail", " | ".join(detail_parts) or "Sin hallazgos.")
            src.setdefault("reference_id", first_ref or str(src.get("codigo") or "N/D").upper())
            enriched_sources.append(src)
        payload_copy["sources"] = enriched_sources
    return replace(rep, payload_json=payload_copy)


async def _run_async_query_job(
    job_id: uuid.UUID,
    user_id: uuid.UUID,
    ip: str,
) -> None:
    """Ejecuta una consulta OSINT en segundo plano dentro del proceso (sin broker externo)."""
    db = SessionLocal()
    try:
        job = db.get(QueryJob, job_id)
        user = db.get(User, user_id)
        if job is None or user is None or not user.is_active:
            return

        job.status = "running"
        db.commit()

        nit_plain = decrypt_field(
            job.nit_encrypted,
            table="query_jobs",
            column="nit_encrypted",
            row_id=str(job.id),
        )
        rep = await create_report(db, user, nit_plain)

        job.status = "completed"
        job.report_id = rep.id
        job.error_message = None
        db.commit()

        log_event(
            db,
            action="REPORT_QUERY",
            outcome="SUCCESS",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource=f"/api/reports/{rep.id}",
            nit=nit_plain,
            details={
                "report_id": str(rep.id),
                "job_id": str(job.id),
                "async": True,
                "risk_level": rep.risk_level,
                "risk_score": rep.risk_score,
            },
        )
    except Exception as exc:
        logger.warning("Error procesando QueryJob %s: %s", job_id, exc.__class__.__name__)
        try:
            db.rollback()
            job = db.get(QueryJob, job_id)
            if job is not None:
                job.status = "failed"
                job.error_message = "No fue posible completar la consulta en segundo plano."
                db.commit()
        except Exception:
            db.rollback()
    finally:
        db.close()


async def _handle_html_query(
    request: Request,
    *,
    csrf_token: str | None,
    nit: str,
    captcha_id: str | None,
    captcha_answer: str | None,
    captcha_token: str | None,
    auth: AuthContext,
    db: Session,
) -> Response:
    validate_html_csrf(request, auth, csrf_token, db)

    try:
        validated_nit = validate_nit(nit)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    _enforce_user_query_rate_limit(db, request, auth)

    # Si el formulario envia reto CAPTCHA, lo verificamos; si se omite en sesiones ya autenticadas, permitimos flujo directo
    if captcha_id or captcha_answer or captcha_token:
        if not captcha_store.verify_and_consume(captcha_id, captcha_answer, captcha_token=captcha_token):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Verificacion CAPTCHA invalida o expirada.",
            )

    rep = await create_report(db, auth.user, validated_nit)
    log_event(
        db,
        action="REPORT_QUERY",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource=f"/reports/{rep.id}",
        nit=validated_nit,
        details={
            "report_id": str(rep.id),
            "risk_level": rep.risk_level,
            "risk_score": rep.risk_score,
        },
    )
    return RedirectResponse(url=f"/reports/{rep.id}", status_code=status.HTTP_303_SEE_OTHER)


async def _handle_api_query(
    request: Request,
    payload: NitQueryRequest,
    background_tasks: BackgroundTasks,
    auth: AuthContext,
    db: Session,
) -> JSONResponse:
    _enforce_user_query_rate_limit(db, request, auth)
    ip = get_client_ip(request)

    if payload.async_mode:
        job_id = uuid.uuid4()
        job = QueryJob(
            id=job_id,
            owner_id=auth.user.id,
            nit_blind_index=compute_blind_index(payload.nit),
            nit_encrypted=encrypt_field(
                payload.nit,
                table="query_jobs",
                column="nit_encrypted",
                row_id=str(job_id),
            ),
            status="pending",
        )
        db.add(job)
        db.commit()

        log_event(
            db,
            action="REPORT_QUERY_ASYNC",
            outcome="SUCCESS",
            ip_address=ip,
            user_id=auth.user.id,
            actor_email=auth.user.email,
            resource=f"/api/consulta/jobs/{job_id}",
            nit=payload.nit,
            details={"job_id": str(job_id)},
        )
        background_tasks.add_task(_run_async_query_job, job_id, auth.user.id, ip)
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "job_id": str(job_id),
                "status": "pending",
                "poll_url": f"/api/consulta/jobs/{job_id}",
            },
        )

    rep = await create_report(db, auth.user, payload.nit)
    log_event(
        db,
        action="REPORT_QUERY",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource=f"/api/reports/{rep.id}",
        nit=payload.nit,
        details={
            "report_id": str(rep.id),
            "risk_level": rep.risk_level,
            "risk_score": rep.risk_score,
        },
    )
    envelope = export_signed_envelope(rep)
    return JSONResponse(
        status_code=status.HTTP_201_CREATED,
        content={
            **rep.to_dict(),
            "envelope": envelope,
            "payload": envelope["payload"],
            "integrity": envelope["integrity"],
        },
    )


def _load_authorized_report(
    request: Request,
    db: Session,
    report_id: uuid.UUID,
    auth: AuthContext,
) -> DecryptedReport:
    rep, forbidden = get_report_for_user(db, report_id, auth.user)
    if forbidden:
        log_event(
            db,
            action="ACCESS_DENIED",
            outcome="DENIED",
            ip_address=get_client_ip(request),
            user_id=auth.user.id,
            actor_email=auth.user.email,
            resource=request.url.path[:255],
            details={"reason": "IDOR_REPORT", "report_id": str(report_id)},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acceso denegado: no tienes permisos para consultar este informe.",
        )
    if rep is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Informe no encontrado.",
        )
    return rep


# -----------------------------------------------------------------------------
# Consultas de NIT (HTML + API JSON, todas protegidas con Authentication Enforcer)
# -----------------------------------------------------------------------------


@router.post("/consulta")
async def query_nit_html(
    request: Request,
    csrf_token: str | None = Form(default=None),
    nit: str = Form(default=""),
    captcha_id: str | None = Form(default=None),
    captcha_answer: str | None = Form(default=None),
    captcha_token: str | None = Form(default=None),
    auth: AuthContext = Depends(require_auth_html),
    db: Session = Depends(get_db),
) -> Response:
    return await _handle_html_query(
        request,
        csrf_token=csrf_token,
        nit=nit,
        captcha_id=captcha_id,
        captcha_answer=captcha_answer,
        captcha_token=captcha_token,
        auth=auth,
        db=db,
    )


@router.post("/reports/query")
async def query_nit_html_alias(
    request: Request,
    csrf_token: str | None = Form(default=None),
    nit: str = Form(default=""),
    captcha_id: str | None = Form(default=None),
    captcha_answer: str | None = Form(default=None),
    captcha_token: str | None = Form(default=None),
    auth: AuthContext = Depends(require_auth_html),
    db: Session = Depends(get_db),
) -> Response:
    return await _handle_html_query(
        request,
        csrf_token=csrf_token,
        nit=nit,
        captcha_id=captcha_id,
        captcha_answer=captcha_answer,
        captcha_token=captcha_token,
        auth=auth,
        db=db,
    )


@router.post("/api/consulta")
async def api_query_nit(
    request: Request,
    payload: NitQueryRequest,
    background_tasks: BackgroundTasks,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> JSONResponse:
    return await _handle_api_query(request, payload, background_tasks, auth, db)


@router.post("/api/reports/query")
async def api_query_nit_alias(
    request: Request,
    payload: NitQueryRequest,
    background_tasks: BackgroundTasks,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> JSONResponse:
    return await _handle_api_query(request, payload, background_tasks, auth, db)


@router.get("/api/consulta/jobs/{job_id}")
def get_query_job_status(
    request: Request,
    job_id: uuid.UUID,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    job = db.get(QueryJob, job_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Trabajo de consulta no encontrado.",
        )
    if job.owner_id != auth.user.id:
        log_event(
            db,
            action="ACCESS_DENIED",
            outcome="DENIED",
            ip_address=get_client_ip(request),
            user_id=auth.user.id,
            actor_email=auth.user.email,
            resource=f"/api/consulta/jobs/{job_id}",
            details={"reason": "IDOR_QUERY_JOB", "job_id": str(job_id)},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acceso denegado.",
        )
    return {
        "job_id": str(job.id),
        "status": job.status,
        "report_id": str(job.report_id) if job.report_id is not None else None,
        "error_message": job.error_message,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "updated_at": job.updated_at.isoformat() if job.updated_at else None,
    }


# -----------------------------------------------------------------------------
# Listado, detalle, descarga JSON firmado y exportacion PDF (anti-IDOR estricto)
# -----------------------------------------------------------------------------


@router.get("/api/reports")
def api_list_reports(
    limit: int = Query(default=50, ge=1, le=200),
    nit: str | None = Query(default=None),
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    validated_filter: str | None = None
    if nit is not None and nit.strip():
        try:
            validated_filter = validate_nit(nit)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

    reports = list_user_reports(db, auth.user, limit=limit, nit_filter=validated_filter)
    return {
        "reports": [r.to_dict() for r in reports],
        "total": len(reports),
    }


@router.get("/reports/{report_id}", response_class=HTMLResponse)
def view_report_html(
    request: Request,
    report_id: uuid.UUID,
    print_mode: bool = Query(default=False, alias="print"),
    auth: AuthContext = Depends(require_auth_html),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    rep = _load_authorized_report(request, db, report_id, auth)
    envelope = export_signed_envelope(rep)
    envelope_json = json.dumps(envelope, indent=2, ensure_ascii=False)
    template_rep = _build_template_report_view(rep)

    return render_template(
        request,
        "report.html",
        "dashboard",
        current_user=auth.user,
        csrf_token=auth.claims["csrf"],
        db=db,
        report=template_rep,
        payload=template_rep.payload_json,
        envelope=envelope,
        envelope_json=envelope_json,
        print_mode=print_mode,
    )


@router.get("/api/reports/{report_id}")
def api_get_report(
    request: Request,
    report_id: uuid.UUID,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rep = _load_authorized_report(request, db, report_id, auth)
    envelope = export_signed_envelope(rep)
    return {
        **rep.to_dict(),
        "envelope": envelope,
        "payload": envelope["payload"],
        "integrity": envelope["integrity"],
    }


@router.get("/reports/{report_id}/download")
def download_report_html(
    request: Request,
    report_id: uuid.UUID,
    auth: AuthContext = Depends(require_auth_html),
    db: Session = Depends(get_db),
) -> Response:
    rep = _load_authorized_report(request, db, report_id, auth)
    envelope = export_signed_envelope(rep)
    safe_name = _safe_nit_filename(rep.nit, rep.id)
    return Response(
        content=json.dumps(envelope, indent=2, ensure_ascii=False).encode("utf-8"),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="verinit-informe-{safe_name}.json"'
        },
    )


@router.get("/api/reports/{report_id}/download")
def api_download_report(
    request: Request,
    report_id: uuid.UUID,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> Response:
    rep = _load_authorized_report(request, db, report_id, auth)
    envelope = export_signed_envelope(rep)
    safe_name = _safe_nit_filename(rep.nit, rep.id)
    return Response(
        content=json.dumps(envelope, indent=2, ensure_ascii=False).encode("utf-8"),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="verinit-informe-{safe_name}.json"'
        },
    )


@router.get("/reports/{report_id}/pdf")
def download_report_pdf_html(
    request: Request,
    report_id: uuid.UUID,
    auth: AuthContext = Depends(require_auth_html),
    db: Session = Depends(get_db),
) -> Response:
    rep = _load_authorized_report(request, db, report_id, auth)
    envelope = export_signed_envelope(rep)
    pdf_bytes = generate_report_pdf(envelope["payload"], envelope["integrity"])
    safe_name = _safe_nit_filename(rep.nit, rep.id)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="verinit-informe-{safe_name}.pdf"'
        },
    )


@router.get("/api/reports/{report_id}/pdf")
def api_download_report_pdf(
    request: Request,
    report_id: uuid.UUID,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> Response:
    rep = _load_authorized_report(request, db, report_id, auth)
    envelope = export_signed_envelope(rep)
    pdf_bytes = generate_report_pdf(envelope["payload"], envelope["integrity"])
    safe_name = _safe_nit_filename(rep.nit, rep.id)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="verinit-informe-{safe_name}.pdf"'
        },
    )


# -----------------------------------------------------------------------------
# Verificador publico de integridad Ed25519 + SHA-256 (PUBLIC_ROUTES)
# -----------------------------------------------------------------------------


@router.post("/verify", response_class=HTMLResponse)
async def verify_report_html(
    request: Request,
    csrf_token: str | None = Form(default=None),
    report_json: str = Form(default=""),
    report_file: UploadFile | None = File(default=None),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    opt_auth = get_optional_auth(request, db)
    validate_html_csrf(request, opt_auth, csrf_token, db)

    if opt_auth is not None:
        active_csrf = opt_auth.claims["csrf"]
        should_set_cookie = False
    else:
        active_csrf, should_set_cookie = get_or_create_preauth_csrf(request)

    raw_text = report_json.strip()
    if report_file is not None and report_file.filename:
        max_bytes = int(get_settings().max_request_body_bytes)
        file_bytes = await report_file.read(max_bytes + 1)
        if len(file_bytes) > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="El archivo excede el tamano maximo permitido (1 MB).",
            )
        if file_bytes:
            raw_text = file_bytes.decode("utf-8", errors="replace").strip()

    try:
        pub_fp = get_public_key_fingerprint()
    except (FileNotFoundError, ValueError):
        pub_fp = ""

    status_code = status.HTTP_200_OK
    if not raw_text:
        result: dict[str, Any] = {
            "valid": False,
            "sha256_valid": False,
            "signature_valid": False,
            "expected_sha256": "",
            "computed_sha256": "",
            "public_key_fingerprint": pub_fp,
            "reason": "Debes subir un archivo JSON o pegar el sobre firmado.",
        }
        status_code = status.HTTP_400_BAD_REQUEST
    else:
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            result = {
                "valid": False,
                "sha256_valid": False,
                "signature_valid": False,
                "expected_sha256": "",
                "computed_sha256": "",
                "public_key_fingerprint": pub_fp,
                "reason": "El contenido enviado no es un JSON valido.",
            }
            status_code = status.HTTP_400_BAD_REQUEST
        else:
            result = verify_signed_report(parsed)

    log_event(
        db,
        action="REPORT_VERIFY",
        outcome="SUCCESS" if result["valid"] else "FAILURE",
        ip_address=get_client_ip(request),
        user_id=opt_auth.user.id if opt_auth is not None else None,
        actor_email=opt_auth.user.email if opt_auth is not None else None,
        resource="/verify",
        details={"valid": result["valid"]},
    )
    response = render_template(
        request,
        "verify.html",
        "verify",
        status_code=status_code,
        current_user=opt_auth.user if opt_auth is not None else None,
        csrf_token=active_csrf,
        db=db,
        result=result,
        raw_json=raw_text,
        public_key_fingerprint=pub_fp,
    )
    if should_set_cookie:
        set_preauth_csrf_cookie(response, active_csrf)
    return response


@router.post("/api/reports/verify")
def api_verify_report(
    request: Request,
    payload: ReportVerifyRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = verify_signed_report(payload.model_dump())
    log_event(
        db,
        action="REPORT_VERIFY",
        outcome="SUCCESS" if result["valid"] else "FAILURE",
        ip_address=get_client_ip(request),
        resource="/api/reports/verify",
        details={"valid": result["valid"]},
    )
    return result
