"""Rutas administrativas protegidas por RBAC (rol admin) para bitácora SHA-256."""

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.routers.deps import (
    render_template,
    require_admin_api,
    require_admin_html,
    validate_html_csrf,
)
from app.security.session import get_client_ip
from app.services.audit_service import list_audit_logs, log_event, verify_audit_chain

router = APIRouter(tags=["admin"])


@router.get("/admin/audit")
def admin_audit_page(
    request: Request,
    action: str | None = None,
    outcome: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> Response:
    session_obj, user = require_admin_html(request, db)
    selected_action = (action or "").strip() or None
    selected_outcome = (outcome or "").strip().upper() or None
    if selected_outcome not in {"SUCCESS", "FAILURE", "DENIED"}:
        selected_outcome = None

    logs = list_audit_logs(
        db,
        limit=limit,
        action=selected_action,
        outcome=selected_outcome,
    )
    return render_template(
        request,
        "admin_audit.html",
        "admin_audit",
        current_user=user,
        csrf_token=session_obj.csrf_token,
        logs=logs,
        chain_result=None,
        selected_action=selected_action or "",
        selected_outcome=selected_outcome or "",
    )


@router.post("/admin/audit/verify")
def admin_audit_verify_html(
    request: Request,
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    session_obj, user = require_admin_html(request, db)
    validate_html_csrf(request, session_obj, csrf_token, db)

    chain_result = verify_audit_chain(db)
    is_valid = bool(chain_result.get("valid"))
    log_event(
        db,
        action="AUDIT_CHAIN_VERIFY",
        outcome="SUCCESS" if is_valid else "FAILURE",
        ip_address=get_client_ip(request),
        user_id=user.id,
        actor_email=user.email,
        resource="audit_logs",
        details={
            "valid": is_valid,
            "total_records": chain_result.get("total_records"),
            "broken_at_id": chain_result.get("broken_at_id"),
        },
    )

    logs = list_audit_logs(db, limit=100)
    return render_template(
        request,
        "admin_audit.html",
        "admin_audit",
        current_user=user,
        csrf_token=session_obj.csrf_token,
        flash_success=chain_result.get("message") if is_valid else None,
        flash_error=chain_result.get("message") if not is_valid else None,
        logs=logs,
        chain_result=chain_result,
        selected_action="",
        selected_outcome="",
    )


@router.get("/api/admin/audit")
def api_admin_audit_list(
    request: Request,
    action: str | None = None,
    outcome: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> JSONResponse:
    _session_obj, _user = require_admin_api(request, db)
    selected_action = (action or "").strip() or None
    selected_outcome = (outcome or "").strip().upper() or None
    if selected_outcome not in {"SUCCESS", "FAILURE", "DENIED"}:
        selected_outcome = None

    logs = list_audit_logs(
        db,
        limit=limit,
        action=selected_action,
        outcome=selected_outcome,
    )
    return JSONResponse(
        content=[
            {
                "id": row.id,
                "event_timestamp": row.event_timestamp,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "user_id": str(row.user_id) if row.user_id else None,
                "actor_email": row.actor_email,
                "ip_address": row.ip_address,
                "action": row.action,
                "resource": row.resource,
                "outcome": row.outcome,
                "details": row.details,
                "prev_hash": row.prev_hash,
                "entry_hash": row.entry_hash,
            }
            for row in logs
        ],
        status_code=200,
    )


@router.post("/api/admin/audit/verify")
def api_admin_audit_verify(
    request: Request,
    db: Session = Depends(get_db),
) -> JSONResponse:
    _session_obj, user = require_admin_api(request, db)
    chain_result = verify_audit_chain(db)
    is_valid = bool(chain_result.get("valid"))
    log_event(
        db,
        action="AUDIT_CHAIN_VERIFY",
        outcome="SUCCESS" if is_valid else "FAILURE",
        ip_address=get_client_ip(request),
        user_id=user.id,
        actor_email=user.email,
        resource="audit_logs",
        details={
            "valid": is_valid,
            "total_records": chain_result.get("total_records"),
            "broken_at_id": chain_result.get("broken_at_id"),
        },
    )
    return JSONResponse(content=chain_result, status_code=200)
