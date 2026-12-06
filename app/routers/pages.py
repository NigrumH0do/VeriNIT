"""Rutas de vistas principales: healthcheck, raíz, panel de consultas, verificador y perfil."""

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.routers.deps import (
    build_dashboard_extra,
    get_optional_session_and_user,
    render_template,
    require_active_session_html,
    resolve_csrf,
)
from app.security.ed25519 import get_public_key_fingerprint
from app.security.session import get_session_from_request

router = APIRouter(tags=["pages"])


@router.get("/health")
def healthcheck() -> JSONResponse:
    return JSONResponse(content={"status": "ok", "service": "VeriNIT"}, status_code=200)


@router.get("/")
def index(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    session_obj = get_session_from_request(db, request)
    if session_obj is not None and session_obj.user is not None and session_obj.user.is_active:
        if session_obj.status == "active":
            return RedirectResponse(url="/dashboard", status_code=303)
        if session_obj.status == "pending_2fa":
            return RedirectResponse(url="/2fa", status_code=303)
    return RedirectResponse(url="/login", status_code=303)


@router.get("/dashboard")
def dashboard_page(request: Request, db: Session = Depends(get_db)) -> Response:
    session_obj, user = require_active_session_html(request, db)
    extra = build_dashboard_extra(db, user)
    return render_template(
        request,
        "dashboard.html",
        "dashboard",
        current_user=user,
        csrf_token=session_obj.csrf_token,
        **extra,
    )


@router.get("/verify")
def verify_page(request: Request, db: Session = Depends(get_db)) -> Response:
    session_obj, current_user = get_optional_session_and_user(request, db)
    csrf_token, should_set = resolve_csrf(request, session_obj)
    active_user = current_user if (session_obj and session_obj.status == "active") else None
    return render_template(
        request,
        "verify.html",
        "verify",
        current_user=active_user,
        csrf_token=csrf_token,
        should_set_csrf_cookie=should_set,
        public_key_fingerprint=get_public_key_fingerprint(),
        result=None,
        raw_json="",
    )


@router.get("/profile")
def profile_page(request: Request, db: Session = Depends(get_db)) -> Response:
    session_obj, user = require_active_session_html(request, db)
    return render_template(
        request,
        "profile.html",
        "profile",
        current_user=user,
        csrf_token=session_obj.csrf_token,
        totp_enabled=user.totp_enabled,
        qr_data_uri=None,
        manual_secret=None,
        backup_codes=None,
        remaining_backup_codes=len(user.backup_codes_hashes or []),
    )
