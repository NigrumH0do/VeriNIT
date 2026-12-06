"""Dependencias compartidas de plantillas, autenticación, RBAC y CSRF."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jinja2
from fastapi import Depends, HTTPException, Request
from fastapi.responses import Response
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import SessionLocal, get_db
from app.models import User, UserSession
from app.security.captcha import captcha_store
from app.security.csrf import (
    get_or_create_preauth_csrf,
    set_preauth_csrf_cookie,
    verify_csrf_token,
)
from app.security.session import get_client_ip, get_session_from_request
from app.services.audit_service import log_event
from app.services.report_service import list_user_reports
from app.services.risk_engine import SEED_COMPANIES

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
_jinja_env = jinja2.Environment(
    loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=jinja2.select_autoescape(["html", "xml"]),
)
templates = Jinja2Templates(env=_jinja_env)


def ensure_utc(dt: datetime) -> datetime:
    """Normaliza un datetime a UTC aware (compatible con PostgreSQL y SQLite en pruebas)."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class RedirectRequired(Exception):
    """Excepción interna para redirigir vistas HTML desde dependencias de autenticación."""

    def __init__(self, location: str, status_code: int = 303) -> None:
        self.location = location
        self.status_code = status_code
        super().__init__(location)


def build_context(
    request: Request,
    active_nav: str,
    *,
    current_user: User | None = None,
    csrf_token: str = "",
    flash_error: str | None = None,
    flash_success: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Construye el contexto base seguro para todas las plantillas Jinja2."""
    cfg = get_settings()
    ctx: dict[str, Any] = {
        "request": request,
        "app_name": cfg.app_name,
        "current_user": current_user,
        "csrf_token": csrf_token,
        "demo_outbox_enabled": cfg.demo_outbox,
        "oauth_provider": cfg.oauth_provider,
        "active_nav": active_nav,
        "flash_error": flash_error,
        "flash_success": flash_success,
    }
    ctx.update(extra)
    return ctx


def resolve_csrf(
    request: Request,
    session_obj: UserSession | None,
) -> tuple[str, bool]:
    """Obtiene el token CSRF de sesión o pre-autenticación e indica si debe fijarse cookie."""
    if session_obj is not None:
        return session_obj.csrf_token, False
    return get_or_create_preauth_csrf(request)


def render_template(
    request: Request,
    template_name: str,
    active_nav: str,
    *,
    status_code: int = 200,
    current_user: User | None = None,
    csrf_token: str = "",
    should_set_csrf_cookie: bool = False,
    flash_error: str | None = None,
    flash_success: str | None = None,
    headers: dict[str, str] | None = None,
    **extra: Any,
) -> Response:
    """Renderiza una plantilla Jinja2 con autoescape y fija cookie CSRF preauth si aplica."""
    context = build_context(
        request,
        active_nav,
        current_user=current_user,
        csrf_token=csrf_token,
        flash_error=flash_error,
        flash_success=flash_success,
        **extra,
    )
    response = templates.TemplateResponse(
        request=request,
        name=template_name,
        context=context,
        status_code=status_code,
        headers=headers,
    )
    if should_set_csrf_cookie and csrf_token:
        set_preauth_csrf_cookie(response, csrf_token)
    return response


def get_optional_session_and_user(
    request: Request,
    db: Session,
) -> tuple[UserSession | None, User | None]:
    """Retorna la sesión y usuario si existe una sesión válida y activa; de lo contrario (None, None)."""
    session_obj = get_session_from_request(db, request)
    if session_obj is None or session_obj.user is None or not session_obj.user.is_active:
        return None, None
    return session_obj, session_obj.user


def require_active_session_html(
    request: Request,
    db: Session = Depends(get_db),
) -> tuple[UserSession, User]:
    """Exige una sesión completamente autenticada para rutas HTML; redirige si falta o está en 2FA."""
    session_obj = get_session_from_request(db, request)
    if session_obj is None or session_obj.user is None or not session_obj.user.is_active:
        raise RedirectRequired("/login")
    if session_obj.status == "pending_2fa":
        raise RedirectRequired("/2fa")
    if session_obj.status != "active":
        raise RedirectRequired("/login")
    return session_obj, session_obj.user


def require_active_session_api(
    request: Request,
    db: Session = Depends(get_db),
) -> tuple[UserSession, User]:
    """Exige una sesión completamente autenticada para rutas JSON API (401/403)."""
    session_obj = get_session_from_request(db, request)
    if session_obj is None or session_obj.user is None or not session_obj.user.is_active:
        raise HTTPException(status_code=401, detail="Autenticación requerida.")
    if session_obj.status == "pending_2fa":
        raise HTTPException(
            status_code=403,
            detail="Autenticación de doble factor (2FA) requerida",
        )
    if session_obj.status != "active":
        raise HTTPException(status_code=401, detail="Sesión inválida o expirada.")
    return session_obj, session_obj.user


def require_pending_2fa_session(
    request: Request,
    db: Session = Depends(get_db),
) -> tuple[UserSession, User]:
    """Permite únicamente sesiones en estado `pending_2fa`."""
    is_api = request.url.path.startswith("/api/")
    session_obj = get_session_from_request(db, request)

    if session_obj is None or session_obj.user is None or not session_obj.user.is_active:
        if is_api:
            raise HTTPException(status_code=401, detail="Sesión pendiente de 2FA requerida.")
        raise RedirectRequired("/login")

    if session_obj.status == "active":
        if is_api:
            raise HTTPException(
                status_code=403,
                detail="La sesión ya completó la verificación 2FA.",
            )
        raise RedirectRequired("/dashboard")

    if session_obj.status != "pending_2fa":
        if is_api:
            raise HTTPException(status_code=401, detail="Sesión inválida.")
        raise RedirectRequired("/login")

    return session_obj, session_obj.user


def _log_admin_denied(request: Request, db: Session, user: User) -> None:
    log_event(
        db,
        action="ACCESS_DENIED",
        outcome="DENIED",
        ip_address=get_client_ip(request),
        user_id=user.id,
        actor_email=user.email,
        resource=request.url.path[:255],
        details={"reason": "RBAC_ADMIN_REQUIRED", "role": user.role},
    )


def require_admin_html(
    request: Request,
    db: Session = Depends(get_db),
) -> tuple[UserSession, User]:
    """Exige rol `admin` en vistas HTML; registra ACCESS_DENIED y responde 403 si no cumple."""
    session_obj, user = require_active_session_html(request, db)
    if user.role != "admin":
        _log_admin_denied(request, db, user)
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado: se requieren privilegios de administrador.",
        )
    return session_obj, user


def require_admin_api(
    request: Request,
    db: Session = Depends(get_db),
) -> tuple[UserSession, User]:
    """Exige rol `admin` en endpoints JSON API; registra ACCESS_DENIED y responde 403 si no cumple."""
    session_obj, user = require_active_session_api(request, db)
    if user.role != "admin":
        _log_admin_denied(request, db, user)
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado: se requieren privilegios de administrador.",
        )
    return session_obj, user


def validate_html_csrf(
    request: Request,
    session_obj: UserSession | None,
    provided_csrf: str | None,
    db: Session | None = None,
) -> None:
    """Valida token CSRF sincronizado (sesión) o double-submit cookie (preauth)."""
    if session_obj is not None:
        expected = session_obj.csrf_token
    else:
        expected = request.cookies.get(get_settings().preauth_csrf_cookie_name, "")

    if not expected or not provided_csrf or not verify_csrf_token(expected, provided_csrf):
        ip = get_client_ip(request)
        user_id = session_obj.user_id if session_obj is not None else None
        actor_email = (
            session_obj.user.email
            if (session_obj is not None and session_obj.user is not None)
            else None
        )
        if db is not None:
            log_event(
                db,
                action="ACCESS_DENIED",
                outcome="DENIED",
                ip_address=ip,
                user_id=user_id,
                actor_email=actor_email,
                resource=request.url.path[:255],
                details={"reason": "CSRF_INVALID"},
            )
        else:
            temp_db = SessionLocal()
            try:
                log_event(
                    temp_db,
                    action="ACCESS_DENIED",
                    outcome="DENIED",
                    ip_address=ip,
                    user_id=user_id,
                    actor_email=actor_email,
                    resource=request.url.path[:255],
                    details={"reason": "CSRF_INVALID"},
                )
            finally:
                temp_db.close()

        raise HTTPException(
            status_code=403,
            detail="Token CSRF inválido o ausente. Recarga la página e intenta nuevamente.",
        )


def build_dashboard_extra(
    db: Session,
    user: User,
    *,
    nit_input: str = "",
) -> dict[str, Any]:
    """Prepara datos compartidos del panel principal (CAPTCHA, historial, estadísticas, NITs demo)."""
    captcha_id, _svg = captcha_store.create_challenge()
    reports = list_user_reports(db, user, 50)
    stats = {
        "total": len(reports),
        "low": sum(1 for r in reports if r.risk_level == "LOW"),
        "medium": sum(1 for r in reports if r.risk_level == "MEDIUM"),
        "high": sum(1 for r in reports if r.risk_level == "HIGH"),
    }
    sample_list = SEED_COMPANIES[:15]
    return {
        "captcha_id": captcha_id,
        "reports": reports,
        "stats": stats,
        "sample_companies": sample_list,
        "seed_companies": sample_list,
        "nit_input": nit_input,
    }
