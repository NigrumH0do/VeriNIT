"""Utilidades compartidas de plantillas Jinja2 (autoescape estricto), contexto RNF-21 y validacion CSRF (RNF-13)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request, status
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
import jinja2
from sqlalchemy.orm import Session

from app.audit.service import log_event
from app.auth.csrf import verify_csrf_token
from app.auth.dependencies import AuthContext, RedirectRequired, get_client_ip
from app.core.config import get_settings
from app.core.models import User, UserNotification
from app.security.notifications import get_unread_notifications

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"

_jinja_env = jinja2.Environment(
    loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=jinja2.select_autoescape(["html", "xml"]),
)
templates = Jinja2Templates(env=_jinja_env)


def _templates_render_notifications_natively() -> bool:
    """Detecta si las plantillas base/dashboard renderizan explicitamente `unread_notifications`."""
    for name in ("base.html", "dashboard.html"):
        candidate = TEMPLATES_DIR / name
        if candidate.is_file():
            try:
                content = candidate.read_text(encoding="utf-8")
                if "unread_notifications" in content:
                    return True
            except OSError:
                continue
    return False


def build_context(
    request: Request,
    active_nav: str,
    *,
    current_user: User | None = None,
    csrf_token: str = "",
    db: Session | None = None,
    flash_error: str | None = None,
    flash_success: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Construye el contexto comun de vistas HTML incluyendo avisos de seguridad pendientes (RNF-21)."""
    settings = get_settings()
    unread_notifications: list[UserNotification] = []
    if current_user is not None and db is not None:
        unread_notifications = get_unread_notifications(db, current_user.id)

    effective_flash_error = flash_error
    if (
        unread_notifications
        and effective_flash_error is None
        and not _templates_render_notifications_natively()
    ):
        # Fallback seguro cuando la plantilla base aun no incluye el bloque dedicado de notificaciones
        effective_flash_error = " | ".join(
            f"[{n.event_type}] {n.message}" for n in unread_notifications[:3]
        )

    context: dict[str, Any] = {
        "request": request,
        "app_name": settings.app_name,
        "active_nav": active_nav,
        "current_user": current_user,
        "csrf_token": csrf_token,
        "demo_outbox_enabled": settings.demo_outbox,
        "oauth_provider": settings.oauth_provider,
        "flash_error": effective_flash_error,
        "flash_success": flash_success,
        "unread_notifications": unread_notifications,
        "notifications": unread_notifications,
    }
    context.update(extra)
    return context


def render_template(
    request: Request,
    template_name: str,
    active_nav: str,
    *,
    status_code: int = 200,
    current_user: User | None = None,
    csrf_token: str = "",
    db: Session | None = None,
    flash_error: str | None = None,
    flash_success: str | None = None,
    headers: dict[str, str] | None = None,
    **extra: Any,
) -> HTMLResponse:
    """Renderiza una plantilla Jinja2 con autoescape HTML/XML y contexto de seguridad."""
    context = build_context(
        request,
        active_nav,
        current_user=current_user,
        csrf_token=csrf_token,
        db=db,
        flash_error=flash_error,
        flash_success=flash_success,
        **extra,
    )
    context.setdefault("status_code", status_code)
    return templates.TemplateResponse(
        request,
        template_name,
        context,
        status_code=status_code,
        headers=headers,
    )


def validate_html_csrf(
    request: Request,
    auth: AuthContext | None,
    provided_csrf: str | None,
    db: Session,
) -> None:
    """Valida token CSRF sincronizado en formularios POST HTML; registra ACCESS_DENIED y lanza 403 si falla."""
    if auth is not None:
        expected = auth.claims.get("csrf")
    else:
        expected = request.cookies.get(get_settings().preauth_csrf_cookie_name)

    candidate = provided_csrf or request.headers.get("x-csrf-token")
    if not verify_csrf_token(expected, candidate):
        log_event(
            db,
            action="ACCESS_DENIED",
            outcome="DENIED",
            ip_address=get_client_ip(request),
            user_id=auth.user.id if auth is not None else None,
            actor_email=auth.user.email if auth is not None else None,
            resource=request.url.path[:255],
            details={"reason": "CSRF_INVALID"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Token CSRF invalido o ausente.",
        )


__all__ = [
    "RedirectRequired",
    "TEMPLATES_DIR",
    "build_context",
    "render_template",
    "templates",
    "validate_html_csrf",
]
