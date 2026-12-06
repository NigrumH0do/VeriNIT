"""Paginas HTML principales, endpoint /health, notificaciones RNF-21, perfil, validador y bandeja demo."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import render_template, validate_html_csrf
from app.auth.captcha import captcha_store
from app.auth.csrf import get_or_create_preauth_csrf, set_preauth_csrf_cookie
from app.auth.dependencies import (
    AuthContext,
    get_optional_auth,
    require_auth,
    require_auth_html,
)
from app.auth.totp import build_provisioning_uri, generate_qr_data_uri
from app.core.config import get_settings
from app.core.crypto import decrypt_field, get_public_key_fingerprint
from app.core.database import get_db
from app.core.models import DemoOutbox
from app.core.redis_client import ping_redis
from app.security.notifications import mark_notifications_read
from app.services.report_service import list_user_reports
from app.sources.adapters.simulated import DEMO_COMPANIES

router = APIRouter()

_TIER_TO_PREVIEW: dict[str, tuple[str, int]] = {
    "LOW": ("LOW", 0),
    "MEDIUM": ("MEDIUM", 35),
    "MEDIUM_HOMONYM": ("MEDIUM", 35),
    "HIGH": ("HIGH", 85),
    "HIGH_OFAC": ("HIGH", 90),
}

_REAL_SAMPLE_COMPANIES: list[dict[str, Any]] = [
    {
        "nit": "899999068-1",
        "legal_name": "Ecopetrol S.A.",
        "sector": "CIIU 0610 - Extraccion de Petroleo Crudo (NIT Real)",
        "city": "Bogota D.C.",
        "risk_level": "LOW",
        "risk_score": 0,
        "is_real": True,
    },
    {
        "nit": "800197268-4",
        "legal_name": "DIAN — Direccion de Impuestos y Aduanas Nacionales",
        "sector": "CIIU 8412 - Administracion Publica (NIT Real)",
        "city": "Bogota D.C.",
        "risk_level": "LOW",
        "risk_score": 0,
        "is_real": True,
    },
]


def _build_sample_companies() -> list[dict[str, Any]]:
    samples: list[dict[str, Any]] = list(_REAL_SAMPLE_COMPANIES)
    for nit, meta in DEMO_COMPANIES.items():
        risk_level, risk_score = _TIER_TO_PREVIEW.get(str(meta.get("tier", "LOW")), ("LOW", 0))
        samples.append(
            {
                "nit": nit,
                "legal_name": meta["legal_name"],
                "sector": meta["sector"],
                "city": meta["city"],
                "risk_level": risk_level,
                "risk_score": risk_score,
                "is_real": False,
            }
        )
    return samples


def _render_dashboard(
    request: Request,
    auth: AuthContext,
    db: Session,
) -> HTMLResponse:
    reports = list_user_reports(db, auth.user, limit=50)
    stats = {
        "total": len(reports),
        "low": sum(1 for r in reports if (r.risk_level or "").upper() == "LOW"),
        "medium": sum(1 for r in reports if (r.risk_level or "").upper() == "MEDIUM"),
        "high": sum(1 for r in reports if (r.risk_level or "").upper() == "HIGH"),
        "unverified": sum(1 for r in reports if (r.risk_level or "").upper() == "UNVERIFIED"),
    }
    captcha_id, _svg = captcha_store.create_challenge()

    return render_template(
        request,
        "dashboard.html",
        "dashboard",
        current_user=auth.user,
        csrf_token=auth.claims["csrf"],
        db=db,
        reports=reports,
        stats=stats,
        sample_companies=_build_sample_companies(),
        captcha_id=captcha_id,
        sources_mode=get_settings().sources_mode,
    )


# -----------------------------------------------------------------------------
# Rutas publicas (exactas en PUBLIC_ROUTES)
# -----------------------------------------------------------------------------


@router.get("/health")
async def health_check() -> dict[str, Any]:
    redis_ok = await asyncio.to_thread(ping_redis)
    return {
        "status": "ok",
        "service": "VeriNIT",
        "redis": redis_ok,
    }


@router.get("/")
def root_redirect(
    request: Request,
    db: Session = Depends(get_db),
) -> RedirectResponse:
    opt_auth = get_optional_auth(request, db)
    if opt_auth is not None:
        if opt_auth.claims.get("mfa") is True:
            return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
        return RedirectResponse("/2fa", status_code=status.HTTP_303_SEE_OTHER)
    return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/verify", response_class=HTMLResponse)
def verify_page(
    request: Request,
    db: Session = Depends(get_db),
) -> HTMLResponse:
    opt_auth = get_optional_auth(request, db)
    if opt_auth is not None:
        csrf_token = opt_auth.claims["csrf"]
        should_set_cookie = False
    else:
        csrf_token, should_set_cookie = get_or_create_preauth_csrf(request)

    try:
        pub_fp = get_public_key_fingerprint()
    except (FileNotFoundError, ValueError):
        pub_fp = ""

    response = render_template(
        request,
        "verify.html",
        "verify",
        current_user=opt_auth.user if opt_auth is not None else None,
        csrf_token=csrf_token,
        db=db,
        result=None,
        raw_json="",
        public_key_fingerprint=pub_fp,
    )
    if should_set_cookie:
        set_preauth_csrf_cookie(response, csrf_token)
    return response


@router.get("/demo/outbox", response_class=HTMLResponse)
def demo_outbox_page(
    request: Request,
    db: Session = Depends(get_db),
) -> HTMLResponse:
    if not get_settings().demo_outbox:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Bandeja de demostracion deshabilitada.",
        )

    opt_auth = get_optional_auth(request, db)
    messages = list(
        db.scalars(select(DemoOutbox).order_by(DemoOutbox.created_at.desc()).limit(50)).all()
    )
    return render_template(
        request,
        "demo_outbox.html",
        "demo_outbox",
        current_user=opt_auth.user if opt_auth is not None else None,
        csrf_token=opt_auth.claims["csrf"] if opt_auth is not None else "",
        db=db,
        messages=messages,
    )


@router.get("/api/demo/outbox")
def api_demo_outbox(
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not get_settings().demo_outbox:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Bandeja de demostracion deshabilitada.",
        )

    messages = list(
        db.scalars(select(DemoOutbox).order_by(DemoOutbox.created_at.desc()).limit(50)).all()
    )
    return {
        "messages": [
            {
                "id": int(m.id),
                "recipient_email": m.recipient_email,
                "subject": m.subject,
                "reset_url": m.reset_url,
                "expires_at": m.expires_at.isoformat() if m.expires_at else None,
                "created_at": m.created_at.isoformat() if m.created_at else None,
            }
            for m in messages
        ],
        "total": len(messages),
    }


# -----------------------------------------------------------------------------
# Rutas protegidas (Authentication Enforcer RNF-11)
# -----------------------------------------------------------------------------


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(
    request: Request,
    auth: AuthContext = Depends(require_auth_html),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    return _render_dashboard(request, auth, db)


@router.get("/consulta", response_class=HTMLResponse)
def consulta_page(
    request: Request,
    auth: AuthContext = Depends(require_auth_html),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    return _render_dashboard(request, auth, db)


@router.post("/notifications/read")
def mark_notifications_read_html(
    request: Request,
    csrf_token: str | None = Form(default=None),
    auth: AuthContext = Depends(require_auth_html),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    validate_html_csrf(request, auth, csrf_token, db)
    mark_notifications_read(db, auth.user.id)
    return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/api/notifications/read")
def api_mark_notifications_read(
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    marked = mark_notifications_read(db, auth.user.id)
    return {
        "status": "ok",
        "marked_read": marked,
    }


@router.get("/profile", response_class=HTMLResponse)
def profile_page(
    request: Request,
    auth: AuthContext = Depends(require_auth_html),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    qr_data_uri: str | None = None
    manual_secret: str | None = None

    if auth.user.totp_pending_secret_encrypted:
        try:
            manual_secret = decrypt_field(
                auth.user.totp_pending_secret_encrypted,
                table="users",
                column="totp_pending_secret_encrypted",
                row_id=str(auth.user.id),
            )
            qr_data_uri = generate_qr_data_uri(
                build_provisioning_uri(auth.user.email, manual_secret)
            )
        except ValueError:
            manual_secret = None
            qr_data_uri = None

    return render_template(
        request,
        "profile.html",
        "profile",
        current_user=auth.user,
        csrf_token=auth.claims["csrf"],
        db=db,
        totp_enabled=bool(auth.user.totp_enabled),
        remaining_backup_codes=len(auth.user.backup_codes_hashes or []),
        qr_data_uri=qr_data_uri,
        manual_secret=manual_secret,
        backup_codes=None,
    )
