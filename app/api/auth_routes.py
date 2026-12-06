"""Rutas de autenticacion fuerte 2FA/TOTP, CAPTCHA, lockout, reset de clave y OAuth 2.0 + PKCE."""

from __future__ import annotations

import hmac
import secrets
from typing import Any
from urllib.parse import urlencode
import uuid

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import render_template, validate_html_csrf
from app.audit.service import log_event
from app.auth.captcha import captcha_store
from app.auth.csrf import get_or_create_preauth_csrf, set_preauth_csrf_cookie
from app.auth.dependencies import (
    AuthContext,
    clear_auth_cookie,
    get_client_ip,
    get_optional_auth,
    require_auth,
    require_auth_html,
    require_mfa_pending,
    require_mfa_pending_html,
    require_session_for_logout_html,
    set_auth_cookie,
)
from app.auth.lockout import (
    clear_account_failures,
    is_account_locked,
    is_ip_locked,
    record_failed_login,
)
from app.auth.oauth import (
    LOCAL_IDP_ACCOUNTS,
    OAUTH_BIND_COOKIE,
    approve_local_idp,
    create_oauth_start,
    exchange_external_provider,
    exchange_local_idp_code,
    get_local_idp_userinfo,
    validate_oauth_callback,
)
from app.auth.tokens import (
    auth_clock,
    consume_password_reset_token,
    create_access_token,
    create_password_reset_token,
    revoke_token,
    revoke_user_tokens,
)
from app.auth.totp import (
    build_provisioning_uri,
    consume_backup_code,
    generate_backup_codes,
    generate_qr_data_uri,
    generate_totp_secret,
    verify_totp_code,
)
from app.core.config import get_settings
from app.core.crypto import decrypt_field, encrypt_field, hash_password, verify_password
from app.core.database import get_db
from app.core.models import DemoOutbox, User
from app.core.schemas import (
    ForgotPasswordRequest,
    LoginRequest,
    RegisterRequest,
    ResetPasswordRequest,
    TwoFactorVerifyRequest,
)
from app.core.validators import (
    reject_control_and_nulls,
    validate_password_strength,
    validate_safe_name,
    validate_strict_email,
)
from app.security.notifications import get_unread_notifications, record_new_ip_login_if_changed

router = APIRouter()


def _serialize_user_summary(user: User) -> dict[str, Any]:
    return {
        "id": str(user.id),
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "totp_enabled": bool(user.totp_enabled),
    }


def _serialize_notifications(db: Session, user_id: uuid.UUID) -> list[dict[str, Any]]:
    items = get_unread_notifications(db, user_id)
    return [
        {
            "id": str(n.id),
            "event_type": n.event_type,
            "severity": n.severity,
            "message": n.message,
            "created_at": n.created_at.isoformat() if n.created_at else None,
        }
        for n in items
    ]


def _verify_user_second_factor(user: User, code: str) -> tuple[bool, str]:
    """Valida un codigo TOTP (con anti-replay) o un codigo de respaldo Argon2id de un solo uso."""
    try:
        secret = decrypt_field(
            user.totp_secret_encrypted,
            table="users",
            column="totp_secret_encrypted",
            row_id=str(user.id),
        )
    except ValueError:
        return False, "none"

    totp_ok, timestep = verify_totp_code(
        secret,
        code,
        user_id=user.id,
        last_timestep=user.totp_last_timestep,
    )
    if totp_ok:
        user.totp_last_timestep = timestep
        return True, "totp"

    backup_ok, remaining_hashes = consume_backup_code(code, list(user.backup_codes_hashes or []))
    if backup_ok:
        user.backup_codes_hashes = remaining_hashes
        return True, "backup_code"

    return False, "none"


def _create_user_with_totp(
    db: Session,
    *,
    email: str,
    full_name: str,
    password: str,
    role: str = "user",
    oauth_provider: str | None = None,
    oauth_subject: str | None = None,
) -> tuple[User, str, str, list[str]]:
    """Crea un usuario con hash Argon2id, secreto TOTP cifrado AES-256-GCM y 6 codigos de respaldo."""
    user_id = uuid.uuid4()
    totp_secret = generate_totp_secret()
    totp_encrypted = encrypt_field(
        totp_secret,
        table="users",
        column="totp_secret_encrypted",
        row_id=str(user_id),
    )
    backup_plain, backup_hashes = generate_backup_codes(6)
    provisioning_uri = build_provisioning_uri(email, totp_secret)
    qr_data_uri = generate_qr_data_uri(provisioning_uri)

    user = User(
        id=user_id,
        email=email,
        full_name=full_name,
        password_hash=hash_password(password),
        role=role,
        is_active=True,
        totp_enabled=True,
        totp_secret_encrypted=totp_encrypted,
        backup_codes_hashes=backup_hashes,
        oauth_provider=oauth_provider,
        oauth_subject=oauth_subject,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user, totp_secret, qr_data_uri, backup_plain


def _render_login_page(
    request: Request,
    *,
    status_code: int = 200,
    email_value: str = "",
    flash_error: str | None = None,
    flash_success: str | None = None,
    headers: dict[str, str] | None = None,
) -> HTMLResponse:
    csrf_token, should_set_cookie = get_or_create_preauth_csrf(request)
    captcha_id, _ = captcha_store.create_challenge()
    response = render_template(
        request,
        "login.html",
        "login",
        status_code=status_code,
        csrf_token=csrf_token,
        require_captcha=True,
        captcha_id=captcha_id,
        email_value=email_value,
        flash_error=flash_error,
        flash_success=flash_success,
        headers=headers,
    )
    if should_set_cookie:
        set_preauth_csrf_cookie(response, csrf_token)
    return response


def _render_register_page(
    request: Request,
    *,
    status_code: int = 200,
    email_value: str = "",
    full_name_value: str = "",
    flash_error: str | None = None,
) -> HTMLResponse:
    csrf_token, should_set_cookie = get_or_create_preauth_csrf(request)
    captcha_id, _ = captcha_store.create_challenge()
    response = render_template(
        request,
        "register.html",
        "register",
        status_code=status_code,
        csrf_token=csrf_token,
        captcha_id=captcha_id,
        email_value=email_value,
        full_name_value=full_name_value,
        flash_error=flash_error,
    )
    if should_set_cookie:
        set_preauth_csrf_cookie(response, csrf_token)
    return response


def _issue_password_reset_if_exists(
    db: Session,
    *,
    email: str,
    ip: str,
    resource: str,
) -> None:
    user = db.scalar(
        select(User).where(User.email == email, User.is_active.is_(True))
    )
    if user is None:
        log_event(
            db,
            action="PASSWORD_RESET_REQUESTED",
            outcome="SUCCESS",
            ip_address=ip,
            actor_email=email,
            resource=resource,
            details={"account_found": False},
        )
        return

    raw_token, reset_record = create_password_reset_token(db, user)
    if get_settings().demo_outbox:
        db.add(
            DemoOutbox(
                recipient_email=user.email,
                subject="Restablecimiento de contrasena — VeriNIT",
                reset_url=f"/reset-password?token={raw_token}",
                expires_at=reset_record.expires_at,
                created_at=auth_clock.now(),
            )
        )
        db.commit()

    log_event(
        db,
        action="PASSWORD_RESET_REQUESTED",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource=resource,
        details={"account_found": True},
    )


# -----------------------------------------------------------------------------
# CAPTCHA SVG y API (publico - RNF-10)
# -----------------------------------------------------------------------------


@router.get("/captcha/{captcha_id}.svg")
def get_captcha_svg(captcha_id: str) -> Response:
    svg = captcha_store.get_svg(captcha_id)
    if svg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="CAPTCHA expirado o invalido.",
        )
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/api/captcha")
def create_captcha_challenge() -> dict[str, Any]:
    captcha_id, _svg = captcha_store.create_challenge()
    return {
        "captcha_id": captcha_id,
        "image_url": f"/captcha/{captcha_id}.svg",
        "ttl_seconds": int(get_settings().captcha_ttl_seconds),
    }


# -----------------------------------------------------------------------------
# Inicio de sesion (HTML + API JSON) con lockout RNF-04, CAPTCHA RNF-10 y 2FA RNF-02
# -----------------------------------------------------------------------------


@router.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    registered: str | None = Query(default=None),
    reset: str | None = Query(default=None),
    oauth_error: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> Response:
    opt_auth = get_optional_auth(request, db)
    if opt_auth is not None:
        if opt_auth.claims.get("mfa") is True:
            return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
        return RedirectResponse("/2fa", status_code=status.HTTP_303_SEE_OTHER)

    flash_success: str | None = None
    flash_error: str | None = None
    if registered == "1":
        flash_success = "Cuenta creada correctamente. Inicia sesion con tu correo, contrasena y codigo 2FA."
    elif reset == "1":
        flash_success = "Contrasena actualizada correctamente. Las sesiones previas fueron revocadas."
    if oauth_error:
        flash_error = "La autorizacion OAuth 2.0 fue cancelada o no pudo completarse."

    return _render_login_page(
        request,
        flash_error=flash_error,
        flash_success=flash_success,
    )


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    csrf_token: str | None = Form(default=None),
    email: str = Form(default=""),
    password: str = Form(default=""),
    totp_code: str | None = Form(default=None),
    captcha_id: str | None = Form(default=None),
    captcha_answer: str | None = Form(default=None),
    captcha_token: str | None = Form(default=None),
    db: Session = Depends(get_db),
) -> Response:
    validate_html_csrf(request, None, csrf_token, db)
    ip = get_client_ip(request)

    try:
        clean_email = validate_strict_email(email)
        reject_control_and_nulls(password, "contrasena")
        if not password or len(password) > 128:
            raise ValueError("La contrasena tiene una longitud invalida.")
        clean_totp = reject_control_and_nulls(totp_code, "codigo 2FA").strip() if totp_code else None
    except ValueError:
        return _render_login_page(
            request,
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            flash_error="Los datos ingresados no cumplen con el formato requerido.",
        )

    ip_locked, ip_retry = is_ip_locked(ip)
    if ip_locked:
        log_event(
            db,
            action="LOGIN_BLOCKED",
            outcome="DENIED",
            ip_address=ip,
            actor_email=clean_email,
            resource="/login",
            details={"reason": "IP_LOCKED", "retry_after": ip_retry},
        )
        return _render_login_page(
            request,
            status_code=429,
            email_value=clean_email,
            flash_error=f"Demasiados intentos fallidos desde tu IP. Intenta nuevamente en {ip_retry} segundos.",
            headers={"Retry-After": str(ip_retry)},
        )

    acct_locked, acct_retry = is_account_locked(clean_email)
    if acct_locked:
        log_event(
            db,
            action="LOGIN_BLOCKED",
            outcome="DENIED",
            ip_address=ip,
            actor_email=clean_email,
            resource="/login",
            details={"reason": "ACCOUNT_LOCKED", "retry_after": acct_retry},
        )
        return _render_login_page(
            request,
            status_code=status.HTTP_423_LOCKED,
            email_value=clean_email,
            flash_error=f"Cuenta bloqueada temporalmente por multiples intentos fallidos. Intenta en {acct_retry} segundos.",
            headers={"Retry-After": str(acct_retry)},
        )

    if not captcha_store.verify_and_consume(captcha_id, captcha_answer, captcha_token=captcha_token):
        log_event(
            db,
            action="LOGIN_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            actor_email=clean_email,
            resource="/login",
            details={"reason": "CAPTCHA_INVALID"},
        )
        return _render_login_page(
            request,
            status_code=status.HTTP_400_BAD_REQUEST,
            email_value=clean_email,
            flash_error="Verificacion CAPTCHA invalida o expirada.",
        )

    user = db.scalar(select(User).where(User.email == clean_email))
    if user is None or not user.is_active or not verify_password(user.password_hash, password):
        record_failed_login(db, email=clean_email, ip=ip, user=user)
        log_event(
            db,
            action="LOGIN_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            user_id=user.id if user is not None else None,
            actor_email=clean_email,
            resource="/login",
            details={"reason": "INVALID_CREDENTIALS"},
        )
        return _render_login_page(
            request,
            status_code=status.HTTP_401_UNAUTHORIZED,
            email_value=clean_email,
            flash_error="Credenciales invalidas.",
        )

    if clean_totp:
        ok_2fa, method_used = _verify_user_second_factor(user, clean_totp)
        if not ok_2fa:
            record_failed_login(db, email=clean_email, ip=ip, user=user)
            log_event(
                db,
                action="LOGIN_2FA_FAILED",
                outcome="FAILURE",
                ip_address=ip,
                user_id=user.id,
                actor_email=user.email,
                resource="/login",
                details={"reason": "INVALID_TOTP"},
            )
            return _render_login_page(
                request,
                status_code=status.HTTP_401_UNAUTHORIZED,
                email_value=clean_email,
                flash_error="Codigo de verificacion 2FA invalido o ya utilizado.",
            )

        clear_account_failures(user.email)
        new_ip = record_new_ip_login_if_changed(db, user, ip)
        token, _claims = create_access_token(user, mfa_verified=True, ip_address=ip)
        log_event(
            db,
            action="LOGIN",
            outcome="SUCCESS",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource="/login",
            details={"mfa": True, "method": method_used, "new_ip": new_ip},
        )
        response = RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
        set_auth_cookie(response, token)
        return response

    pending_token, _claims = create_access_token(user, mfa_verified=False, ip_address=ip)
    log_event(
        db,
        action="LOGIN_STEP1",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="/login",
        details={"status": "pending_2fa"},
    )
    response = RedirectResponse("/2fa", status_code=status.HTTP_303_SEE_OTHER)
    set_auth_cookie(
        response,
        pending_token,
        max_age=int(get_settings().mfa_pending_token_ttl_minutes) * 60,
    )
    return response


@router.post("/api/auth/login")
def api_login(
    request: Request,
    payload: LoginRequest,
    db: Session = Depends(get_db),
) -> Response:
    ip = get_client_ip(request)

    ip_locked, ip_retry = is_ip_locked(ip)
    if ip_locked:
        log_event(
            db,
            action="LOGIN_BLOCKED",
            outcome="DENIED",
            ip_address=ip,
            actor_email=payload.email,
            resource="/api/auth/login",
            details={"reason": "IP_LOCKED", "retry_after": ip_retry},
        )
        raise HTTPException(
            status_code=429,
            detail="Demasiados intentos fallidos desde esta direccion IP. Intenta mas tarde.",
            headers={"Retry-After": str(ip_retry)},
        )

    acct_locked, acct_retry = is_account_locked(payload.email)
    if acct_locked:
        log_event(
            db,
            action="LOGIN_BLOCKED",
            outcome="DENIED",
            ip_address=ip,
            actor_email=payload.email,
            resource="/api/auth/login",
            details={"reason": "ACCOUNT_LOCKED", "retry_after": acct_retry},
        )
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Cuenta bloqueada temporalmente por multiples intentos fallidos. Intenta mas tarde.",
            headers={"Retry-After": str(acct_retry)},
        )

    if not captcha_store.verify_and_consume(
        payload.captcha_id,
        payload.captcha_answer,
        captcha_token=payload.captcha_token,
    ):
        log_event(
            db,
            action="LOGIN_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            actor_email=payload.email,
            resource="/api/auth/login",
            details={"reason": "CAPTCHA_INVALID"},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verificacion CAPTCHA invalida o ausente.",
        )

    user = db.scalar(select(User).where(User.email == payload.email))
    if user is None or not user.is_active or not verify_password(user.password_hash, payload.password):
        record_failed_login(db, email=payload.email, ip=ip, user=user)
        log_event(
            db,
            action="LOGIN_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            user_id=user.id if user is not None else None,
            actor_email=payload.email,
            resource="/api/auth/login",
            details={"reason": "INVALID_CREDENTIALS"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales invalidas.",
        )

    if payload.totp_code:
        ok_2fa, method_used = _verify_user_second_factor(user, payload.totp_code)
        if not ok_2fa:
            record_failed_login(db, email=payload.email, ip=ip, user=user)
            log_event(
                db,
                action="LOGIN_2FA_FAILED",
                outcome="FAILURE",
                ip_address=ip,
                user_id=user.id,
                actor_email=user.email,
                resource="/api/auth/login",
                details={"reason": "INVALID_TOTP"},
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Codigo de verificacion 2FA invalido o ya utilizado.",
            )

        clear_account_failures(user.email)
        new_ip = record_new_ip_login_if_changed(db, user, ip)
        token, claims = create_access_token(user, mfa_verified=True, ip_address=ip)
        log_event(
            db,
            action="LOGIN",
            outcome="SUCCESS",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource="/api/auth/login",
            details={"mfa": True, "method": method_used, "new_ip": new_ip},
        )
        response = JSONResponse(
            content={
                "access_token": token,
                "token_type": "bearer",
                "status": "authenticated",
                "expires_at": claims["exp"],
                "user": _serialize_user_summary(user),
                "unread_notifications": _serialize_notifications(db, user.id),
            },
            status_code=status.HTTP_200_OK,
        )
        set_auth_cookie(response, token)
        return response

    pending_token, claims = create_access_token(user, mfa_verified=False, ip_address=ip)
    log_event(
        db,
        action="LOGIN_STEP1",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="/api/auth/login",
        details={"status": "pending_2fa"},
    )
    response = JSONResponse(
        content={
            "status": "pending_2fa",
            "requires_2fa": True,
            "mfa_token": pending_token,
            "token_type": "bearer",
            "expires_at": claims["exp"],
        },
        status_code=status.HTTP_200_OK,
    )
    set_auth_cookie(
        response,
        pending_token,
        max_age=int(get_settings().mfa_pending_token_ttl_minutes) * 60,
    )
    return response


# -----------------------------------------------------------------------------
# Segundo factor 2FA / TOTP (HTML + API JSON)
# -----------------------------------------------------------------------------


@router.get("/2fa", response_class=HTMLResponse)
def two_factor_page(
    request: Request,
    auth: AuthContext = Depends(require_mfa_pending_html),
) -> HTMLResponse:
    return render_template(
        request,
        "2fa.html",
        "login",
        current_user=None,
        csrf_token=auth.claims["csrf"],
        user_email=auth.user.email,
    )


@router.post("/2fa", response_class=HTMLResponse)
def two_factor_submit(
    request: Request,
    csrf_token: str | None = Form(default=None),
    code: str = Form(default=""),
    auth: AuthContext = Depends(require_mfa_pending_html),
    db: Session = Depends(get_db),
) -> Response:
    validate_html_csrf(request, auth, csrf_token, db)
    ip = get_client_ip(request)

    try:
        clean_code = reject_control_and_nulls(code, "codigo 2FA").strip()
        if not (6 <= len(clean_code) <= 16):
            raise ValueError("Longitud invalida de codigo 2FA.")
    except ValueError:
        return render_template(
            request,
            "2fa.html",
            "login",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            current_user=None,
            csrf_token=auth.claims["csrf"],
            user_email=auth.user.email,
            flash_error="Formato de codigo 2FA invalido.",
        )

    ip_locked, ip_retry = is_ip_locked(ip)
    if ip_locked:
        return render_template(
            request,
            "2fa.html",
            "login",
            status_code=429,
            current_user=None,
            csrf_token=auth.claims["csrf"],
            user_email=auth.user.email,
            flash_error=f"Demasiados intentos fallidos desde tu IP. Intenta en {ip_retry} segundos.",
            headers={"Retry-After": str(ip_retry)},
        )

    acct_locked, acct_retry = is_account_locked(auth.user.email)
    if acct_locked:
        return render_template(
            request,
            "2fa.html",
            "login",
            status_code=status.HTTP_423_LOCKED,
            current_user=None,
            csrf_token=auth.claims["csrf"],
            user_email=auth.user.email,
            flash_error=f"Cuenta bloqueada temporalmente. Intenta en {acct_retry} segundos.",
            headers={"Retry-After": str(acct_retry)},
        )

    ok_2fa, method_used = _verify_user_second_factor(auth.user, clean_code)
    if not ok_2fa:
        record_failed_login(db, email=auth.user.email, ip=ip, user=auth.user)
        log_event(
            db,
            action="LOGIN_2FA_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            user_id=auth.user.id,
            actor_email=auth.user.email,
            resource="/2fa",
            details={"reason": "INVALID_TOTP"},
        )
        return render_template(
            request,
            "2fa.html",
            "login",
            status_code=status.HTTP_401_UNAUTHORIZED,
            current_user=None,
            csrf_token=auth.claims["csrf"],
            user_email=auth.user.email,
            flash_error="Codigo TOTP o de respaldo invalido o ya utilizado.",
        )

    revoke_token(auth.claims["jti"])
    clear_account_failures(auth.user.email)
    new_ip = record_new_ip_login_if_changed(db, auth.user, ip)
    new_token, _claims = create_access_token(auth.user, mfa_verified=True, ip_address=ip)
    log_event(
        db,
        action="LOGIN_2FA",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource="/2fa",
        details={"method": method_used, "new_ip": new_ip},
    )
    response = RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    set_auth_cookie(response, new_token)
    return response


@router.post("/api/auth/2fa/verify")
def api_two_factor_verify(
    request: Request,
    payload: TwoFactorVerifyRequest,
    auth: AuthContext = Depends(require_mfa_pending),
    db: Session = Depends(get_db),
) -> Response:
    ip = get_client_ip(request)

    ip_locked, ip_retry = is_ip_locked(ip)
    if ip_locked:
        raise HTTPException(
            status_code=429,
            detail="Demasiados intentos fallidos desde esta direccion IP.",
            headers={"Retry-After": str(ip_retry)},
        )

    acct_locked, acct_retry = is_account_locked(auth.user.email)
    if acct_locked:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Cuenta bloqueada temporalmente por multiples intentos fallidos.",
            headers={"Retry-After": str(acct_retry)},
        )

    ok_2fa, method_used = _verify_user_second_factor(auth.user, payload.code)
    if not ok_2fa:
        record_failed_login(db, email=auth.user.email, ip=ip, user=auth.user)
        log_event(
            db,
            action="LOGIN_2FA_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            user_id=auth.user.id,
            actor_email=auth.user.email,
            resource="/api/auth/2fa/verify",
            details={"reason": "INVALID_TOTP"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Codigo 2FA invalido o ya utilizado.",
        )

    revoke_token(auth.claims["jti"])
    clear_account_failures(auth.user.email)
    new_ip = record_new_ip_login_if_changed(db, auth.user, ip)
    new_token, claims = create_access_token(auth.user, mfa_verified=True, ip_address=ip)
    log_event(
        db,
        action="LOGIN_2FA",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource="/api/auth/2fa/verify",
        details={"method": method_used, "new_ip": new_ip},
    )
    response = JSONResponse(
        content={
            "access_token": new_token,
            "token_type": "bearer",
            "status": "authenticated",
            "expires_at": claims["exp"],
            "user": _serialize_user_summary(auth.user),
            "unread_notifications": _serialize_notifications(db, auth.user.id),
        },
        status_code=status.HTTP_200_OK,
    )
    set_auth_cookie(response, new_token)
    return response


# -----------------------------------------------------------------------------
# Registro publico (HTML + API JSON) con CAPTCHA obligatorio y enrolamiento TOTP
# -----------------------------------------------------------------------------


@router.get("/register", response_class=HTMLResponse)
def register_page(
    request: Request,
    db: Session = Depends(get_db),
) -> Response:
    opt_auth = get_optional_auth(request, db)
    if opt_auth is not None and opt_auth.claims.get("mfa") is True:
        return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    return _render_register_page(request)


@router.post("/register", response_class=HTMLResponse)
def register_submit(
    request: Request,
    csrf_token: str | None = Form(default=None),
    full_name: str = Form(default=""),
    email: str = Form(default=""),
    password: str = Form(default=""),
    captcha_id: str | None = Form(default=None),
    captcha_answer: str | None = Form(default=None),
    captcha_token: str | None = Form(default=None),
    db: Session = Depends(get_db),
) -> Response:
    validate_html_csrf(request, None, csrf_token, db)
    ip = get_client_ip(request)

    try:
        clean_name = validate_safe_name(full_name)
        clean_email = validate_strict_email(email)
        clean_password = validate_password_strength(password)
    except ValueError as exc:
        return _render_register_page(
            request,
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            email_value=email[:254] if "\x00" not in email else "",
            full_name_value=full_name[:120] if "\x00" not in full_name else "",
            flash_error=str(exc),
        )

    if not captcha_store.verify_and_consume(captcha_id, captcha_answer, captcha_token=captcha_token):
        log_event(
            db,
            action="REGISTER_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            actor_email=clean_email,
            resource="/register",
            details={"reason": "CAPTCHA_INVALID"},
        )
        return _render_register_page(
            request,
            status_code=status.HTTP_400_BAD_REQUEST,
            email_value=clean_email,
            full_name_value=clean_name,
            flash_error="Verificacion CAPTCHA invalida o expirada.",
        )

    existing = db.scalar(select(User).where(User.email == clean_email))
    if existing is not None:
        log_event(
            db,
            action="REGISTER_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            actor_email=clean_email,
            resource="/register",
            details={"reason": "EMAIL_EXISTS"},
        )
        return _render_register_page(
            request,
            status_code=status.HTTP_409_CONFLICT,
            email_value=clean_email,
            full_name_value=clean_name,
            flash_error="No fue posible crear la cuenta con el correo proporcionado.",
        )

    user, totp_secret, qr_data_uri, backup_plain = _create_user_with_totp(
        db,
        email=clean_email,
        full_name=clean_name,
        password=clean_password,
    )
    log_event(
        db,
        action="REGISTER",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="/register",
        details={"totp_enabled": True},
    )

    return render_template(
        request,
        "register.html",
        "register",
        status_code=status.HTTP_201_CREATED,
        registered_email=user.email,
        email_value=user.email,
        qr_data_uri=qr_data_uri,
        manual_secret=totp_secret,
        backup_codes=backup_plain,
    )


@router.post("/api/auth/register", status_code=status.HTTP_201_CREATED)
def api_register(
    request: Request,
    payload: RegisterRequest,
    db: Session = Depends(get_db),
) -> JSONResponse:
    ip = get_client_ip(request)

    if not captcha_store.verify_and_consume(
        payload.captcha_id,
        payload.captcha_answer,
        captcha_token=payload.captcha_token,
    ):
        log_event(
            db,
            action="REGISTER_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            actor_email=payload.email,
            resource="/api/auth/register",
            details={"reason": "CAPTCHA_INVALID"},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verificacion CAPTCHA invalida o ausente.",
        )

    existing = db.scalar(select(User).where(User.email == payload.email))
    if existing is not None:
        log_event(
            db,
            action="REGISTER_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            actor_email=payload.email,
            resource="/api/auth/register",
            details={"reason": "EMAIL_EXISTS"},
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Ya existe una cuenta registrada con ese correo.",
        )

    user, totp_secret, qr_data_uri, backup_plain = _create_user_with_totp(
        db,
        email=payload.email,
        full_name=payload.full_name,
        password=payload.password,
    )
    log_event(
        db,
        action="REGISTER",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="/api/auth/register",
        details={"totp_enabled": True},
    )
    return JSONResponse(
        status_code=status.HTTP_201_CREATED,
        content={
            "id": str(user.id),
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "totp_enabled": True,
            "qr_data_uri": qr_data_uri,
            "manual_secret": totp_secret,
            "backup_codes": backup_plain,
        },
    )


# -----------------------------------------------------------------------------
# Cierre de sesion con revocacion inmediata en Redis (RNF-20, protegidas RNF-11)
# -----------------------------------------------------------------------------


@router.post("/logout")
def logout_html(
    request: Request,
    csrf_token: str | None = Form(default=None),
    auth: AuthContext = Depends(require_session_for_logout_html),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    validate_html_csrf(request, auth, csrf_token, db)
    revoke_token(auth.claims["jti"])
    log_event(
        db,
        action="LOGOUT",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource="/logout",
        details={"mfa_verified": bool(auth.claims.get("mfa"))},
    )
    response = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
    clear_auth_cookie(response)
    return response


@router.post("/api/auth/logout")
def api_logout(
    request: Request,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> JSONResponse:
    revoke_token(auth.claims["jti"])
    log_event(
        db,
        action="LOGOUT",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource="/api/auth/logout",
    )
    response = JSONResponse({"status": "logged_out"})
    clear_auth_cookie(response)
    return response


# -----------------------------------------------------------------------------
# Recuperacion y restablecimiento de contrasena (RNF-03: 15 min SHA-256 single-use)
# -----------------------------------------------------------------------------


@router.get("/forgot-password", response_class=HTMLResponse)
def forgot_password_page(request: Request) -> HTMLResponse:
    csrf_token, should_set_cookie = get_or_create_preauth_csrf(request)
    response = render_template(
        request,
        "forgot_password.html",
        "login",
        csrf_token=csrf_token,
    )
    if should_set_cookie:
        set_preauth_csrf_cookie(response, csrf_token)
    return response


@router.post("/forgot-password", response_class=HTMLResponse)
def forgot_password_submit(
    request: Request,
    csrf_token: str | None = Form(default=None),
    email: str = Form(default=""),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    validate_html_csrf(request, None, csrf_token, db)
    cur_csrf, should_set_cookie = get_or_create_preauth_csrf(request)
    try:
        clean_email = validate_strict_email(email)
    except ValueError:
        resp = render_template(
            request,
            "forgot_password.html",
            "login",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            csrf_token=cur_csrf,
            flash_error="Correo electronico invalido.",
        )
        if should_set_cookie:
            set_preauth_csrf_cookie(resp, cur_csrf)
        return resp

    _issue_password_reset_if_exists(
        db,
        email=clean_email,
        ip=get_client_ip(request),
        resource="/forgot-password",
    )
    resp = render_template(
        request,
        "forgot_password.html",
        "login",
        csrf_token=cur_csrf,
        flash_success=(
            "Si el correo esta registrado, hemos generado un enlace seguro de un solo uso "
            "valido por 15 minutos."
        ),
    )
    if should_set_cookie:
        set_preauth_csrf_cookie(resp, cur_csrf)
    return resp


@router.post("/api/auth/forgot-password")
def api_forgot_password(
    request: Request,
    payload: ForgotPasswordRequest,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    _issue_password_reset_if_exists(
        db,
        email=payload.email,
        ip=get_client_ip(request),
        resource="/api/auth/forgot-password",
    )
    return {
        "status": "ok",
        "message": "Si el correo esta registrado, se genero un enlace de restablecimiento valido por 15 minutos.",
    }


@router.get("/reset-password", response_class=HTMLResponse)
def reset_password_page(
    request: Request,
    token: str = Query(default=""),
) -> HTMLResponse:
    csrf_token, should_set_cookie = get_or_create_preauth_csrf(request)
    safe_token = token.strip()[:256] if ("\x00" not in token) else ""
    response = render_template(
        request,
        "reset_password.html",
        "login",
        csrf_token=csrf_token,
        token=safe_token,
    )
    if should_set_cookie:
        set_preauth_csrf_cookie(response, csrf_token)
    return response


@router.post("/reset-password", response_class=HTMLResponse)
def reset_password_submit(
    request: Request,
    csrf_token: str | None = Form(default=None),
    token: str = Form(default=""),
    new_password: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    validate_html_csrf(request, None, csrf_token, db)
    cur_csrf, should_set_cookie = get_or_create_preauth_csrf(request)
    ip = get_client_ip(request)

    try:
        clean_token = reject_control_and_nulls(token, "token").strip()
        if not (16 <= len(clean_token) <= 256):
            raise ValueError("Token de restablecimiento con formato invalido.")
        clean_password = validate_password_strength(new_password)
    except ValueError as exc:
        resp = render_template(
            request,
            "reset_password.html",
            "login",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            csrf_token=cur_csrf,
            token="",
            flash_error=str(exc),
        )
        if should_set_cookie:
            set_preauth_csrf_cookie(resp, cur_csrf)
        return resp

    user = consume_password_reset_token(db, clean_token)
    if user is None:
        log_event(
            db,
            action="PASSWORD_RESET_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            resource="/reset-password",
            details={"reason": "INVALID_OR_EXPIRED_TOKEN"},
        )
        resp = render_template(
            request,
            "reset_password.html",
            "login",
            status_code=status.HTTP_400_BAD_REQUEST,
            csrf_token=cur_csrf,
            token="",
            flash_error="El enlace de restablecimiento es invalido, expiro o ya fue utilizado.",
        )
        if should_set_cookie:
            set_preauth_csrf_cookie(resp, cur_csrf)
        return resp

    user.password_hash = hash_password(clean_password)
    db.commit()
    revoke_user_tokens(user.id)
    clear_account_failures(user.email)

    log_event(
        db,
        action="PASSWORD_RESET",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="/reset-password",
    )
    response = RedirectResponse("/login?reset=1", status_code=status.HTTP_303_SEE_OTHER)
    clear_auth_cookie(response)
    return response


@router.post("/api/auth/reset-password")
def api_reset_password(
    request: Request,
    payload: ResetPasswordRequest,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    ip = get_client_ip(request)
    user = consume_password_reset_token(db, payload.token)
    if user is None:
        log_event(
            db,
            action="PASSWORD_RESET_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            resource="/api/auth/reset-password",
            details={"reason": "INVALID_OR_EXPIRED_TOKEN"},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Token de restablecimiento invalido, expirado o ya utilizado.",
        )

    user.password_hash = hash_password(payload.new_password)
    db.commit()
    revoke_user_tokens(user.id)
    clear_account_failures(user.email)

    log_event(
        db,
        action="PASSWORD_RESET",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="/api/auth/reset-password",
    )
    return {
        "status": "password_updated",
        "message": "Contrasena actualizada y sesiones previas revocadas.",
    }


# -----------------------------------------------------------------------------
# Enrolamiento / rotacion 2FA TOTP en perfil (protegidas RNF-11)
# -----------------------------------------------------------------------------


@router.post("/profile/2fa/start", response_class=HTMLResponse)
def profile_2fa_start(
    request: Request,
    csrf_token: str | None = Form(default=None),
    auth: AuthContext = Depends(require_auth_html),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    validate_html_csrf(request, auth, csrf_token, db)
    pending_secret = generate_totp_secret()
    auth.user.totp_pending_secret_encrypted = encrypt_field(
        pending_secret,
        table="users",
        column="totp_pending_secret_encrypted",
        row_id=str(auth.user.id),
    )
    db.commit()

    uri = build_provisioning_uri(auth.user.email, pending_secret)
    qr_data_uri = generate_qr_data_uri(uri)
    return render_template(
        request,
        "profile.html",
        "profile",
        current_user=auth.user,
        csrf_token=auth.claims["csrf"],
        db=db,
        totp_enabled=auth.user.totp_enabled,
        remaining_backup_codes=len(auth.user.backup_codes_hashes or []),
        qr_data_uri=qr_data_uri,
        manual_secret=pending_secret,
        backup_codes=None,
    )


@router.post("/profile/2fa/confirm", response_class=HTMLResponse)
def profile_2fa_confirm(
    request: Request,
    csrf_token: str | None = Form(default=None),
    code: str = Form(default=""),
    auth: AuthContext = Depends(require_auth_html),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    validate_html_csrf(request, auth, csrf_token, db)
    if not auth.user.totp_pending_secret_encrypted:
        return render_template(
            request,
            "profile.html",
            "profile",
            status_code=status.HTTP_400_BAD_REQUEST,
            current_user=auth.user,
            csrf_token=auth.claims["csrf"],
            db=db,
            totp_enabled=auth.user.totp_enabled,
            remaining_backup_codes=len(auth.user.backup_codes_hashes or []),
            qr_data_uri=None,
            manual_secret=None,
            backup_codes=None,
            flash_error="No existe un enrolamiento 2FA pendiente para confirmar.",
        )

    try:
        clean_code = reject_control_and_nulls(code, "codigo 2FA").strip()
    except ValueError:
        return render_template(
            request,
            "profile.html",
            "profile",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            current_user=auth.user,
            csrf_token=auth.claims["csrf"],
            db=db,
            totp_enabled=auth.user.totp_enabled,
            remaining_backup_codes=len(auth.user.backup_codes_hashes or []),
            qr_data_uri=None,
            manual_secret=None,
            backup_codes=None,
            flash_error="Formato de codigo TOTP invalido.",
        )

    pending_secret = decrypt_field(
        auth.user.totp_pending_secret_encrypted,
        table="users",
        column="totp_pending_secret_encrypted",
        row_id=str(auth.user.id),
    )
    ok_totp, timestep = verify_totp_code(
        pending_secret,
        clean_code,
        user_id=auth.user.id,
        last_timestep=None,
    )
    if not ok_totp:
        qr_data_uri = generate_qr_data_uri(build_provisioning_uri(auth.user.email, pending_secret))
        return render_template(
            request,
            "profile.html",
            "profile",
            status_code=status.HTTP_400_BAD_REQUEST,
            current_user=auth.user,
            csrf_token=auth.claims["csrf"],
            db=db,
            totp_enabled=auth.user.totp_enabled,
            remaining_backup_codes=len(auth.user.backup_codes_hashes or []),
            qr_data_uri=qr_data_uri,
            manual_secret=pending_secret,
            backup_codes=None,
            flash_error="Codigo TOTP invalido. Verifica la hora de tu dispositivo e intenta nuevamente.",
        )

    backup_plain, backup_hashes = generate_backup_codes(6)
    auth.user.totp_secret_encrypted = encrypt_field(
        pending_secret,
        table="users",
        column="totp_secret_encrypted",
        row_id=str(auth.user.id),
    )
    auth.user.totp_pending_secret_encrypted = None
    auth.user.totp_enabled = True
    auth.user.totp_last_timestep = timestep
    auth.user.backup_codes_hashes = backup_hashes
    db.commit()

    log_event(
        db,
        action="TOTP_ENROLLED",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource="/profile/2fa/confirm",
    )
    return render_template(
        request,
        "profile.html",
        "profile",
        current_user=auth.user,
        csrf_token=auth.claims["csrf"],
        db=db,
        totp_enabled=True,
        remaining_backup_codes=len(backup_hashes),
        qr_data_uri=None,
        manual_secret=None,
        backup_codes=backup_plain,
        flash_success="Segundo factor TOTP activado correctamente.",
    )


@router.post("/api/auth/2fa/enroll/start")
def api_2fa_enroll_start(
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    pending_secret = generate_totp_secret()
    auth.user.totp_pending_secret_encrypted = encrypt_field(
        pending_secret,
        table="users",
        column="totp_pending_secret_encrypted",
        row_id=str(auth.user.id),
    )
    db.commit()

    uri = build_provisioning_uri(auth.user.email, pending_secret)
    return {
        "qr_data_uri": generate_qr_data_uri(uri),
        "manual_secret": pending_secret,
        "provisioning_uri": uri,
    }


@router.post("/api/auth/2fa/enroll/confirm")
def api_2fa_enroll_confirm(
    request: Request,
    payload: TwoFactorVerifyRequest,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not auth.user.totp_pending_secret_encrypted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No existe un enrolamiento 2FA pendiente.",
        )

    pending_secret = decrypt_field(
        auth.user.totp_pending_secret_encrypted,
        table="users",
        column="totp_pending_secret_encrypted",
        row_id=str(auth.user.id),
    )
    ok_totp, timestep = verify_totp_code(
        pending_secret,
        payload.code,
        user_id=auth.user.id,
        last_timestep=None,
    )
    if not ok_totp:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Codigo TOTP invalido.",
        )

    backup_plain, backup_hashes = generate_backup_codes(6)
    auth.user.totp_secret_encrypted = encrypt_field(
        pending_secret,
        table="users",
        column="totp_secret_encrypted",
        row_id=str(auth.user.id),
    )
    auth.user.totp_pending_secret_encrypted = None
    auth.user.totp_enabled = True
    auth.user.totp_last_timestep = timestep
    auth.user.backup_codes_hashes = backup_hashes
    db.commit()

    log_event(
        db,
        action="TOTP_ENROLLED",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_id=auth.user.id,
        actor_email=auth.user.email,
        resource="/api/auth/2fa/enroll/confirm",
    )
    return {
        "status": "totp_enabled",
        "backup_codes": backup_plain,
    }


# -----------------------------------------------------------------------------
# OAuth 2.0 + PKCE S256 + Local IdP (publico en PUBLIC_ROUTES)
# -----------------------------------------------------------------------------


@router.get("/auth/oauth/login")
def oauth_login_start(db: Session = Depends(get_db)) -> RedirectResponse:
    try:
        started = create_oauth_start(db)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    response = RedirectResponse(url=started["authorize_url"], status_code=status.HTTP_302_FOUND)
    response.set_cookie(
        key=OAUTH_BIND_COOKIE,
        value=started["binding_nonce"],
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
        max_age=600,
    )
    return response


@router.get("/auth/oauth/callback")
async def oauth_callback(
    request: Request,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> Response:
    ip = get_client_ip(request)
    if error:
        log_event(
            db,
            action="OAUTH_LOGIN_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            resource="/auth/oauth/callback",
            details={"reason": "PROVIDER_ERROR"},
        )
        return RedirectResponse("/login?oauth_error=denied", status_code=status.HTTP_303_SEE_OTHER)

    binding_cookie = request.cookies.get(OAUTH_BIND_COOKIE)
    try:
        oauth_state = validate_oauth_callback(db, state=state, binding_cookie=binding_cookie)
    except ValueError as exc:
        log_event(
            db,
            action="OAUTH_LOGIN_FAILED",
            outcome="DENIED",
            ip_address=ip,
            resource="/auth/oauth/callback",
            details={"reason": "INVALID_STATE_OR_CSRF"},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Estado OAuth invalido o expirado.",
        ) from exc

    if not code:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Codigo de autorizacion OAuth ausente.",
        )

    settings = get_settings()
    try:
        if oauth_state.provider == "local_idp":
            _access_tok, userinfo = exchange_local_idp_code(
                db,
                grant_type="authorization_code",
                code=code,
                client_id=settings.oauth_client_id,
                client_secret=settings.oauth_client_secret,
                redirect_uri=settings.oauth_redirect_uri,
                code_verifier=oauth_state.code_verifier,
            )
        else:
            userinfo = await exchange_external_provider(
                oauth_state.provider,
                code,
                oauth_state.code_verifier,
            )
    except Exception as exc:
        log_event(
            db,
            action="OAUTH_LOGIN_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            resource="/auth/oauth/callback",
            details={"reason": "TOKEN_EXCHANGE_FAILED"},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No fue posible validar la autorizacion OAuth 2.0 + PKCE.",
        ) from exc

    try:
        clean_email = validate_strict_email(userinfo["email"])
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="El proveedor OAuth devolvio un correo invalido.",
        ) from exc

    # AUD-02: verificar bloqueo temporal por IP y por cuenta antes de autenticar via OAuth
    ip_locked, ip_retry = is_ip_locked(ip)
    if ip_locked:
        raise HTTPException(
            status_code=429,
            detail="Acceso restringido temporalmente por politica de seguridad.",
            headers={"Retry-After": str(max(1, ip_retry))},
        )
    acct_locked, acct_retry = is_account_locked(clean_email)
    if acct_locked:
        raise HTTPException(
            status_code=429,
            detail="Acceso restringido temporalmente por politica de seguridad.",
            headers={"Retry-After": str(max(1, acct_retry))},
        )

    user = db.scalar(select(User).where(User.email == clean_email))
    if user is None:
        safe_name = (userinfo.get("name") or clean_email.split("@", 1)[0]).strip()[:120]
        random_pwd = f"OAuth#{secrets.token_urlsafe(18)}9a"
        user, _secret, _qr, _backup = _create_user_with_totp(
            db,
            email=clean_email,
            full_name=safe_name or "Usuario OAuth",
            password=random_pwd,
            oauth_provider=oauth_state.provider,
            oauth_subject=str(userinfo.get("sub") or clean_email)[:255],
        )
    else:
        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cuenta desactivada.",
            )
        if not user.oauth_provider:
            user.oauth_provider = oauth_state.provider
            user.oauth_subject = str(userinfo.get("sub") or clean_email)[:255]
            db.commit()

    # RNF-02: toda sesion OAuth tambien exige 2FA TOTP antes de acceder a informes
    pending_token, _claims = create_access_token(user, mfa_verified=False, ip_address=ip)
    log_event(
        db,
        action="OAUTH_LOGIN_STEP1",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="/auth/oauth/callback",
        details={"provider": oauth_state.provider, "status": "pending_2fa"},
    )
    response = RedirectResponse("/2fa", status_code=status.HTTP_303_SEE_OTHER)
    set_auth_cookie(
        response,
        pending_token,
        max_age=int(settings.mfa_pending_token_ttl_minutes) * 60,
    )
    response.delete_cookie(
        key=OAUTH_BIND_COOKIE,
        path="/",
        httponly=True,
        secure=True,
        samesite="lax",
    )
    return response


@router.get("/idp/authorize", response_class=HTMLResponse)
def idp_authorize_page(
    request: Request,
    response_type: str = Query(default=""),
    client_id: str = Query(default=""),
    redirect_uri: str = Query(default=""),
    scope: str = Query(default="openid profile email"),
    state: str = Query(default=""),
    code_challenge: str = Query(default=""),
    code_challenge_method: str = Query(default="S256"),
) -> HTMLResponse:
    settings = get_settings()
    if settings.oauth_provider.strip().lower() != "local_idp":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IdP local deshabilitado.")

    if (
        response_type != "code"
        or not hmac.compare_digest(client_id, settings.oauth_client_id)
        or not hmac.compare_digest(redirect_uri, settings.oauth_redirect_uri)
        or code_challenge_method != "S256"
        or not (43 <= len(code_challenge) <= 128)
        or not state
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Parametros de autorizacion OAuth/PKCE invalidos.",
        )

    csrf_token, should_set_cookie = get_or_create_preauth_csrf(request)
    response = render_template(
        request,
        "idp_authorize.html",
        "login",
        csrf_token=csrf_token,
        client_id=client_id,
        redirect_uri=redirect_uri,
        scope=scope,
        state=state,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        demo_accounts=LOCAL_IDP_ACCOUNTS,
    )
    if should_set_cookie:
        set_preauth_csrf_cookie(response, csrf_token)
    return response


@router.post("/idp/authorize")
def idp_authorize_submit(
    request: Request,
    csrf_token: str | None = Form(default=None),
    client_id: str = Form(default=""),
    redirect_uri: str = Form(default=""),
    state: str = Form(default=""),
    code_challenge: str = Form(default=""),
    code_challenge_method: str = Form(default="S256"),
    scope: str = Form(default="openid profile email"),
    account_email: str = Form(default=""),
    decision: str = Form(default="deny"),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    validate_html_csrf(request, None, csrf_token, db)
    settings = get_settings()
    if settings.oauth_provider.strip().lower() != "local_idp":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IdP local deshabilitado.")

    if not hmac.compare_digest(redirect_uri, settings.oauth_redirect_uri):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Redirect URI no autorizada.",
        )

    if decision != "approve":
        qs = urlencode({"error": "access_denied", "state": state})
        return RedirectResponse(url=f"{redirect_uri}?{qs}", status_code=status.HTTP_303_SEE_OTHER)

    try:
        code = approve_local_idp(
            db,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            account_email=account_email,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Parametros OAuth/PKCE invalidos.",
        ) from exc

    qs = urlencode({"code": code, "state": state})
    return RedirectResponse(url=f"{redirect_uri}?{qs}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/idp/token")
def idp_token(
    grant_type: str = Form(default=""),
    code: str = Form(default=""),
    client_id: str = Form(default=""),
    client_secret: str = Form(default=""),
    redirect_uri: str = Form(default=""),
    code_verifier: str = Form(default=""),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        raw_access_token, _userinfo = exchange_local_idp_code(
            db,
            grant_type=grant_type,
            code=code,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            code_verifier=code_verifier,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return {
        "access_token": raw_access_token,
        "token_type": "Bearer",
        "expires_in": 300,
    }


@router.get("/idp/userinfo")
def idp_userinfo(
    request: Request,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    auth_header = request.headers.get("authorization", "").strip()
    if not auth_header.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token Bearer OAuth requerido.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    raw_token = auth_header[7:].strip()
    userinfo = get_local_idp_userinfo(db, raw_token)
    if userinfo is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token OAuth invalido o expirado.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return userinfo
