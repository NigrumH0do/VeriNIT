"""Rutas de autenticación, registro, CAPTCHA, 2FA TOTP, recuperación y Demo Outbox."""

from datetime import timedelta
import secrets
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select, update
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from app.config import get_settings
from app.database import get_db
from app.models import DemoOutbox, PasswordResetToken, User, utcnow
from app.routers.deps import (
    ensure_utc,
    get_optional_session_and_user,
    render_template,
    require_active_session_api,
    require_active_session_html,
    require_pending_2fa_session,
    resolve_csrf,
    validate_html_csrf,
)
from app.schemas import (
    ForgotPasswordRequest,
    LoginRequest,
    RegisterRequest,
    ResetPasswordRequest,
    TwoFactorVerifyRequest,
    validate_password_strength,
)
from app.security.aes_gcm import decrypt_secret, encrypt_secret
from app.security.argon2 import hash_password, verify_password
from app.security.captcha import captcha_store
from app.security.rate_limit import rate_limiter
from app.security.session import (
    clear_session_cookie,
    create_session,
    get_client_ip,
    get_session_from_request,
    hash_token,
    revoke_all_user_sessions,
    revoke_session,
    rotate_session_to_active,
    set_session_cookie,
)
from app.security.totp import (
    build_provisioning_uri,
    consume_backup_code,
    generate_backup_codes,
    generate_qr_data_uri,
    generate_totp_secret,
    verify_totp_code,
)
from app.services.audit_service import log_event

router = APIRouter(tags=["auth"])

GENERIC_LOGIN_ERROR = "Credenciales inválidas o cuenta temporalmente restringida."
GENERIC_REGISTER_ERROR = "No fue posible completar el registro con los datos proporcionados."
GENERIC_FORGOT_MSG = (
    "Si el correo está registrado, recibirás un enlace temporal para restablecer tu contraseña."
)

_DUMMY_PASSWORD_HASH: str | None = None


def _get_dummy_hash() -> str:
    """Genera un hash Argon2id ficticio para mantener costo constante cuando el usuario no existe."""
    global _DUMMY_PASSWORD_HASH
    if _DUMMY_PASSWORD_HASH is None:
        _DUMMY_PASSWORD_HASH = hash_password("VeriNIT#DummyTimingGuard!2026")
    return _DUMMY_PASSWORD_HASH


class TwoFactorDisableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=16)


def _format_validation_error(exc: ValidationError) -> str:
    errors = exc.errors()
    if not errors:
        return "Los datos proporcionados no son válidos."
    first = errors[0]
    msg = str(first.get("msg", "Entrada inválida."))
    if msg.startswith("Value error, "):
        msg = msg[len("Value error, ") :]
    return msg


def _render_profile(
    request: Request,
    session_csrf: str,
    user: User,
    *,
    status_code: int = 200,
    qr_data_uri: str | None = None,
    manual_secret: str | None = None,
    backup_codes: list[str] | None = None,
    flash_error: str | None = None,
    flash_success: str | None = None,
) -> Response:
    return render_template(
        request,
        "profile.html",
        "profile",
        status_code=status_code,
        current_user=user,
        csrf_token=session_csrf,
        flash_error=flash_error,
        flash_success=flash_success,
        totp_enabled=user.totp_enabled,
        qr_data_uri=qr_data_uri,
        manual_secret=manual_secret,
        backup_codes=backup_codes,
        remaining_backup_codes=len(user.backup_codes_hashes or []),
    )


# -----------------------------------------------------------------------------
# CAPTCHA
# -----------------------------------------------------------------------------


@router.get("/captcha/{captcha_id}.svg")
def get_captcha_svg(captcha_id: str) -> Response:
    svg = captcha_store.get_svg(captcha_id)
    if svg is None:
        raise HTTPException(status_code=404, detail="CAPTCHA no encontrado o expirado.")
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/api/captcha")
def api_get_captcha() -> JSONResponse:
    cid, _svg = captcha_store.create_challenge()
    return JSONResponse(
        content={"captcha_id": cid, "image_url": f"/captcha/{cid}.svg"},
        headers={"Cache-Control": "no-store"},
    )


# -----------------------------------------------------------------------------
# Login (HTML + JSON API)
# -----------------------------------------------------------------------------


def _process_login(
    request: Request,
    db: Session,
    *,
    email: str,
    password: str,
    captcha_id: str | None,
    captcha_answer: str | None,
    is_api: bool,
    existing_session: Any = None,
    csrf_token: str = "",
    should_set_csrf: bool = False,
) -> Response:
    ip = get_client_ip(request)
    email_norm = (email or "").strip().lower()

    def _html_error(
        status_code: int,
        message: str,
        *,
        require_captcha: bool,
        headers: dict[str, str] | None = None,
    ) -> Response:
        new_cid = captcha_store.create_challenge()[0] if require_captcha else None
        return render_template(
            request,
            "login.html",
            "login",
            status_code=status_code,
            csrf_token=csrf_token,
            should_set_csrf_cookie=should_set_csrf,
            flash_error=message,
            headers=headers,
            require_captcha=require_captcha,
            captcha_id=new_cid,
            email=email_norm,
            email_value=email_norm,
        )

    cfg = get_settings()

    # 1. Rate limiting por IP en inicio de sesión
    allowed, retry_after = rate_limiter.check(
        "login",
        ip,
        cfg.rate_limit_login_max,
        cfg.rate_limit_window_seconds,
    )
    if not allowed:
        log_event(
            db,
            action="RATE_LIMITED",
            outcome="DENIED",
            ip_address=ip,
            actor_email=email_norm or None,
            resource=request.url.path,
            details={"bucket": "login", "retry_after": retry_after},
        )
        headers = {"Retry-After": str(retry_after)}
        if is_api:
            return JSONResponse(
                content={
                    "detail": "Demasiados intentos de inicio de sesión. Intenta más tarde.",
                    "retry_after": retry_after,
                },
                status_code=429,
                headers=headers,
            )
        return _html_error(
            429,
            f"Demasiados intentos de inicio de sesión. Intenta nuevamente en {retry_after} segundos.",
            require_captcha=True,
            headers=headers,
        )

    user = db.scalar(select(User).where(User.email == email_norm)) if email_norm else None

    # 2. CAPTCHA adaptativo tras >= 2 intentos fallidos
    ip_fails = rate_limiter.get_failed_login_count(ip, email_norm or None)
    captcha_required = (ip_fails >= 2) or (user is not None and user.failed_login_attempts >= 2)
    if captcha_required:
        captcha_ok = bool(captcha_id and captcha_answer) and captcha_store.verify_and_consume(
            captcha_id or "",
            captcha_answer or "",
        )
        if not captcha_ok:
            log_event(
                db,
                action="LOGIN_FAILED",
                outcome="FAILURE",
                ip_address=ip,
                user_id=user.id if user else None,
                actor_email=email_norm or None,
                resource="auth:login",
                details={"reason": "CAPTCHA_INVALID"},
            )
            if is_api:
                return JSONResponse(
                    content={
                        "detail": "Verificación CAPTCHA inválida o requerida.",
                        "require_captcha": True,
                    },
                    status_code=400,
                )
            return _html_error(
                400,
                "Verificación CAPTCHA inválida o expirada.",
                require_captcha=True,
            )

    # 3. Bloqueo temporal de cuenta (mensaje genérico anti-enumeración OWASP A07)
    now = utcnow()
    if user is not None and user.locked_until is not None and ensure_utc(user.locked_until) > now:
        verify_password(_get_dummy_hash(), password or "")
        log_event(
            db,
            action="LOGIN_LOCKED",
            outcome="DENIED",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource="auth:login",
            details={"locked_until": ensure_utc(user.locked_until).isoformat()},
        )
        if is_api:
            return JSONResponse(
                content={"detail": GENERIC_LOGIN_ERROR, "require_captcha": True},
                status_code=401,
            )
        return _html_error(401, GENERIC_LOGIN_ERROR, require_captcha=True)

    # 4. Verificación Argon2id (trabajo constante si el usuario no existe)
    if user is None or not user.is_active:
        verify_password(_get_dummy_hash(), password or "")
        fail_count = rate_limiter.record_failed_login(ip, email_norm or "unknown")
        log_event(
            db,
            action="LOGIN_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            actor_email=email_norm or None,
            resource="auth:login",
            details={"reason": "INVALID_CREDENTIALS"},
        )
        need_cap = fail_count >= 2
        if is_api:
            return JSONResponse(
                content={"detail": GENERIC_LOGIN_ERROR, "require_captcha": need_cap},
                status_code=401,
            )
        return _html_error(401, GENERIC_LOGIN_ERROR, require_captcha=need_cap)

    if not verify_password(user.password_hash, password or ""):
        user.failed_login_attempts += 1
        locked = False
        if user.failed_login_attempts >= cfg.lockout_max_attempts:
            user.locked_until = utcnow() + timedelta(minutes=cfg.lockout_minutes)
            locked = True
        db.commit()

        fail_count = rate_limiter.record_failed_login(ip, user.email)
        log_event(
            db,
            action="LOGIN_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource="auth:login",
            details={
                "reason": "INVALID_CREDENTIALS",
                "attempts": user.failed_login_attempts,
                "locked": locked,
            },
        )
        need_cap = (fail_count >= 2) or (user.failed_login_attempts >= 2)
        if is_api:
            return JSONResponse(
                content={"detail": GENERIC_LOGIN_ERROR, "require_captcha": need_cap},
                status_code=401,
            )
        return _html_error(401, GENERIC_LOGIN_ERROR, require_captcha=need_cap)

    # 5. Autenticación exitosa
    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()
    rate_limiter.clear_failed_logins(ip, user.email)

    # Prevención de session fixation: revocar cualquier sesión anterior del cliente
    if existing_session is not None:
        revoke_session(db, existing_session)

    ua = (request.headers.get("user-agent") or "")[:255]
    if user.totp_enabled:
        _session_obj, raw_token = create_session(db, user, "pending_2fa", ip, ua)
        log_event(
            db,
            action="LOGIN_PENDING_2FA",
            outcome="SUCCESS",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource="auth:login",
            details={"mfa_required": True},
        )
        response: Response
        if is_api:
            response = JSONResponse(
                content={"status": "pending_2fa", "requires_2fa": True},
                status_code=200,
            )
        else:
            response = RedirectResponse(url="/2fa", status_code=303)
        set_session_cookie(response, raw_token)
        return response

    _session_obj, raw_token = create_session(db, user, "active", ip, ua)
    log_event(
        db,
        action="LOGIN_SUCCESS",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="auth:login",
        details={"mfa_required": False},
    )
    if is_api:
        response = JSONResponse(
            content={
                "status": "authenticated",
                "user": {
                    "id": str(user.id),
                    "email": user.email,
                    "full_name": user.full_name,
                    "role": user.role,
                },
            },
            status_code=200,
        )
    else:
        response = RedirectResponse(url="/dashboard", status_code=303)
    set_session_cookie(response, raw_token)
    return response


@router.get("/login")
def login_page(request: Request, db: Session = Depends(get_db)) -> Response:
    ip = get_client_ip(request)
    session_obj, current_user = get_optional_session_and_user(request, db)
    csrf_token, should_set = resolve_csrf(request, session_obj)

    require_captcha = rate_limiter.get_failed_login_count(ip) >= 2
    captcha_id = captcha_store.create_challenge()[0] if require_captcha else None

    flash_success: str | None = None
    flash_error: str | None = None
    if request.query_params.get("reset") == "1":
        flash_success = (
            "Contraseña restablecida correctamente. Inicia sesión con tu nueva contraseña."
        )
    elif request.query_params.get("logout") == "1":
        flash_success = "Sesión cerrada correctamente."
    if request.query_params.get("oauth_error") == "1":
        flash_error = "La autenticación mediante OAuth 2.0 fue cancelada o rechazada."

    return render_template(
        request,
        "login.html",
        "login",
        current_user=current_user if (session_obj and session_obj.status == "active") else None,
        csrf_token=csrf_token,
        should_set_csrf_cookie=should_set,
        flash_error=flash_error,
        flash_success=flash_success,
        require_captcha=require_captcha,
        captcha_id=captcha_id,
        email="",
        email_value="",
    )


@router.post("/login")
def login_submit(
    request: Request,
    email: str = Form(default=""),
    password: str = Form(default=""),
    csrf_token: str = Form(default=""),
    captcha_id: str | None = Form(default=None),
    captcha_answer: str | None = Form(default=None),
    db: Session = Depends(get_db),
) -> Response:
    existing_session = get_session_from_request(db, request)
    validate_html_csrf(request, existing_session, csrf_token, db)
    next_csrf, should_set = resolve_csrf(request, existing_session)
    return _process_login(
        request,
        db,
        email=email,
        password=password,
        captcha_id=captcha_id,
        captcha_answer=captcha_answer,
        is_api=False,
        existing_session=existing_session,
        csrf_token=next_csrf,
        should_set_csrf=should_set,
    )


@router.post("/api/auth/login")
def api_login(
    request: Request,
    payload: LoginRequest,
    db: Session = Depends(get_db),
) -> Response:
    existing_session = get_session_from_request(db, request)
    return _process_login(
        request,
        db,
        email=str(payload.email),
        password=payload.password,
        captcha_id=payload.captcha_id,
        captcha_answer=payload.captcha_answer,
        is_api=True,
        existing_session=existing_session,
    )


# -----------------------------------------------------------------------------
# Registro (HTML + JSON API)
# -----------------------------------------------------------------------------


@router.get("/register")
def register_page(request: Request, db: Session = Depends(get_db)) -> Response:
    session_obj, current_user = get_optional_session_and_user(request, db)
    csrf_token, should_set = resolve_csrf(request, session_obj)
    captcha_id, _svg = captcha_store.create_challenge()
    return render_template(
        request,
        "register.html",
        "register",
        current_user=current_user if (session_obj and session_obj.status == "active") else None,
        csrf_token=csrf_token,
        should_set_csrf_cookie=should_set,
        captcha_id=captcha_id,
        full_name="",
        full_name_value="",
        email="",
        email_value="",
    )


@router.post("/register")
def register_submit(
    request: Request,
    full_name: str = Form(default=""),
    email: str = Form(default=""),
    password: str = Form(default=""),
    captcha_id: str = Form(default=""),
    captcha_answer: str = Form(default=""),
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    ip = get_client_ip(request)
    existing_session = get_session_from_request(db, request)
    validate_html_csrf(request, existing_session, csrf_token, db)
    next_csrf, should_set = resolve_csrf(request, existing_session)

    def _error_page(message: str, status_code: int = 400) -> Response:
        new_cid, _ = captcha_store.create_challenge()
        return render_template(
            request,
            "register.html",
            "register",
            status_code=status_code,
            csrf_token=next_csrf,
            should_set_csrf_cookie=should_set,
            flash_error=message,
            captcha_id=new_cid,
            full_name=full_name,
            full_name_value=full_name,
            email=email,
            email_value=email,
        )

    # CAPTCHA obligatorio
    if not captcha_store.verify_and_consume(captcha_id, captcha_answer):
        log_event(
            db,
            action="ACCESS_DENIED",
            outcome="DENIED",
            ip_address=ip,
            actor_email=(email or "").strip().lower() or None,
            resource="auth:register",
            details={"reason": "CAPTCHA_INVALID"},
        )
        return _error_page("Verificación CAPTCHA inválida o expirada.", 400)

    # Validación estricta con Pydantic
    try:
        validated = RegisterRequest(
            email=email.strip(),
            full_name=full_name,
            password=password,
            captcha_id=captcha_id,
            captcha_answer=captcha_answer,
        )
    except ValidationError as exc:
        return _error_page(_format_validation_error(exc), 400)

    email_norm = str(validated.email).strip().lower()
    if db.scalar(select(User).where(User.email == email_norm)) is not None:
        log_event(
            db,
            action="REGISTER",
            outcome="FAILURE",
            ip_address=ip,
            actor_email=email_norm,
            resource="auth:register",
            details={"reason": "EMAIL_UNAVAILABLE"},
        )
        return _error_page(GENERIC_REGISTER_ERROR, 400)

    user = User(
        email=email_norm,
        full_name=validated.full_name,
        password_hash=hash_password(validated.password),
        role="user",  # Nunca confiar en rol proporcionado por el cliente
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    if existing_session is not None:
        revoke_session(db, existing_session)

    ua = (request.headers.get("user-agent") or "")[:255]
    _sess, raw_token = create_session(db, user, "active", ip, ua)
    log_event(
        db,
        action="REGISTER",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="auth:register",
    )

    resp = RedirectResponse(url="/dashboard", status_code=303)
    set_session_cookie(resp, raw_token)
    return resp


@router.post("/api/auth/register")
def api_register(
    request: Request,
    payload: RegisterRequest,
    db: Session = Depends(get_db),
) -> JSONResponse:
    ip = get_client_ip(request)
    email_norm = str(payload.email).strip().lower()

    if not captcha_store.verify_and_consume(payload.captcha_id, payload.captcha_answer):
        log_event(
            db,
            action="ACCESS_DENIED",
            outcome="DENIED",
            ip_address=ip,
            actor_email=email_norm,
            resource="auth:register",
            details={"reason": "CAPTCHA_INVALID"},
        )
        raise HTTPException(status_code=400, detail="Verificación CAPTCHA inválida o expirada.")

    if db.scalar(select(User).where(User.email == email_norm)) is not None:
        log_event(
            db,
            action="REGISTER",
            outcome="FAILURE",
            ip_address=ip,
            actor_email=email_norm,
            resource="auth:register",
            details={"reason": "EMAIL_UNAVAILABLE"},
        )
        raise HTTPException(status_code=400, detail=GENERIC_REGISTER_ERROR)

    user = User(
        email=email_norm,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role="user",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    existing_session = get_session_from_request(db, request)
    if existing_session is not None:
        revoke_session(db, existing_session)

    ua = (request.headers.get("user-agent") or "")[:255]
    _sess, raw_token = create_session(db, user, "active", ip, ua)
    log_event(
        db,
        action="REGISTER",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="auth:register",
    )

    resp = JSONResponse(
        content={
            "status": "registered",
            "user": {
                "id": str(user.id),
                "email": user.email,
                "full_name": user.full_name,
                "role": user.role,
            },
        },
        status_code=201,
    )
    set_session_cookie(resp, raw_token)
    return resp


# -----------------------------------------------------------------------------
# Logout (HTML + JSON API)
# -----------------------------------------------------------------------------


@router.post("/logout")
def logout_submit(
    request: Request,
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    ip = get_client_ip(request)
    session_obj = get_session_from_request(db, request)
    validate_html_csrf(request, session_obj, csrf_token, db)

    if session_obj is not None:
        user = session_obj.user
        revoke_session(db, session_obj)
        log_event(
            db,
            action="LOGOUT",
            outcome="SUCCESS",
            ip_address=ip,
            user_id=user.id if user else None,
            actor_email=user.email if user else None,
            resource="auth:logout",
        )

    resp = RedirectResponse(url="/login?logout=1", status_code=303)
    clear_session_cookie(resp)
    return resp


@router.post("/api/auth/logout")
def api_logout(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    ip = get_client_ip(request)
    session_obj = get_session_from_request(db, request)
    if session_obj is not None:
        user = session_obj.user
        revoke_session(db, session_obj)
        log_event(
            db,
            action="LOGOUT",
            outcome="SUCCESS",
            ip_address=ip,
            user_id=user.id if user else None,
            actor_email=user.email if user else None,
            resource="auth:logout",
        )
    resp = JSONResponse(content={"status": "logged_out"}, status_code=200)
    clear_session_cookie(resp)
    return resp


# -----------------------------------------------------------------------------
# 2FA Challenge (pending_2fa -> active)
# -----------------------------------------------------------------------------


def _verify_2fa_challenge(
    request: Request,
    db: Session,
    session_obj: Any,
    user: User,
    code: str,
    *,
    is_api: bool,
) -> Response:
    ip = get_client_ip(request)
    allowed, retry_after = rate_limiter.check("2fa_verify", f"{ip}:{user.id}", 10, 60)
    if not allowed:
        log_event(
            db,
            action="RATE_LIMITED",
            outcome="DENIED",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource="auth:2fa",
            details={"bucket": "2fa_verify", "retry_after": retry_after},
        )
        headers = {"Retry-After": str(retry_after)}
        if is_api:
            return JSONResponse(
                content={"detail": "Demasiados intentos de verificación 2FA.", "retry_after": retry_after},
                status_code=429,
                headers=headers,
            )
        return render_template(
            request,
            "2fa.html",
            "2fa",
            status_code=429,
            current_user=None,
            csrf_token=session_obj.csrf_token,
            flash_error=f"Demasiados intentos 2FA. Intenta en {retry_after} segundos.",
            headers=headers,
            user_email=user.email,
        )

    if not user.totp_secret_encrypted:
        raise HTTPException(status_code=400, detail="Configuración 2FA incompleta.")

    secret = decrypt_secret(user.totp_secret_encrypted)
    cleaned_code = (code or "").strip()

    ok, timestep = verify_totp_code(secret, cleaned_code, user.totp_last_timestep)
    used_backup = False

    if ok:
        user.totp_last_timestep = timestep
        db.commit()
    else:
        backup_ok, remaining_hashes = consume_backup_code(
            cleaned_code,
            list(user.backup_codes_hashes or []),
        )
        if backup_ok:
            ok = True
            used_backup = True
            user.backup_codes_hashes = remaining_hashes
            flag_modified(user, "backup_codes_hashes")
            db.commit()

    if not ok:
        log_event(
            db,
            action="2FA_VERIFY_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource="auth:2fa",
        )
        if is_api:
            raise HTTPException(
                status_code=401,
                detail="Código 2FA o código de respaldo inválido.",
            )
        return render_template(
            request,
            "2fa.html",
            "2fa",
            status_code=401,
            current_user=None,
            csrf_token=session_obj.csrf_token,
            flash_error="Código 2FA o código de respaldo inválido.",
            user_email=user.email,
        )

    ua = (request.headers.get("user-agent") or "")[:255]
    _new_sess, raw_token = rotate_session_to_active(db, session_obj, ip, ua)
    method = "backup_code" if used_backup else "totp"
    log_event(
        db,
        action="2FA_VERIFY_SUCCESS",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="auth:2fa",
        details={"method": method},
    )

    response: Response
    if is_api:
        response = JSONResponse(
            content={
                "status": "authenticated",
                "method": method,
                "user": {
                    "id": str(user.id),
                    "email": user.email,
                    "full_name": user.full_name,
                    "role": user.role,
                },
            },
            status_code=200,
        )
    else:
        response = RedirectResponse(url="/dashboard", status_code=303)
    set_session_cookie(response, raw_token)
    return response


@router.get("/2fa")
def twofa_page(request: Request, db: Session = Depends(get_db)) -> Response:
    session_obj, user = require_pending_2fa_session(request, db)
    return render_template(
        request,
        "2fa.html",
        "2fa",
        current_user=None,
        csrf_token=session_obj.csrf_token,
        user_email=user.email,
    )


@router.post("/2fa")
def twofa_submit(
    request: Request,
    code: str = Form(default=""),
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    session_obj, user = require_pending_2fa_session(request, db)
    validate_html_csrf(request, session_obj, csrf_token, db)
    return _verify_2fa_challenge(request, db, session_obj, user, code, is_api=False)


@router.post("/api/auth/2fa/verify")
def api_twofa_verify(
    request: Request,
    payload: TwoFactorVerifyRequest,
    db: Session = Depends(get_db),
) -> Response:
    session_obj, user = require_pending_2fa_session(request, db)
    return _verify_2fa_challenge(request, db, session_obj, user, payload.code, is_api=True)


# -----------------------------------------------------------------------------
# 2FA Enrollment & Disable (active session required)
# -----------------------------------------------------------------------------


def _start_2fa_enrollment(db: Session, user: User) -> tuple[str, str, str]:
    secret = generate_totp_secret()
    user.totp_pending_secret_encrypted = encrypt_secret(secret)
    db.commit()
    uri = build_provisioning_uri(user.email, secret)
    qr_data_uri = generate_qr_data_uri(uri)
    return qr_data_uri, secret, uri


@router.post("/profile/2fa/start")
def profile_2fa_start(
    request: Request,
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    session_obj, user = require_active_session_html(request, db)
    validate_html_csrf(request, session_obj, csrf_token, db)
    qr_data_uri, secret, _uri = _start_2fa_enrollment(db, user)
    return _render_profile(
        request,
        session_obj.csrf_token,
        user,
        qr_data_uri=qr_data_uri,
        manual_secret=secret,
        flash_success=(
            "Escanea el código QR en tu aplicación autenticadora e ingresa el código de 6 dígitos para confirmar."
        ),
    )


@router.post("/api/auth/2fa/enroll/start")
def api_2fa_enroll_start(
    request: Request,
    db: Session = Depends(get_db),
) -> JSONResponse:
    _session_obj, user = require_active_session_api(request, db)
    qr_data_uri, secret, uri = _start_2fa_enrollment(db, user)
    return JSONResponse(
        content={
            "qr_data_uri": qr_data_uri,
            "manual_secret": secret,
            "provisioning_uri": uri,
        },
        status_code=200,
    )


def _confirm_2fa_enrollment(
    request: Request,
    db: Session,
    session_obj: Any,
    user: User,
    code: str,
    *,
    is_api: bool,
) -> Response:
    ip = get_client_ip(request)
    if not user.totp_pending_secret_encrypted:
        if is_api:
            raise HTTPException(
                status_code=400,
                detail="No existe un proceso de activación 2FA pendiente.",
            )
        return _render_profile(
            request,
            session_obj.csrf_token,
            user,
            status_code=400,
            flash_error="No existe una activación 2FA en curso. Inicia el proceso primero.",
        )

    pending_secret = decrypt_secret(user.totp_pending_secret_encrypted)
    ok, timestep = verify_totp_code(pending_secret, (code or "").strip(), None)
    if not ok:
        log_event(
            db,
            action="2FA_ENROLL",
            outcome="FAILURE",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource="auth:2fa:enroll",
            details={"reason": "INVALID_TOTP"},
        )
        if is_api:
            raise HTTPException(status_code=400, detail="Código TOTP inválido.")
        uri = build_provisioning_uri(user.email, pending_secret)
        return _render_profile(
            request,
            session_obj.csrf_token,
            user,
            status_code=400,
            qr_data_uri=generate_qr_data_uri(uri),
            manual_secret=pending_secret,
            flash_error="Código TOTP inválido. Verifica el código e intenta nuevamente.",
        )

    plain_codes, hash_codes = generate_backup_codes(6)
    user.totp_secret_encrypted = user.totp_pending_secret_encrypted
    user.totp_pending_secret_encrypted = None
    user.totp_enabled = True
    user.totp_last_timestep = timestep
    user.backup_codes_hashes = hash_codes
    flag_modified(user, "backup_codes_hashes")
    db.commit()

    log_event(
        db,
        action="2FA_ENROLL",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="auth:2fa:enroll",
        details={"backup_codes_generated": len(plain_codes)},
    )

    if is_api:
        return JSONResponse(
            content={"status": "2fa_enabled", "backup_codes": plain_codes},
            status_code=200,
        )
    return _render_profile(
        request,
        session_obj.csrf_token,
        user,
        backup_codes=plain_codes,
        flash_success=(
            "2FA activado correctamente. Guarda estos códigos de respaldo; solo se muestran una vez."
        ),
    )


@router.post("/profile/2fa/confirm")
def profile_2fa_confirm(
    request: Request,
    code: str = Form(default=""),
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    session_obj, user = require_active_session_html(request, db)
    validate_html_csrf(request, session_obj, csrf_token, db)
    return _confirm_2fa_enrollment(request, db, session_obj, user, code, is_api=False)


@router.post("/api/auth/2fa/enroll/confirm")
def api_2fa_enroll_confirm(
    request: Request,
    payload: TwoFactorVerifyRequest,
    db: Session = Depends(get_db),
) -> Response:
    session_obj, user = require_active_session_api(request, db)
    return _confirm_2fa_enrollment(request, db, session_obj, user, payload.code, is_api=True)


def _disable_2fa(
    request: Request,
    db: Session,
    session_obj: Any,
    user: User,
    password: str,
    code: str,
    *,
    is_api: bool,
) -> Response:
    ip = get_client_ip(request)
    if not user.totp_enabled or not user.totp_secret_encrypted:
        if is_api:
            raise HTTPException(status_code=400, detail="La autenticación 2FA no está activada.")
        return _render_profile(
            request,
            session_obj.csrf_token,
            user,
            status_code=400,
            flash_error="La autenticación 2FA no está activada en tu cuenta.",
        )

    if not verify_password(user.password_hash, password or ""):
        log_event(
            db,
            action="2FA_DISABLED",
            outcome="FAILURE",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource="auth:2fa:disable",
            details={"reason": "INVALID_PASSWORD"},
        )
        if is_api:
            raise HTTPException(status_code=401, detail="Contraseña o código TOTP inválido.")
        return _render_profile(
            request,
            session_obj.csrf_token,
            user,
            status_code=401,
            flash_error="Contraseña actual o código TOTP inválido.",
        )

    secret = decrypt_secret(user.totp_secret_encrypted)
    ok, _timestep = verify_totp_code(secret, (code or "").strip(), user.totp_last_timestep)
    if not ok:
        log_event(
            db,
            action="2FA_DISABLED",
            outcome="FAILURE",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource="auth:2fa:disable",
            details={"reason": "INVALID_TOTP"},
        )
        if is_api:
            raise HTTPException(status_code=401, detail="Contraseña o código TOTP inválido.")
        return _render_profile(
            request,
            session_obj.csrf_token,
            user,
            status_code=401,
            flash_error="Contraseña actual o código TOTP inválido.",
        )

    user.totp_enabled = False
    user.totp_secret_encrypted = None
    user.totp_pending_secret_encrypted = None
    user.totp_last_timestep = None
    user.backup_codes_hashes = []
    flag_modified(user, "backup_codes_hashes")
    db.commit()

    log_event(
        db,
        action="2FA_DISABLED",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="auth:2fa:disable",
    )

    if is_api:
        return JSONResponse(content={"status": "2fa_disabled"}, status_code=200)
    return _render_profile(
        request,
        session_obj.csrf_token,
        user,
        flash_success="Autenticación de doble factor (2FA) desactivada correctamente.",
    )


@router.post("/profile/2fa/disable")
def profile_2fa_disable(
    request: Request,
    current_password: str | None = Form(default=None),
    password: str | None = Form(default=None),
    code: str = Form(default=""),
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    session_obj, user = require_active_session_html(request, db)
    validate_html_csrf(request, session_obj, csrf_token, db)
    effective_password = current_password if current_password is not None else (password or "")
    return _disable_2fa(
        request,
        db,
        session_obj,
        user,
        effective_password,
        code,
        is_api=False,
    )


@router.post("/api/auth/2fa/disable")
def api_2fa_disable(
    request: Request,
    payload: TwoFactorDisableRequest,
    db: Session = Depends(get_db),
) -> Response:
    session_obj, user = require_active_session_api(request, db)
    return _disable_2fa(
        request,
        db,
        session_obj,
        user,
        payload.password,
        payload.code,
        is_api=True,
    )


# -----------------------------------------------------------------------------
# Recuperación de contraseña (RNF-06)
# -----------------------------------------------------------------------------


def _process_forgot_password(
    request: Request,
    db: Session,
    *,
    email: str,
    is_api: bool,
    csrf_token: str = "",
    should_set_csrf: bool = False,
) -> Response:
    ip = get_client_ip(request)
    allowed, retry_after = rate_limiter.check("forgot_password", ip, 5, 60)
    if not allowed:
        log_event(
            db,
            action="RATE_LIMITED",
            outcome="DENIED",
            ip_address=ip,
            actor_email=(email or "").strip().lower() or None,
            resource=request.url.path,
            details={"bucket": "forgot_password", "retry_after": retry_after},
        )
        headers = {"Retry-After": str(retry_after)}
        if is_api:
            return JSONResponse(
                content={
                    "detail": "Demasiadas solicitudes de recuperación. Intenta más tarde.",
                    "retry_after": retry_after,
                },
                status_code=429,
                headers=headers,
            )
        return render_template(
            request,
            "forgot_password.html",
            "login",
            status_code=429,
            csrf_token=csrf_token,
            should_set_csrf_cookie=should_set_csrf,
            flash_error=f"Demasiadas solicitudes. Intenta nuevamente en {retry_after} segundos.",
            headers=headers,
        )

    email_norm = (email or "").strip().lower()
    user = db.scalar(select(User).where(User.email == email_norm)) if email_norm else None

    if user is not None and user.is_active:
        cfg = get_settings()
        now = utcnow()
        db.execute(
            update(PasswordResetToken)
            .where(
                PasswordResetToken.user_id == user.id,
                PasswordResetToken.used_at.is_(None),
            )
            .values(used_at=now)
        )
        raw_token = secrets.token_urlsafe(32)
        expires_at = now + timedelta(minutes=cfg.password_reset_ttl_minutes)
        db.add(
            PasswordResetToken(
                user_id=user.id,
                token_hash=hash_token(raw_token),
                expires_at=expires_at,
            )
        )
        if cfg.demo_outbox:
            db.add(
                DemoOutbox(
                    recipient_email=user.email,
                    subject="VeriNIT - Restablecimiento de contraseña",
                    reset_url=f"/reset-password?token={raw_token}",
                    expires_at=expires_at,
                )
            )
        db.commit()
        log_event(
            db,
            action="PASSWORD_RESET_REQUEST",
            outcome="SUCCESS",
            ip_address=ip,
            user_id=user.id,
            actor_email=user.email,
            resource="auth:password_reset",
            details={"ttl_minutes": cfg.password_reset_ttl_minutes},
        )
    else:
        log_event(
            db,
            action="PASSWORD_RESET_REQUEST",
            outcome="SUCCESS",
            ip_address=ip,
            actor_email=email_norm or None,
            resource="auth:password_reset",
            details={"account_found": False},
        )

    if is_api:
        return JSONResponse(
            content={"status": "ok", "message": GENERIC_FORGOT_MSG},
            status_code=200,
        )
    return render_template(
        request,
        "forgot_password.html",
        "login",
        csrf_token=csrf_token,
        should_set_csrf_cookie=should_set_csrf,
        flash_success=GENERIC_FORGOT_MSG,
    )


@router.get("/forgot-password")
def forgot_password_page(request: Request, db: Session = Depends(get_db)) -> Response:
    session_obj, current_user = get_optional_session_and_user(request, db)
    csrf_token, should_set = resolve_csrf(request, session_obj)
    return render_template(
        request,
        "forgot_password.html",
        "login",
        current_user=current_user if (session_obj and session_obj.status == "active") else None,
        csrf_token=csrf_token,
        should_set_csrf_cookie=should_set,
    )


@router.post("/forgot-password")
def forgot_password_submit(
    request: Request,
    email: str = Form(default=""),
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    session_obj = get_session_from_request(db, request)
    validate_html_csrf(request, session_obj, csrf_token, db)
    next_csrf, should_set = resolve_csrf(request, session_obj)
    return _process_forgot_password(
        request,
        db,
        email=email,
        is_api=False,
        csrf_token=next_csrf,
        should_set_csrf=should_set,
    )


@router.post("/api/auth/forgot-password")
def api_forgot_password(
    request: Request,
    payload: ForgotPasswordRequest,
    db: Session = Depends(get_db),
) -> Response:
    return _process_forgot_password(
        request,
        db,
        email=str(payload.email),
        is_api=True,
    )


def _process_reset_password(
    request: Request,
    db: Session,
    *,
    token: str,
    new_password: str,
    confirm_password: str | None,
    is_api: bool,
    csrf_token: str = "",
    should_set_csrf: bool = False,
) -> Response:
    ip = get_client_ip(request)

    def _html_error(message: str, keep_token: bool = False) -> Response:
        return render_template(
            request,
            "reset_password.html",
            "login",
            status_code=400,
            csrf_token=csrf_token,
            should_set_csrf_cookie=should_set_csrf,
            flash_error=message,
            token=token if keep_token else "",
        )

    if confirm_password is not None and confirm_password != new_password:
        return _html_error("Las contraseñas no coinciden.", keep_token=True)

    try:
        validate_password_strength(new_password)
    except ValueError as exc:
        if is_api:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return _html_error(str(exc), keep_token=True)

    cleaned_token = (token or "").strip()
    token_row = (
        db.scalar(
            select(PasswordResetToken).where(
                PasswordResetToken.token_hash == hash_token(cleaned_token)
            )
        )
        if cleaned_token
        else None
    )

    now = utcnow()
    if (
        token_row is None
        or token_row.used_at is not None
        or ensure_utc(token_row.expires_at) <= now
    ):
        log_event(
            db,
            action="PASSWORD_RESET_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            resource="auth:password_reset",
            details={"reason": "INVALID_OR_EXPIRED_TOKEN"},
        )
        msg = "El enlace de restablecimiento es inválido, ya fue usado o ha expirado."
        if is_api:
            raise HTTPException(status_code=400, detail=msg)
        return _html_error(msg, keep_token=False)

    user = db.get(User, token_row.user_id)
    if user is None or not user.is_active:
        log_event(
            db,
            action="PASSWORD_RESET_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            resource="auth:password_reset",
            details={"reason": "USER_UNAVAILABLE"},
        )
        msg = "El enlace de restablecimiento es inválido."
        if is_api:
            raise HTTPException(status_code=400, detail=msg)
        return _html_error(msg, keep_token=False)

    token_row.used_at = now
    user.password_hash = hash_password(new_password)
    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()

    # Invalidación inmediata de todas las sesiones activas previas
    revoke_all_user_sessions(db, user.id)
    rate_limiter.clear_failed_logins(ip, user.email)

    log_event(
        db,
        action="PASSWORD_RESET_COMPLETE",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource="auth:password_reset",
        details={"sessions_revoked": True},
    )

    response: Response
    if is_api:
        response = JSONResponse(
            content={"status": "password_reset_complete"},
            status_code=200,
        )
    else:
        response = RedirectResponse(url="/login?reset=1", status_code=303)
    clear_session_cookie(response)
    return response


@router.get("/reset-password")
def reset_password_page(
    request: Request,
    token: str = "",
    db: Session = Depends(get_db),
) -> Response:
    session_obj, current_user = get_optional_session_and_user(request, db)
    csrf_token, should_set = resolve_csrf(request, session_obj)
    return render_template(
        request,
        "reset_password.html",
        "login",
        current_user=current_user if (session_obj and session_obj.status == "active") else None,
        csrf_token=csrf_token,
        should_set_csrf_cookie=should_set,
        token=token,
    )


@router.post("/reset-password")
def reset_password_submit(
    request: Request,
    token: str = Form(default=""),
    new_password: str = Form(default=""),
    confirm_password: str | None = Form(default=None),
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    session_obj = get_session_from_request(db, request)
    validate_html_csrf(request, session_obj, csrf_token, db)
    next_csrf, should_set = resolve_csrf(request, session_obj)
    return _process_reset_password(
        request,
        db,
        token=token,
        new_password=new_password,
        confirm_password=confirm_password,
        is_api=False,
        csrf_token=next_csrf,
        should_set_csrf=should_set,
    )


@router.post("/api/auth/reset-password")
def api_reset_password(
    request: Request,
    payload: ResetPasswordRequest,
    db: Session = Depends(get_db),
) -> Response:
    return _process_reset_password(
        request,
        db,
        token=payload.token,
        new_password=payload.new_password,
        confirm_password=None,
        is_api=True,
    )


# -----------------------------------------------------------------------------
# Demo Outbox (solo habilitado cuando DEMO_OUTBOX=true)
# -----------------------------------------------------------------------------


@router.get("/demo/outbox")
def demo_outbox_page(request: Request, db: Session = Depends(get_db)) -> Response:
    if not get_settings().demo_outbox:
        raise HTTPException(status_code=404, detail="Not Found")

    session_obj, current_user = get_optional_session_and_user(request, db)
    csrf_token, should_set = resolve_csrf(request, session_obj)
    rows = list(
        db.scalars(select(DemoOutbox).order_by(DemoOutbox.created_at.desc()).limit(20))
    )
    return render_template(
        request,
        "demo_outbox.html",
        "outbox",
        current_user=current_user if (session_obj and session_obj.status == "active") else None,
        csrf_token=csrf_token,
        should_set_csrf_cookie=should_set,
        messages=rows,
    )


@router.get("/api/demo/outbox")
def api_demo_outbox(db: Session = Depends(get_db)) -> JSONResponse:
    if not get_settings().demo_outbox:
        raise HTTPException(status_code=404, detail="Not Found")

    rows = list(
        db.scalars(select(DemoOutbox).order_by(DemoOutbox.created_at.desc()).limit(20))
    )
    return JSONResponse(
        content=[
            {
                "id": row.id,
                "recipient_email": row.recipient_email,
                "subject": row.subject,
                "reset_url": row.reset_url,
                "expires_at": row.expires_at.isoformat(),
                "created_at": row.created_at.isoformat(),
            }
            for row in rows
        ],
        status_code=200,
    )
