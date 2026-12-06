"""Rutas OAuth 2.0 Authorization Code + PKCE S256 + Anti-CSRF state y Local IdP."""

import base64
from datetime import timedelta
import hashlib
import hmac
import secrets
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import OAuthAccessToken, OAuthCode, OAuthState, User, utcnow
from app.routers.deps import (
    ensure_utc,
    get_optional_session_and_user,
    render_template,
    resolve_csrf,
    validate_html_csrf,
)
from app.security.argon2 import hash_password
from app.security.session import (
    create_session,
    get_client_ip,
    get_session_from_request,
    hash_token,
    revoke_session,
    set_session_cookie,
)
from app.services.audit_service import log_event

router = APIRouter(tags=["oauth"])

OAUTH_BIND_COOKIE = "verinit_oauth_bind"

LOCAL_IDP_ACCOUNTS: list[dict[str, str]] = [
    {
        "email": "analista1@verinit.local",
        "name": "Carlos Rojas",
        "role_label": "Analista",
    },
    {
        "email": "analista2@verinit.local",
        "name": "Sofía Navarro",
        "role_label": "Analista",
    },
    {
        "email": "sso.invitado@empresa.co",
        "name": "Sofía Ramírez",
        "role_label": "SSO Externo",
    },
]
_LOCAL_IDP_ACCOUNTS_BY_EMAIL = {acc["email"]: acc for acc in LOCAL_IDP_ACCOUNTS}


def _pkce_s256(verifier: str) -> str:
    """Calcula el challenge PKCE S256 = BASE64URL(SHA256(code_verifier)) sin relleno '='."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _provider_config() -> tuple[str, str]:
    provider = get_settings().oauth_provider.strip().lower()
    if provider == "local_idp":
        return "/idp/authorize", "openid profile email"
    if provider == "google":
        return "https://accounts.google.com/o/oauth2/v2/auth", "openid email profile"
    if provider == "github":
        return "https://github.com/login/oauth/authorize", "read:user user:email"
    raise HTTPException(status_code=500, detail="Proveedor OAuth no soportado.")


def _require_local_idp() -> None:
    if get_settings().oauth_provider.strip().lower() != "local_idp":
        raise HTTPException(status_code=404, detail="Not Found")


def _exchange_local_idp_code(
    db: Session,
    *,
    grant_type: str,
    code: str,
    client_id: str,
    client_secret: str,
    redirect_uri: str,
    code_verifier: str,
) -> tuple[str, dict[str, str]]:
    """Valida criptográficamente client_secret + code single-use + PKCE S256 y emite token opaco."""
    cfg = get_settings()
    if grant_type != "authorization_code":
        raise ValueError("unsupported_grant_type")

    if not (
        hmac.compare_digest(client_id or "", cfg.oauth_client_id)
        and hmac.compare_digest(client_secret or "", cfg.oauth_client_secret)
    ):
        raise ValueError("invalid_client")

    if not code or not code_verifier:
        raise ValueError("missing_code_or_verifier")

    oauth_code = db.get(OAuthCode, code)
    now = utcnow()
    if (
        oauth_code is None
        or oauth_code.used_at is not None
        or ensure_utc(oauth_code.expires_at) <= now
    ):
        raise ValueError("invalid_or_expired_code")

    if oauth_code.client_id != client_id or oauth_code.redirect_uri != redirect_uri:
        raise ValueError("redirect_or_client_mismatch")

    if oauth_code.code_challenge_method != "S256":
        raise ValueError("unsupported_pkce_method")

    computed_challenge = _pkce_s256(code_verifier)
    if not hmac.compare_digest(computed_challenge, oauth_code.code_challenge):
        raise ValueError("pkce_verification_failed")

    oauth_code.used_at = now
    raw_access_token = secrets.token_urlsafe(32)
    db.add(
        OAuthAccessToken(
            token_hash=hash_token(raw_access_token),
            user_email=oauth_code.user_email,
            user_name=oauth_code.user_name,
            expires_at=now + timedelta(minutes=5),
        )
    )
    db.commit()

    userinfo = {
        "sub": f"local_idp:{oauth_code.user_email}",
        "email": oauth_code.user_email,
        "name": oauth_code.user_name,
    }
    return raw_access_token, userinfo


# -----------------------------------------------------------------------------
# Inicio del flujo OAuth 2.0 + PKCE S256
# -----------------------------------------------------------------------------


@router.get("/auth/oauth/login")
def oauth_login(db: Session = Depends(get_db)) -> RedirectResponse:
    cfg = get_settings()
    authorize_base, scope = _provider_config()

    state = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)
    code_challenge = _pkce_s256(code_verifier)
    binding_nonce = secrets.token_urlsafe(24)

    db.add(
        OAuthState(
            state=state,
            provider=cfg.oauth_provider.strip().lower(),
            code_verifier=code_verifier,
            binding_nonce=binding_nonce,
            expires_at=utcnow() + timedelta(minutes=10),
        )
    )
    db.commit()

    query = urlencode(
        {
            "response_type": "code",
            "client_id": cfg.oauth_client_id,
            "redirect_uri": cfg.oauth_redirect_uri,
            "scope": scope,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    response = RedirectResponse(url=f"{authorize_base}?{query}", status_code=302)
    response.set_cookie(
        key=OAUTH_BIND_COOKIE,
        value=binding_nonce,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=600,
        path="/",
    )
    return response


# -----------------------------------------------------------------------------
# Proveedor de Identidad Local (local_idp)
# -----------------------------------------------------------------------------


@router.get("/idp/authorize")
def idp_authorize_page(
    request: Request,
    response_type: str = "",
    client_id: str = "",
    redirect_uri: str = "",
    scope: str = "openid profile email",
    state: str = "",
    code_challenge: str = "",
    code_challenge_method: str = "",
    db: Session = Depends(get_db),
) -> Response:
    _require_local_idp()
    cfg = get_settings()

    # Validación estricta para impedir open redirect y exigir PKCE S256
    if (
        response_type != "code"
        or client_id != cfg.oauth_client_id
        or redirect_uri != cfg.oauth_redirect_uri
        or code_challenge_method != "S256"
        or not code_challenge
        or not state
    ):
        raise HTTPException(
            status_code=400,
            detail="Parámetros de autorización OAuth 2.0 / PKCE inválidos.",
        )

    session_obj, current_user = get_optional_session_and_user(request, db)
    csrf_token, should_set = resolve_csrf(request, session_obj)
    return render_template(
        request,
        "idp_authorize.html",
        "oauth",
        current_user=current_user if (session_obj and session_obj.status == "active") else None,
        csrf_token=csrf_token,
        should_set_csrf_cookie=should_set,
        client_id=client_id,
        redirect_uri=redirect_uri,
        scope=scope,
        state=state,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        demo_accounts=LOCAL_IDP_ACCOUNTS,
    )


@router.post("/idp/authorize")
def idp_authorize_submit(
    request: Request,
    decision: str = Form(default="deny"),
    account_email: str = Form(default=""),
    client_id: str = Form(default=""),
    redirect_uri: str = Form(default=""),
    state: str = Form(default=""),
    code_challenge: str = Form(default=""),
    code_challenge_method: str = Form(default=""),
    csrf_token: str = Form(default=""),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    _require_local_idp()
    cfg = get_settings()

    session_obj = get_session_from_request(db, request)
    validate_html_csrf(request, session_obj, csrf_token, db)

    if (
        client_id != cfg.oauth_client_id
        or redirect_uri != cfg.oauth_redirect_uri
        or code_challenge_method != "S256"
        or not code_challenge
        or not state
    ):
        raise HTTPException(
            status_code=400,
            detail="Parámetros de autorización OAuth 2.0 inválidos.",
        )

    if decision != "approve":
        params = urlencode({"error": "access_denied", "state": state})
        return RedirectResponse(url=f"{redirect_uri}?{params}", status_code=303)

    account = _LOCAL_IDP_ACCOUNTS_BY_EMAIL.get(account_email.strip().lower())
    if account is None:
        raise HTTPException(status_code=400, detail="Cuenta de identidad no válida.")

    code = secrets.token_urlsafe(32)
    db.add(
        OAuthCode(
            code=code,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method="S256",
            user_email=account["email"],
            user_name=account["name"],
            expires_at=utcnow() + timedelta(minutes=2),
        )
    )
    db.commit()

    params = urlencode({"code": code, "state": state})
    return RedirectResponse(url=f"{redirect_uri}?{params}", status_code=303)


@router.post("/idp/token")
async def idp_token(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    _require_local_idp()

    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        try:
            body = await request.json()
            data: dict[str, Any] = body if isinstance(body, dict) else {}
        except Exception as exc:
            raise HTTPException(status_code=400, detail="JSON inválido.") from exc
    else:
        form = await request.form()
        data = {k: str(v) for k, v in form.items()}

    try:
        raw_access_token, _userinfo = _exchange_local_idp_code(
            db,
            grant_type=str(data.get("grant_type", "")),
            code=str(data.get("code", "")),
            client_id=str(data.get("client_id", "")),
            client_secret=str(data.get("client_secret", "")),
            redirect_uri=str(data.get("redirect_uri", "")),
            code_verifier=str(data.get("code_verifier", "")),
        )
    except ValueError as exc:
        return JSONResponse(
            content={"error": "invalid_grant", "error_description": str(exc)},
            status_code=400,
            headers={"Cache-Control": "no-store"},
        )

    return JSONResponse(
        content={
            "access_token": raw_access_token,
            "token_type": "Bearer",
            "expires_in": 300,
        },
        status_code=200,
        headers={"Cache-Control": "no-store"},
    )


@router.get("/idp/userinfo")
def idp_userinfo(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    _require_local_idp()

    auth_header = request.headers.get("authorization") or ""
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=401,
            detail="Token Bearer ausente o malformado.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token_row = db.get(OAuthAccessToken, hash_token(parts[1].strip()))
    if token_row is None or ensure_utc(token_row.expires_at) <= utcnow():
        raise HTTPException(
            status_code=401,
            detail="Token de acceso inválido o expirado.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return JSONResponse(
        content={
            "sub": f"local_idp:{token_row.user_email}",
            "email": token_row.user_email,
            "name": token_row.user_name,
        },
        status_code=200,
    )


# -----------------------------------------------------------------------------
# Callback OAuth 2.0 (local_idp | google | github)
# -----------------------------------------------------------------------------


async def _exchange_external_provider(
    provider: str,
    code: str,
    code_verifier: str,
) -> dict[str, str]:
    cfg = get_settings()
    async with httpx.AsyncClient(timeout=10.0) as client:
        if provider == "google":
            token_resp = await client.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "client_id": cfg.oauth_client_id,
                    "client_secret": cfg.oauth_client_secret,
                    "redirect_uri": cfg.oauth_redirect_uri,
                    "code_verifier": code_verifier,
                },
            )
            token_resp.raise_for_status()
            access_token = token_resp.json().get("access_token")
            if not access_token:
                raise ValueError("missing_access_token")
            ui_resp = await client.get(
                "https://openidconnect.googleapis.com/v1/userinfo",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            ui_resp.raise_for_status()
            ui = ui_resp.json()
            email = ui.get("email")
            if not email:
                raise ValueError("missing_email")
            return {
                "sub": str(ui.get("sub") or email),
                "email": str(email),
                "name": str(ui.get("name") or email.split("@", 1)[0]),
            }

        if provider == "github":
            token_resp = await client.post(
                "https://github.com/login/oauth/access_token",
                headers={"Accept": "application/json"},
                data={
                    "code": code,
                    "client_id": cfg.oauth_client_id,
                    "client_secret": cfg.oauth_client_secret,
                    "redirect_uri": cfg.oauth_redirect_uri,
                    "code_verifier": code_verifier,
                },
            )
            token_resp.raise_for_status()
            access_token = token_resp.json().get("access_token")
            if not access_token:
                raise ValueError("missing_access_token")
            gh_headers = {
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/vnd.github+json",
            }
            user_resp = await client.get("https://api.github.com/user", headers=gh_headers)
            user_resp.raise_for_status()
            gh_user = user_resp.json()
            email = gh_user.get("email")
            if not email:
                emails_resp = await client.get(
                    "https://api.github.com/user/emails",
                    headers=gh_headers,
                )
                emails_resp.raise_for_status()
                for item in emails_resp.json():
                    if item.get("primary") and item.get("verified"):
                        email = item.get("email")
                        break
            if not email:
                raise ValueError("missing_verified_email")
            return {
                "sub": str(gh_user.get("id") or email),
                "email": str(email),
                "name": str(gh_user.get("name") or gh_user.get("login") or email.split("@", 1)[0]),
            }

    raise ValueError("unsupported_provider")


@router.get("/auth/oauth/callback")
async def oauth_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    db: Session = Depends(get_db),
) -> Response:
    cfg = get_settings()
    ip = get_client_ip(request)
    provider = cfg.oauth_provider.strip().lower()

    if error:
        log_event(
            db,
            action="OAUTH_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            resource=f"oauth:{provider}",
            details={"reason": "PROVIDER_ERROR", "error": error[:64]},
        )
        resp = RedirectResponse(url="/login?oauth_error=1", status_code=303)
        resp.delete_cookie(key=OAUTH_BIND_COOKIE, path="/")
        return resp

    bind_cookie = request.cookies.get(OAUTH_BIND_COOKIE)
    oauth_state = db.get(OAuthState, state) if state else None
    now = utcnow()

    valid_state = (
        bool(state)
        and oauth_state is not None
        and oauth_state.used_at is None
        and ensure_utc(oauth_state.expires_at) > now
        and oauth_state.provider == provider
        and bind_cookie is not None
        and hmac.compare_digest(bind_cookie, oauth_state.binding_nonce)
    )
    if not valid_state or oauth_state is None:
        log_event(
            db,
            action="OAUTH_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            resource=f"oauth:{provider}",
            details={"reason": "INVALID_STATE_OR_CSRF"},
        )
        raise HTTPException(
            status_code=400,
            detail="Estado OAuth inválido, expirado o bloqueado por protección anti-CSRF.",
        )

    # Consumir el state de forma inmediata (un solo uso)
    oauth_state.used_at = now
    db.commit()

    if not code:
        log_event(
            db,
            action="OAUTH_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            resource=f"oauth:{provider}",
            details={"reason": "MISSING_CODE"},
        )
        raise HTTPException(status_code=400, detail="Código de autorización OAuth ausente.")

    try:
        if provider == "local_idp":
            _access_token, userinfo = _exchange_local_idp_code(
                db,
                grant_type="authorization_code",
                code=code,
                client_id=cfg.oauth_client_id,
                client_secret=cfg.oauth_client_secret,
                redirect_uri=cfg.oauth_redirect_uri,
                code_verifier=oauth_state.code_verifier,
            )
        else:
            userinfo = await _exchange_external_provider(
                provider,
                code,
                oauth_state.code_verifier,
            )
    except Exception as exc:
        log_event(
            db,
            action="OAUTH_FAILED",
            outcome="FAILURE",
            ip_address=ip,
            resource=f"oauth:{provider}",
            details={"reason": "TOKEN_EXCHANGE_FAILED", "error": str(exc)[:120]},
        )
        raise HTTPException(
            status_code=400,
            detail="Error al intercambiar el código OAuth o verificar PKCE.",
        ) from exc

    email_norm = userinfo["email"].strip().lower()
    full_name = (userinfo.get("name") or email_norm.split("@", 1)[0]).strip()[:150]
    subject = str(userinfo.get("sub") or email_norm)[:255]

    user = db.scalar(select(User).where(User.email == email_norm))
    if user is None:
        random_secret = secrets.token_urlsafe(32) + "Aa1!"
        user = User(
            email=email_norm,
            full_name=full_name,
            password_hash=hash_password(random_secret),
            role="user",
            is_active=True,
            oauth_provider=provider,
            oauth_subject=subject,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    else:
        if not user.is_active:
            log_event(
                db,
                action="OAUTH_FAILED",
                outcome="DENIED",
                ip_address=ip,
                user_id=user.id,
                actor_email=user.email,
                resource=f"oauth:{provider}",
                details={"reason": "USER_INACTIVE"},
            )
            raise HTTPException(status_code=403, detail="La cuenta de usuario está deshabilitada.")
        if not user.oauth_provider:
            user.oauth_provider = provider
            user.oauth_subject = subject
        user.failed_login_attempts = 0
        user.locked_until = None
        db.commit()

    existing_session = get_session_from_request(db, request)
    if existing_session is not None:
        revoke_session(db, existing_session)

    ua = (request.headers.get("user-agent") or "")[:255]
    if user.totp_enabled:
        _sess, raw_token = create_session(db, user, "pending_2fa", ip, ua)
        target = "/2fa"
        mfa_required = True
    else:
        _sess, raw_token = create_session(db, user, "active", ip, ua)
        target = "/dashboard"
        mfa_required = False

    log_event(
        db,
        action="OAUTH_LOGIN",
        outcome="SUCCESS",
        ip_address=ip,
        user_id=user.id,
        actor_email=user.email,
        resource=f"oauth:{provider}",
        details={"provider": provider, "mfa_required": mfa_required},
    )

    resp = RedirectResponse(url=target, status_code=303)
    set_session_cookie(resp, raw_token)
    resp.delete_cookie(key=OAUTH_BIND_COOKIE, path="/")
    return resp
