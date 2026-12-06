"""Logica reutilizable OAuth 2.0 + PKCE (S256) + state anti-CSRF y proveedor local IdP (RNF-09)."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
from typing import Any
from urllib.parse import urlencode

from sqlalchemy.orm import Session

from app.auth.tokens import auth_clock, hash_token
from app.core.config import get_settings
from app.core.models import OAuthAccessToken, OAuthCode, OAuthState
from app.sources.gateway import secure_get_json, secure_post_json

OAUTH_BIND_COOKIE = "verinit_oauth_bind"

LOCAL_IDP_ACCOUNTS: list[dict[str, str]] = [
    {
        "email": "analista1@verinit.local",
        "name": "Carlos Rojas",
        "role_label": "Analista",
    },
    {
        "email": "analista2@verinit.local",
        "name": "Sofia Navarro",
        "role_label": "Analista",
    },
    {
        "email": "sso.invitado@empresa.co",
        "name": "Sofia Ramirez",
        "role_label": "SSO Externo",
    },
]
_LOCAL_IDP_ACCOUNTS_BY_EMAIL: dict[str, dict[str, str]] = {
    acc["email"]: acc for acc in LOCAL_IDP_ACCOUNTS
}


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def pkce_s256(verifier: str) -> str:
    """Calcula el challenge PKCE S256 = BASE64URL(SHA256(code_verifier)) sin relleno."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def get_provider_authorize_config() -> tuple[str, str, str]:
    """Devuelve `(provider, authorize_url, scope)` para el proveedor OAuth configurado."""
    provider = get_settings().oauth_provider.strip().lower()
    if provider == "local_idp":
        return provider, "/idp/authorize", "openid profile email"
    if provider == "google":
        return provider, "https://accounts.google.com/o/oauth2/v2/auth", "openid email profile"
    if provider == "github":
        return provider, "https://github.com/login/oauth/authorize", "read:user user:email"
    raise ValueError(f"Proveedor OAuth no soportado: {provider}")


def create_oauth_start(db: Session) -> dict[str, str]:
    """Inicia un flujo OAuth 2.0 + PKCE S256 persistiendo `state`, `code_verifier` y `binding_nonce`."""
    settings = get_settings()
    provider, authorize_base, scope = get_provider_authorize_config()

    state = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)
    code_challenge = pkce_s256(code_verifier)
    binding_nonce = secrets.token_urlsafe(24)
    now = auth_clock.now()

    record = OAuthState(
        state=state,
        provider=provider,
        code_verifier=code_verifier,
        binding_nonce=binding_nonce,
        expires_at=now + timedelta(minutes=10),
        created_at=now,
    )
    db.add(record)
    db.commit()

    query = urlencode(
        {
            "response_type": "code",
            "client_id": settings.oauth_client_id,
            "redirect_uri": settings.oauth_redirect_uri,
            "scope": scope,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    return {
        "provider": provider,
        "authorize_url": f"{authorize_base}?{query}",
        "state": state,
        "binding_nonce": binding_nonce,
        "code_challenge": code_challenge,
    }


def approve_local_idp(
    db: Session,
    *,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str,
    account_email: str,
) -> str:
    """Valida parametros PKCE/cliente del IdP local y emite un codigo de autorizacion de un solo uso."""
    settings = get_settings()
    if settings.oauth_provider.strip().lower() != "local_idp":
        raise ValueError("local_idp_disabled")

    if not hmac.compare_digest(client_id or "", settings.oauth_client_id):
        raise ValueError("invalid_client_id")
    if not hmac.compare_digest(redirect_uri or "", settings.oauth_redirect_uri):
        raise ValueError("invalid_redirect_uri")
    if code_challenge_method != "S256" or not (43 <= len(code_challenge or "") <= 128):
        raise ValueError("invalid_pkce_challenge")

    norm_email = (account_email or "").strip().lower()
    account = _LOCAL_IDP_ACCOUNTS_BY_EMAIL.get(norm_email)
    if account is None:
        raise ValueError("unknown_idp_account")

    code = secrets.token_urlsafe(32)
    now = auth_clock.now()
    db.add(
        OAuthCode(
            code=code,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method="S256",
            user_email=account["email"],
            user_name=account["name"],
            expires_at=now + timedelta(minutes=5),
            created_at=now,
        )
    )
    db.commit()
    return code


def exchange_local_idp_code(
    db: Session,
    *,
    grant_type: str,
    code: str,
    client_id: str,
    client_secret: str,
    redirect_uri: str,
    code_verifier: str,
) -> tuple[str, dict[str, str]]:
    """Valida client_secret + codigo de un solo uso + PKCE S256 y emite un token opaco del IdP local."""
    settings = get_settings()
    if grant_type != "authorization_code":
        raise ValueError("unsupported_grant_type")

    if not (
        hmac.compare_digest(client_id or "", settings.oauth_client_id)
        and hmac.compare_digest(client_secret or "", settings.oauth_client_secret)
    ):
        raise ValueError("invalid_client")

    if not code or not code_verifier:
        raise ValueError("missing_code_or_verifier")

    oauth_code = db.get(OAuthCode, code)
    now = auth_clock.now()
    if (
        oauth_code is None
        or oauth_code.used_at is not None
        or _ensure_utc(oauth_code.expires_at) <= now
    ):
        raise ValueError("invalid_or_expired_code")

    if oauth_code.client_id != client_id or oauth_code.redirect_uri != redirect_uri:
        raise ValueError("redirect_or_client_mismatch")

    if oauth_code.code_challenge_method != "S256":
        raise ValueError("unsupported_pkce_method")

    computed_challenge = pkce_s256(code_verifier)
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
            created_at=now,
        )
    )
    db.commit()

    userinfo = {
        "sub": f"local_idp:{oauth_code.user_email}",
        "email": oauth_code.user_email,
        "name": oauth_code.user_name,
    }
    return raw_access_token, userinfo


def get_local_idp_userinfo(db: Session, raw_access_token: str) -> dict[str, str] | None:
    """Consulta la identidad asociada a un token opaco emitido por el IdP local."""
    if not raw_access_token or not isinstance(raw_access_token, str):
        return None
    token_row = db.get(OAuthAccessToken, hash_token(raw_access_token.strip()))
    if token_row is None or _ensure_utc(token_row.expires_at) <= auth_clock.now():
        return None
    return {
        "sub": f"local_idp:{token_row.user_email}",
        "email": token_row.user_email,
        "name": token_row.user_name,
    }


def validate_oauth_callback(
    db: Session,
    *,
    state: str | None,
    binding_cookie: str | None,
) -> OAuthState:
    """Valida y consume atomicamente el `state` OAuth y la cookie anti-CSRF `binding_nonce`."""
    provider = get_settings().oauth_provider.strip().lower()
    now = auth_clock.now()
    oauth_state = db.get(OAuthState, state) if state else None

    valid = (
        bool(state)
        and oauth_state is not None
        and oauth_state.used_at is None
        and _ensure_utc(oauth_state.expires_at) > now
        and oauth_state.provider == provider
        and isinstance(binding_cookie, str)
        and bool(binding_cookie)
        and hmac.compare_digest(binding_cookie, oauth_state.binding_nonce)
    )
    if not valid or oauth_state is None:
        raise ValueError("invalid_state_or_csrf")

    oauth_state.used_at = now
    db.commit()
    return oauth_state


async def exchange_external_provider(
    provider: str,
    code: str,
    code_verifier: str,
) -> dict[str, str]:
    """Intercambia el codigo OAuth en Google o GitHub exclusivamente a traves del gateway anti-SSRF."""
    settings = get_settings()
    norm_provider = (provider or "").strip().lower()

    if norm_provider == "google":
        token_data: dict[str, Any] = await secure_post_json(
            "https://oauth2.googleapis.com/token",
            source_name="oauth_google",
            data={
                "code": code,
                "client_id": settings.oauth_client_id,
                "client_secret": settings.oauth_client_secret,
                "redirect_uri": settings.oauth_redirect_uri,
                "grant_type": "authorization_code",
                "code_verifier": code_verifier,
            },
        )
        access_token = token_data.get("access_token") if isinstance(token_data, dict) else None
        if not isinstance(access_token, str) or not access_token:
            raise ValueError("missing_access_token")

        ui: dict[str, Any] = await secure_get_json(
            "https://openidconnect.googleapis.com/userinfo",
            source_name="oauth_google",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        email = ui.get("email") if isinstance(ui, dict) else None
        if not isinstance(email, str) or not email.strip():
            raise ValueError("missing_email")
        return {
            "sub": str(ui.get("sub") or email),
            "email": email.strip(),
            "name": str(ui.get("name") or email.split("@", 1)[0]),
        }

    if norm_provider == "github":
        token_data = await secure_post_json(
            "https://github.com/login/oauth/access_token",
            source_name="oauth_github",
            headers={"Accept": "application/json"},
            data={
                "code": code,
                "client_id": settings.oauth_client_id,
                "client_secret": settings.oauth_client_secret,
                "redirect_uri": settings.oauth_redirect_uri,
                "code_verifier": code_verifier,
            },
        )
        access_token = token_data.get("access_token") if isinstance(token_data, dict) else None
        if not isinstance(access_token, str) or not access_token:
            raise ValueError("missing_access_token")

        gh_headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/vnd.github+json",
        }
        gh_user: dict[str, Any] = await secure_get_json(
            "https://api.github.com/user",
            source_name="oauth_github",
            headers=gh_headers,
        )
        email = gh_user.get("email") if isinstance(gh_user, dict) else None
        if not isinstance(email, str) or not email.strip():
            emails_list: Any = await secure_get_json(
                "https://api.github.com/user/emails",
                source_name="oauth_github",
                headers=gh_headers,
            )
            if isinstance(emails_list, list):
                for item in emails_list:
                    if isinstance(item, dict) and item.get("primary") and item.get("verified"):
                        cand = item.get("email")
                        if isinstance(cand, str) and cand.strip():
                            email = cand.strip()
                            break
        if not isinstance(email, str) or not email.strip():
            raise ValueError("missing_verified_email")
        return {
            "sub": str(gh_user.get("id") or email),
            "email": email.strip(),
            "name": str(gh_user.get("name") or gh_user.get("login") or email.split("@", 1)[0]),
        }

    raise ValueError("unsupported_provider")
