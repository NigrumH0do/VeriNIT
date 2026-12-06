"""Authentication Enforcer y registro explicito de rutas publicas (RNF-02, RNF-11, RNF-13, RNF-20)."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from typing import Any
import uuid

from fastapi import Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.audit.service import log_event
from app.auth.tokens import TokenError, verify_access_token
from app.core.config import get_settings
from app.core.database import get_db
from app.core.models import User

# Registro explicito y auditado de rutas publicas; toda ruta fuera de este conjunto
# debe declarar una dependencia perteneciente a `AUTH_ENFORCER_DEPS` (verificado en RNF-11).
PUBLIC_ROUTES: set[tuple[str, str]] = {
    ("GET", "/health"),
    ("GET", "/"),
    ("GET", "/login"),
    ("POST", "/login"),
    ("GET", "/register"),
    ("POST", "/register"),
    ("GET", "/2fa"),
    ("POST", "/2fa"),
    ("GET", "/forgot-password"),
    ("POST", "/forgot-password"),
    ("GET", "/reset-password"),
    ("POST", "/reset-password"),
    ("GET", "/verify"),
    ("POST", "/verify"),
    ("GET", "/demo/outbox"),
    ("GET", "/captcha/{captcha_id}.svg"),
    ("GET", "/api/captcha"),
    ("POST", "/api/auth/login"),
    ("POST", "/api/auth/register"),
    ("POST", "/api/auth/2fa/verify"),
    ("POST", "/api/auth/forgot-password"),
    ("POST", "/api/auth/reset-password"),
    ("POST", "/api/reports/verify"),
    ("GET", "/api/demo/outbox"),
    ("GET", "/auth/oauth/login"),
    ("GET", "/auth/oauth/callback"),
    ("GET", "/idp/authorize"),
    ("POST", "/idp/authorize"),
    ("POST", "/idp/token"),
    ("GET", "/idp/userinfo"),
}


class RedirectRequired(Exception):
    """Senala una redireccion HTTP limpia para vistas HTML (ej. hacia /login o /2fa)."""

    def __init__(self, location: str, status_code: int = status.HTTP_303_SEE_OTHER) -> None:
        self.location = location
        self.status_code = status_code
        super().__init__(location)


@dataclass(slots=True)
class AuthContext:
    """Contexto autenticado inyectado por el Authentication Enforcer."""

    user: User
    claims: dict[str, Any]
    raw_token: str


def _is_trusted_proxy(host: str) -> bool:
    """Determina si el peer inmediato pertenece a la red interna Docker / loopback de Nginx."""
    if not host:
        return False
    if host in {"testclient", "localhost"}:
        return True
    try:
        addr = ipaddress.ip_address(host)
        return bool(addr.is_private or addr.is_loopback or addr.is_link_local)
    except ValueError:
        return False


def _parse_clean_ip(candidate: str | None) -> str | None:
    if not candidate or not isinstance(candidate, str):
        return None
    cleaned = candidate.strip()
    if not cleaned:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def get_client_ip(request: Request) -> str:
    """Extrae la IP real del cliente respetando `X-Real-IP` / `X-Forwarded-For` solo desde proxy confiable."""
    peer_ip = request.client.host if (request.client and request.client.host) else "127.0.0.1"

    if _is_trusted_proxy(peer_ip):
        real_ip = _parse_clean_ip(request.headers.get("x-real-ip"))
        if real_ip is not None:
            return real_ip[:64]

        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            first_hop = xff.split(",", 1)[0]
            clean_xff = _parse_clean_ip(first_hop)
            if clean_xff is not None:
                return clean_xff[:64]

    return peer_ip[:64]


def extract_token_from_request(request: Request) -> str | None:
    """Extrae el token firmado desde `Authorization: Bearer <token>` o cookie `verinit_session`."""
    auth_header = request.headers.get("authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        bearer_token = auth_header[7:].strip()
        if bearer_token:
            return bearer_token

    cookie_name = get_settings().session_cookie_name
    cookie_token = request.cookies.get(cookie_name)
    if cookie_token and cookie_token.strip():
        return cookie_token.strip()
    return None


def _load_active_user(db: Session, claims: dict[str, Any]) -> User | None:
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        return None
    try:
        user_uuid = uuid.UUID(sub)
    except ValueError:
        return None
    user = db.get(User, user_uuid)
    if user is None or not user.is_active:
        return None
    return user


def _log_admin_access_denied(request: Request, db: Session, user: User) -> None:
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


def get_optional_auth(request: Request, db: Session) -> AuthContext | None:
    """Retorna el contexto autenticado si existe un token valido y usuario activo, o None."""
    raw_token = extract_token_from_request(request)
    if not raw_token:
        return None
    try:
        claims = verify_access_token(raw_token)
    except TokenError:
        return None
    user = _load_active_user(db, claims)
    if user is None:
        return None
    return AuthContext(user=user, claims=claims, raw_token=raw_token)


def require_auth(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthContext:
    """Authentication Enforcer principal (API/estricto): exige token valido, 2FA completado y usuario activo."""
    raw_token = extract_token_from_request(request)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Autenticacion requerida.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        claims = verify_access_token(raw_token)
    except TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if claims.get("mfa") is not True:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Autenticacion de doble factor (2FA) requerida.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = _load_active_user(db, claims)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Cuenta desactivada o sesion revocada.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # AUD-09: si una peticion mutante a /api/* se autentica via cookie (sin Bearer), exigir X-CSRF-Token
    auth_header = request.headers.get("authorization", "").strip().lower()
    used_bearer = auth_header.startswith("bearer ") and len(auth_header) > 7
    if not used_bearer and request.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        from app.auth.csrf import verify_csrf_token

        provided_csrf = request.headers.get("x-csrf-token")
        expected_csrf = claims.get("csrf")
        if not verify_csrf_token(expected_csrf, provided_csrf):
            log_event(
                db,
                action="ACCESS_DENIED",
                outcome="DENIED",
                ip_address=get_client_ip(request),
                user_id=user.id,
                actor_email=user.email,
                resource=request.url.path[:255],
                details={"reason": "CSRF_API_COOKIE_MISSING"},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Token CSRF ausente o invalido para sesion basada en cookie.",
            )

    return AuthContext(user=user, claims=claims, raw_token=raw_token)


def require_auth_html(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthContext:
    """Authentication Enforcer para vistas HTML: redirige a /login o /2fa si no tiene sesion completa."""
    raw_token = extract_token_from_request(request)
    if not raw_token:
        raise RedirectRequired("/login")

    try:
        claims = verify_access_token(raw_token)
    except TokenError as exc:
        raise RedirectRequired("/login") from exc

    user = _load_active_user(db, claims)
    if user is None:
        raise RedirectRequired("/login")

    if claims.get("mfa") is not True:
        raise RedirectRequired("/2fa")

    return AuthContext(user=user, claims=claims, raw_token=raw_token)


def require_admin(
    request: Request,
    auth: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> AuthContext:
    """Exige autenticacion completa con rol `admin`; registra ACCESS_DENIED y responde 403 si falla."""
    if auth.user.role != "admin":
        _log_admin_access_denied(request, db, auth.user)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acceso denegado: se requieren privilegios de administrador.",
        )
    return auth


def require_admin_html(
    request: Request,
    auth: AuthContext = Depends(require_auth_html),
    db: Session = Depends(get_db),
) -> AuthContext:
    """Exige autenticacion completa con rol `admin` en vistas HTML; registra ACCESS_DENIED y responde 403."""
    if auth.user.role != "admin":
        _log_admin_access_denied(request, db, auth.user)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acceso denegado: se requieren privilegios de administrador.",
        )
    return auth


def require_mfa_pending(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthContext:
    """Acepta unicamente tokens vigentes con `mfa == False` para completar el segundo factor (TOTP)."""
    raw_token = extract_token_from_request(request)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token pendiente de verificacion 2FA requerido.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        claims = verify_access_token(raw_token)
    except TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = _load_active_user(db, claims)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Cuenta desactivada o sesion revocada.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if claims.get("mfa") is not False:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="La sesion ya completo la verificacion 2FA.",
        )

    return AuthContext(user=user, claims=claims, raw_token=raw_token)


def require_mfa_pending_html(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthContext:
    """Variante HTML de `require_mfa_pending` que redirige a /login o /dashboard segun estado."""
    raw_token = extract_token_from_request(request)
    if not raw_token:
        raise RedirectRequired("/login")

    try:
        claims = verify_access_token(raw_token)
    except TokenError as exc:
        raise RedirectRequired("/login") from exc

    user = _load_active_user(db, claims)
    if user is None:
        raise RedirectRequired("/login")

    if claims.get("mfa") is True:
        raise RedirectRequired("/dashboard")

    return AuthContext(user=user, claims=claims, raw_token=raw_token)


def require_session_for_logout_html(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthContext:
    """Autenticacion exclusiva para POST /logout: acepta sesion completa o `pending_2fa` para revocarla."""
    raw_token = extract_token_from_request(request)
    if not raw_token:
        raise RedirectRequired("/login")

    try:
        claims = verify_access_token(raw_token)
    except TokenError as exc:
        raise RedirectRequired("/login") from exc

    user = _load_active_user(db, claims)
    if user is None:
        raise RedirectRequired("/login")

    return AuthContext(user=user, claims=claims, raw_token=raw_token)


AUTH_ENFORCER_DEPS = {
    require_auth,
    require_admin,
    require_auth_html,
    require_admin_html,
    require_session_for_logout_html,
}


def set_auth_cookie(
    response: Response,
    raw_token: str,
    max_age: int | None = None,
) -> None:
    """Configura la cookie de sesion con HttpOnly, Secure y SameSite=Lax (RNF-13)."""
    settings = get_settings()
    ttl = (
        max(1, int(max_age))
        if max_age is not None
        else max(1, int(settings.access_token_ttl_minutes) * 60)
    )
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
        max_age=ttl,
    )


def clear_auth_cookie(response: Response) -> None:
    """Elimina la cookie de sesion del navegador."""
    response.delete_cookie(
        key=get_settings().session_cookie_name,
        path="/",
        httponly=True,
        secure=True,
        samesite="lax",
    )
