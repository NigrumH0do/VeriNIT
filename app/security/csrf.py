"""Proteccion CSRF sincronizada por sesion y cookie pre-autenticacion (RNF-04)."""

import hmac
import re
import secrets

from fastapi import Request, Response

from app.config import get_settings

_CSRF_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def generate_csrf_token() -> str:
    """Genera un token CSRF criptograficamente aleatorio de 256 bits (64 hex)."""
    return secrets.token_hex(32)


def verify_csrf_token(expected: str | None, provided: str | None) -> bool:
    """Compara tokens CSRF en tiempo constante."""
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))


def get_or_create_preauth_csrf(request: Request) -> tuple[str, bool]:
    """Obtiene el token CSRF pre-autenticacion de la cookie o genera uno nuevo."""
    cookie_name = get_settings().preauth_csrf_cookie_name
    existing = request.cookies.get(cookie_name)
    if existing and _CSRF_HEX_RE.fullmatch(existing):
        return existing, False
    return generate_csrf_token(), True


def set_preauth_csrf_cookie(response: Response, token: str) -> None:
    """Configura la cookie HttpOnly/Secure/SameSite=Lax para CSRF pre-autenticacion."""
    response.set_cookie(
        key=get_settings().preauth_csrf_cookie_name,
        value=token,
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
        max_age=3600,
    )
