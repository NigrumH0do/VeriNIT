"""Tokens de acceso firmados con Ed25519, reloj inyectable, revocacion en Redis y tokens de reset (RNF-03, RNF-16, RNF-17, RNF-20)."""

from __future__ import annotations

import base64
import binascii
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import re
import secrets
import threading
from typing import Any
import uuid

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.crypto import sign_bytes, verify_bytes
from app.core.models import PasswordResetToken, User
from app.core.redis_client import get_redis

logger = logging.getLogger("verinit.auth.tokens")

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_REVOKED_JTI_PREFIX = "revoked:jti:"
_REVOKED_USER_PREFIX = "revoked:user:"


class TokenError(Exception):
    """Error de validacion, integridad, expiracion o revocacion de token."""


class Clock:
    """Reloj UTC inyectable para pruebas deterministas de expiracion y frescura (RNF-03, RNF-17)."""

    def __init__(self) -> None:
        self._offset_seconds: float = 0.0
        self._lock = threading.Lock()

    def now(self) -> datetime:
        with self._lock:
            offset = self._offset_seconds
        return datetime.now(timezone.utc) + timedelta(seconds=offset)

    def set_offset(self, seconds: float) -> None:
        with self._lock:
            self._offset_seconds = float(seconds)

    def advance(self, seconds: float) -> None:
        with self._lock:
            self._offset_seconds += float(seconds)

    def reset(self) -> None:
        with self._lock:
            self._offset_seconds = 0.0


auth_clock = Clock()


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _max_token_lifetime_seconds() -> int:
    settings = get_settings()
    max_minutes = max(
        int(settings.access_token_ttl_minutes),
        int(settings.mfa_pending_token_ttl_minutes),
        1,
    )
    return max_minutes * 60 + 300


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not segment or not isinstance(segment, str) or not _B64URL_RE.fullmatch(segment):
        raise TokenError("Token invalido o alterado")
    padding = "=" * (-len(segment) % 4)
    try:
        decoded = base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except (ValueError, binascii.Error) as exc:
        raise TokenError("Token invalido o alterado") from exc
    if _b64url_encode(decoded) != segment:
        raise TokenError("Token invalido o alterado")
    return decoded


def hash_token(raw_token: str) -> str:
    """Calcula el hash SHA-256 hexadecimal de un token crudo."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_access_token(
    user: User,
    *,
    mfa_verified: bool,
    ip_address: str,
    ttl_minutes: int | None = None,
) -> tuple[str, dict[str, Any]]:
    """Emite un token de acceso firmado con Ed25519 (`base64url(json).base64url(sig)`)."""
    settings = get_settings()
    if ttl_minutes is not None:
        ttl = int(ttl_minutes)
    elif mfa_verified:
        ttl = int(settings.access_token_ttl_minutes)
    else:
        ttl = int(settings.mfa_pending_token_ttl_minutes)

    now = auth_clock.now()
    iat = int(now.timestamp())
    exp = int((now + timedelta(minutes=ttl)).timestamp())

    # Evita que un nuevo inicio de sesion en el mismo segundo que una revocacion previa
    # (ej. justo tras cambiar la clave) quede marcado como revocado por igualdad `revoked_at >= iat`.
    try:
        revoked_raw = get_redis().get(f"{_REVOKED_USER_PREFIX}{user.id}")
        if revoked_raw is not None:
            revoked_ts = int(revoked_raw)
            if revoked_ts >= iat and (revoked_ts + 1) < exp:
                iat = revoked_ts + 1
    except Exception:
        pass

    claims: dict[str, Any] = {
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "jti": str(uuid.uuid4()),
        "mfa": bool(mfa_verified),
        "csrf": secrets.token_hex(32),
        "ip": ip_address,
        "iat": iat,
        "exp": exp,
    }

    payload_bytes = json.dumps(
        claims,
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    sig_bytes = sign_bytes(payload_b64.encode("ascii"))
    sig_b64 = _b64url_encode(sig_bytes)
    return f"{payload_b64}.{sig_b64}", claims


def verify_access_token(raw_token: str) -> dict[str, Any]:
    """Verifica firma Ed25519, estructura, expiracion (reloj inyectable) y revocacion en Redis."""
    if not raw_token or not isinstance(raw_token, str):
        raise TokenError("Token invalido o alterado")

    parts = raw_token.strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise TokenError("Token invalido o alterado")

    payload_b64, sig_b64 = parts
    sig_bytes = _b64url_decode(sig_b64)
    if len(sig_bytes) != 64:
        raise TokenError("Token invalido o alterado")

    try:
        signature_ok = bool(verify_bytes(payload_b64.encode("ascii"), sig_bytes))
    except Exception as exc:
        raise TokenError("Token invalido o alterado") from exc

    if not signature_ok:
        raise TokenError("Token invalido o alterado")

    payload_bytes = _b64url_decode(payload_b64)
    try:
        claims = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TokenError("Token invalido o alterado") from exc

    if not isinstance(claims, dict):
        raise TokenError("Token invalido o alterado")

    required_str = ("sub", "email", "role", "jti", "csrf", "ip")
    for field in required_str:
        if not isinstance(claims.get(field), str) or not claims[field]:
            raise TokenError("Token invalido o alterado")

    if not isinstance(claims.get("mfa"), bool):
        raise TokenError("Token invalido o alterado")

    iat_raw = claims.get("iat")
    exp_raw = claims.get("exp")
    if (
        isinstance(iat_raw, bool)
        or isinstance(exp_raw, bool)
        or not isinstance(iat_raw, int)
        or not isinstance(exp_raw, int)
    ):
        raise TokenError("Token invalido o alterado")

    now_ts = int(auth_clock.now().timestamp())
    if not (now_ts < exp_raw):
        raise TokenError("Token expirado")

    if is_token_revoked(claims["jti"], claims["sub"], iat_raw):
        raise TokenError("Token revocado")

    return claims


def revoke_token(jti: str, ttl_seconds: int | None = None) -> None:
    """Revoca inmediatamente un token especifico por su `jti` en Redis (RNF-20)."""
    if not jti:
        return
    ttl = max(1, int(ttl_seconds)) if ttl_seconds is not None else _max_token_lifetime_seconds()
    get_redis().set(f"{_REVOKED_JTI_PREFIX}{jti}", "1", ex=ttl)


def revoke_user_tokens(user_id: str | uuid.UUID, ttl_seconds: int | None = None) -> None:
    """Revoca inmediatamente todos los tokens previos de un usuario en Redis (RNF-20)."""
    if not user_id:
        return
    ttl = max(1, int(ttl_seconds)) if ttl_seconds is not None else _max_token_lifetime_seconds()
    revoked_ts = str(int(auth_clock.now().timestamp()))
    get_redis().set(f"{_REVOKED_USER_PREFIX}{user_id}", revoked_ts, ex=ttl)


def is_token_revoked(jti: str, user_id: str, iat: int) -> bool:
    """Verifica revocacion por JTI o por usuario en Redis (fail-secure ante fallo de Redis)."""
    try:
        r = get_redis()
        if jti and r.exists(f"{_REVOKED_JTI_PREFIX}{jti}"):
            return True
        if user_id:
            revoked_at_raw = r.get(f"{_REVOKED_USER_PREFIX}{user_id}")
            if revoked_at_raw is not None:
                try:
                    revoked_at = int(revoked_at_raw)
                except ValueError:
                    logger.error("Valor corrupto de revocacion en Redis para usuario (fail-secure).")
                    return True
                if revoked_at >= int(iat):
                    return True
        return False
    except Exception as exc:
        logger.error(
            "Error al verificar revocacion en Redis (fail-secure): %s",
            exc.__class__.__name__,
        )
        return True


def create_password_reset_token(db: Session, user: User) -> tuple[str, PasswordResetToken]:
    """Crea un token de restablecimiento de un solo uso (guardado solo como SHA-256) e invalida previos."""
    settings = get_settings()
    now = auth_clock.now()

    db.execute(
        update(PasswordResetToken)
        .where(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used_at.is_(None),
        )
        .values(used_at=now)
    )

    raw_token = secrets.token_urlsafe(32)
    expires_at = now + timedelta(minutes=int(settings.password_reset_ttl_minutes))
    record = PasswordResetToken(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        expires_at=expires_at,
        created_at=now,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return raw_token, record


def consume_password_reset_token(db: Session, raw_token: str) -> User | None:
    """Valida y consume un token de restablecimiento de un solo uso, revocando sesiones del usuario."""
    if not raw_token or not isinstance(raw_token, str):
        return None

    cleaned = raw_token.strip()
    if not cleaned:
        return None

    token_digest = hash_token(cleaned)
    record = db.scalar(
        select(PasswordResetToken).where(PasswordResetToken.token_hash == token_digest)
    )
    if record is None or record.used_at is not None:
        return None

    now = auth_clock.now()
    if _ensure_utc(record.expires_at) <= now:
        return None

    user = db.get(User, record.user_id)
    if user is None or not user.is_active:
        return None

    record.used_at = now
    db.commit()

    revoke_user_tokens(user.id)
    return user
