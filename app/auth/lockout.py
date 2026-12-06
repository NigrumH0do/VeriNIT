"""Bloqueo temporal por intentos fallidos en cuenta e IP usando Redis y reloj inyectable (RNF-04: Lock Computer)."""

from __future__ import annotations

from datetime import timedelta
import logging
from typing import Any

from sqlalchemy.orm import Session

from app.audit.service import log_event
from app.auth.tokens import auth_clock
from app.core.config import get_settings
from app.core.models import User
from app.core.redis_client import get_redis
from app.security.events import record_security_event
from app.security.notifications import create_user_notification

logger = logging.getLogger("verinit.auth.lockout")

_ACCT_FAILS_PREFIX = "lockout:acct_fails:"
_ACCT_LOCKED_PREFIX = "lockout:acct_locked:"
_IP_FAILS_PREFIX = "lockout:ip_fails:"
_IP_LOCKED_PREFIX = "lockout:ip_locked:"


def _norm_email(email: str) -> str:
    return (email or "").strip().lower()


def _norm_ip(ip: str) -> str:
    return (ip or "").strip()


def _check_lock_key(locked_key: str, fails_key: str) -> tuple[bool, int]:
    """Verifica una llave de bloqueo con `unlock_at` epoch respecto a `auth_clock.now()`."""
    settings = get_settings()
    try:
        r = get_redis()
        raw_unlock = r.get(locked_key)
        if raw_unlock is None:
            return False, 0

        try:
            unlock_at = int(float(raw_unlock))
        except ValueError:
            return True, max(1, int(settings.lockout_minutes) * 60)

        now_ts = int(auth_clock.now().timestamp())
        remaining = unlock_at - now_ts
        if remaining <= 0:
            r.delete(locked_key, fails_key)
            return False, 0
        return True, remaining
    except Exception as exc:
        logger.error("Error al consultar bloqueo en Redis (fail-secure): %s", exc.__class__.__name__)
        return True, max(1, int(settings.lockout_minutes) * 60)


def is_account_locked(email: str) -> tuple[bool, int]:
    """Indica si una cuenta esta bloqueada y cuantos segundos faltan para el desbloqueo."""
    norm = _norm_email(email)
    if not norm:
        return False, 0
    return _check_lock_key(f"{_ACCT_LOCKED_PREFIX}{norm}", f"{_ACCT_FAILS_PREFIX}{norm}")


def is_ip_locked(ip: str) -> tuple[bool, int]:
    """Indica si una direccion IP esta bloqueada y cuantos segundos faltan para el desbloqueo."""
    norm = _norm_ip(ip)
    if not norm:
        return False, 0
    return _check_lock_key(f"{_IP_LOCKED_PREFIX}{norm}", f"{_IP_FAILS_PREFIX}{norm}")


def record_failed_login(
    db: Session,
    *,
    email: str,
    ip: str,
    user: User | None = None,
) -> dict[str, Any]:
    """Registra un intento fallido por cuenta e IP; aplica bloqueos temporales, auditoria y aviso al usuario."""
    settings = get_settings()
    norm_email = _norm_email(email)
    norm_ip = _norm_ip(ip) or "unknown"

    lockout_minutes = max(1, int(settings.lockout_minutes))
    lock_seconds = lockout_minutes * 60
    redis_ttl = max(lock_seconds * 2, 3600)

    # Limpia cualquier bloqueo ya vencido segun auth_clock antes de incrementar contadores
    already_acct_locked, existing_acct_remaining = is_account_locked(norm_email)
    already_ip_locked, existing_ip_remaining = is_ip_locked(norm_ip)

    now = auth_clock.now()
    unlock_at = int((now + timedelta(minutes=lockout_minutes)).timestamp())

    r = get_redis()

    acct_fails = 0
    if norm_email:
        acct_fails_key = f"{_ACCT_FAILS_PREFIX}{norm_email}"
        acct_fails = int(r.incr(acct_fails_key))
        r.expire(acct_fails_key, redis_ttl)

    ip_fails_key = f"{_IP_FAILS_PREFIX}{norm_ip}"
    ip_fails = int(r.incr(ip_fails_key))
    r.expire(ip_fails_key, redis_ttl)

    account_locked = already_acct_locked
    account_retry_after = existing_acct_remaining

    if norm_email and acct_fails >= int(settings.lockout_max_attempts):
        if not already_acct_locked:
            r.set(f"{_ACCT_LOCKED_PREFIX}{norm_email}", str(unlock_at), ex=redis_ttl)
            account_locked = True
            account_retry_after = lock_seconds

            log_event(
                db,
                action="ACCOUNT_LOCKED",
                outcome="DENIED",
                ip_address=norm_ip,
                user_id=user.id if user is not None else None,
                actor_email=norm_email,
                resource="auth:account_lockout",
                details={
                    "reason": "MAX_FAILED_ATTEMPTS",
                    "failed_attempts": acct_fails,
                    "lockout_minutes": lockout_minutes,
                },
            )
            record_security_event(
                db,
                event_type="ACCOUNT_LOCKED",
                severity="HIGH",
                ip_address=norm_ip,
                user_id=user.id if user is not None else None,
                actor_email=norm_email,
                path="/login",
                details={
                    "failed_attempts": acct_fails,
                    "lockout_minutes": lockout_minutes,
                },
            )
            if user is not None:
                create_user_notification(
                    db,
                    user_id=user.id,
                    event_type="ACCOUNT_LOCKED",
                    severity="WARNING",
                    message=(
                        f"Tu cuenta fue bloqueada temporalmente durante {lockout_minutes} minutos "
                        f"tras {acct_fails} intentos fallidos desde la IP {norm_ip}."
                    ),
                )

    ip_locked = already_ip_locked
    ip_retry_after = existing_ip_remaining

    if ip_fails >= int(settings.lockout_ip_max_attempts):
        if not already_ip_locked:
            r.set(f"{_IP_LOCKED_PREFIX}{norm_ip}", str(unlock_at), ex=redis_ttl)
            ip_locked = True
            ip_retry_after = lock_seconds

            log_event(
                db,
                action="IP_LOCKED",
                outcome="DENIED",
                ip_address=norm_ip,
                user_id=user.id if user is not None else None,
                actor_email=norm_email or None,
                resource="auth:ip_lockout",
                details={
                    "reason": "MAX_IP_FAILED_ATTEMPTS",
                    "failed_attempts": ip_fails,
                    "lockout_minutes": lockout_minutes,
                },
            )
            record_security_event(
                db,
                event_type="IP_LOCKED",
                severity="HIGH",
                ip_address=norm_ip,
                user_id=user.id if user is not None else None,
                actor_email=norm_email or None,
                path="/login",
                details={
                    "failed_attempts": ip_fails,
                    "lockout_minutes": lockout_minutes,
                },
            )

    return {
        "account_failed_attempts": acct_fails,
        "ip_failed_attempts": ip_fails,
        "account_locked": account_locked,
        "ip_locked": ip_locked,
        "account_retry_after": account_retry_after,
        "ip_retry_after": ip_retry_after,
    }


def clear_account_failures(email: str) -> None:
    """Limpia el contador de fallos y bloqueo de una cuenta tras un inicio de sesion exitoso."""
    norm = _norm_email(email)
    if not norm:
        return
    try:
        get_redis().delete(f"{_ACCT_FAILS_PREFIX}{norm}", f"{_ACCT_LOCKED_PREFIX}{norm}")
    except Exception as exc:
        logger.warning("No se pudo limpiar fallos de cuenta en Redis: %s", exc.__class__.__name__)


def reset_lockouts_for_testing() -> None:
    """Elimina todas las llaves `lockout:*` en Redis para aislar pruebas automatizadas."""
    try:
        r = get_redis()
        keys = list(r.scan_iter(match="lockout:*"))
        if keys:
            r.delete(*keys)
    except Exception as exc:
        logger.warning("No se pudo limpiar llaves de bloqueo en Redis: %s", exc.__class__.__name__)
