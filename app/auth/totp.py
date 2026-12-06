"""Autenticacion TOTP obligatoria (RFC 6238), QR SVG, codigos de respaldo y anti-replay en Redis (RNF-02, RNF-17)."""

from __future__ import annotations

import base64
import binascii
from datetime import datetime
import hmac
import io
import logging
import secrets
import uuid

import pyotp
import segno

from app.auth.tokens import auth_clock
from app.core.config import get_settings
from app.core.crypto import hash_password, verify_password
from app.core.redis_client import get_redis

logger = logging.getLogger("verinit.auth.totp")

_BACKUP_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
_TOTP_USED_PREFIX = "totp:used:"
_TOTP_REPLAY_TTL_SECONDS = 120


def generate_totp_secret() -> str:
    """Genera una semilla Base32 criptograficamente aleatoria para TOTP."""
    return pyotp.random_base32()


def build_provisioning_uri(email: str, secret: str) -> str:
    """Construye el URI otpauth:// compatible con aplicaciones autenticadoras TOTP."""
    issuer = get_settings().app_name
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def generate_qr_data_uri(provisioning_uri: str) -> str:
    """Genera un codigo QR SVG codificado en Base64 como data URI."""
    qr = segno.make(provisioning_uri, error="m")
    buffer = io.BytesIO()
    qr.save(buffer, kind="svg", scale=4, border=2, dark="#0f172a", light="#ffffff")
    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def verify_totp_code(
    secret: str,
    code: str,
    *,
    user_id: str | uuid.UUID | None = None,
    last_timestep: int | None = None,
    now: datetime | None = None,
) -> tuple[bool, int | None]:
    """Verifica un codigo TOTP de 6 digitos en ventana +/-1 paso (+/-30s) con anti-replay estricto."""
    if not secret or not code or not isinstance(secret, str) or not isinstance(code, str):
        return False, None

    cleaned = code.strip().replace(" ", "").replace("-", "")
    if len(cleaned) != 6 or not cleaned.isascii() or not cleaned.isdigit():
        return False, None

    reference_dt = now if now is not None else auth_clock.now()
    now_ts = int(reference_dt.timestamp())
    totp = pyotp.TOTP(secret)

    try:
        for offset in (-30, 0, 30):
            candidate_time = now_ts + offset
            expected_code = totp.at(candidate_time)
            if hmac.compare_digest(expected_code, cleaned):
                timestep = int(candidate_time // 30)

                if last_timestep is not None and timestep <= last_timestep:
                    return False, None

                if user_id is not None:
                    redis_key = f"{_TOTP_USED_PREFIX}{user_id}:{timestep}"
                    try:
                        marked = get_redis().set(
                            redis_key,
                            "1",
                            nx=True,
                            ex=_TOTP_REPLAY_TTL_SECONDS,
                        )
                    except Exception as exc:
                        logger.error(
                            "Error en anti-replay TOTP en Redis (fail-secure): %s",
                            exc.__class__.__name__,
                        )
                        return False, None
                    if not marked:
                        return False, None

                return True, timestep
    except (ValueError, binascii.Error):
        return False, None

    return False, None


def generate_backup_codes(count: int = 6) -> tuple[list[str], list[str]]:
    """Genera codigos de respaldo XXXX-XXXX en texto claro y sus hashes Argon2id."""
    plaintext_codes: list[str] = []
    hashes: list[str] = []
    for _ in range(count):
        part1 = "".join(secrets.choice(_BACKUP_ALPHABET) for _ in range(4))
        part2 = "".join(secrets.choice(_BACKUP_ALPHABET) for _ in range(4))
        code = f"{part1}-{part2}"
        plaintext_codes.append(code)
        hashes.append(hash_password(code))
    return plaintext_codes, hashes


def consume_backup_code(code: str, hashes: list[str]) -> tuple[bool, list[str]]:
    """Valida y consume un codigo de respaldo de un solo uso contra sus hashes Argon2id."""
    if not code or not hashes or not isinstance(code, str):
        return False, list(hashes or [])

    normalized = code.strip().upper().replace(" ", "")
    if len(normalized) == 8 and "-" not in normalized:
        normalized = f"{normalized[:4]}-{normalized[4:]}"

    for idx, stored_hash in enumerate(hashes):
        if verify_password(stored_hash, normalized):
            remaining = [h for i, h in enumerate(hashes) if i != idx]
            return True, remaining

    return False, list(hashes)
