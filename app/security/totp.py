"""Autenticacion de dos factores TOTP (RFC 6238), QR SVG y codigos de respaldo."""

import base64
import binascii
import hmac
import io
import secrets
import time

import pyotp
import segno

from app.security.argon2 import hash_password, verify_password

_BACKUP_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"


def generate_totp_secret() -> str:
    """Genera una semilla Base32 criptograficamente aleatoria para TOTP."""
    return pyotp.random_base32()


def build_provisioning_uri(email: str, secret: str) -> str:
    """Construye el URI otpauth:// compatible con autenticadores TOTP."""
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="VeriNIT")


def generate_qr_data_uri(provisioning_uri: str) -> str:
    """Genera un codigo QR en formato SVG codificado como data URI Base64."""
    qr = segno.make(provisioning_uri, error="m")
    buffer = io.BytesIO()
    qr.save(buffer, kind="svg", scale=4, border=2, dark="#0f172a", light="#ffffff")
    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def verify_totp_code(
    secret: str,
    code: str,
    last_timestep: int | None = None,
) -> tuple[bool, int | None]:
    """Verifica un codigo TOTP de 6 digitos con ventana +/-30s y proteccion anti-replay."""
    if not secret or not code:
        return False, None

    cleaned = code.strip().replace(" ", "").replace("-", "")
    if len(cleaned) != 6 or not cleaned.isascii() or not cleaned.isdigit():
        return False, None

    totp = pyotp.TOTP(secret)
    now = int(time.time())

    try:
        for offset in (-30, 0, 30):
            candidate_time = now + offset
            expected_code = totp.at(candidate_time)
            if hmac.compare_digest(expected_code, cleaned):
                timestep = int(candidate_time // 30)
                if last_timestep is not None and timestep <= last_timestep:
                    return False, None
                return True, timestep
    except (ValueError, binascii.Error):
        return False, None

    return False, None


def generate_backup_codes(count: int = 6) -> tuple[list[str], list[str]]:
    """Genera codigos de respaldo XXXX-XXXX y sus hashes Argon2id correspondientes."""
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
    """Valida y consume un codigo de respaldo de un solo uso."""
    if not code or not hashes:
        return False, list(hashes)

    normalized = code.strip().upper().replace(" ", "")
    if len(normalized) == 8 and "-" not in normalized:
        normalized = f"{normalized[:4]}-{normalized[4:]}"

    for idx, stored_hash in enumerate(hashes):
        if verify_password(stored_hash, normalized):
            remaining = [h for i, h in enumerate(hashes) if i != idx]
            return True, remaining

    return False, list(hashes)
