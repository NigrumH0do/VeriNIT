"""Cifrado autenticado AES-256-GCM para secretos TOTP en reposo (RNF-03)."""

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import get_settings

_NONCE_SIZE = 12
_GCM_TAG_SIZE = 16


def _get_aes_key() -> bytes:
    """Obtiene la llave simetrica de 32 bytes desde la configuracion."""
    raw_key = get_settings().totp_encryption_key.strip()
    if len(raw_key) == 64:
        try:
            return bytes.fromhex(raw_key)
        except ValueError:
            pass
    return hashlib.sha256(raw_key.encode("utf-8")).digest()


def encrypt_secret(plaintext: str) -> str:
    """Cifra un secreto con AES-256-GCM usando un nonce aleatorio de 12 bytes."""
    aesgcm = AESGCM(_get_aes_key())
    nonce = os.urandom(_NONCE_SIZE)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_secret(token_b64: str) -> str:
    """Descifra y autentica un secreto previamente cifrado con AES-256-GCM."""
    raw = base64.urlsafe_b64decode(token_b64.encode("ascii"))
    if len(raw) < _NONCE_SIZE + _GCM_TAG_SIZE:
        raise ValueError("Token cifrado AES-GCM invalido o truncado.")
    nonce = raw[:_NONCE_SIZE]
    ciphertext = raw[_NONCE_SIZE:]
    aesgcm = AESGCM(_get_aes_key())
    plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext_bytes.decode("utf-8")
