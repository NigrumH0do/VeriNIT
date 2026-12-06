"""Hashing robusto de contrasenas con Argon2id (RNF-03)."""

import argon2
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=argon2.Type.ID,
)


def hash_password(password: str) -> str:
    """Genera un hash Argon2id seguro con sal aleatoria por contrasena."""
    return _HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verifica una contrasena contra un hash Argon2id en tiempo constante."""
    if not password_hash or not isinstance(password_hash, str) or not isinstance(password, str):
        return False
    try:
        return bool(_HASHER.verify(password_hash, password))
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Indica si el hash debe regenerarse con los parametros actuales de Argon2id."""
    if not password_hash:
        return True
    try:
        return bool(_HASHER.check_needs_rehash(password_hash))
    except InvalidHashError:
        return True
