"""Firma digital Ed25519 y verificacion de integridad SHA-256 de informes (RNF-10)."""

import base64
import binascii
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)

from app.config import get_settings

_private_key_cache: tuple[str, int, Ed25519PrivateKey] | None = None
_public_key_cache: tuple[str, int, Ed25519PublicKey, bytes] | None = None


def _load_private_key() -> Ed25519PrivateKey:
    """Carga perezosamente la llave privada Ed25519 desde PEM."""
    global _private_key_cache
    path = Path(get_settings().ed25519_private_key_path)
    mtime_ns = path.stat().st_mtime_ns
    path_str = str(path)
    if (
        _private_key_cache is not None
        and _private_key_cache[0] == path_str
        and _private_key_cache[1] == mtime_ns
    ):
        return _private_key_cache[2]

    key = load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("La llave privada configurada no corresponde a Ed25519.")
    _private_key_cache = (path_str, mtime_ns, key)
    return key


def _load_public_key_and_pem() -> tuple[Ed25519PublicKey, bytes]:
    """Carga perezosamente la llave publica Ed25519 y sus bytes PEM."""
    global _public_key_cache
    path = Path(get_settings().ed25519_public_key_path)
    mtime_ns = path.stat().st_mtime_ns
    path_str = str(path)
    if (
        _public_key_cache is not None
        and _public_key_cache[0] == path_str
        and _public_key_cache[1] == mtime_ns
    ):
        return _public_key_cache[2], _public_key_cache[3]

    pem_bytes = path.read_bytes()
    key = load_pem_public_key(pem_bytes)
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("La llave publica configurada no corresponde a Ed25519.")
    _public_key_cache = (path_str, mtime_ns, key, pem_bytes)
    return key, pem_bytes


def canonicalize_payload(payload: dict[str, Any]) -> str:
    """Serializa un diccionario a JSON canonico determinista."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_sha256(canonical_str: str) -> str:
    """Calcula el resumen hexadecimal SHA-256 de una cadena UTF-8."""
    return hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()


def get_public_key_fingerprint() -> str:
    """Devuelve la huella SHA-256 hexadecimal de la llave publica Ed25519 PEM."""
    _, pem_bytes = _load_public_key_and_pem()
    return hashlib.sha256(pem_bytes).hexdigest()


def sign_payload(payload: dict[str, Any]) -> tuple[str, str, str, str]:
    """Canonicaliza, resume con SHA-256 y firma con Ed25519 el payload de un informe."""
    canonical_payload = canonicalize_payload(payload)
    sha256_hex = compute_sha256(canonical_payload)
    private_key = _load_private_key()
    signature_bytes = private_key.sign(canonical_payload.encode("utf-8"))
    signature_b64 = base64.b64encode(signature_bytes).decode("ascii")
    fingerprint = get_public_key_fingerprint()
    return canonical_payload, sha256_hex, signature_b64, fingerprint


def verify_signed_report(envelope: dict[str, Any]) -> dict[str, Any]:
    """Verifica el resumen SHA-256 y la firma digital Ed25519 de un sobre de informe."""
    public_key, pem_bytes = _load_public_key_and_pem()
    fingerprint = hashlib.sha256(pem_bytes).hexdigest()

    if not isinstance(envelope, dict):
        return {
            "valid": False,
            "sha256_valid": False,
            "signature_valid": False,
            "expected_sha256": "",
            "computed_sha256": "",
            "public_key_fingerprint": fingerprint,
            "reason": "El documento proporcionado no es un objeto JSON valido.",
        }

    payload = envelope.get("payload")
    integrity = envelope.get("integrity")
    if not isinstance(payload, dict) or not isinstance(integrity, dict):
        return {
            "valid": False,
            "sha256_valid": False,
            "signature_valid": False,
            "expected_sha256": "",
            "computed_sha256": "",
            "public_key_fingerprint": fingerprint,
            "reason": "Estructura invalida: se requieren los bloques 'payload' e 'integrity'.",
        }

    if "sha256" not in integrity or "signature" not in integrity:
        return {
            "valid": False,
            "sha256_valid": False,
            "signature_valid": False,
            "expected_sha256": str(integrity.get("sha256", "")),
            "computed_sha256": "",
            "public_key_fingerprint": fingerprint,
            "reason": "Bloque 'integrity' incompleto: faltan los campos 'sha256' y/o 'signature'.",
        }

    expected_sha256 = str(integrity["sha256"])
    signature_raw = integrity["signature"]

    canonical = canonicalize_payload(payload)
    computed_sha256 = compute_sha256(canonical)
    sha256_valid = hmac.compare_digest(computed_sha256, expected_sha256)

    signature_valid = False
    if isinstance(signature_raw, str) and signature_raw.strip():
        try:
            signature_bytes = base64.b64decode(signature_raw.strip().encode("ascii"), validate=True)
            public_key.verify(signature_bytes, canonical.encode("utf-8"))
            signature_valid = True
        except (InvalidSignature, ValueError, binascii.Error, UnicodeEncodeError):
            signature_valid = False

    valid = bool(sha256_valid and signature_valid)
    if valid:
        reason = (
            "Integridad y autenticidad verificadas: el resumen SHA-256 y la firma "
            "digital Ed25519 son validos."
        )
    elif not sha256_valid and not signature_valid:
        reason = (
            "Informe alterado o invalido: ni el resumen SHA-256 ni la firma digital "
            "Ed25519 coinciden con el contenido."
        )
    elif not sha256_valid:
        reason = (
            "Discrepancia de integridad: el resumen SHA-256 declarado no coincide con "
            "el contenido canonico del informe."
        )
    else:
        reason = (
            "Firma digital Ed25519 invalida: el informe no corresponde a una firma "
            "autentica emitida por VeriNIT."
        )

    return {
        "valid": valid,
        "sha256_valid": sha256_valid,
        "signature_valid": signature_valid,
        "expected_sha256": expected_sha256,
        "computed_sha256": computed_sha256,
        "public_key_fingerprint": fingerprint,
        "reason": reason,
    }
