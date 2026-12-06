"""Capa criptografica central de VeriNIT (RNF-05, RNF-16, RNF-23).

Implementa exclusivamente primitivas estandar auditadas mediante `argon2-cffi`
y `cryptography`:
- Hashing de contrasenas con Argon2id (RNF-05).
- Cifrado autenticado AES-256-GCM en reposo con AAD y rotacion de claves (RNF-23).
- Blind Index HMAC-SHA256 con clave estrictamente separada (RNF-23).
- Firma digital Ed25519 + SHA-256 canonico de informes (RNF-16).
- CLI integrado para cifrado/descifrado de respaldos PostgreSQL (RNF-22, RNF-23).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
from pathlib import Path
import sys
from typing import Any

from argon2 import PasswordHasher, Type as Argon2Type
from argon2.exceptions import Argon2Error, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import get_settings

# ---------------------------------------------------------------------------
# Constantes criptograficas
# ---------------------------------------------------------------------------

AES_KEY_BYTES = 32  # 256 bits
AES_GCM_NONCE_BYTES = 12  # 96 bits recomendados por NIST SP 800-38D
AES_GCM_TAG_BYTES = 16  # 128 bits
ED25519_SIGNATURE_BYTES = 64
DEFAULT_BACKUP_AAD = b"verinit-pg-backup-v1"

# Argon2id conforme a RNF-05 y OWASP Password Storage Cheat Sheet
_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Argon2Type.ID,
)

# Cache lazy de llaves Ed25519 indexado por (ruta_resuelta, mtime_ns)
_ED25519_PRIVATE_CACHE: tuple[str, int, Ed25519PrivateKey] | None = None
_ED25519_PUBLIC_CACHE: tuple[str, int, Ed25519PublicKey, str] | None = None


# ---------------------------------------------------------------------------
# Utilidades internas de codificacion y validacion estricta
# ---------------------------------------------------------------------------


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64_decode_strict(encoded: str, *, require_canonical_urlsafe: bool = False) -> bytes:
    """Decodifica base64 estandar o urlsafe validando estrictamente caracteres y bits finales."""
    if not isinstance(encoded, str) or not encoded:
        raise ValueError("Cadena Base64 vacia o de tipo invalido.")

    stripped = encoded.strip()
    if stripped != encoded:
        raise ValueError("La cadena Base64 no debe contener espacios en blanco.")

    # Normalizar a alfabeto estandar para validate=True
    unpadded = stripped.rstrip("=")
    if not unpadded:
        raise ValueError("Cadena Base64 sin datos.")

    pad_len = (-len(unpadded)) % 4
    if pad_len == 3:
        raise ValueError("Longitud de cadena Base64 invalida.")

    std_candidate = unpadded.replace("-", "+").replace("_", "/") + ("=" * pad_len)
    try:
        decoded = base64.b64decode(std_candidate.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise ValueError("Codificacion Base64 invalida.") from exc

    # Verificar codificacion canonica (detecta alteraciones incluso en bits sobrantes finales)
    canonical_urlsafe = _b64url_encode(decoded)
    normalized_input_urlsafe = unpadded.replace("+", "-").replace("/", "_")
    if require_canonical_urlsafe and normalized_input_urlsafe != unpadded:
        # Permite tanto urlsafe como estandar, pero exige bits finales canonicos
        pass
    if normalized_input_urlsafe != canonical_urlsafe:
        raise ValueError("Cadena Base64 no canonica (posible manipulacion de bits finales).")

    return decoded


def _validate_key_id(key_id: str) -> str:
    if not isinstance(key_id, str) or not key_id.strip():
        raise ValueError("El identificador de clave (key_id) debe ser una cadena no vacia.")
    cleaned = key_id.strip()
    if any(ch in cleaned for ch in ("|", "\n", "\r", "\x00")):
        raise ValueError("El identificador de clave contiene caracteres prohibidos.")
    return cleaned


def _validate_aes_keys(keys: dict[str, bytes]) -> dict[str, bytes]:
    if not isinstance(keys, dict) or not keys:
        raise ValueError("El diccionario de claves AES-256-GCM no puede estar vacio.")
    validated: dict[str, bytes] = {}
    for raw_kid, raw_key in keys.items():
        kid = _validate_key_id(raw_kid)
        if not isinstance(raw_key, (bytes, bytearray)) or len(raw_key) != AES_KEY_BYTES:
            raise ValueError(
                f"La clave '{kid}' debe ser de exactamente {AES_KEY_BYTES} bytes (AES-256)."
            )
        validated[kid] = bytes(raw_key)
    return validated


def _parse_hex_key(raw_hex: str, env_name: str, *, min_bytes: int = 32) -> bytes:
    if not isinstance(raw_hex, str) or not raw_hex.strip():
        raise ValueError(f"{env_name} no esta configurada.")
    try:
        key_bytes = bytes.fromhex(raw_hex.strip())
    except ValueError as exc:
        raise ValueError(f"{env_name} debe estar codificada en hexadecimal valido.") from exc
    if len(key_bytes) < min_bytes:
        raise ValueError(f"{env_name} debe tener al menos {min_bytes} bytes.")
    return key_bytes


def build_field_aad(table: str, column: str, row_id: str) -> bytes:
    """Construye AAD determinista `table|column|row_id` para evitar intercambio entre filas/columnas."""
    if not isinstance(table, str) or not table.strip():
        raise ValueError("El parametro 'table' es obligatorio para construir AAD.")
    if not isinstance(column, str) or not column.strip():
        raise ValueError("El parametro 'column' es obligatorio para construir AAD.")
    row_id_str = str(row_id).strip() if row_id is not None else ""
    if not row_id_str:
        raise ValueError("El parametro 'row_id' es obligatorio para construir AAD.")
    return f"{table.strip()}|{column.strip()}|{row_id_str}".encode("utf-8")


# ---------------------------------------------------------------------------
# Argon2id (RNF-05)
# ---------------------------------------------------------------------------


def hash_password(password: str) -> str:
    """Genera un hash Argon2id seguro para almacenamiento de contrasenas (RNF-05)."""
    if not isinstance(password, str):
        raise TypeError("La contrasena debe ser una cadena de texto.")
    return _PASSWORD_HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verifica una contrasena contra un hash Argon2id en tiempo constante."""
    if (
        not isinstance(password_hash, str)
        or not password_hash
        or not isinstance(password, str)
    ):
        return False
    try:
        return bool(_PASSWORD_HASHER.verify(password_hash, password))
    except (VerifyMismatchError, VerificationError, Argon2Error, ValueError, TypeError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Indica si el hash almacenado requiere recalculo con los parametros Argon2id vigentes."""
    if not isinstance(password_hash, str) or not password_hash:
        return True
    try:
        return bool(_PASSWORD_HASHER.check_needs_rehash(password_hash))
    except (Argon2Error, ValueError, TypeError):
        return True


# ---------------------------------------------------------------------------
# AES-256-GCM en reposo con AAD y rotacion de claves (RNF-23)
# ---------------------------------------------------------------------------


class FieldCrypto:
    """Cifrado autenticado AES-256-GCM con AAD determinista y soporte de rotacion de claves."""

    def __init__(
        self,
        keys: dict[str, bytes] | None = None,
        active_key_id: str | None = None,
    ) -> None:
        settings = get_settings()
        raw_keys = settings.parsed_encryption_keys() if keys is None else keys
        self._keys: dict[str, bytes] = _validate_aes_keys(raw_keys)

        if active_key_id is not None:
            resolved_active = _validate_key_id(active_key_id)
            if resolved_active not in self._keys:
                raise ValueError(
                    f"La clave activa '{resolved_active}' no existe en el llavero configurado."
                )
            self.active_key_id: str = resolved_active
        else:
            default_id = settings.active_encryption_key_id.strip()
            if default_id in self._keys:
                self.active_key_id = default_id
            elif keys is not None:
                self.active_key_id = next(iter(self._keys))
            else:
                raise ValueError(
                    f"ACTIVE_ENCRYPTION_KEY_ID '{default_id}' no existe en ENCRYPTION_KEYS_JSON."
                )

    @property
    def key_ids(self) -> tuple[str, ...]:
        return tuple(self._keys.keys())

    def __repr__(self) -> str:
        return f"FieldCrypto(active_key_id={self.active_key_id!r}, key_ids={self.key_ids!r})"

    def _get_key(self, key_id: str) -> bytes:
        kid = _validate_key_id(key_id)
        key = self._keys.get(kid)
        if key is None:
            raise ValueError(f"Clave de cifrado '{kid}' no disponible en el llavero.")
        return key

    @staticmethod
    def get_token_key_id(token: str) -> str:
        """Extrae el `key_id` de un token en formato `key_id|nonce_b64|ct_tag_b64`."""
        if not isinstance(token, str) or not token:
            raise ValueError("Token cifrado vacio o de tipo invalido.")
        parts = token.split("|")
        if len(parts) != 3 or any(not p for p in parts):
            raise ValueError("Formato de token cifrado invalido: se esperaba 'key_id|nonce|ct_tag'.")
        return _validate_key_id(parts[0])

    def encrypt(
        self,
        plaintext: str,
        *,
        table: str,
        column: str,
        row_id: str,
        key_id: str | None = None,
    ) -> str:
        """Cifra un campo de texto con AES-256-GCM y AAD `table|column|row_id`."""
        if not isinstance(plaintext, str):
            raise TypeError("El texto plano a cifrar debe ser str.")
        selected_key_id = _validate_key_id(key_id) if key_id is not None else self.active_key_id
        key = self._get_key(selected_key_id)
        nonce = os.urandom(AES_GCM_NONCE_BYTES)
        aad = build_field_aad(table, column, row_id)
        ct_tag = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
        return f"{selected_key_id}|{_b64url_encode(nonce)}|{_b64url_encode(ct_tag)}"

    def decrypt(
        self,
        token: str,
        *,
        table: str,
        column: str,
        row_id: str,
    ) -> str:
        """Descifra y autentica un campo cifrado; lanza ValueError ante alteracion o AAD distinto."""
        if not isinstance(token, str) or not token:
            raise ValueError("Token cifrado vacio o de tipo invalido.")
        parts = token.split("|")
        if len(parts) != 3 or any(not p for p in parts):
            raise ValueError("Formato de token cifrado invalido: se esperaba 'key_id|nonce|ct_tag'.")

        key_id_raw, nonce_b64, ct_tag_b64 = parts
        key = self._get_key(key_id_raw)

        nonce = _b64_decode_strict(nonce_b64)
        if len(nonce) != AES_GCM_NONCE_BYTES:
            raise ValueError("Longitud de nonce invalida para AES-256-GCM (se requieren 12 bytes).")

        ct_tag = _b64_decode_strict(ct_tag_b64)
        if len(ct_tag) < AES_GCM_TAG_BYTES:
            raise ValueError("Texto cifrado truncado: falta etiqueta de autenticacion GCM.")

        aad = build_field_aad(table, column, row_id)
        try:
            plaintext_bytes = AESGCM(key).decrypt(nonce, ct_tag, aad)
        except InvalidTag as exc:
            raise ValueError(
                "Fallo de autenticacion AES-256-GCM: datos alterados, clave incorrecta o AAD no coincide."
            ) from exc

        try:
            return plaintext_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Los bytes descifrados no representan texto UTF-8 valido.") from exc

    def reencrypt(
        self,
        token: str,
        *,
        table: str,
        column: str,
        row_id: str,
        target_key_id: str | None = None,
    ) -> str:
        """Descifra con la clave original y vuelve a cifrar con `target_key_id` y nonce nuevo."""
        dest_key_id = _validate_key_id(target_key_id) if target_key_id is not None else self.active_key_id
        # Validar que la clave destino existe antes de operar
        self._get_key(dest_key_id)
        plaintext = self.decrypt(token, table=table, column=column, row_id=row_id)
        return self.encrypt(
            plaintext,
            table=table,
            column=column,
            row_id=row_id,
            key_id=dest_key_id,
        )

    def encrypt_bytes(
        self,
        data: bytes,
        *,
        aad: bytes,
        key_id: str | None = None,
    ) -> bytes:
        """Cifra un flujo binario (ej. respaldo SQL) con cabecera UTF-8/JSON + nonce 12B + AES-256-GCM."""
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("Los datos a cifrar deben ser bytes.")
        if not isinstance(aad, (bytes, bytearray)):
            raise TypeError("El AAD debe ser bytes.")

        selected_key_id = _validate_key_id(key_id) if key_id is not None else self.active_key_id
        key = self._get_key(selected_key_id)
        header_line = json.dumps(
            {"v": 1, "alg": "AES-256-GCM", "key_id": selected_key_id},
            separators=(",", ":"),
        ).encode("utf-8")
        nonce = os.urandom(AES_GCM_NONCE_BYTES)
        # Autenticamos tambien la cabecera dentro del AAD para impedir manipulacion de metadatos
        bound_aad = header_line + b"\n" + bytes(aad)
        ct_tag = AESGCM(key).encrypt(nonce, bytes(data), bound_aad)
        return header_line + b"\n" + nonce + ct_tag

    def decrypt_bytes(
        self,
        blob: bytes,
        *,
        aad: bytes,
    ) -> bytes:
        """Descifra y autentica un bloque generado por `encrypt_bytes`; lanza ValueError si fue alterado."""
        if not isinstance(blob, (bytes, bytearray)):
            raise ValueError("El bloque cifrado debe ser bytes.")
        if not isinstance(aad, (bytes, bytearray)):
            raise ValueError("El AAD debe ser bytes.")

        raw_blob = bytes(blob)
        if b"\n" not in raw_blob:
            raise ValueError("Formato de archivo cifrado invalido: falta cabecera.")

        header_line, body = raw_blob.split(b"\n", 1)
        try:
            header_text = header_line.decode("utf-8").strip()
        except UnicodeDecodeError as exc:
            raise ValueError("Cabecera de archivo cifrado corrupta (UTF-8 invalido).") from exc

        if not header_text:
            raise ValueError("Cabecera de archivo cifrado vacia.")

        if header_text.startswith("{"):
            try:
                header_obj = json.loads(header_text)
            except json.JSONDecodeError as exc:
                raise ValueError("Cabecera JSON del archivo cifrado invalida.") from exc
            if not isinstance(header_obj, dict) or "key_id" not in header_obj:
                raise ValueError("Cabecera JSON sin campo 'key_id'.")
            alg = header_obj.get("alg")
            if alg is not None and alg != "AES-256-GCM":
                raise ValueError(f"Algoritmo no soportado en cabecera: {alg}")
            key_id = _validate_key_id(str(header_obj["key_id"]))
        else:
            key_id = _validate_key_id(header_text)

        key = self._get_key(key_id)
        if len(body) < AES_GCM_NONCE_BYTES + AES_GCM_TAG_BYTES:
            raise ValueError("Bloque cifrado incompleto o truncado.")

        nonce = body[:AES_GCM_NONCE_BYTES]
        ct_tag = body[AES_GCM_NONCE_BYTES:]
        bound_aad = header_line + b"\n" + bytes(aad)
        try:
            return AESGCM(key).decrypt(nonce, ct_tag, bound_aad)
        except InvalidTag as exc:
            raise ValueError(
                "Fallo de autenticacion AES-256-GCM: archivo alterado, clave incorrecta o AAD invalido."
            ) from exc


def get_token_key_id(token: str) -> str:
    """Devuelve el `key_id` de un campo cifrado `key_id|nonce_b64|ct_tag_b64`."""
    return FieldCrypto.get_token_key_id(token)


def encrypt_field(
    plaintext: str,
    *,
    table: str,
    column: str,
    row_id: str,
    key_id: str | None = None,
    keys: dict[str, bytes] | None = None,
) -> str:
    crypto = FieldCrypto(keys=keys, active_key_id=key_id)
    return crypto.encrypt(
        plaintext,
        table=table,
        column=column,
        row_id=row_id,
        key_id=key_id,
    )


def decrypt_field(
    token: str,
    *,
    table: str,
    column: str,
    row_id: str,
    keys: dict[str, bytes] | None = None,
) -> str:
    crypto = FieldCrypto(keys=keys)
    return crypto.decrypt(token, table=table, column=column, row_id=row_id)


def reencrypt_field(
    token: str,
    *,
    table: str,
    column: str,
    row_id: str,
    target_key_id: str,
    keys: dict[str, bytes] | None = None,
) -> str:
    crypto = FieldCrypto(keys=keys)
    return crypto.reencrypt(
        token,
        table=table,
        column=column,
        row_id=row_id,
        target_key_id=target_key_id,
    )


def encrypt_bytes(
    data: bytes,
    *,
    aad: bytes,
    key_id: str | None = None,
    keys: dict[str, bytes] | None = None,
) -> bytes:
    crypto = FieldCrypto(keys=keys, active_key_id=key_id)
    return crypto.encrypt_bytes(data, aad=aad, key_id=key_id)


def decrypt_bytes(
    blob: bytes,
    *,
    aad: bytes,
    keys: dict[str, bytes] | None = None,
) -> bytes:
    crypto = FieldCrypto(keys=keys)
    return crypto.decrypt_bytes(blob, aad=aad)


# ---------------------------------------------------------------------------
# Blind Index HMAC-SHA256 (RNF-23)
# ---------------------------------------------------------------------------


def compute_blind_index(value: str, *, key: bytes | None = None) -> str:
    """Calcula un blind index determinista HMAC-SHA256 usando una clave dedicada."""
    if not isinstance(value, str):
        raise TypeError("El valor para blind index debe ser una cadena de texto.")

    if key is not None:
        if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
            raise ValueError("La clave de blind index debe ser bytes de al menos 16 bytes.")
        idx_key = bytes(key)
    else:
        settings = get_settings()
        idx_key = _parse_hex_key(settings.blind_index_key, "BLIND_INDEX_KEY", min_bytes=16)
        enc_keys = settings.parsed_encryption_keys()
        if any(hmac.compare_digest(idx_key, enc_key) for enc_key in enc_keys.values()):
            raise ValueError(
                "Configuracion insegura (RNF-23): BLIND_INDEX_KEY debe ser estrictamente distinta "
                "a las claves de cifrado AES-256-GCM."
            )

    normalized = value.strip().upper().encode("utf-8")
    return hmac.new(idx_key, normalized, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# Ed25519 + SHA-256 canonico (RNF-16)
# ---------------------------------------------------------------------------


def _resolve_secret_path(configured_path: str) -> Path:
    candidate = Path(configured_path)
    if candidate.is_file():
        return candidate
    # Fallback util en pruebas fuera del contenedor Docker (/app/secrets -> <repo>/secrets)
    if configured_path.startswith("/app/secrets/"):
        repo_fallback = Path(__file__).resolve().parents[2] / "secrets" / candidate.name
        if repo_fallback.is_file():
            return repo_fallback
    raise FileNotFoundError(f"Archivo de llave criptografica no encontrado: {configured_path}")


def _get_ed25519_private_key() -> Ed25519PrivateKey:
    global _ED25519_PRIVATE_CACHE
    path = _resolve_secret_path(get_settings().ed25519_private_key_path)
    mtime_ns = path.stat().st_mtime_ns
    path_str = str(path.resolve())
    if (
        _ED25519_PRIVATE_CACHE is not None
        and _ED25519_PRIVATE_CACHE[0] == path_str
        and _ED25519_PRIVATE_CACHE[1] == mtime_ns
    ):
        return _ED25519_PRIVATE_CACHE[2]

    loaded = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise ValueError("La llave privada configurada no es una llave Ed25519 valida.")
    _ED25519_PRIVATE_CACHE = (path_str, mtime_ns, loaded)
    return loaded


def _get_ed25519_public_key_and_fingerprint() -> tuple[Ed25519PublicKey, str]:
    global _ED25519_PUBLIC_CACHE
    settings = get_settings()
    try:
        path = _resolve_secret_path(settings.ed25519_public_key_path)
        mtime_ns = path.stat().st_mtime_ns
        path_str = str(path.resolve())
        if (
            _ED25519_PUBLIC_CACHE is not None
            and _ED25519_PUBLIC_CACHE[0] == path_str
            and _ED25519_PUBLIC_CACHE[1] == mtime_ns
        ):
            return _ED25519_PUBLIC_CACHE[2], _ED25519_PUBLIC_CACHE[3]

        loaded = serialization.load_pem_public_key(path.read_bytes())
        if not isinstance(loaded, Ed25519PublicKey):
            raise ValueError("La llave publica configurada no es una llave Ed25519 valida.")
        spki_der = loaded.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        fingerprint = hashlib.sha256(spki_der).hexdigest()
        _ED25519_PUBLIC_CACHE = (path_str, mtime_ns, loaded, fingerprint)
        return loaded, fingerprint
    except FileNotFoundError:
        # Si solo existe la llave privada en un entorno de prueba, derivar la publica
        priv = _get_ed25519_private_key()
        pub = priv.public_key()
        spki_der = pub.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return pub, hashlib.sha256(spki_der).hexdigest()


def canonicalize_payload(payload: dict[str, Any]) -> str:
    """Serializa un diccionario a JSON canonico determinista para hashing y firma."""
    if not isinstance(payload, dict):
        raise TypeError("El payload a canonicalizar debe ser un diccionario.")
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_sha256(canonical_str: str) -> str:
    """Calcula el resumen SHA-256 hexadecimal de una cadena canonica UTF-8."""
    if not isinstance(canonical_str, str):
        raise TypeError("La entrada para compute_sha256 debe ser una cadena.")
    return hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()


def get_public_key_fingerprint() -> str:
    """Devuelve el fingerprint SHA-256 (64 hex) de la clave publica Ed25519 activa."""
    _, fingerprint = _get_ed25519_public_key_and_fingerprint()
    return fingerprint


def sign_bytes(data: bytes) -> bytes:
    """Firma bytes arbitrarios con la llave privada Ed25519 del sistema."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Los datos a firmar deben ser bytes.")
    return _get_ed25519_private_key().sign(bytes(data))


def verify_bytes(data: bytes, signature: bytes) -> bool:
    """Verifica una firma Ed25519 de 64 bytes con la llave publica del sistema."""
    if (
        not isinstance(data, (bytes, bytearray))
        or not isinstance(signature, (bytes, bytearray))
        or len(signature) != ED25519_SIGNATURE_BYTES
    ):
        return False
    try:
        public_key, _ = _get_ed25519_public_key_and_fingerprint()
        public_key.verify(bytes(signature), bytes(data))
        return True
    except (InvalidSignature, ValueError, TypeError, FileNotFoundError):
        return False


def sign_payload(payload: dict[str, Any]) -> tuple[str, str, str, str]:
    """Canonicaliza, calcula SHA-256 y firma con Ed25519 un informe JSON.

    Retorna `(canonical_payload, sha256_hex, signature_b64, public_key_fingerprint)`.
    """
    canonical_payload = canonicalize_payload(payload)
    sha256_hex = compute_sha256(canonical_payload)
    signature_bytes = sign_bytes(canonical_payload.encode("utf-8"))
    signature_b64 = base64.b64encode(signature_bytes).decode("ascii")
    fingerprint = get_public_key_fingerprint()
    return canonical_payload, sha256_hex, signature_b64, fingerprint


def verify_signed_report(envelope: dict[str, Any]) -> dict[str, Any]:
    """Verifica integridad SHA-256 y autenticidad Ed25519 de un sobre JSON firmado."""
    try:
        active_fingerprint = get_public_key_fingerprint()
    except (FileNotFoundError, ValueError):
        active_fingerprint = ""

    if not isinstance(envelope, dict):
        return {
            "valid": False,
            "sha256_valid": False,
            "signature_valid": False,
            "expected_sha256": "",
            "computed_sha256": "",
            "public_key_fingerprint": active_fingerprint,
            "reason": "El sobre de informe debe ser un objeto JSON valido.",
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
            "public_key_fingerprint": active_fingerprint,
            "reason": "El sobre debe incluir los objetos 'payload' e 'integrity'.",
        }

    try:
        canonical = canonicalize_payload(payload)
        computed_sha256 = compute_sha256(canonical)
    except (TypeError, ValueError):
        return {
            "valid": False,
            "sha256_valid": False,
            "signature_valid": False,
            "expected_sha256": "",
            "computed_sha256": "",
            "public_key_fingerprint": active_fingerprint,
            "reason": "No fue posible canonicalizar el payload del informe.",
        }

    raw_expected_sha = integrity.get("sha256")
    if raw_expected_sha is None:
        raw_expected_sha = integrity.get("payload_sha256")
    expected_sha256 = raw_expected_sha.strip() if isinstance(raw_expected_sha, str) else ""

    raw_sig = integrity.get("signature")
    if raw_sig is None:
        raw_sig = integrity.get("signature_b64")
    signature_b64 = raw_sig.strip() if isinstance(raw_sig, str) else ""

    sha256_valid = (
        len(expected_sha256) == 64
        and all(ch in "0123456789abcdefABCDEF" for ch in expected_sha256)
        and hmac.compare_digest(expected_sha256.lower(), computed_sha256.lower())
    )

    # Validar algoritmo declarado si existe en el sobre
    declared_alg = integrity.get("algorithm")
    algorithm_ok = True
    if declared_alg is not None:
        if not isinstance(declared_alg, str) or "ed25519" not in declared_alg.lower():
            algorithm_ok = False

    # Validar fingerprint declarado si existe en el sobre
    declared_fp = integrity.get("public_key_fingerprint")
    fingerprint_ok = True
    if declared_fp is not None:
        if (
            not isinstance(declared_fp, str)
            or not active_fingerprint
            or not hmac.compare_digest(declared_fp.strip().lower(), active_fingerprint.lower())
        ):
            fingerprint_ok = False

    signature_valid = False
    if algorithm_ok and fingerprint_ok and signature_b64:
        try:
            sig_bytes = _b64_decode_strict(signature_b64)
            signature_valid = verify_bytes(canonical.encode("utf-8"), sig_bytes)
        except ValueError:
            signature_valid = False

    valid = bool(sha256_valid and signature_valid and algorithm_ok and fingerprint_ok)

    if valid:
        reason = "Integridad SHA-256 y firma digital Ed25519 verificadas correctamente."
    elif not algorithm_ok:
        reason = "Algoritmo de firma no autorizado en el bloque de integridad (se exige Ed25519)."
    elif not fingerprint_ok:
        reason = "El fingerprint de clave publica declarado no corresponde a la clave activa de VeriNIT."
    elif not sha256_valid and not signature_valid:
        reason = "El contenido del informe fue alterado (SHA-256 no coincide) y la firma Ed25519 es invalida."
    elif not sha256_valid:
        reason = "El resumen SHA-256 declarado no coincide con el payload del informe."
    else:
        reason = "La firma digital Ed25519 no es valida para el contenido del informe."

    return {
        "valid": valid,
        "sha256_valid": sha256_valid,
        "signature_valid": signature_valid,
        "expected_sha256": expected_sha256,
        "computed_sha256": computed_sha256,
        "public_key_fingerprint": active_fingerprint,
        "reason": reason,
    }


# ---------------------------------------------------------------------------
# CLI integrado para cifrado/descifrado de respaldos (RNF-22, RNF-23)
# ---------------------------------------------------------------------------


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.core.crypto",
        description="Utilidad de cifrado/descifrado autenticado AES-256-GCM para respaldos VeriNIT.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_enc_file = sub.add_parser("encrypt-file", help="Cifra un archivo con AES-256-GCM.")
    p_enc_file.add_argument("input_path", help="Ruta del archivo de entrada.")
    p_enc_file.add_argument("output_path", help="Ruta del archivo cifrado de salida.")
    p_enc_file.add_argument("--aad", default=DEFAULT_BACKUP_AAD.decode("ascii"), help="AAD UTF-8.")
    p_enc_file.add_argument("--key-id", default=None, help="Identificador de clave opcional.")

    p_dec_file = sub.add_parser("decrypt-file", help="Descifra un archivo AES-256-GCM.")
    p_dec_file.add_argument("input_path", help="Ruta del archivo cifrado de entrada.")
    p_dec_file.add_argument("output_path", help="Ruta del archivo descifrado de salida.")
    p_dec_file.add_argument("--aad", default=DEFAULT_BACKUP_AAD.decode("ascii"), help="AAD UTF-8.")

    p_enc_stream = sub.add_parser("encrypt-stream", help="Cifra stdin hacia stdout con AES-256-GCM.")
    p_enc_stream.add_argument("--aad", default=DEFAULT_BACKUP_AAD.decode("ascii"), help="AAD UTF-8.")
    p_enc_stream.add_argument("--key-id", default=None, help="Identificador de clave opcional.")

    p_dec_stream = sub.add_parser("decrypt-stream", help="Descifra stdin hacia stdout con AES-256-GCM.")
    p_dec_stream.add_argument("--aad", default=DEFAULT_BACKUP_AAD.decode("ascii"), help="AAD UTF-8.")

    return parser


def _write_secure_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except Exception:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    os.chmod(path, 0o600)


def main(argv: list[str] | None = None) -> int:
    parser = _build_cli_parser()
    args = parser.parse_args(argv)
    aad_bytes = args.aad.encode("utf-8")

    try:
        if args.command == "encrypt-file":
            raw_data = Path(args.input_path).read_bytes()
            encrypted = encrypt_bytes(raw_data, aad=aad_bytes, key_id=args.key_id)
            _write_secure_file(Path(args.output_path), encrypted)
            return 0

        if args.command == "decrypt-file":
            blob = Path(args.input_path).read_bytes()
            decrypted = decrypt_bytes(blob, aad=aad_bytes)
            _write_secure_file(Path(args.output_path), decrypted)
            return 0

        if args.command == "encrypt-stream":
            raw_data = sys.stdin.buffer.read()
            encrypted = encrypt_bytes(raw_data, aad=aad_bytes, key_id=args.key_id)
            sys.stdout.buffer.write(encrypted)
            sys.stdout.buffer.flush()
            return 0

        if args.command == "decrypt-stream":
            blob = sys.stdin.buffer.read()
            decrypted = decrypt_bytes(blob, aad=aad_bytes)
            sys.stdout.buffer.write(decrypted)
            sys.stdout.buffer.flush()
            return 0

        parser.error("Comando no reconocido.")
        return 2
    except Exception as exc:
        print(f"[ERROR crypto] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
