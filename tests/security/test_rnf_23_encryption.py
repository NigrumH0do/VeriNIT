"""Pruebas de seguridad RNF-23: Cifrado AES-256-GCM en reposo, AAD, unicidad de nonces, rotacion y blind index."""

from __future__ import annotations

import os
import re
import uuid

import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.audit.service import log_event
from app.core.config import get_settings
from app.core.crypto import (
    FieldCrypto,
    compute_blind_index,
    decrypt_field,
    encrypt_field,
    reencrypt_field,
)
from app.core.models import AuditLog, Report, User

_ENCRYPTED_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+\|[A-Za-z0-9_-]+\|[A-Za-z0-9_-]+$")


@pytest.mark.rnf("RNF-23")
def test_rnf23_sensitive_db_columns_are_encrypted_with_aes_gcm_format(db_session: Session) -> None:
    """Columnas sensibles en users, reports y audit_logs deben almacenar `key_id|nonce|ct` y nunca texto plano."""
    # Asegurar al menos una fila en audit_logs con NIT cifrado
    sample_nit = "900100201-8"
    audit_entry = log_event(
        db_session,
        action="RNF23_ENCRYPTION_PROBE",
        outcome="SUCCESS",
        ip_address="127.0.0.1",
        actor_email="crypto-check@verinit.local",
        resource="nit_query",
        nit=sample_nit,
        details={"source": "rnf23_test"},
    )

    # 1. users.totp_secret_encrypted
    user_rows = db_session.execute(
        text("SELECT id, email, totp_secret_encrypted FROM users")
    ).fetchall()
    assert len(user_rows) > 0
    for uid, email, totp_enc in user_rows:
        assert isinstance(totp_enc, str) and _ENCRYPTED_TOKEN_RE.match(totp_enc), (
            f"totp_secret_encrypted sin formato key_id|nonce|ct para {email}"
        )
        decrypted_totp = decrypt_field(
            totp_enc,
            table="users",
            column="totp_secret_encrypted",
            row_id=str(uid),
        )
        assert decrypted_totp not in totp_enc
        assert len(decrypted_totp) >= 16

    # 2. audit_logs.nit_encrypted + nit_blind_index
    raw_audit = db_session.execute(
        text("SELECT event_id, nit_encrypted, nit_blind_index, details::text FROM audit_logs WHERE id = :id"),
        {"id": audit_entry.id},
    ).fetchone()
    assert raw_audit is not None
    ev_id, raw_nit_enc, raw_blind, raw_details = raw_audit
    assert isinstance(raw_nit_enc, str) and _ENCRYPTED_TOKEN_RE.match(raw_nit_enc)
    assert sample_nit not in raw_nit_enc
    assert sample_nit not in (raw_details or "")
    assert raw_blind.strip() == compute_blind_index(sample_nit)
    assert decrypt_field(
        raw_nit_enc,
        table="audit_logs",
        column="nit_encrypted",
        row_id=str(ev_id),
    ) == sample_nit

    # 3. reports.nit_encrypted & reports.payload_encrypted (si existen informes)
    report_rows = db_session.execute(
        text("SELECT id, nit_encrypted, payload_encrypted, nit_blind_index FROM reports LIMIT 5")
    ).fetchall()
    for rep_id, rep_nit_enc, rep_payload_enc, rep_blind in report_rows:
        assert _ENCRYPTED_TOKEN_RE.match(rep_nit_enc)
        assert _ENCRYPTED_TOKEN_RE.match(rep_payload_enc)
        assert '"risk_level"' not in rep_payload_enc
        plain_nit = decrypt_field(
            rep_nit_enc,
            table="reports",
            column="nit_encrypted",
            row_id=str(rep_id),
        )
        assert plain_nit not in rep_nit_enc
        assert rep_blind.strip() == compute_blind_index(plain_nit)
        plain_payload = decrypt_field(
            rep_payload_enc,
            table="reports",
            column="payload_encrypted",
            row_id=str(rep_id),
        )
        assert plain_nit in plain_payload


@pytest.mark.rnf("RNF-23")
def test_rnf23_1000_encryptions_produce_1000_unique_nonces_and_ciphertexts() -> None:
    """Cifrar el mismo texto 1000 veces debe generar 1000 nonces y 1000 ciphertexts distintos."""
    nonces: set[str] = set()
    ciphertexts: set[str] = set()
    row_id = str(uuid.uuid4())

    for _ in range(1000):
        token = encrypt_field(
            "900100201-8",
            table="reports",
            column="nit_encrypted",
            row_id=row_id,
        )
        kid, nonce_b64, ct_b64 = token.split("|")
        assert kid == get_settings().active_encryption_key_id
        nonces.add(nonce_b64)
        ciphertexts.add(ct_b64)

    assert len(nonces) == 1000, f"Se detecto reutilizacion de nonce: {len(nonces)}/1000"
    assert len(ciphertexts) == 1000, f"Se detectaron ciphertexts repetidos: {len(ciphertexts)}/1000"


@pytest.mark.rnf("RNF-23")
def test_rnf23_tampering_ciphertext_or_swapping_aad_fails_decryption() -> None:
    """Alterar 1 byte del ciphertext o copiarlo a otra fila/columna (AAD distinta) debe fallar."""
    row_id = str(uuid.uuid4())
    other_row_id = str(uuid.uuid4())
    token = encrypt_field(
        "SECRETO-TOTP-PRUEBA",
        table="users",
        column="totp_secret_encrypted",
        row_id=row_id,
    )
    assert (
        decrypt_field(token, table="users", column="totp_secret_encrypted", row_id=row_id)
        == "SECRETO-TOTP-PRUEBA"
    )

    # 1. Alterar 1 caracter del ciphertext
    kid, nonce_b64, ct_b64 = token.split("|")
    mutated_char = "A" if ct_b64[0] != "A" else "B"
    tampered_token = f"{kid}|{nonce_b64}|{mutated_char}{ct_b64[1:]}"
    with pytest.raises(ValueError):
        decrypt_field(tampered_token, table="users", column="totp_secret_encrypted", row_id=row_id)

    # 2. Copiar a otra fila (row_id distinto) -> AAD distinta -> falla
    with pytest.raises(ValueError):
        decrypt_field(token, table="users", column="totp_secret_encrypted", row_id=other_row_id)

    # 3. Copiar a otra columna -> AAD distinta -> falla
    with pytest.raises(ValueError):
        decrypt_field(token, table="users", column="other_column", row_id=row_id)

    # 4. Copiar a otra tabla -> AAD distinta -> falla
    with pytest.raises(ValueError):
        decrypt_field(token, table="reports", column="totp_secret_encrypted", row_id=row_id)


@pytest.mark.rnf("RNF-23")
def test_rnf23_key_rotation_v1_to_v2_and_reencrypt_field() -> None:
    """Dato cifrado con v1 sigue leyendose al agregar v2 y reencrypt_field lo migra a v2|..."""
    key_v1 = os.urandom(32)
    key_v2 = os.urandom(32)
    row_id = str(uuid.uuid4())

    crypto_v1 = FieldCrypto(keys={"v1": key_v1}, active_key_id="v1")
    token_v1 = crypto_v1.encrypt("900300401-2", table="reports", column="nit_encrypted", row_id=row_id)
    assert token_v1.startswith("v1|")

    # Fase de doble clave: v2 activa, v1 presente para lectura
    dual_keys = {"v1": key_v1, "v2": key_v2}
    assert (
        decrypt_field(token_v1, table="reports", column="nit_encrypted", row_id=row_id, keys=dual_keys)
        == "900300401-2"
    )

    # Re-cifrado hacia v2
    token_v2 = reencrypt_field(
        token_v1,
        table="reports",
        column="nit_encrypted",
        row_id=row_id,
        target_key_id="v2",
        keys=dual_keys,
    )
    assert token_v2.startswith("v2|")
    assert token_v2.split("|")[1] != token_v1.split("|")[1]  # nuevo nonce

    # Tras retirar v1, el dato migrado sigue descifrandose solo con v2
    assert (
        decrypt_field(token_v2, table="reports", column="nit_encrypted", row_id=row_id, keys={"v2": key_v2})
        == "900300401-2"
    )


@pytest.mark.rnf("RNF-23")
def test_rnf23_blind_index_uses_separate_key_and_enables_report_search(db_session: Session) -> None:
    """Blind index usa clave distinta de las claves AES y permite buscar informes por NIT sin texto plano."""
    settings = get_settings()
    idx_key = bytes.fromhex(settings.blind_index_key)
    enc_keys = settings.parsed_encryption_keys()
    for kid, enc_key in enc_keys.items():
        assert idx_key != enc_key, f"BLIND_INDEX_KEY coincide con la clave AES '{kid}'"

    nit = "900100201-8"
    bidx = compute_blind_index(nit)
    assert len(bidx) == 64
    assert nit not in bidx
    assert bidx == compute_blind_index(f"  {nit}  ")

    # Buscar en la tabla reports por blind index sin descifrar todas las filas
    existing = db_session.scalar(select(Report).where(Report.nit_blind_index == bidx).limit(1))
    if existing is not None:
        assert nit not in existing.nit_encrypted
        recovered = decrypt_field(
            existing.nit_encrypted,
            table="reports",
            column="nit_encrypted",
            row_id=str(existing.id),
        )
        assert recovered == nit
