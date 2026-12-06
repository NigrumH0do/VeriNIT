"""Pruebas de seguridad RNF-22: Respaldo cifrado AES-256-GCM y procedimiento de restauracion."""

from __future__ import annotations

from pathlib import Path
import stat

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.service import verify_audit_chain
from app.core.crypto import (
    DEFAULT_BACKUP_AAD,
    decrypt_bytes,
    encrypt_bytes,
    main as crypto_cli_main,
)
from app.core.models import AuditLog, User

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.rnf("RNF-22")
def test_rnf22_backup_restore_scripts_and_runbook_exist() -> None:
    """Deben existir scripts/backup.sh, scripts/restore.sh y docs/recuperacion.md documentando el procedimiento."""
    backup_sh = REPO_ROOT / "scripts" / "backup.sh"
    restore_sh = REPO_ROOT / "scripts" / "restore.sh"
    runbook = REPO_ROOT / "docs" / "recuperacion.md"

    assert backup_sh.is_file(), f"No se encontro {backup_sh}"
    assert restore_sh.is_file(), f"No se encontro {restore_sh}"
    assert runbook.is_file(), f"No se encontro {runbook}"

    backup_src = backup_sh.read_text(encoding="utf-8")
    restore_src = restore_sh.read_text(encoding="utf-8")
    runbook_src = runbook.read_text(encoding="utf-8")

    assert "pg_dump" in backup_src and "encrypt-stream" in backup_src
    assert "decrypt-stream" in restore_src and "psql" in restore_src
    assert "make backup" in runbook_src and "make restore" in runbook_src
    assert "RPO" in runbook_src and "RTO" in runbook_src


@pytest.mark.rnf("RNF-22")
def test_rnf22_encrypted_sql_dump_roundtrip_and_tamper_rejection() -> None:
    """El cifrado AES-256-GCM de respaldos oculta el SQL plano, restaura exacto y detecta alteraciones."""
    sample_sql = (
        "-- PostgreSQL database dump\n"
        "CREATE TABLE users (id uuid PRIMARY KEY, email text);\n"
        "INSERT INTO users VALUES ('11111111-1111-1111-1111-111111111111', 'analista1@verinit.local');\n"
        "INSERT INTO reports VALUES ('900100201-8', 'JBSWY3DPEHPK3PXP');\n"
    ).encode("utf-8")

    encrypted = encrypt_bytes(sample_sql, aad=DEFAULT_BACKUP_AAD)
    assert encrypted != sample_sql
    assert b"CREATE TABLE" not in encrypted
    assert b"INSERT INTO" not in encrypted
    assert b"900100201-8" not in encrypted
    assert b"JBSWY3DPEHPK3PXP" not in encrypted

    restored = decrypt_bytes(encrypted, aad=DEFAULT_BACKUP_AAD)
    assert restored == sample_sql

    # Alterar 1 byte del blob cifrado debe fallar autenticacion GCM
    tampered = bytearray(encrypted)
    tampered[-1] ^= 0x01
    with pytest.raises(ValueError):
        decrypt_bytes(bytes(tampered), aad=DEFAULT_BACKUP_AAD)

    # AAD distinto debe fallar
    with pytest.raises(ValueError):
        decrypt_bytes(encrypted, aad=b"wrong-aad")


@pytest.mark.rnf("RNF-22")
def test_rnf22_crypto_cli_file_encrypt_decrypt_roundtrip_and_db_consistency(
    tmp_path: Path,
    db_session: Session,
) -> None:
    """CLI de cifrado de respaldos produce archivos 0600, restaura exacto y la BD mantiene consistencia integra."""
    src_file = tmp_path / "dump_sample.sql"
    enc_file = tmp_path / "dump_sample.sql.enc"
    dec_file = tmp_path / "dump_restored.sql"

    sql_payload = b"CREATE TABLE audit_logs (id bigserial); -- NIT 900300401-2\n"
    src_file.write_bytes(sql_payload)

    rc_enc = crypto_cli_main(["encrypt-file", str(src_file), str(enc_file)])
    assert rc_enc == 0
    assert enc_file.is_file()
    mode = stat.S_IMODE(enc_file.stat().st_mode)
    assert mode == 0o600, f"Permisos inseguros en respaldo cifrado: {oct(mode)}"
    assert b"CREATE TABLE" not in enc_file.read_bytes()

    rc_dec = crypto_cli_main(["decrypt-file", str(enc_file), str(dec_file)])
    assert rc_dec == 0
    assert dec_file.read_bytes() == sql_payload

    # Verificar estado consistente y verificable de usuarios y auditoria en la BD viva
    users_count = int(db_session.scalar(select(func.count(User.id))) or 0)
    audit_count = int(db_session.scalar(select(func.count(AuditLog.id))) or 0)
    assert users_count > 0
    assert audit_count >= 0
    assert verify_audit_chain(db_session)["valid"] is True
