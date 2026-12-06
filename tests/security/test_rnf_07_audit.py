"""Pruebas de seguridad RNF-07: Auditoria completa con NIT cifrado, inmutabilidad en PostgreSQL y sin secretos en logs."""

from __future__ import annotations

import json

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import Session

from app.audit.service import REDACTED_VALUE, log_event
from app.core.crypto import compute_blind_index, decrypt_field
from app.core.models import AuditLog
from app.sources.adapters.simulated import build_simulated_adapters
from tests.conftest import create_temp_user_in_db, login_with_totp


@pytest.mark.rnf("RNF-07")
@pytest.mark.asyncio
async def test_rnf07_query_logs_user_encrypted_nit_ip_timestamp_and_outcome(
    client: httpx.AsyncClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Toda consulta por NIT registra usuario, NIT cifrado + blind index, IP, timestamp y resultado."""
    monkeypatch.setattr(
        "app.sources.orchestrator.get_default_adapters",
        build_simulated_adapters,
    )

    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf07_q")
    test_ip = "198.51.100.71"
    auth_info = await login_with_totp(
        client,
        user.email,
        raw_pwd,
        totp_secret,
        headers={"X-Real-IP": test_ip},
    )
    headers = {
        "Authorization": f"Bearer {auth_info['access_token']}",
        "X-Real-IP": test_ip,
    }

    target_nit = "900100201-8"
    resp = await client.post("/api/consulta", json={"nit": target_nit}, headers=headers)
    assert resp.status_code == 201, f"Fallo consulta de prueba RNF-07: {resp.status_code} {resp.text}"

    db_session.expire_all()
    entry = db_session.scalar(
        select(AuditLog)
        .where(
            AuditLog.action == "REPORT_QUERY",
            AuditLog.user_id == user.id,
        )
        .order_by(AuditLog.id.desc())
        .limit(1)
    )
    assert entry is not None, "No se registro evento REPORT_QUERY en audit_logs"
    assert entry.actor_email == user.email
    assert entry.ip_address == test_ip
    assert entry.event_timestamp and entry.created_at is not None
    assert entry.outcome == "SUCCESS"
    assert entry.nit_blind_index is not None
    assert entry.nit_blind_index.strip() == compute_blind_index(target_nit)
    assert entry.nit_encrypted is not None
    assert target_nit not in entry.nit_encrypted
    assert (
        decrypt_field(
            entry.nit_encrypted,
            table="audit_logs",
            column="nit_encrypted",
            row_id=str(entry.event_id),
        )
        == target_nit
    )


@pytest.mark.rnf("RNF-07")
def test_rnf07_audit_logs_is_append_only_for_verinit_app_role(db_session: Session) -> None:
    """El rol verinit_app NO puede ejecutar UPDATE ni DELETE sobre audit_logs en PostgreSQL."""
    entry = log_event(
        db_session,
        action="RNF07_IMMUTABILITY_TEST",
        outcome="SUCCESS",
        ip_address="127.0.0.1",
        actor_email="immutable@verinit.local",
        resource="audit_logs",
        details={"check": "append_only"},
    )

    with pytest.raises((DBAPIError, ProgrammingError)):
        db_session.execute(
            text("UPDATE audit_logs SET outcome = 'FAILURE' WHERE id = :id"),
            {"id": entry.id},
        )
        db_session.commit()
    db_session.rollback()

    with pytest.raises((DBAPIError, ProgrammingError)):
        db_session.execute(
            text("DELETE FROM audit_logs WHERE id = :id"),
            {"id": entry.id},
        )
        db_session.commit()
    db_session.rollback()


@pytest.mark.rnf("RNF-07")
@pytest.mark.asyncio
async def test_rnf07_no_passwords_or_tokens_in_audit_log_details(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """Ni contrasenas ni tokens aparecen en claro dentro de audit_logs.details."""
    secret_pwd = "SuperSecretPwd#RNF07_99"
    secret_tok = "tok_sensitive_rnf07_never_log_me"

    user, raw_pwd, totp_secret = create_temp_user_in_db(
        db_session,
        prefix="rnf07_redact",
        password=secret_pwd,
    )
    auth_info = await login_with_totp(client, user.email, raw_pwd, totp_secret)
    raw_access_token = auth_info["access_token"]

    # Incluso si alguien intenta pasar claves sensibles a log_event, deben redactarse
    redacted_entry = log_event(
        db_session,
        action="RNF07_REDACTION_TEST",
        outcome="SUCCESS",
        ip_address="127.0.0.1",
        user_id=user.id,
        actor_email=user.email,
        resource="auth",
        details={
            "password": secret_pwd,
            "access_token": secret_tok,
            "totp_secret": totp_secret,
            "safe_info": "ok",
        },
    )
    assert redacted_entry.details["password"] == REDACTED_VALUE
    assert redacted_entry.details["access_token"] == REDACTED_VALUE
    assert redacted_entry.details["totp_secret"] == REDACTED_VALUE
    assert redacted_entry.details["safe_info"] == "ok"

    # Verificar todos los registros recientes del usuario en audit_logs
    recent_rows = db_session.scalars(
        select(AuditLog).where(AuditLog.actor_email == user.email).order_by(AuditLog.id.desc()).limit(20)
    ).all()
    assert recent_rows
    for row in recent_rows:
        serialized = json.dumps(row.details, ensure_ascii=False)
        assert secret_pwd not in serialized
        assert secret_tok not in serialized
        assert raw_access_token not in serialized
        assert totp_secret not in serialized
