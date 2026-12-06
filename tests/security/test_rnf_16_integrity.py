"""Pruebas de seguridad RNF-16: Integridad de listas sincronizadas, tokens, auditoria encadenada e informes Ed25519."""

from __future__ import annotations

import copy
import hashlib
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.service import compute_audit_entry_hash, log_event, verify_audit_chain
from app.auth.tokens import TokenError, create_access_token, verify_access_token
from app.core.crypto import sign_payload, verify_signed_report
from app.core.models import AuditLog, SanctionEntry, User
from app.sources.sync import sync_ofac_sdn_list

_VALID_MINIMAL_OFAC_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<sdnList>
  <sdnEntry>
    <uid>990001</uid>
    <lastName>ENTIDAD SANCIONADA PRUEBA RNF16 S.A.</lastName>
    <sdnType>Entity</sdnType>
    <programList><program>SDNTK</program></programList>
    <idList>
      <id>
        <uid>1</uid>
        <idType>NIT #</idType>
        <idNumber>900999888-1</idNumber>
      </id>
    </idList>
  </sdnEntry>
</sdnList>
"""

_XXE_OFAC_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<sdnList>
  <sdnEntry>
    <uid>666</uid>
    <lastName>&xxe;</lastName>
    <sdnType>Entity</sdnType>
  </sdnEntry>
</sdnList>
"""


@pytest.mark.rnf("RNF-16")
@pytest.mark.asyncio
async def test_rnf16_ofac_sync_rejects_bad_checksum_xxe_format_and_size(db_session: Session) -> None:
    """sync_ofac_sdn_list debe rechazar checksum erroneo, XXE, XML invalido y tamano anomalo sin sobrescribir datos previos."""
    existing_count = int(
        db_session.scalar(
            select(func.count(SanctionEntry.id)).where(SanctionEntry.source_name == "ofac_sdn")
        )
        or 0
    )

    if existing_count == 0:
        valid_sha = hashlib.sha256(_VALID_MINIMAL_OFAC_XML).hexdigest()
        baseline_run = await sync_ofac_sdn_list(
            db_session,
            raw_xml_bytes=_VALID_MINIMAL_OFAC_XML,
            expected_sha256=valid_sha,
            min_records=1,
        )
        assert baseline_run.status == "SUCCESS"
        existing_count = baseline_run.record_count
        assert existing_count >= 1

    before_ids = set(
        db_session.scalars(
            select(SanctionEntry.external_id)
            .where(SanctionEntry.source_name == "ofac_sdn")
            .limit(20)
        ).all()
    )

    # 1. Checksum SHA-256 incorrecto -> REJECTED
    bad_checksum = await sync_ofac_sdn_list(
        db_session,
        raw_xml_bytes=_VALID_MINIMAL_OFAC_XML,
        expected_sha256="0" * 64,
        min_records=1,
    )
    assert bad_checksum.status == "REJECTED"

    # 2. Payload XXE / DTD -> REJECTED por defusedxml
    xxe_run = await sync_ofac_sdn_list(
        db_session,
        raw_xml_bytes=_XXE_OFAC_XML,
        min_records=1,
    )
    assert xxe_run.status == "REJECTED"

    # 3. Formato XML invalido / nodo raiz erroneo -> REJECTED
    bad_root_xml = b"<?xml version='1.0'?><otherRoot><item>not ofac sdn xml payload padding 1234567890</item></otherRoot>"
    bad_root_run = await sync_ofac_sdn_list(
        db_session,
        raw_xml_bytes=bad_root_xml,
        min_records=1,
    )
    assert bad_root_run.status == "REJECTED"

    # 4. Tamano anomalo (demasiado pequeno y demasiado grande) -> REJECTED
    tiny_run = await sync_ofac_sdn_list(db_session, raw_xml_bytes=b"<sdnList/>", min_records=1)
    assert tiny_run.status == "REJECTED"

    oversized_run = await sync_ofac_sdn_list(
        db_session,
        raw_xml_bytes=_VALID_MINIMAL_OFAC_XML,
        max_bytes=100,
        min_records=1,
    )
    assert oversized_run.status == "REJECTED"

    # Verificar que la ultima lista valida NO fue sobrescrita ni vaciada
    after_count = int(
        db_session.scalar(
            select(func.count(SanctionEntry.id)).where(SanctionEntry.source_name == "ofac_sdn")
        )
        or 0
    )
    after_ids = set(
        db_session.scalars(
            select(SanctionEntry.external_id)
            .where(SanctionEntry.source_name == "ofac_sdn")
            .limit(20)
        ).all()
    )
    assert after_count == existing_count
    assert after_ids == before_ids


@pytest.mark.rnf("RNF-16")
@pytest.mark.asyncio
async def test_rnf16_tampered_access_token_rejected_with_401(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """Un token de acceso firmado con Ed25519 alterado en 1 byte debe fallar validacion y devolver 401."""
    user = db_session.scalar(select(User).where(User.is_active.is_(True)).limit(1))
    assert user is not None

    raw_token, _claims = create_access_token(user, mfa_verified=True, ip_address="127.0.0.1")
    payload_b64, sig_b64 = raw_token.split(".", 1)

    # Alterar 1 caracter en la firma
    alt_char = "A" if sig_b64[0] != "A" else "B"
    tampered_sig_token = f"{payload_b64}.{alt_char}{sig_b64[1:]}"
    with pytest.raises(TokenError):
        verify_access_token(tampered_sig_token)

    # Alterar 1 caracter en el payload
    alt_p = "A" if payload_b64[5] != "A" else "B"
    tampered_payload_token = f"{payload_b64[:5]}{alt_p}{payload_b64[6:]}.{sig_b64}"
    with pytest.raises(TokenError):
        verify_access_token(tampered_payload_token)

    resp = await client.get(
        "/api/reports",
        headers={"Authorization": f"Bearer {tampered_sig_token}"},
    )
    assert resp.status_code == 401


@pytest.mark.rnf("RNF-16")
def test_rnf16_audit_chain_integrity_and_tamper_detection(db_session: Session) -> None:
    """La cadena SHA-256 de audit_logs debe verificar integra y detectar la alteracion de 1 solo campo."""
    entry = log_event(
        db_session,
        action="RNF16_INTEGRITY_CHECK",
        outcome="SUCCESS",
        ip_address="127.0.0.1",
        actor_email="integrity@verinit.local",
        resource="audit_chain",
        details={"probe": "rnf16"},
    )

    chain_status = verify_audit_chain(db_session)
    assert chain_status["valid"] is True, f"Cadena de auditoria rota: {chain_status}"
    assert chain_status["total_records"] >= 1

    # Recalculo exacto coincide con entry_hash almacenado
    recomputed = compute_audit_entry_hash(
        event_id=str(entry.event_id),
        event_timestamp=entry.event_timestamp,
        user_id=str(entry.user_id) if entry.user_id is not None else None,
        actor_email=entry.actor_email,
        ip_address=entry.ip_address,
        action=entry.action,
        resource=entry.resource,
        nit_blind_index=entry.nit_blind_index.strip() if entry.nit_blind_index else None,
        outcome=entry.outcome,
        details=entry.details,
        prev_hash=entry.prev_hash.strip(),
    )
    assert recomputed == entry.entry_hash.strip()

    # Modificar 1 solo campo altera el hash
    altered_hash = compute_audit_entry_hash(
        event_id=str(entry.event_id),
        event_timestamp=entry.event_timestamp,
        user_id=str(entry.user_id) if entry.user_id is not None else None,
        actor_email=entry.actor_email,
        ip_address=entry.ip_address,
        action=entry.action,
        resource=entry.resource,
        nit_blind_index=entry.nit_blind_index.strip() if entry.nit_blind_index else None,
        outcome="FAILURE",  # campo manipulado
        details=entry.details,
        prev_hash=entry.prev_hash.strip(),
    )
    assert altered_hash != entry.entry_hash.strip()

    # Simular un registro manipulado en memoria para verificar deteccion de verify_audit_chain
    rows = list(db_session.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all())
    tampered_rows = [
        SimpleNamespace(
            id=r.id,
            event_id=r.event_id,
            event_timestamp=r.event_timestamp,
            user_id=r.user_id,
            actor_email=r.actor_email,
            ip_address=r.ip_address,
            action=r.action,
            resource=r.resource,
            nit_blind_index=r.nit_blind_index,
            outcome="DENIED" if r.id == entry.id else r.outcome,
            details=r.details,
            prev_hash=r.prev_hash,
            entry_hash=r.entry_hash,
        )
        for r in rows
    ]

    class _FakeExecResult:
        def scalars(self) -> "_FakeExecResult":
            return self

        def all(self) -> list[SimpleNamespace]:
            return tampered_rows

    class _FakeSession:
        def execute(self, _stmt: object) -> _FakeExecResult:
            return _FakeExecResult()

    tampered_check = verify_audit_chain(_FakeSession())  # type: ignore[arg-type]
    assert tampered_check["valid"] is False
    assert tampered_check["broken_at_id"] == int(entry.id)


@pytest.mark.rnf("RNF-16")
def test_rnf16_signed_report_ed25519_detects_tampering() -> None:
    """Un informe firmado con Ed25519 + SHA-256 debe fallar verificacion si se altera payload o firma."""
    payload = {
        "schema_version": "2.0",
        "nit": "900100201-8",
        "company": {"legal_name": "Andes Cloud Solutions S.A.S."},
        "assessment": {"risk_score": 10, "risk_level": "LOW"},
    }
    _canonical, sha256_hex, sig_b64, fp = sign_payload(payload)
    envelope = {
        "payload": payload,
        "integrity": {
            "algorithm": "Ed25519+SHA-256",
            "sha256": sha256_hex,
            "signature": sig_b64,
            "public_key_fingerprint": fp,
        },
    }

    ok_result = verify_signed_report(envelope)
    assert ok_result["valid"] is True
    assert ok_result["sha256_valid"] is True
    assert ok_result["signature_valid"] is True

    # Alterar el contenido del informe
    altered_payload_env = copy.deepcopy(envelope)
    altered_payload_env["payload"]["assessment"]["risk_score"] = 0
    bad_payload_res = verify_signed_report(altered_payload_env)
    assert bad_payload_res["valid"] is False
    assert bad_payload_res["sha256_valid"] is False
    assert bad_payload_res["signature_valid"] is False

    # Alterar 1 caracter de la firma Ed25519
    altered_sig_env = copy.deepcopy(envelope)
    orig_sig = altered_sig_env["integrity"]["signature"]
    altered_sig_env["integrity"]["signature"] = ("A" if orig_sig[0] != "A" else "B") + orig_sig[1:]
    bad_sig_res = verify_signed_report(altered_sig_env)
    assert bad_sig_res["valid"] is False
    assert bad_sig_res["signature_valid"] is False
