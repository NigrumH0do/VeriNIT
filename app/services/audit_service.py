"""Servicio de auditoria inmutable con encadenamiento criptografico SHA-256 (RNF-02)."""

from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any
import uuid

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models import AuditLog

GENESIS_HASH = "0" * 64
_VALID_OUTCOMES = {"SUCCESS", "FAILURE", "DENIED"}


def _normalize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details:
        return {}
    # Normalizar tipos complejos (UUID, datetime, etc.) para garantizar paridad con JSONB
    return json.loads(json.dumps(details, ensure_ascii=False, default=str))


def compute_audit_entry_hash(
    event_timestamp: str,
    user_id: str | None,
    actor_email: str | None,
    ip_address: str,
    action: str,
    resource: str | None,
    outcome: str,
    details: dict[str, Any],
    prev_hash: str,
) -> str:
    """Calcula el hash SHA-256 canonico de un registro de auditoria encadenado."""
    payload = {
        "event_timestamp": event_timestamp,
        "user_id": str(user_id) if user_id is not None else None,
        "actor_email": actor_email,
        "ip_address": ip_address,
        "action": action,
        "resource": resource,
        "outcome": outcome,
        "details": details if details is not None else {},
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def log_event(
    db: Session,
    *,
    action: str,
    outcome: str,
    ip_address: str,
    user_id: uuid.UUID | None = None,
    actor_email: str | None = None,
    resource: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Registra un evento de auditoria serializado con advisory lock y hash encadenado."""
    normalized_outcome = outcome.strip().upper()
    if normalized_outcome not in _VALID_OUTCOMES:
        raise ValueError(f"Resultado de auditoria invalido: {outcome!r}")

    bind = db.get_bind()
    if bind is None or bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(90210)"))

    latest_hash = db.execute(
        select(AuditLog.entry_hash).order_by(AuditLog.id.desc()).limit(1)
    ).scalar_one_or_none()
    prev_hash = latest_hash if latest_hash is not None else GENESIS_HASH

    event_timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    clean_ip = (ip_address or "127.0.0.1")[:64]
    clean_action = action[:64]
    clean_email = actor_email[:255] if actor_email is not None else None
    clean_resource = resource[:255] if resource is not None else None
    clean_details = _normalize_details(details)

    entry_hash = compute_audit_entry_hash(
        event_timestamp=event_timestamp,
        user_id=str(user_id) if user_id is not None else None,
        actor_email=clean_email,
        ip_address=clean_ip,
        action=clean_action,
        resource=clean_resource,
        outcome=normalized_outcome,
        details=clean_details,
        prev_hash=prev_hash,
    )

    entry = AuditLog(
        event_timestamp=event_timestamp,
        user_id=user_id,
        actor_email=clean_email,
        ip_address=clean_ip,
        action=clean_action,
        resource=clean_resource,
        outcome=normalized_outcome,
        details=clean_details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def verify_audit_chain(db: Session) -> dict[str, Any]:
    """Recorre todos los registros de auditoria y valida la integridad de la cadena SHA-256."""
    rows = db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    expected_prev = GENESIS_HASH
    last_hash = GENESIS_HASH

    for row in rows:
        if not hmac.compare_digest(row.prev_hash, expected_prev):
            return {
                "valid": False,
                "total_records": len(rows),
                "broken_at_id": int(row.id),
                "last_hash": last_hash,
                "message": (
                    f"Ruptura en la cadena de auditoria: prev_hash no coincide en el "
                    f"registro #{row.id}."
                ),
            }

        recomputed = compute_audit_entry_hash(
            event_timestamp=row.event_timestamp,
            user_id=str(row.user_id) if row.user_id is not None else None,
            actor_email=row.actor_email,
            ip_address=row.ip_address,
            action=row.action,
            resource=row.resource,
            outcome=row.outcome,
            details=row.details or {},
            prev_hash=row.prev_hash,
        )
        if not hmac.compare_digest(row.entry_hash, recomputed):
            return {
                "valid": False,
                "total_records": len(rows),
                "broken_at_id": int(row.id),
                "last_hash": last_hash,
                "message": (
                    f"Alteracion detectada en el contenido del registro de auditoria #{row.id}."
                ),
            }

        expected_prev = row.entry_hash
        last_hash = row.entry_hash

    message = (
        f"Cadena de auditoria integra: {len(rows)} registros verificados sin alteraciones."
        if rows
        else "Cadena de auditoria vacia en estado genesis integro."
    )
    return {
        "valid": True,
        "total_records": len(rows),
        "broken_at_id": None,
        "last_hash": last_hash,
        "message": message,
    }


def list_audit_logs(
    db: Session,
    limit: int = 100,
    action: str | None = None,
    outcome: str | None = None,
) -> list[AuditLog]:
    """Lista los registros de auditoria mas recientes con filtros opcionales."""
    safe_limit = max(1, min(limit, 500))
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome.strip().upper())
    stmt = stmt.order_by(AuditLog.id.desc()).limit(safe_limit)
    return list(db.execute(stmt).scalars().all())
