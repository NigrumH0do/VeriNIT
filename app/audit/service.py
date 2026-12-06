"""Servicio de auditoria inmutable con NIT cifrado y cadena SHA-256 (RNF-07, RNF-16, RNF-23)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any
import uuid

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.crypto import compute_blind_index, decrypt_field, encrypt_field
from app.core.models import AuditLog

GENESIS_HASH = "0" * 64

_AUDIT_CHAIN_ADVISORY_LOCK_ID = 90210
_ALLOWED_OUTCOMES = frozenset({"SUCCESS", "FAILURE", "DENIED"})

# Cualquier clave que contenga alguno de estos fragmentos se redacta (RNF-07)
_SENSITIVE_KEY_FRAGMENTS: tuple[str, ...] = (
    "password",
    "token",
    "secret",
    "authorization",
    "cookie",
    "totp",
    "backup_code",
    "key",
)

# Claves exactas de NIT que tampoco deben guardarse en texto plano en `details` (RNF-23)
_EXACT_PLAINTEXT_NIT_KEYS: frozenset[str] = frozenset({"nit", "raw_nit", "nit_plain"})

REDACTED_VALUE = "[REDACTED]"
NIT_SCRUB_PLACEHOLDER = "[NIT_ENCRYPTED]"


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in _EXACT_PLAINTEXT_NIT_KEYS:
        return True
    return any(fragment in lowered for fragment in _SENSITIVE_KEY_FRAGMENTS)


def _scrub_plaintext_nit(text_value: str, plaintext_nit: str | None) -> str:
    """Elimina cualquier aparicion en claro del NIT (con o sin digito verificador)."""
    if not plaintext_nit:
        return text_value
    cleaned_nit = plaintext_nit.strip()
    if not cleaned_nit:
        return text_value

    result = text_value.replace(cleaned_nit, NIT_SCRUB_PLACEHOLDER)
    base_digits = cleaned_nit.split("-", 1)[0].strip()
    if len(base_digits) >= 6 and base_digits != cleaned_nit:
        result = result.replace(base_digits, NIT_SCRUB_PLACEHOLDER)
    return result


def _sanitize_value(value: Any, *, plaintext_nit: str | None = None) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _scrub_plaintext_nit(value, plaintext_nit)
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray)):
        return REDACTED_VALUE
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                sanitized[key_str] = REDACTED_VALUE
            else:
                sanitized[key_str] = _sanitize_value(v, plaintext_nit=plaintext_nit)
        return sanitized
    if isinstance(value, (list, tuple, set)):
        return [_sanitize_value(item, plaintext_nit=plaintext_nit) for item in value]
    return _scrub_plaintext_nit(str(value), plaintext_nit)


def sanitize_details(
    details: dict[str, Any] | None,
    *,
    plaintext_nit: str | None = None,
) -> dict[str, Any]:
    """Redacta recursivamente credenciales/tokens/secretos y NIT en claro en `details`."""
    if details is None:
        return {}
    if not isinstance(details, dict):
        return {"value": _sanitize_value(details, plaintext_nit=plaintext_nit)}
    return _sanitize_value(details, plaintext_nit=plaintext_nit)


def _sanitize_resource(resource: str | None, *, plaintext_nit: str | None = None) -> str | None:
    if resource is None:
        return None
    cleaned = _scrub_plaintext_nit(str(resource).strip(), plaintext_nit)
    return cleaned[:255] if cleaned else None


def compute_audit_entry_hash(
    event_id: str,
    event_timestamp: str,
    user_id: str | None,
    actor_email: str | None,
    ip_address: str,
    action: str,
    resource: str | None,
    nit_blind_index: str | None,
    outcome: str,
    details: dict[str, Any],
    prev_hash: str,
) -> str:
    """Calcula el hash SHA-256 determinista del registro de auditoria encadenado."""
    canonical_record = {
        "event_id": str(event_id),
        "event_timestamp": event_timestamp,
        "user_id": str(user_id) if user_id is not None else None,
        "actor_email": actor_email,
        "ip_address": ip_address,
        "action": action,
        "resource": resource,
        "nit_blind_index": nit_blind_index,
        "outcome": outcome,
        "details": details if isinstance(details, dict) else {},
        "prev_hash": prev_hash,
    }
    canonical_json = json.dumps(
        canonical_record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def log_event(
    db: Session,
    *,
    action: str,
    outcome: str,
    ip_address: str,
    user_id: uuid.UUID | None = None,
    actor_email: str | None = None,
    resource: str | None = None,
    nit: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Registra un evento inmutable en `audit_logs` encadenado con SHA-256 y NIT cifrado."""
    normalized_outcome = outcome.strip().upper()
    if normalized_outcome not in _ALLOWED_OUTCOMES:
        raise ValueError(
            f"Outcome de auditoria invalido '{outcome}'. Valores permitidos: {sorted(_ALLOWED_OUTCOMES)}"
        )

    normalized_action = action.strip()[:64]
    if not normalized_action:
        raise ValueError("El campo 'action' de auditoria no puede estar vacio.")

    normalized_ip = (ip_address or "unknown").strip()[:64] or "unknown"
    normalized_email = actor_email.strip().lower()[:255] if isinstance(actor_email, str) and actor_email.strip() else None

    event_id = uuid.uuid4()
    now = datetime.now(timezone.utc)
    event_timestamp = now.isoformat()

    nit_clean: str | None = nit.strip() if isinstance(nit, str) and nit.strip() else None
    nit_blind_index: str | None = None
    nit_encrypted: str | None = None
    if nit_clean is not None:
        nit_blind_index = compute_blind_index(nit_clean)
        nit_encrypted = encrypt_field(
            nit_clean,
            table="audit_logs",
            column="nit_encrypted",
            row_id=str(event_id),
        )

    safe_resource = _sanitize_resource(resource, plaintext_nit=nit_clean)
    safe_details = sanitize_details(details, plaintext_nit=nit_clean)

    # Serializar escrituras en la cadena SHA-256 con lock transaccional PostgreSQL
    bind = db.get_bind()
    if bind is None or bind.dialect.name == "postgresql":
        db.execute(text(f"SELECT pg_advisory_xact_lock({_AUDIT_CHAIN_ADVISORY_LOCK_ID})"))

    last_hash_raw = db.execute(
        select(AuditLog.entry_hash).order_by(AuditLog.id.desc()).limit(1)
    ).scalar_one_or_none()
    prev_hash = last_hash_raw.strip() if isinstance(last_hash_raw, str) and last_hash_raw.strip() else GENESIS_HASH

    entry_hash = compute_audit_entry_hash(
        event_id=str(event_id),
        event_timestamp=event_timestamp,
        user_id=str(user_id) if user_id is not None else None,
        actor_email=normalized_email,
        ip_address=normalized_ip,
        action=normalized_action,
        resource=safe_resource,
        nit_blind_index=nit_blind_index,
        outcome=normalized_outcome,
        details=safe_details,
        prev_hash=prev_hash,
    )

    record = AuditLog(
        event_id=event_id,
        event_timestamp=event_timestamp,
        created_at=now,
        user_id=user_id,
        actor_email=normalized_email,
        ip_address=normalized_ip,
        action=normalized_action,
        resource=safe_resource,
        nit_blind_index=nit_blind_index,
        nit_encrypted=nit_encrypted,
        outcome=normalized_outcome,
        details=safe_details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def verify_audit_chain(db: Session) -> dict[str, Any]:
    """Recorre todos los registros de `audit_logs` por lotes y valida la cadena criptografica SHA-256."""
    scalar_result = db.execute(
        select(AuditLog).order_by(AuditLog.id.asc()).execution_options(yield_per=1000)
    ).scalars()
    rows = scalar_result if hasattr(scalar_result, "__iter__") else scalar_result.all()

    total_records = 0
    expected_prev_hash = GENESIS_HASH
    for row in rows:
        total_records += 1
        stored_prev = (row.prev_hash or "").strip()
        stored_entry = (row.entry_hash or "").strip()
        stored_blind_idx = row.nit_blind_index.strip() if isinstance(row.nit_blind_index, str) else None

        if not hmac.compare_digest(stored_prev, expected_prev_hash):
            return {
                "valid": False,
                "total_records": total_records,
                "broken_at_id": int(row.id),
                "last_hash": expected_prev_hash,
                "message": (
                    f"Ruptura de encadenamiento en registro ID #{row.id}: "
                    f"prev_hash no coincide con el registro anterior."
                ),
            }

        recomputed_hash = compute_audit_entry_hash(
            event_id=str(row.event_id),
            event_timestamp=row.event_timestamp,
            user_id=str(row.user_id) if row.user_id is not None else None,
            actor_email=row.actor_email,
            ip_address=row.ip_address,
            action=row.action,
            resource=row.resource,
            nit_blind_index=stored_blind_idx,
            outcome=row.outcome,
            details=row.details if isinstance(row.details, dict) else {},
            prev_hash=stored_prev,
        )

        if not hmac.compare_digest(stored_entry, recomputed_hash):
            return {
                "valid": False,
                "total_records": total_records,
                "broken_at_id": int(row.id),
                "last_hash": stored_entry,
                "message": (
                    f"Alteracion detectada en registro ID #{row.id}: "
                    f"el hash SHA-256 recalculado no coincide con entry_hash."
                ),
            }

        expected_prev_hash = stored_entry

    if total_records == 0:
        return {
            "valid": True,
            "total_records": 0,
            "broken_at_id": None,
            "last_hash": GENESIS_HASH,
            "message": "Bitacora de auditoria vacia: estado genesis valido.",
        }

    return {
        "valid": True,
        "total_records": total_records,
        "broken_at_id": None,
        "last_hash": expected_prev_hash,
        "message": f"Cadena SHA-256 integra: {total_records} registros verificados sin alteraciones.",
    }


def list_audit_logs(
    db: Session,
    limit: int = 100,
    action: str | None = None,
    outcome: str | None = None,
    decrypt_nit: bool = False,
) -> list[dict[str, Any]]:
    """Lista los eventos mas recientes de auditoria con descifrado opcional de NIT para admin."""
    safe_limit = max(1, min(int(limit), 1000))
    stmt = select(AuditLog)

    if action is not None and action.strip():
        stmt = stmt.where(func.upper(AuditLog.action) == action.strip().upper())

    if outcome is not None and outcome.strip():
        stmt = stmt.where(AuditLog.outcome == outcome.strip().upper())

    stmt = stmt.order_by(AuditLog.id.desc()).limit(safe_limit)
    rows = db.execute(stmt).scalars().all()

    results: list[dict[str, Any]] = []
    for row in rows:
        nit_plain: str | None = None
        if decrypt_nit and row.nit_encrypted:
            try:
                nit_plain = decrypt_field(
                    row.nit_encrypted,
                    table="audit_logs",
                    column="nit_encrypted",
                    row_id=str(row.event_id),
                )
            except ValueError:
                nit_plain = "[DECRYPT_ERROR]"

        results.append(
            {
                "id": int(row.id),
                "event_id": str(row.event_id),
                "event_timestamp": row.event_timestamp,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "user_id": str(row.user_id) if row.user_id is not None else None,
                "actor_email": row.actor_email,
                "ip_address": row.ip_address,
                "action": row.action,
                "resource": row.resource,
                "nit_blind_index": row.nit_blind_index.strip() if isinstance(row.nit_blind_index, str) else None,
                "nit": nit_plain,
                "outcome": row.outcome,
                "details": row.details if isinstance(row.details, dict) else {},
                "prev_hash": (row.prev_hash or "").strip(),
                "entry_hash": (row.entry_hash or "").strip(),
            }
        )

    return results
