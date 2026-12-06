"""Servicio de informes OSINT cifrados en reposo con firma digital Ed25519 (RNF-11, RNF-16, RNF-23).

Ningun NIT, razon social ni payload de informe se almacena en texto plano en PostgreSQL:
- Cifrado autenticado AES-256-GCM con AAD `reports|<columna>|<report_id>`.
- Busqueda por NIT sin descifrar mediante blind index HMAC-SHA256 (`nit_blind_index`).
- Firma digital Ed25519 + SHA-256 sobre payload JSON canonico.
- Control estricto anti-IDOR por propietario (`owner_id == user.id`).
- Soporte de rotacion de claves de cifrado en reposo (`reencrypt_all_reports`).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.crypto import (
    compute_blind_index,
    decrypt_field,
    encrypt_field,
    get_token_key_id,
    reencrypt_field,
    sign_payload,
)
from app.core.models import Report, User
from app.scoring.engine import evaluate_scoring
from app.sources.base import FuenteAdapter
from app.sources.orchestrator import query_all_sources


@dataclass(slots=True)
class DecryptedReport:
    """Vista en memoria de un informe descifrado y autenticado con AES-256-GCM."""

    id: uuid.UUID
    owner_id: uuid.UUID
    nit: str
    company_name: str
    risk_score: int
    risk_level: str
    payload_json: dict[str, Any]
    payload_sha256: str
    signature_b64: str
    public_key_fingerprint: str
    encryption_key_id: str
    created_at: datetime

    def to_dict(self) -> dict[str, Any]:
        """Serializa el informe descifrado para respuestas JSON de la API."""
        return {
            "id": str(self.id),
            "owner_id": str(self.owner_id),
            "nit": self.nit,
            "company_name": self.company_name,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "payload_json": self.payload_json,
            "payload_sha256": self.payload_sha256,
            "signature_b64": self.signature_b64,
            "public_key_fingerprint": self.public_key_fingerprint,
            "encryption_key_id": self.encryption_key_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


async def create_report(
    db: Session,
    user: User,
    validated_nit: str,
    *,
    adapters: list[FuenteAdapter] | None = None,
    now: datetime | None = None,
    use_cache: bool = True,
) -> DecryptedReport:
    """Consulta fuentes OSINT, calcula scoring, firma con Ed25519 y persiste cifrado con AES-256-GCM."""
    effective_now = _ensure_utc(now)
    report_id = uuid.uuid4()
    row_id = str(report_id)

    source_bundle = await query_all_sources(
        validated_nit,
        adapters=adapters,
        now=effective_now,
        use_cache=use_cache,
    )
    scored = evaluate_scoring(
        validated_nit,
        source_bundle["entity"],
        source_bundle["sources"],
    )

    generated_at = effective_now.strftime("%Y-%m-%dT%H:%M:%SZ")
    company = scored["company"]
    company_name = str(company.get("legal_name") or f"Entidad NIT {validated_nit}")

    payload: dict[str, Any] = {
        "schema_version": scored.get("schema_version", "2.0"),
        "report_id": row_id,
        "generated_at": generated_at,
        "requested_by": {
            "user_id": str(user.id),
            "email": user.email,
            "full_name": user.full_name,
        },
        "nit": validated_nit,
        "company": company,
        "assessment": scored["assessment"],
        "sources": scored["sources"],
        "alerts": scored["alerts"],
        "homonym_warnings": scored.get("homonym_warnings", []),
        "disclaimer": scored["disclaimer"],
    }

    canonical_payload, sha256_hex, sig_b64, pub_fp = sign_payload(payload)

    nit_encrypted = encrypt_field(
        validated_nit,
        table="reports",
        column="nit_encrypted",
        row_id=row_id,
    )
    company_name_encrypted = encrypt_field(
        company_name,
        table="reports",
        column="company_name_encrypted",
        row_id=row_id,
    )
    payload_encrypted = encrypt_field(
        canonical_payload,
        table="reports",
        column="payload_encrypted",
        row_id=row_id,
    )
    encryption_key_id = get_token_key_id(payload_encrypted)
    nit_blind_index = compute_blind_index(validated_nit)

    record = Report(
        id=report_id,
        owner_id=user.id,
        nit_blind_index=nit_blind_index,
        nit_encrypted=nit_encrypted,
        company_name_encrypted=company_name_encrypted,
        payload_encrypted=payload_encrypted,
        encryption_key_id=encryption_key_id,
        risk_score=int(scored["assessment"]["risk_score"]),
        risk_level=str(scored["assessment"]["risk_level"]),
        payload_sha256=sha256_hex,
        signature_b64=sig_b64,
        public_key_fingerprint=pub_fp,
        created_at=effective_now,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return DecryptedReport(
        id=record.id,
        owner_id=record.owner_id,
        nit=validated_nit,
        company_name=company_name,
        risk_score=int(record.risk_score),
        risk_level=str(record.risk_level),
        payload_json=payload,
        payload_sha256=record.payload_sha256.strip(),
        signature_b64=record.signature_b64.strip(),
        public_key_fingerprint=record.public_key_fingerprint.strip(),
        encryption_key_id=record.encryption_key_id.strip(),
        created_at=record.created_at,
    )


def decrypt_report(
    report: Report,
    *,
    keys: dict[str, bytes] | None = None,
) -> DecryptedReport:
    """Descifra los 3 campos sensibles de un informe verificando AAD y etiqueta GCM."""
    row_id = str(report.id)
    nit = decrypt_field(
        report.nit_encrypted,
        table="reports",
        column="nit_encrypted",
        row_id=row_id,
        keys=keys,
    )
    company_name = decrypt_field(
        report.company_name_encrypted,
        table="reports",
        column="company_name_encrypted",
        row_id=row_id,
        keys=keys,
    )
    payload_raw = decrypt_field(
        report.payload_encrypted,
        table="reports",
        column="payload_encrypted",
        row_id=row_id,
        keys=keys,
    )
    payload_json = json.loads(payload_raw)
    if not isinstance(payload_json, dict):
        raise ValueError("El payload descifrado del informe no corresponde a un objeto JSON valido.")

    return DecryptedReport(
        id=report.id,
        owner_id=report.owner_id,
        nit=nit,
        company_name=company_name,
        risk_score=int(report.risk_score),
        risk_level=str(report.risk_level),
        payload_json=payload_json,
        payload_sha256=(report.payload_sha256 or "").strip(),
        signature_b64=(report.signature_b64 or "").strip(),
        public_key_fingerprint=(report.public_key_fingerprint or "").strip(),
        encryption_key_id=(report.encryption_key_id or "").strip(),
        created_at=report.created_at,
    )


def list_user_reports(
    db: Session,
    user: User,
    limit: int = 50,
    nit_filter: str | None = None,
) -> list[DecryptedReport]:
    """Lista los informes propios del usuario; filtra por blind index HMAC-SHA256 si se indica NIT."""
    safe_limit = max(1, min(int(limit), 200))
    stmt = select(Report).where(Report.owner_id == user.id)

    if nit_filter is not None and nit_filter.strip():
        blind_idx = compute_blind_index(nit_filter.strip())
        stmt = stmt.where(Report.nit_blind_index == blind_idx)

    stmt = stmt.order_by(Report.created_at.desc()).limit(safe_limit)
    rows = db.scalars(stmt).all()
    return [decrypt_report(row) for row in rows]


def get_report_for_user(
    db: Session,
    report_id: uuid.UUID,
    user: User,
) -> tuple[DecryptedReport | None, bool]:
    """Obtiene un informe con control anti-IDOR estricto (`(None, True)` si pertenece a otro usuario)."""
    report = db.get(Report, report_id)
    if report is None:
        return None, False
    if report.owner_id != user.id:
        return None, True
    return decrypt_report(report), False


def export_signed_envelope(rep: DecryptedReport) -> dict[str, Any]:
    """Construye el sobre JSON portable verificable con SHA-256 + Ed25519."""
    return {
        "payload": rep.payload_json,
        "integrity": {
            "algorithm": "Ed25519",
            "sha256": rep.payload_sha256,
            "signature": rep.signature_b64,
            "public_key_fingerprint": rep.public_key_fingerprint,
        },
    }


def reencrypt_all_reports(
    db: Session,
    target_key_id: str,
    keys: dict[str, bytes] | None = None,
) -> int:
    """Rota la clave de cifrado AES-256-GCM de todos los informes hacia `target_key_id` (RNF-23)."""
    target_kid = target_key_id.strip()
    if not target_kid:
        raise ValueError("El parametro target_key_id no puede estar vacio.")

    rows = db.scalars(select(Report).order_by(Report.created_at.asc())).all()
    rotated = 0
    try:
        for report in rows:
            row_id = str(report.id)
            already_rotated = (
                report.encryption_key_id == target_kid
                and get_token_key_id(report.nit_encrypted) == target_kid
                and get_token_key_id(report.company_name_encrypted) == target_kid
                and get_token_key_id(report.payload_encrypted) == target_kid
            )
            if already_rotated:
                continue

            report.nit_encrypted = reencrypt_field(
                report.nit_encrypted,
                table="reports",
                column="nit_encrypted",
                row_id=row_id,
                target_key_id=target_kid,
                keys=keys,
            )
            report.company_name_encrypted = reencrypt_field(
                report.company_name_encrypted,
                table="reports",
                column="company_name_encrypted",
                row_id=row_id,
                target_key_id=target_kid,
                keys=keys,
            )
            report.payload_encrypted = reencrypt_field(
                report.payload_encrypted,
                table="reports",
                column="payload_encrypted",
                row_id=row_id,
                target_key_id=target_kid,
                keys=keys,
            )
            report.encryption_key_id = target_kid
            rotated += 1

        db.commit()
    except Exception:
        db.rollback()
        raise

    return rotated
