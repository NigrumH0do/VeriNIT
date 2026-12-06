"""Servicio de generacion, firma digital, consulta segura (anti-IDOR) y exportacion de informes."""

from datetime import datetime, timezone
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Report, User
from app.security.ed25519 import sign_payload
from app.services.risk_engine import evaluate_company


def create_report(db: Session, user: User, validated_nit: str) -> Report:
    """Genera un informe de riesgo empresarial firmado con Ed25519 y lo persiste en BD."""
    report_id = uuid.uuid4()
    generated_at = datetime.now(timezone.utc)
    evaluation = evaluate_company(db, validated_nit)

    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "report_id": str(report_id),
        "generated_at": generated_at.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "issuer": "VeriNIT",
        "requested_by": {
            "user_id": str(user.id),
            "email": user.email,
            "full_name": user.full_name,
        },
        "company": {
            "nit": evaluation["nit"],
            "legal_name": evaluation["legal_name"],
            "sector": evaluation["sector"],
            "city": evaluation["city"],
            "registration_status": evaluation["registration_status"],
            "founded_year": evaluation["founded_year"],
            "catalog_match": evaluation["catalog_match"],
        },
        "assessment": {
            "risk_score": evaluation["risk_score"],
            "risk_level": evaluation["risk_level"],
            "risk_label": evaluation["risk_label"],
            "recommendation": evaluation["recommendation"],
            "summary": evaluation["summary"],
        },
        "sources": evaluation["sources"],
    }

    canonical_payload, payload_sha256, signature_b64, public_key_fingerprint = sign_payload(payload)

    report = Report(
        id=report_id,
        owner_id=user.id,
        nit=evaluation["nit"],
        company_name=evaluation["legal_name"],
        risk_score=evaluation["risk_score"],
        risk_level=evaluation["risk_level"],
        payload_json=payload,
        canonical_payload=canonical_payload,
        payload_sha256=payload_sha256,
        signature_b64=signature_b64,
        public_key_fingerprint=public_key_fingerprint,
        created_at=generated_at,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report


def list_user_reports(db: Session, user: User, limit: int = 50) -> list[Report]:
    """Lista los informes propios del usuario ordenados del mas reciente al mas antiguo."""
    safe_limit = max(1, min(limit, 200))
    stmt = (
        select(Report)
        .where(Report.owner_id == user.id)
        .order_by(Report.created_at.desc())
        .limit(safe_limit)
    )
    return list(db.execute(stmt).scalars().all())


def get_report_for_user(
    db: Session,
    report_id: uuid.UUID,
    user: User,
) -> tuple[Report | None, bool]:
    """Recupera un informe aplicando control estricto de propiedad (anti-IDOR).

    Retorna:
      - (None, False) si el informe no existe.
      - (None, True)  si el informe existe pero pertenece a otro usuario (acceso prohibido).
      - (report, False) si el usuario es propietario del informe.
    """
    report = db.get(Report, report_id)
    if report is None:
        return None, False
    if report.owner_id != user.id:
        return None, True
    return report, False


def export_signed_envelope(report: Report) -> dict[str, Any]:
    """Construye el sobre JSON verifiable (payload + integrity) de un informe firmado."""
    return {
        "payload": report.payload_json,
        "integrity": {
            "algorithm": "Ed25519",
            "hash_algorithm": "SHA-256",
            "sha256": report.payload_sha256,
            "signature": report.signature_b64,
            "public_key_fingerprint": report.public_key_fingerprint,
        },
    }
