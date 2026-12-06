"""Inicializacion idempotente de catalogo de empresas, usuarios demo, informes y auditoria."""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import AuditLog, Company, Report, User
from app.security.argon2 import hash_password
from app.services.audit_service import log_event
from app.services.report_service import create_report
from app.services.risk_engine import SEED_COMPANIES

_DEMO_USERS: tuple[tuple[str, str, str, str], ...] = (
    ("admin@verinit.local", "AdminVeriNIT#2026", "admin", "Laura Mendoza"),
    ("analista1@verinit.local", "Analista1#VeriNIT26", "user", "Carlos Rojas"),
    ("analista2@verinit.local", "Analista2#VeriNIT26", "user", "Sofía Navarro"),
)

_INITIAL_REPORTS: tuple[tuple[str, str], ...] = (
    ("analista1@verinit.local", "900100201-8"),
    ("analista2@verinit.local", "900300401-2"),
)


def seed_database(db: Session) -> None:
    """Siembra de forma idempotente empresas, usuarios demo, informes iniciales y evento genesis."""
    # 1. Catalogo de 15 empresas colombianas
    existing_nits = set(db.execute(select(Company.nit)).scalars().all())
    added_companies = 0
    for company_data in SEED_COMPANIES:
        if company_data["nit"] not in existing_nits:
            db.add(Company(**company_data))
            added_companies += 1
    if added_companies:
        db.commit()

    # 2. Usuarios demo con hashes Argon2id
    users_by_email: dict[str, User] = {}
    for email, raw_password, role, full_name in _DEMO_USERS:
        user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if user is None:
            user = User(
                email=email,
                full_name=full_name,
                password_hash=hash_password(raw_password),
                role=role,
                is_active=True,
                totp_enabled=False,
                backup_codes_hashes=[],
            )
            db.add(user)
            db.commit()
            db.refresh(user)
        users_by_email[email] = user

    # 3. Informes firmados iniciales (1 por cada analista si no tiene informes)
    created_reports = 0
    for email, nit in _INITIAL_REPORTS:
        owner = users_by_email.get(email)
        if owner is None:
            continue
        report_count = db.execute(
            select(func.count(Report.id)).where(Report.owner_id == owner.id)
        ).scalar_one()
        if int(report_count) == 0:
            create_report(db=db, user=owner, validated_nit=nit)
            created_reports += 1

    # 4. Evento inicial de auditoria SYSTEM_SEED si la bitacora esta vacia
    audit_count = db.execute(select(func.count(AuditLog.id))).scalar_one()
    if int(audit_count) == 0:
        log_event(
            db,
            action="SYSTEM_SEED",
            outcome="SUCCESS",
            ip_address="127.0.0.1",
            actor_email="system@verinit.local",
            resource="database",
            details={
                "seeded_companies": len(SEED_COMPANIES),
                "demo_users": len(_DEMO_USERS),
                "initial_reports_created": created_reports,
            },
        )
