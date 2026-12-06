"""Sembrado idempotente de datos iniciales para demo y pruebas de VeriNIT (RNF-02, RNF-05, RNF-07, RNF-23)."""

from __future__ import annotations

import asyncio
import concurrent.futures
from datetime import datetime, timezone
import hashlib
import logging
from typing import Any
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.service import log_event
from app.auth.totp import generate_backup_codes
from app.core.crypto import encrypt_field, hash_password
from app.core.database import SessionLocal
from app.core.models import AuditLog, Report, SanctionEntry, SourceSyncRun, User
from app.services.report_service import create_report
from app.sources.adapters.ofac_sdn import OFAC_SDN_URL, normalize_entity_name
from app.sources.adapters.simulated import build_simulated_adapters

logger = logging.getLogger("verinit.seed")

# Usuarios demo con contrasenas >= 12 caracteres y secretos TOTP Base32 validos.
# Los secretos TOTP se almacenan siempre cifrados con AES-256-GCM + AAD en BD (RNF-23).
DEMO_USERS: list[tuple[str, str, str, str, str]] = [
    ("admin@verinit.local", "AdminVeriNIT#2026", "admin", "Laura Mendoza", "JBSWY3DPEHPK3PXP"),
    ("analista1@verinit.local", "Analista1#VeriNIT26", "user", "Carlos Rojas", "NB2W45DFOIZA45DF"),
    ("analista2@verinit.local", "Analista2#VeriNIT26", "user", "Sofia Navarro", "MZXW6YTBOI4W45DF"),
]

_SEED_OFAC_ENTRIES: list[dict[str, Any]] = [
    {
        "external_id": "SEED-OFAC-1001",
        "entity_type": "Entity",
        "name": "Minera y Dragados del Darien S.A.",
        "id_numbers": ["900300402-1", "900300402"],
        "programs": ["SDNTK"],
        "remarks": "Registro semilla de demostracion offline para pruebas de coincidencia exacta NIT.",
    },
    {
        "external_id": "SEED-OFAC-1002",
        "entity_type": "Entity",
        "name": "Grupo Financiero Pacifico Sur S.A.S.",
        "id_numbers": ["900300404-4", "900300404"],
        "programs": ["SDNT"],
        "remarks": "Registro semilla de demostracion offline para pruebas de riesgo alto.",
    },
    {
        "external_id": "SEED-OFAC-1003",
        "entity_type": "Entity",
        "name": "Inversiones Portuarias del Magdalena",
        "id_numbers": [],
        "programs": ["SDNT"],
        "remarks": "Registro semilla sin NIT para demostracion de advertencia de posible homonimo.",
    },
]


def _seed_initial_report_sync(db: Session, user: User, nit: str) -> None:
    """Genera un informe inicial cifrado usando adaptadores simulados sin depender de red."""
    adapters = build_simulated_adapters()

    async def _create_with_current_session() -> None:
        await create_report(db, user, nit, adapters=adapters, use_cache=False)

    async def _create_with_dedicated_session(user_id: uuid.UUID) -> None:
        worker_db = SessionLocal()
        try:
            worker_user = worker_db.get(User, user_id)
            if worker_user is not None:
                await create_report(worker_db, worker_user, nit, adapters=adapters, use_cache=False)
        finally:
            worker_db.close()

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        asyncio.run(_create_with_current_session())
        return

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(asyncio.run, _create_with_dedicated_session(user.id)).result()


def seed_database(db: Session) -> None:
    """Puebla de forma idempotente usuarios demo, lista OFAC semilla, informes iniciales y evento genesis."""
    users_by_email: dict[str, User] = {}

    # 1. Usuarios demo con Argon2id, secreto TOTP cifrado con AES-256-GCM y 6 codigos de respaldo
    for email, password, role, full_name, totp_secret in DEMO_USERS:
        clean_email = email.strip().lower()
        existing = db.scalar(select(User).where(User.email == clean_email))
        if existing is not None:
            users_by_email[clean_email] = existing
            continue

        user_id = uuid.uuid4()
        totp_encrypted = encrypt_field(
            totp_secret,
            table="users",
            column="totp_secret_encrypted",
            row_id=str(user_id),
        )
        _plain_codes, backup_hashes = generate_backup_codes(6)

        user = User(
            id=user_id,
            email=clean_email,
            full_name=full_name,
            password_hash=hash_password(password),
            role=role,
            is_active=True,
            totp_enabled=True,
            totp_secret_encrypted=totp_encrypted,
            backup_codes_hashes=backup_hashes,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        users_by_email[clean_email] = user
        logger.info("Usuario demo creado en sembrado inicial: role=%s", role)

    # 2. Registros semilla OFAC SDN para operacion offline inmediata
    sanctions_count = db.scalar(select(func.count(SanctionEntry.id))) or 0
    if sanctions_count == 0:
        now = datetime.now(timezone.utc)
        for item in _SEED_OFAC_ENTRIES:
            db.add(
                SanctionEntry(
                    source_name="ofac_sdn",
                    external_id=item["external_id"],
                    entity_type=item["entity_type"],
                    name=item["name"],
                    normalized_name=normalize_entity_name(item["name"]),
                    id_numbers=item["id_numbers"],
                    programs=item["programs"],
                    remarks=item["remarks"],
                    source_url=OFAC_SDN_URL,
                    synced_at=now,
                )
            )
        seed_fingerprint = hashlib.sha256(b"verinit-ofac-sdn-seed-v1").hexdigest()
        db.add(
            SourceSyncRun(
                source_name="ofac_sdn",
                status="SUCCESS",
                checksum_sha256=seed_fingerprint,
                record_count=len(_SEED_OFAC_ENTRIES),
                byte_size=1024,
                reason="Semilla inicial local OFAC SDN para demostracion offline.",
                synced_at=now,
            )
        )
        db.commit()

    # 3. Informes iniciales cifrados para analista1 y analista2 (demo inmediata y pruebas anti-IDOR)
    initial_report_specs = (
        ("analista1@verinit.local", "900100201-8"),
        ("analista2@verinit.local", "900300401-2"),
    )
    for email, nit in initial_report_specs:
        owner = users_by_email.get(email)
        if owner is None:
            continue
        existing_reports = (
            db.scalar(select(func.count(Report.id)).where(Report.owner_id == owner.id)) or 0
        )
        if existing_reports == 0:
            _seed_initial_report_sync(db, owner, nit)

    # 4. Evento genesis en bitacora de auditoria encadenada SHA-256
    audit_count = db.scalar(select(func.count(AuditLog.id))) or 0
    if audit_count == 0:
        log_event(
            db,
            action="SYSTEM_SEED",
            outcome="SUCCESS",
            ip_address="127.0.0.1",
            resource="system:seed",
            details={
                "demo_users_seeded": len(DEMO_USERS),
                "ofac_seed_entries": len(_SEED_OFAC_ENTRIES),
            },
        )
