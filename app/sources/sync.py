"""Sincronizacion periodica de la lista OFAC SDN con validacion de integridad (RNF-16).

Descarga `SDN.XML` exclusivamente por el gateway seguro anti-SSRF (`secure_get_bytes`),
verifica tamano, checksum SHA-256 en tiempo constante, parseo seguro con `defusedxml`
(bloquea XXE y billion laughs) y estructura `<sdnList>` antes de reemplazar
atomicamente `sanctions_entries`. Si cualquier validacion falla, registra un
`SourceSyncRun(status="REJECTED")` y preserva intacta la ultima lista valida.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import logging
import re
from typing import Any
import xml.etree.ElementTree as StdET

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.core.models import SanctionEntry, SourceSyncRun
from app.sources.adapters.ofac_sdn import OFAC_SDN_URL, normalize_entity_name
from app.sources.gateway import (
    CircuitOpenError,
    GatewayResponseError,
    SSRFBlockedError,
    parse_safe_xml,
    secure_get_bytes,
)

logger = logging.getLogger("verinit.sync")

_OFAC_SOURCE_NAME = "ofac_sdn"
_MIN_XML_BYTES = 64
_NON_DIGITS_RE = re.compile(r"\D+")

_scheduler: AsyncIOScheduler | None = None


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _child_text(elem: StdET.Element, local_name: str) -> str:
    for child in elem:
        if _local_tag(child.tag) == local_name and child.text:
            return " ".join(child.text.split()).strip()
    return ""


def _parse_ofac_entries(root: StdET.Element, synced_at: datetime) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for child in root:
        if _local_tag(child.tag) != "sdnEntry":
            continue

        uid = _child_text(child, "uid")
        sdn_type = _child_text(child, "sdnType") or "Entity"
        last_name = _child_text(child, "lastName")
        first_name = _child_text(child, "firstName")
        remarks = _child_text(child, "remarks") or None

        full_name = f"{first_name} {last_name}".strip() if first_name else last_name
        if not uid or not full_name:
            continue

        programs: list[str] = []
        id_numbers: list[str] = []
        seen_ids: set[str] = set()

        for sub in child:
            sub_tag = _local_tag(sub.tag)
            if sub_tag == "programList":
                for prog in sub:
                    if _local_tag(prog.tag) == "program" and prog.text:
                        prog_val = prog.text.strip()
                        if prog_val and prog_val not in programs:
                            programs.append(prog_val)
            elif sub_tag == "idList":
                for id_node in sub:
                    if _local_tag(id_node.tag) != "id":
                        continue
                    id_num = _child_text(id_node, "idNumber")
                    if not id_num:
                        continue
                    if id_num not in seen_ids:
                        seen_ids.add(id_num)
                        id_numbers.append(id_num)
                    digits = _NON_DIGITS_RE.sub("", id_num)
                    if len(digits) >= 6 and digits not in seen_ids:
                        seen_ids.add(digits)
                        id_numbers.append(digits)

        entries.append(
            {
                "source_name": _OFAC_SOURCE_NAME,
                "external_id": uid[:128],
                "entity_type": sdn_type[:64],
                "name": full_name[:512],
                "normalized_name": normalize_entity_name(full_name)[:512],
                "id_numbers": id_numbers,
                "programs": programs,
                "remarks": remarks,
                "source_url": OFAC_SDN_URL,
                "synced_at": synced_at,
            }
        )
    return entries


def _record_sync_failure(
    db: Session,
    *,
    status: str,
    reason: str,
    checksum_sha256: str | None = None,
    record_count: int = 0,
    byte_size: int = 0,
) -> SourceSyncRun:
    run = SourceSyncRun(
        source_name=_OFAC_SOURCE_NAME,
        status=status,
        checksum_sha256=checksum_sha256,
        record_count=record_count,
        byte_size=byte_size,
        reason=reason[:1000],
        synced_at=datetime.now(timezone.utc),
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


async def sync_ofac_sdn_list(
    db: Session,
    *,
    raw_xml_bytes: bytes | None = None,
    expected_sha256: str | None = None,
    min_records: int = 1,
    max_bytes: int | None = None,
) -> SourceSyncRun:
    """Descarga/valida OFAC SDN XML y actualiza `sanctions_entries` atomicamente (RNF-16)."""
    settings = get_settings()
    effective_max_bytes = (
        int(max_bytes) if max_bytes is not None else int(settings.outbound_max_response_bytes)
    )

    xml_bytes = raw_xml_bytes
    if xml_bytes is None:
        try:
            xml_bytes = await secure_get_bytes(
                OFAC_SDN_URL,
                source_name=_OFAC_SOURCE_NAME,
                expected_content_types=("text/xml", "application/xml"),
                max_bytes=effective_max_bytes,
                timeout=max(30.0, float(settings.outbound_timeout_seconds)),
            )
        except (SSRFBlockedError, CircuitOpenError, GatewayResponseError) as exc:
            logger.warning("Fallo descarga OFAC SDN: %s", exc)
            return _record_sync_failure(
                db,
                status="FAILED",
                reason=f"Error descargando lista OFAC SDN: {exc}",
            )
        except Exception as exc:
            logger.warning("Error inesperado descargando OFAC SDN: %s", exc.__class__.__name__)
            return _record_sync_failure(
                db,
                status="FAILED",
                reason=f"Error inesperado descargando OFAC SDN ({exc.__class__.__name__}).",
            )

    if not isinstance(xml_bytes, (bytes, bytearray)):
        return _record_sync_failure(
            db,
            status="REJECTED",
            reason="El payload XML recibido no corresponde a bytes validos.",
        )

    payload_bytes = bytes(xml_bytes)
    byte_size = len(payload_bytes)
    actual_sha256 = hashlib.sha256(payload_bytes).hexdigest()

    # 1. Validacion estricta de tamano (evita archivos vacios/truncados o desbordados)
    if byte_size < _MIN_XML_BYTES or byte_size > effective_max_bytes:
        return _record_sync_failure(
            db,
            status="REJECTED",
            checksum_sha256=actual_sha256,
            byte_size=byte_size,
            reason=(
                f"Tamano anomalo de archivo XML: {byte_size} bytes "
                f"(permitido: {_MIN_XML_BYTES}..{effective_max_bytes})."
            ),
        )

    # 2. Validacion de checksum SHA-256 en tiempo constante (si se provee)
    if expected_sha256 is not None:
        expected_clean = expected_sha256.strip().lower()
        if not hmac.compare_digest(actual_sha256.lower(), expected_clean):
            return _record_sync_failure(
                db,
                status="REJECTED",
                checksum_sha256=actual_sha256,
                byte_size=byte_size,
                reason="Checksum SHA-256 no coincide con el valor esperado.",
            )

    # 3. Parseo seguro con defusedxml (anti-XXE, anti-DTD, anti-billion-laughs)
    try:
        root = parse_safe_xml(payload_bytes)
    except Exception as exc:
        return _record_sync_failure(
            db,
            status="REJECTED",
            checksum_sha256=actual_sha256,
            byte_size=byte_size,
            reason=f"XML invalido o rechazado por defusedxml ({exc.__class__.__name__}): {exc}",
        )

    # 4. Validacion del nodo raiz <sdnList>
    root_tag = _local_tag(root.tag)
    if root_tag != "sdnList":
        return _record_sync_failure(
            db,
            status="REJECTED",
            checksum_sha256=actual_sha256,
            byte_size=byte_size,
            reason=f"Estructura XML invalida: nodo raiz esperado <sdnList>, recibido <{root_tag}>.",
        )

    # 5. Extraccion y validacion de numero minimo de registros
    synced_at = datetime.now(timezone.utc)
    parsed_entries = _parse_ofac_entries(root, synced_at)
    if len(parsed_entries) < max(1, int(min_records)):
        return _record_sync_failure(
            db,
            status="REJECTED",
            checksum_sha256=actual_sha256,
            record_count=len(parsed_entries),
            byte_size=byte_size,
            reason=(
                f"Numero de registros insuficiente: {len(parsed_entries)} "
                f"(minimo requerido: {min_records})."
            ),
        )

    # 6. Reemplazo atomico de `sanctions_entries` + registro `SourceSyncRun(SUCCESS)`
    try:
        db.execute(delete(SanctionEntry).where(SanctionEntry.source_name == _OFAC_SOURCE_NAME))
        if parsed_entries:
            db.bulk_insert_mappings(SanctionEntry, parsed_entries)

        run = SourceSyncRun(
            source_name=_OFAC_SOURCE_NAME,
            status="SUCCESS",
            checksum_sha256=actual_sha256,
            record_count=len(parsed_entries),
            byte_size=byte_size,
            reason="Sincronizacion OFAC SDN validada y aplicada atomicamente.",
            synced_at=synced_at,
        )
        db.add(run)
        db.commit()
        db.refresh(run)
        logger.info(
            "OFAC SDN sincronizada exitosamente: %d registros, %d bytes, sha256=%s",
            run.record_count,
            run.byte_size,
            actual_sha256[:16],
        )
        return run
    except Exception as exc:
        db.rollback()
        logger.exception("Error persistiendo sincronizacion OFAC SDN: %s", exc.__class__.__name__)
        return _record_sync_failure(
            db,
            status="FAILED",
            checksum_sha256=actual_sha256,
            byte_size=byte_size,
            reason=f"Error al persistir lista OFAC SDN ({exc.__class__.__name__}).",
        )


async def _scheduled_ofac_sync_job() -> None:
    db = SessionLocal()
    try:
        await sync_ofac_sdn_list(db)
    except Exception as exc:
        logger.warning("Fallo job programado de sincronizacion OFAC: %s", exc.__class__.__name__)
    finally:
        db.close()


def start_scheduler(*, run_immediately: bool = False) -> AsyncIOScheduler:
    """Inicia APScheduler dentro del proceso FastAPI para sincronizar OFAC SDN."""
    global _scheduler
    if _scheduler is not None and _scheduler.running:
        return _scheduler

    settings = get_settings()
    interval_hours = max(1, int(settings.ofac_sync_interval_hours))

    scheduler = AsyncIOScheduler(timezone="UTC")
    job_kwargs: dict[str, Any] = {
        "id": "ofac_sdn_periodic_sync",
        "replace_existing": True,
        "max_instances": 1,
        "coalesce": True,
    }
    if run_immediately:
        job_kwargs["next_run_time"] = datetime.now(timezone.utc)

    scheduler.add_job(
        _scheduled_ofac_sync_job,
        trigger="interval",
        hours=interval_hours,
        **job_kwargs,
    )
    scheduler.start()
    _scheduler = scheduler
    logger.info("APScheduler iniciado: sincronizacion OFAC SDN cada %d hora(s).", interval_hours)
    return scheduler


def stop_scheduler() -> None:
    """Detiene limpiamente el scheduler en segundo plano al cerrar la aplicacion."""
    global _scheduler
    if _scheduler is not None:
        try:
            if _scheduler.running:
                _scheduler.shutdown(wait=False)
        except Exception as exc:
            logger.warning("Error deteniendo APScheduler: %s", exc.__class__.__name__)
        finally:
            _scheduler = None
