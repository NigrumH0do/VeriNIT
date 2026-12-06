"""Adaptador Nivel 1: OFAC SDN — US Treasury Consolidated Sanctions List (local DB).

Fuente verificada (2026-12-06):
  https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML
Modo: sincronizacion periodica local en `sanctions_entries` (ver `app/sources/sync.py`).
Consulta localmente por NIT exacto (`exacta_nit`, HIGH, 85 pts) y por nombre
normalizado (`homonimo_nombre`, MEDIUM, 35 pts con advertencia explicita).
Verifica frescura contra `source_sync_runs` (RNF-17): si la lista supera
`max_stale_segundos`, reporta `estado="desactualizado"` (⚪, nunca 🟢).
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
import re
import unicodedata

from sqlalchemy import Text, cast, or_, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.core.models import SanctionEntry, SourceSyncRun
from app.sources.base import AlertaFuente, FuenteAdapter, ResultadoFuente

OFAC_SDN_URL = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML"

_NON_DIGITS_RE = re.compile(r"\D+")
_NON_ALNUM_RE = re.compile(r"[^A-Z0-9]+")
_LEGAL_SUFFIX_PATTERNS = (
    r"\bS\s+A\s+S\b",
    r"\bSAS\b",
    r"\bS\s+A\b",
    r"\bSA\b",
    r"\bE\s+S\s+P\b",
    r"\bESP\b",
    r"\bLTDA\b",
    r"\bLIMITADA\b",
    r"\bS\s+EN\s+C\b",
    r"\bS\s+R\s+L\b",
    r"\bSRL\b",
    r"\bE\s+U\b",
    r"\bINC\b",
    r"\bLLC\b",
    r"\bCORP\b",
    r"\bCORPORATION\b",
    r"\bLTD\b",
    r"\bCO\b",
    r"\bCOMPANY\b",
)
_LEGAL_SUFFIX_RE = re.compile(
    r"(?:\s+(?:" + "|".join(_LEGAL_SUFFIX_PATTERNS) + r"))+\s*$"
)


def normalize_entity_name(name: str) -> str:
    """Normaliza una razon social para busqueda consistente (sin tildes, mayusculas)."""
    if not name:
        return ""
    decomposed = unicodedata.normalize("NFKD", str(name))
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    upper = stripped.upper()
    return _NON_ALNUM_RE.sub(" ", upper).strip()


def strip_legal_suffixes(normalized_name: str) -> str:
    """Remueve sufijos societarios comunes al final para mejorar deteccion de homonimos."""
    if not normalized_name:
        return ""
    cleaned = _LEGAL_SUFFIX_RE.sub("", normalized_name).strip()
    return cleaned or normalized_name


def _extract_nit_parts(nit: str) -> tuple[str, str]:
    raw_base = nit.split("-", 1)[0].strip()
    nit_base = _NON_DIGITS_RE.sub("", raw_base)
    nit_full_digits = _NON_DIGITS_RE.sub("", nit)
    if not nit_base.isascii() or not nit_base.isdigit() or not (6 <= len(nit_base) <= 10):
        raise ValueError("NIT invalido para consulta local en OFAC SDN.")
    return nit_base, nit_full_digits


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _entry_matches_nit(entry: SanctionEntry, nit: str, nit_base: str, nit_full_digits: str) -> bool:
    targets = {nit_base, nit_full_digits}
    nit_upper = nit.strip().upper()
    for raw_id in entry.id_numbers or []:
        raw_str = str(raw_id).strip()
        if not raw_str:
            continue
        if raw_str.upper() == nit_upper:
            return True
        id_digits = _NON_DIGITS_RE.sub("", raw_str)
        if id_digits and id_digits in targets:
            return True
    return False


def _entry_matches_homonym(entry_norm_name: str, query_norm: str, query_core: str) -> bool:
    if not entry_norm_name or not query_core:
        return False
    entry_core = strip_legal_suffixes(entry_norm_name)
    if entry_norm_name == query_norm or entry_core == query_core:
        return True
    query_tokens = [tok for tok in query_core.split() if len(tok) >= 3]
    entry_tokens = set(tok for tok in entry_core.split() if len(tok) >= 3)
    if len(query_tokens) >= 2 and set(query_tokens).issubset(entry_tokens):
        return True
    if len(query_core) >= 8 and query_core in entry_core:
        return True
    return False


class OfacSdnAdapter(FuenteAdapter):
    """Consulta local contra PostgreSQL (`sanctions_entries`) de la lista OFAC SDN."""

    codigo: str = "ofac_sdn"
    nombre: str = "OFAC SDN — US Treasury Consolidated Sanctions List"
    nivel: int = 1
    url_base: str = OFAC_SDN_URL

    def __init__(
        self,
        *,
        db_session_factory: Callable[[], Session] | None = None,
        now_provider: Callable[[], datetime] | None = None,
        max_stale_segundos: int | None = None,
    ) -> None:
        settings = get_settings()
        self._session_factory = db_session_factory or SessionLocal
        self._now_provider = now_provider or (lambda: datetime.now(timezone.utc))
        self.ttl_segundos = settings.source_cache_ttl_seconds
        self.max_stale_segundos = (
            int(max_stale_segundos)
            if max_stale_segundos is not None
            else int(settings.source_max_stale_seconds)
        )

    async def fetch(
        self,
        nit: str,
        *,
        company_name: str | None = None,
        db: Session | None = None,
        now: datetime | None = None,
    ) -> ResultadoFuente:
        current_now = _to_utc(now or self._now_provider())
        now_iso = current_now.strftime("%Y-%m-%dT%H:%M:%SZ")

        try:
            nit_base, nit_full_digits = _extract_nit_parts(nit)
        except ValueError as exc:
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="no_disponible",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=self.url_base,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado=str(exc),
            )

        owns_session = db is None
        session = db if db is not None else self._session_factory()
        try:
            last_run = session.execute(
                select(SourceSyncRun)
                .where(
                    SourceSyncRun.source_name == self.codigo,
                    SourceSyncRun.status == "SUCCESS",
                )
                .order_by(SourceSyncRun.synced_at.desc(), SourceSyncRun.id.desc())
                .limit(1)
            ).scalar_one_or_none()

            if last_run is None:
                return ResultadoFuente(
                    fuente=self.nombre,
                    codigo=self.codigo,
                    estado="no_disponible",
                    alertas=[],
                    consultado_en=now_iso,
                    url_fuente=self.url_base,
                    ttl_segundos=self.ttl_segundos,
                    max_stale_segundos=self.max_stale_segundos,
                    detalle_estado="Lista OFAC SDN sin sincronizacion exitosa previa en base de datos.",
                )

            synced_at = _to_utc(last_run.synced_at)
            synced_iso = synced_at.strftime("%Y-%m-%dT%H:%M:%SZ")
            age_seconds = (current_now - synced_at).total_seconds()

            if age_seconds > self.max_stale_segundos:
                return ResultadoFuente(
                    fuente=self.nombre,
                    codigo=self.codigo,
                    estado="desactualizado",
                    alertas=[],
                    consultado_en=synced_iso,
                    url_fuente=self.url_base,
                    ttl_segundos=self.ttl_segundos,
                    max_stale_segundos=self.max_stale_segundos,
                    detalle_estado=(
                        f"Lista OFAC SDN desactualizada (ultima sincronizacion hace "
                        f"{int(age_seconds)}s; maximo permitido {self.max_stale_segundos}s)."
                    ),
                )

            alertas: list[AlertaFuente] = []
            matched_external_ids: set[str] = set()

            # 1. Coincidencia exacta por NIT en id_numbers
            id_candidates = session.execute(
                select(SanctionEntry)
                .where(
                    SanctionEntry.source_name == self.codigo,
                    cast(SanctionEntry.id_numbers, Text).ilike(f"%{nit_base}%"),
                )
                .limit(50)
            ).scalars().all()

            for entry in id_candidates:
                if _entry_matches_nit(entry, nit, nit_base, nit_full_digits):
                    matched_external_ids.add(entry.external_id)
                    programs_txt = ", ".join(entry.programs or []) or "OFAC SDN"
                    remarks_txt = f" Observaciones: {entry.remarks[:200]}" if entry.remarks else ""
                    alertas.append(
                        AlertaFuente(
                            fuente=self.nombre,
                            titulo=f"Coincidencia exacta por NIT en lista OFAC SDN: {entry.name}",
                            detalle=(
                                f"La entidad '{entry.name}' (UID {entry.external_id}, tipo "
                                f"{entry.entity_type}) coincide exactamente con el NIT {nit_base} "
                                f"en los programas: {programs_txt}.{remarks_txt}"
                            ),
                            severidad="HIGH",
                            puntaje=85,
                            regla_id="OFAC-NIT-01",
                            fecha_evento=synced_iso[:10],
                            consultado_en=synced_iso,
                            url_fuente=entry.source_url or self.url_base,
                            coincidencia_tipo="exacta_nit",
                            referencia=f"OFAC-UID-{entry.external_id}",
                        )
                    )

            # 2. Coincidencia por nombre normalizado (posible homonimo — advertencia clara)
            if company_name:
                query_norm = normalize_entity_name(company_name)
                query_core = strip_legal_suffixes(query_norm)
                if len(query_core) >= 4:
                    name_candidates = session.execute(
                        select(SanctionEntry)
                        .where(
                            SanctionEntry.source_name == self.codigo,
                            or_(
                                SanctionEntry.normalized_name == query_norm,
                                SanctionEntry.normalized_name == query_core,
                                SanctionEntry.normalized_name.ilike(f"%{query_core}%"),
                            ),
                        )
                        .limit(25)
                    ).scalars().all()

                    homonym_count = 0
                    for entry in name_candidates:
                        if entry.external_id in matched_external_ids:
                            continue
                        if not _entry_matches_homonym(entry.normalized_name, query_norm, query_core):
                            continue
                        matched_external_ids.add(entry.external_id)
                        homonym_count += 1
                        programs_txt = ", ".join(entry.programs or []) or "OFAC SDN"
                        alertas.append(
                            AlertaFuente(
                                fuente=self.nombre,
                                titulo=f"Posible homonimo por razon social en OFAC SDN: {entry.name}",
                                detalle=(
                                    f"ADVERTENCIA DE POSIBLE HOMONIMO: coincidencia unicamente por "
                                    f"nombre normalizado ('{company_name}' vs '{entry.name}', UID "
                                    f"{entry.external_id}). No se confirmo coincidencia por NIT; "
                                    f"requiere validacion manual antes de afirmar vinculacion. "
                                    f"Programas: {programs_txt}."
                                ),
                                severidad="MEDIUM",
                                puntaje=35,
                                regla_id="OFAC-HOMONIMO-01",
                                fecha_evento=synced_iso[:10],
                                consultado_en=synced_iso,
                                url_fuente=entry.source_url or self.url_base,
                                coincidencia_tipo="homonimo_nombre",
                                referencia=f"OFAC-UID-{entry.external_id}",
                            )
                        )
                        if homonym_count >= 5:
                            break

            if alertas:
                return ResultadoFuente(
                    fuente=self.nombre,
                    codigo=self.codigo,
                    estado="ok",
                    alertas=alertas,
                    consultado_en=synced_iso,
                    url_fuente=self.url_base,
                    ttl_segundos=self.ttl_segundos,
                    max_stale_segundos=self.max_stale_segundos,
                    detalle_estado=(
                        f"Lista OFAC SDN consultada localmente ({last_run.record_count} registros); "
                        f"{len(alertas)} alerta(s) generada(s)."
                    ),
                )

            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="sin_hallazgos",
                alertas=[],
                consultado_en=synced_iso,
                url_fuente=self.url_base,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado=(
                    f"Sin coincidencias en lista OFAC SDN sincronizada "
                    f"({last_run.record_count} registros verificados)."
                ),
            )
        except Exception as exc:
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="no_disponible",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=self.url_base,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado=f"Error consultando lista local OFAC SDN ({exc.__class__.__name__}).",
            )
        finally:
            if owns_session:
                session.close()
