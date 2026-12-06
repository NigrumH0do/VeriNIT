"""Orquestador paralelo de fuentes OSINT con cache Redis y regla de frescura (RNF-17).

Coordina la ejecucion concurrente en dos fases:
1. Fase 1 (resolucion de entidad): RUES y SECOP II en paralelo para obtener
   razon social y estado mercantil/proveedor.
2. Fase 2 (sanciones y listas): Contraloria, SECOP I y OFAC SDN en paralelo,
   recibiendo `company_name` para detectar posibles homonimos.

Aplica cache-aside en Redis (`source_cache:{codigo}:{nit}`), control de frescura
RNF-17 (dato mas antiguo que `max_stale_segundos` -> `estado="desactualizado"` ⚪,
nunca 🟢) y degradacion fail-secure (excepciones -> `estado="no_disponible"` ⚪).
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import logging
from typing import Any

from app.core.config import get_settings
from app.core.redis_client import get_redis
from app.sources.adapters.contraloria import ContraloriaAdapter
from app.sources.adapters.ofac_sdn import OfacSdnAdapter
from app.sources.adapters.procuraduria_siri import ProcuraduriaSiriAdapter
from app.sources.adapters.rues import RuesAdapter
from app.sources.adapters.secop1 import Secop1Adapter
from app.sources.adapters.secop2 import Secop2Adapter
from app.sources.adapters.secop2_multas import Secop2MultasAdapter
from app.sources.adapters.sic import SicAdapter
from app.sources.adapters.simulated import build_simulated_adapters
from app.sources.base import FuenteAdapter, ResultadoFuente

logger = logging.getLogger("verinit.orchestrator")

_PHASE1_ENTITY_CODES = {"rues", "secop2"}
_CACHE_KEY_PREFIX = "source_cache"


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_iso_utc(raw_ts: str | None) -> datetime | None:
    if not raw_ts or not isinstance(raw_ts, str):
        return None
    cleaned = raw_ts.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        return _to_utc(datetime.fromisoformat(cleaned))
    except ValueError:
        return None


def _apply_freshness_rule(
    result: ResultadoFuente,
    *,
    now: datetime,
    adapter_max_stale: int,
) -> ResultadoFuente:
    """Aplica RNF-17: dato mas antiguo que `max_stale_segundos` pasa a `desactualizado` (⚪)."""
    if result.estado == "no_disponible":
        return result

    settings = get_settings()
    max_stale = int(
        result.max_stale_segundos
        or adapter_max_stale
        or settings.source_max_stale_seconds
    )
    consulted_dt = _parse_iso_utc(result.consultado_en)
    if consulted_dt is None:
        result.estado = "desactualizado"
        result.detalle_estado = (
            "Marca temporal de la fuente invalida o ausente; clasificada como desactualizada (RNF-17)."
        )
        return result

    age_seconds = (now - consulted_dt).total_seconds()
    if age_seconds > max_stale:
        result.estado = "desactualizado"
        result.detalle_estado = (
            f"Dato desactualizado (antiguedad {int(age_seconds)}s > maximo permitido "
            f"{max_stale}s; politica de frescura RNF-17)."
        )
    return result


def _cache_key(source_code: str, nit: str) -> str:
    return f"{_CACHE_KEY_PREFIX}:{source_code}:{nit}"


def _read_from_cache(source_code: str, nit: str) -> ResultadoFuente | None:
    try:
        client = get_redis()
        raw = client.get(_cache_key(source_code, nit))
        if not raw:
            return None
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return None
        result = ResultadoFuente.from_dict(parsed)
        result.desde_cache = True
        return result
    except Exception as exc:
        logger.debug("Cache Redis no disponible en lectura (%s): %s", source_code, exc.__class__.__name__)
        return None


def _write_to_cache(adapter: FuenteAdapter, nit: str, result: ResultadoFuente) -> None:
    if result.estado not in ("ok", "sin_hallazgos"):
        return
    try:
        settings = get_settings()
        ttl = max(
            1,
            int(result.ttl_segundos or adapter.ttl_segundos or settings.source_cache_ttl_seconds),
        )
        payload = json.dumps(result.to_dict(), ensure_ascii=False)
        client = get_redis()
        client.setex(_cache_key(adapter.codigo, nit), ttl, payload)
    except Exception as exc:
        logger.debug("Cache Redis no disponible en escritura (%s): %s", adapter.codigo, exc.__class__.__name__)


def get_default_adapters() -> list[FuenteAdapter]:
    """Devuelve los adaptadores activos segun `SOURCES_MODE` (`live` | `simulated`)."""
    mode = get_settings().sources_mode.strip().lower()
    if mode == "simulated":
        return list(build_simulated_adapters())
    return [
        RuesAdapter(),
        Secop2Adapter(),
        ContraloriaAdapter(),
        Secop1Adapter(),
        Secop2MultasAdapter(),
        SicAdapter(),
        ProcuraduriaSiriAdapter(),
        OfacSdnAdapter(),
    ]


async def _fetch_single_adapter(
    adapter: FuenteAdapter,
    nit: str,
    *,
    company_name: str | None,
    entity_context: dict[str, Any] | None,
    now: datetime,
    use_cache: bool,
) -> ResultadoFuente:
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    if use_cache:
        cached = await asyncio.to_thread(_read_from_cache, adapter.codigo, nit)
        if cached is not None:
            return _apply_freshness_rule(
                cached,
                now=now,
                adapter_max_stale=adapter.max_stale_segundos,
            )

    try:
        if getattr(adapter, "accepts_entity_context", False):
            result = await adapter.fetch(
                nit,
                company_name=company_name,
                entity_context=entity_context,
            )
        else:
            result = await adapter.fetch(nit, company_name=company_name)
    except Exception as exc:
        logger.warning(
            "Error en adaptador '%s' para consulta OSINT: %s",
            adapter.codigo,
            exc.__class__.__name__,
        )
        return ResultadoFuente(
            fuente=adapter.nombre or adapter.codigo,
            codigo=adapter.codigo,
            estado="no_disponible",
            alertas=[],
            consultado_en=now_iso,
            url_fuente=adapter.url_base,
            ttl_segundos=adapter.ttl_segundos,
            max_stale_segundos=adapter.max_stale_segundos,
            detalle_estado=f"Fuente no disponible por error de ejecucion ({exc.__class__.__name__}).",
        )

    if not isinstance(result, ResultadoFuente):
        return ResultadoFuente(
            fuente=adapter.nombre or adapter.codigo,
            codigo=adapter.codigo,
            estado="no_disponible",
            alertas=[],
            consultado_en=now_iso,
            url_fuente=adapter.url_base,
            ttl_segundos=adapter.ttl_segundos,
            max_stale_segundos=adapter.max_stale_segundos,
            detalle_estado="Contrato de respuesta invalido en adaptador.",
        )

    result = _apply_freshness_rule(
        result,
        now=now,
        adapter_max_stale=adapter.max_stale_segundos,
    )

    if use_cache and result.estado in ("ok", "sin_hallazgos"):
        await asyncio.to_thread(_write_to_cache, adapter, nit, result)

    return result


def _merge_entity_info(nit: str, results: list[ResultadoFuente]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    # Prioridad: RUES primero, luego SECOP II, luego cualquier otra fuente con entidad
    priority_order = sorted(
        results,
        key=lambda r: 0 if r.codigo == "rues" else (1 if r.codigo == "secop2" else 2),
    )
    for res in priority_order:
        if not isinstance(res.entidad, dict):
            continue
        for key, value in res.entidad.items():
            if value is not None and value != "" and not merged.get(key):
                merged[key] = value

    legal_name = merged.get("legal_name")
    return {
        "nit": nit,
        "legal_name": legal_name or f"Entidad NIT {nit}",
        "resolved": bool(legal_name),
        "sector": merged.get("sector") or "No reportado en fuentes publicas",
        "city": merged.get("city") or "Colombia",
        "registration_status": merged.get("registration_status") or "No verificado en RUES",
        "founded_year": merged.get("founded_year"),
        "camara_comercio": merged.get("camara_comercio"),
        "matricula": merged.get("matricula"),
        "ultimo_ano_renovado": merged.get("ultimo_ano_renovado"),
    }


def _extract_legal_rep_context(results: list[ResultadoFuente]) -> dict[str, Any]:
    for res in results:
        if res.codigo == "rues" and isinstance(res.entidad, dict):
            doc_type = res.entidad.get("_legal_rep_doc_type")
            doc_number = res.entidad.get("_legal_rep_doc_number")
            if doc_type or doc_number:
                return {"doc_type": doc_type, "doc_number": doc_number}
    return {}


def _public_source_dict(res: ResultadoFuente) -> dict[str, Any]:
    """Serializa ResultadoFuente excluyendo campos internos prefijados con '_' (Ley 1581)."""
    data = res.to_dict()
    if isinstance(data.get("entidad"), dict):
        data["entidad"] = {
            k: v for k, v in data["entidad"].items() if not str(k).startswith("_")
        }
    return data


async def query_all_sources(
    nit: str,
    *,
    adapters: list[FuenteAdapter] | None = None,
    now: datetime | None = None,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Ejecuta todas las fuentes OSINT en paralelo con cache, frescura y degradacion fail-secure."""
    effective_now = _to_utc(now or datetime.now(timezone.utc))
    now_iso = effective_now.strftime("%Y-%m-%dT%H:%M:%SZ")
    active_adapters = list(adapters) if adapters is not None else get_default_adapters()

    indexed_phase1: list[tuple[int, FuenteAdapter]] = []
    indexed_phase2: list[tuple[int, FuenteAdapter]] = []
    for idx, adapter in enumerate(active_adapters):
        if adapter.codigo in _PHASE1_ENTITY_CODES:
            indexed_phase1.append((idx, adapter))
        else:
            indexed_phase2.append((idx, adapter))

    results_by_index: dict[int, ResultadoFuente] = {}

    def _safe_exception_result(adapter: FuenteAdapter, exc: BaseException) -> ResultadoFuente:
        return ResultadoFuente(
            fuente=adapter.nombre or adapter.codigo,
            codigo=adapter.codigo,
            estado="no_disponible",
            alertas=[],
            consultado_en=now_iso,
            url_fuente=adapter.url_base,
            ttl_segundos=adapter.ttl_segundos,
            max_stale_segundos=adapter.max_stale_segundos,
            detalle_estado=f"Fuente no disponible por excepcion ({exc.__class__.__name__}).",
        )

    # Fase 1: Resolucion paralela de entidad (RUES + SECOP II)
    if indexed_phase1:
        phase1_raw = await asyncio.gather(
            *(
                _fetch_single_adapter(
                    adapter,
                    nit,
                    company_name=None,
                    entity_context=None,
                    now=effective_now,
                    use_cache=use_cache,
                )
                for _idx, adapter in indexed_phase1
            ),
            return_exceptions=True,
        )
        for (idx, adapter), outcome in zip(indexed_phase1, phase1_raw, strict=True):
            if isinstance(outcome, BaseException):
                results_by_index[idx] = _safe_exception_result(adapter, outcome)
            else:
                results_by_index[idx] = outcome

    phase1_results = list(results_by_index.values())
    preliminary_entity = _merge_entity_info(nit, phase1_results)
    resolved_company_name = (
        preliminary_entity["legal_name"] if preliminary_entity.get("resolved") else None
    )
    legal_rep_context = _extract_legal_rep_context(phase1_results)

    # Fase 2: Sanciones y listas internacionales en paralelo (con razon social y contexto RL)
    if indexed_phase2:
        phase2_raw = await asyncio.gather(
            *(
                _fetch_single_adapter(
                    adapter,
                    nit,
                    company_name=resolved_company_name,
                    entity_context=legal_rep_context,
                    now=effective_now,
                    use_cache=use_cache,
                )
                for _idx, adapter in indexed_phase2
            ),
            return_exceptions=True,
        )
        for (idx, adapter), outcome in zip(indexed_phase2, phase2_raw, strict=True):
            if isinstance(outcome, BaseException):
                results_by_index[idx] = _safe_exception_result(adapter, outcome)
            else:
                results_by_index[idx] = outcome

    ordered_results = [results_by_index[i] for i in range(len(active_adapters))]
    entity_info = _merge_entity_info(nit, ordered_results)

    return {
        "nit": nit,
        "entity": entity_info,
        "sources": [_public_source_dict(res) for res in ordered_results],
        "queried_at": now_iso,
    }
