"""Adaptador Nivel 1: SIC — Sanciones Impuestas en Firme (datos.gov.co).

Endpoint verificado (2026-12-06):
  https://www.datos.gov.co/resource/73dx-n59j.json
Consulta sanciones administrativas ejecutoriadas (en firme) impuestas por la
Superintendencia de Industria y Comercio (SIC) mediante coincidencia estricta
de razon social normalizada a traves del gateway seguro (RNF-09).
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any
from urllib.parse import urlencode

from app.core.config import get_settings
from app.sources.adapters.ofac_sdn import normalize_entity_name, strip_legal_suffixes
from app.sources.base import AlertaFuente, FuenteAdapter, ResultadoFuente
from app.sources.gateway import (
    CircuitOpenError,
    GatewayResponseError,
    SSRFBlockedError,
    secure_get_json,
)


def _clean_text(value: Any, max_len: int = 240) -> str:
    if value is None:
        return ""
    return " ".join(str(value).split()).strip()[:max_len]


def _parse_amount(value: Any) -> float:
    text = _clean_text(value, 64).replace("$", "").replace(" ", "")
    if not text:
        return 0.0
    cleaned = re.sub(r"[^0-9.,]", "", text)
    if not cleaned:
        return 0.0
    if cleaned.count(",") > 0 and cleaned.count(".") == 0:
        cleaned = cleaned.replace(",", ".")
    else:
        cleaned = cleaned.replace(",", "")
    try:
        return float(cleaned)
    except ValueError:
        return 0.0


def _normalize_date(value: Any) -> str | None:
    text = _clean_text(value, 32)
    if not text:
        return None
    if len(text) >= 10 and re.match(r"^\d{4}[/-]\d{2}[/-]\d{2}", text):
        return text[:10].replace("/", "-")
    return text[:20]


def _matches_sic_entity(multado: str, query_norm: str, query_core: str) -> bool:
    if len(query_core) < 4:
        return False
    # SIC suele registrar 'RAZON SOCIAL LTDA - SIGLA'; evaluar texto completo y segmento principal
    variants = [multado]
    if " - " in multado:
        variants.append(multado.split(" - ", 1)[0])
    for variant in variants:
        cand_norm = normalize_entity_name(variant)
        if not cand_norm:
            continue
        cand_core = strip_legal_suffixes(cand_norm)
        if len(cand_core) < 4:
            continue
        if cand_norm == query_norm or cand_core == query_core:
            return True
    return False


class SicAdapter(FuenteAdapter):
    """Consulta de sanciones en firme de la SIC en datos.gov.co (Socrata JSON)."""

    codigo: str = "sic"
    nombre: str = "SIC — Sanciones Impuestas en Firme (datos.gov.co)"
    nivel: int = 1
    url_base: str = "https://www.datos.gov.co/resource/73dx-n59j.json"

    def __init__(self) -> None:
        settings = get_settings()
        self.ttl_segundos = settings.source_cache_ttl_seconds
        self.max_stale_segundos = settings.source_max_stale_seconds

    async def fetch(
        self,
        nit: str,
        *,
        company_name: str | None = None,
    ) -> ResultadoFuente:
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        if not company_name:
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="sin_hallazgos",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=self.url_base,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado="Sin razon social resuelta en Fase 1 para cruzar sanciones en firme de la SIC.",
            )

        query_norm = normalize_entity_name(company_name)
        query_core = strip_legal_suffixes(query_norm)
        if len(query_core) < 4:
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="sin_hallazgos",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=self.url_base,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado="Razon social demasiado corta para busqueda segura por nombre en la SIC.",
            )

        params = {"$q": query_core[:120], "$limit": "25"}
        query_url = f"{self.url_base}?{urlencode(params)}"

        try:
            payload = await secure_get_json(
                self.url_base,
                source_name=self.codigo,
                params=params,
            )
        except CircuitOpenError:
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="no_disponible",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=query_url,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado="Circuit breaker abierto temporalmente para SIC.",
            )
        except (SSRFBlockedError, GatewayResponseError) as exc:
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="no_disponible",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=query_url,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado=f"No fue posible consultar SIC: {exc.__class__.__name__}.",
            )
        except Exception as exc:
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="no_disponible",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=query_url,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado=f"Error inesperado consultando SIC ({exc.__class__.__name__}).",
            )

        if not isinstance(payload, list):
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="no_disponible",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=query_url,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado="Formato inesperado en respuesta JSON de SIC.",
            )

        matched: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str]] = set()
        for rec in payload:
            if not isinstance(rec, dict):
                continue
            multado = _clean_text(rec.get("multado"), 200)
            if not _matches_sic_entity(multado, query_norm, query_core):
                continue
            dedup_key = (
                _clean_text(rec.get("radicado"), 64),
                _clean_text(rec.get("res_sancion"), 64),
            )
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            matched.append(rec)

        if not matched:
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="sin_hallazgos",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=query_url,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado="Sin sanciones en firme reportadas en la SIC para la razon social consultada.",
            )

        # Priorizar sanciones mas recientes primero
        matched.sort(key=lambda r: _normalize_date(r.get("fecha_emitida")) or "", reverse=True)

        alertas: list[AlertaFuente] = []
        for idx, rec in enumerate(matched[:10], start=1):
            multado = _clean_text(rec.get("multado"), 160) or company_name
            radicado = _clean_text(rec.get("radicado"), 64) or "N/D"
            res_sancion = _clean_text(rec.get("res_sancion"), 64) or f"SIN-RES-{idx}"
            conducta = _clean_text(rec.get("conducta"), 220) or "Infraccion sancionada por la SIC"
            sector = _clean_text(rec.get("sector"), 100)
            valor_raw = _clean_text(rec.get("valor"), 64)
            valor_num = _parse_amount(valor_raw)
            fecha_em = _normalize_date(rec.get("fecha_emitida"))

            is_high_fine = valor_num >= 50_000_000.0
            regla_id = "SIC-02" if is_high_fine else "SIC-01"
            puntaje = 45 if is_high_fine else 35
            if idx > 1:
                puntaje = min(puntaje, 15)

            partes = [
                f"Sancionado: {multado}",
                f"Resolucion SIC: {res_sancion}",
                f"Radicado: {radicado}",
                f"Conducta: {conducta}",
            ]
            if sector:
                partes.append(f"Sector: {sector}")
            if valor_num > 0:
                partes.append(f"Multa: COP {valor_num:,.0f}")
            partes.append(
                "Nota: coincidencia por razon social normalizada (el dataset abierto de la SIC "
                "no publica NIT; confirmar titularidad en la resolucion citada)."
            )

            alertas.append(
                AlertaFuente(
                    fuente=self.nombre,
                    titulo=f"Posible sancion en firme SIC (Res. {res_sancion})",
                    detalle=" | ".join(partes),
                    severidad="MEDIUM",
                    puntaje=puntaje,
                    regla_id=regla_id,
                    fecha_evento=fecha_em,
                    consultado_en=now_iso,
                    url_fuente=query_url,
                    coincidencia_tipo="homonimo_nombre",
                    referencia=f"SIC-{res_sancion}",
                )
            )

        return ResultadoFuente(
            fuente=self.nombre,
            codigo=self.codigo,
            estado="ok",
            alertas=alertas,
            consultado_en=now_iso,
            url_fuente=query_url,
            ttl_segundos=self.ttl_segundos,
            max_stale_segundos=self.max_stale_segundos,
            detalle_estado=(
                f"Se encontraron {len(alertas)} sancion(es) en firme de la SIC por coincidencia de razon social."
            ),
        )
