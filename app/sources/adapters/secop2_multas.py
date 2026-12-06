"""Adaptador Nivel 1: SECOP II — Multas y Sanciones (datos.gov.co).

Endpoint verificado (2026-12-06):
  https://www.datos.gov.co/resource/it5q-hg94.json
Consulta sanciones contractuales publicadas oficialmente en SECOP II (solo estado
'Publicado por el administrador de la plataforma'; descarta borradores, rechazados
y pendientes de aprobacion) mediante el gateway seguro (RNF-09).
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

_PUBLISHED_STATE = "Publicado por el administrador de la plataforma"
_PUBLISHED_STATE_NORM = "PUBLICADO POR EL ADMINISTRADOR DE LA PLATAFORMA"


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


def _matches_provider_name(candidate_name: str, query_norm: str, query_core: str) -> bool:
    cand_norm = normalize_entity_name(candidate_name)
    if not cand_norm:
        return False
    cand_core = strip_legal_suffixes(cand_norm)
    if len(query_core) < 4 or len(cand_core) < 4:
        return False
    return cand_norm == query_norm or cand_core == query_core


class Secop2MultasAdapter(FuenteAdapter):
    """Consulta de multas y sanciones publicadas en SECOP II (datos.gov.co)."""

    codigo: str = "secop2_multas"
    nombre: str = "SECOP II — Multas y Sanciones (datos.gov.co)"
    nivel: int = 1
    url_base: str = "https://www.datos.gov.co/resource/it5q-hg94.json"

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
                detalle_estado="Sin razon social resuelta en Fase 1 para cruzar multas publicadas en SECOP II.",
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
                detalle_estado="Razon social demasiado corta para busqueda segura por nombre en SECOP II Multas.",
            )

        params = {
            "$q": query_core[:120],
            "estado": _PUBLISHED_STATE,
            "$limit": "25",
        }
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
                detalle_estado="Circuit breaker abierto temporalmente para SECOP II Multas.",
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
                detalle_estado=f"No fue posible consultar SECOP II Multas: {exc.__class__.__name__}.",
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
                detalle_estado=f"Error inesperado consultando SECOP II Multas ({exc.__class__.__name__}).",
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
                detalle_estado="Formato inesperado en respuesta JSON de SECOP II Multas.",
            )

        matched: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str, str, str]] = set()
        for rec in payload:
            if not isinstance(rec, dict):
                continue
            estado_norm = normalize_entity_name(_clean_text(rec.get("estado"), 120))
            if estado_norm != _PUBLISHED_STATE_NORM:
                continue
            prov_name = _clean_text(rec.get("nombre_proveedor_objeto_de"), 200)
            if not _matches_provider_name(prov_name, query_norm, query_core):
                continue
            dedup_key = (
                _clean_text(rec.get("numero_de_acto"), 80),
                _clean_text(rec.get("id_contrato"), 80),
                _clean_text(rec.get("fecha_evento"), 32),
                _clean_text(rec.get("valor"), 64),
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
                detalle_estado="Sin multas ni sanciones publicadas en SECOP II para la razon social consultada.",
            )

        alertas: list[AlertaFuente] = []
        for idx, rec in enumerate(matched[:10], start=1):
            prov_name = _clean_text(rec.get("nombre_proveedor_objeto_de"), 160) or company_name
            entidad_pub = _clean_text(rec.get("nombre_entidad_creadora"), 160) or "Entidad estatal"
            tipo_sancion = _clean_text(rec.get("tipo_de_sancion"), 80) or "Sancion"
            acto = _clean_text(rec.get("numero_de_acto"), 80) or f"SIN-ACTO-{idx}"
            contrato = _clean_text(rec.get("id_contrato"), 80) or "N/D"
            valor_raw = _clean_text(rec.get("valor"), 64)
            valor_num = _parse_amount(valor_raw)
            fecha_ev = _normalize_date(rec.get("fecha_evento"))

            tipo_norm = normalize_entity_name(tipo_sancion)
            is_elevated = valor_num >= 50_000_000.0 or any(
                kw in tipo_norm for kw in ("CADUCIDAD", "INHABILIDAD")
            )
            regla_id = "SECOP2-MULTA-02" if is_elevated else "SECOP2-MULTA-01"
            puntaje = 45 if is_elevated else 35
            if idx > 1:
                puntaje = min(puntaje, 15)

            partes = [
                f"Proveedor reportado: {prov_name}",
                f"Entidad: {entidad_pub}",
                f"Tipo: {tipo_sancion}",
                f"Acto: {acto}",
                f"Contrato: {contrato}",
            ]
            if valor_num > 0:
                partes.append(f"Valor: COP {valor_num:,.0f}")
            partes.append(
                "Nota: coincidencia por razon social normalizada (el dataset abierto SECOP II Multas "
                "no publica NIT directo; validar el acto administrativo antes de concluir)."
            )

            alertas.append(
                AlertaFuente(
                    fuente=self.nombre,
                    titulo=f"Posible sancion publicada en SECOP II ({tipo_sancion} · Acto {acto})",
                    detalle=" | ".join(partes),
                    severidad="MEDIUM",
                    puntaje=puntaje,
                    regla_id=regla_id,
                    fecha_evento=fecha_ev,
                    consultado_en=now_iso,
                    url_fuente=query_url,
                    coincidencia_tipo="homonimo_nombre",
                    referencia=f"SECOP2M-{acto}",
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
                f"Se encontraron {len(alertas)} sancion(es) publicada(s) en SECOP II por coincidencia de razon social."
            ),
        )
