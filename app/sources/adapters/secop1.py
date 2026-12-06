"""Adaptador Nivel 1: SECOP I — Multas y Sanciones Contractuales (datos.gov.co).

Endpoint verificado (2026-12-06):
  https://www.datos.gov.co/resource/4n4q-k399.json
Consulta multas y sanciones a contratistas estatales por NIT base mediante el
gateway de salida seguro (RNF-09).
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any
from urllib.parse import urlencode

from app.core.config import get_settings
from app.core.validators import calculate_check_digit
from app.sources.base import AlertaFuente, FuenteAdapter, ResultadoFuente
from app.sources.gateway import (
    CircuitOpenError,
    GatewayResponseError,
    SSRFBlockedError,
    secure_get_json,
)

_NON_DIGITS_RE = re.compile(r"\D+")


def _extract_nit_variants(nit: str) -> list[str]:
    parts = nit.split("-", 1)
    digits = _NON_DIGITS_RE.sub("", parts[0].strip())
    if not digits.isascii() or not digits.isdigit() or not (6 <= len(digits) <= 10):
        raise ValueError("NIT invalido para consulta en SECOP I.")
    variants = [digits]
    dv = _NON_DIGITS_RE.sub("", parts[1].strip()) if len(parts) == 2 else ""
    if len(dv) == 1 and dv.isascii() and dv.isdigit():
        full = f"{digits}{dv}"
        if full not in variants:
            variants.append(full)
    elif len(digits) <= 9:
        full = f"{digits}{calculate_check_digit(digits)}"
        if full not in variants:
            variants.append(full)
    return variants


def _clean_text(value: Any, max_len: int = 240) -> str:
    if value is None:
        return ""
    return " ".join(str(value).split()).strip()[:max_len]


def _parse_amount(value: Any) -> float:
    text = _clean_text(value, 64).replace("$", "").replace(" ", "")
    if not text:
        return 0.0
    # Soportar formatos numericos simples de Socrata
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
    if len(text) >= 10 and re.match(r"^\d{4}-\d{2}-\d{2}", text):
        return text[:10]
    return text[:20]


class Secop1Adapter(FuenteAdapter):
    """Consulta de multas y sanciones contractuales SECOP I en datos.gov.co."""

    codigo: str = "secop1"
    nombre: str = "SECOP I — Multas y Sanciones Contractuales (datos.gov.co)"
    nivel: int = 1
    url_base: str = "https://www.datos.gov.co/resource/4n4q-k399.json"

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

        try:
            nit_variants = _extract_nit_variants(nit)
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

        nit_base = nit_variants[0]
        query_url = f"{self.url_base}?{urlencode({'documento_contratista': nit_base, '$limit': '10'})}"
        records: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str, str, str]] = set()
        matched_url: str | None = None

        for candidate in nit_variants:
            params = {"documento_contratista": candidate, "$limit": "10"}
            candidate_url = f"{self.url_base}?{urlencode(params)}"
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
                    url_fuente=candidate_url,
                    ttl_segundos=self.ttl_segundos,
                    max_stale_segundos=self.max_stale_segundos,
                    detalle_estado="Circuit breaker abierto temporalmente para SECOP I.",
                )
            except (SSRFBlockedError, GatewayResponseError) as exc:
                return ResultadoFuente(
                    fuente=self.nombre,
                    codigo=self.codigo,
                    estado="no_disponible",
                    alertas=[],
                    consultado_en=now_iso,
                    url_fuente=candidate_url,
                    ttl_segundos=self.ttl_segundos,
                    max_stale_segundos=self.max_stale_segundos,
                    detalle_estado=f"No fue posible consultar SECOP I: {exc.__class__.__name__}.",
                )
            except Exception as exc:
                return ResultadoFuente(
                    fuente=self.nombre,
                    codigo=self.codigo,
                    estado="no_disponible",
                    alertas=[],
                    consultado_en=now_iso,
                    url_fuente=candidate_url,
                    ttl_segundos=self.ttl_segundos,
                    max_stale_segundos=self.max_stale_segundos,
                    detalle_estado=f"Error inesperado consultando SECOP I ({exc.__class__.__name__}).",
                )

            if not isinstance(payload, list):
                return ResultadoFuente(
                    fuente=self.nombre,
                    codigo=self.codigo,
                    estado="no_disponible",
                    alertas=[],
                    consultado_en=now_iso,
                    url_fuente=candidate_url,
                    ttl_segundos=self.ttl_segundos,
                    max_stale_segundos=self.max_stale_segundos,
                    detalle_estado="Formato inesperado en respuesta JSON de SECOP I.",
                )

            for rec in payload:
                if not isinstance(rec, dict):
                    continue
                dedup_key = (
                    _clean_text(rec.get("numero_de_resolucion"), 80),
                    _clean_text(rec.get("numero_de_contrato"), 80),
                    _clean_text(rec.get("fecha_de_firmeza"), 32),
                    _clean_text(rec.get("valor_sancion"), 64),
                )
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)
                records.append(rec)
                if matched_url is None:
                    matched_url = candidate_url

        if matched_url is not None:
            query_url = matched_url

        if not records:
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="sin_hallazgos",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=query_url,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado="Sin multas ni sanciones contractuales reportadas en SECOP I.",
            )

        alertas: list[AlertaFuente] = []
        for idx, rec in enumerate(records[:10], start=1):
            entidad_pub = _clean_text(rec.get("nombre_entidad"), 160) or "Entidad contratante"
            nit_entidad = _clean_text(rec.get("nit_entidad"), 32)
            municipio = _clean_text(rec.get("municipio"), 80)
            resolucion = _clean_text(rec.get("numero_de_resolucion"), 80) or f"SIN-RES-{idx}"
            contrato = _clean_text(rec.get("numero_de_contrato"), 80) or "N/D"
            contratista = _clean_text(rec.get("nombre_contratista"), 160) or nit
            valor_raw = _clean_text(rec.get("valor_sancion"), 64)
            valor_num = _parse_amount(valor_raw)
            fecha_pub = _normalize_date(rec.get("fecha_de_publicacion"))
            fecha_firmeza = _normalize_date(rec.get("fecha_de_firmeza"))

            is_high = valor_num >= 50_000_000.0
            severidad = "HIGH" if is_high else "MEDIUM"
            regla_id = "SECOP1-02" if is_high else "SECOP1-01"
            puntaje = 45 if is_high else 35
            if idx > 1:
                puntaje = min(puntaje, 15)

            detalle_parts = [
                f"Contratista: {contratista}",
                f"Entidad sancionadora: {entidad_pub}"
                + (f" (NIT {nit_entidad})" if nit_entidad else ""),
                f"Contrato: {contrato}",
                f"Resolucion: {resolucion}",
            ]
            if municipio:
                detalle_parts.append(f"Municipio: {municipio}")
            if valor_raw:
                detalle_parts.append(f"Valor sancion: COP {valor_raw}")
            if fecha_firmeza:
                detalle_parts.append(f"Firmeza: {fecha_firmeza}")

            alertas.append(
                AlertaFuente(
                    fuente=self.nombre,
                    titulo=f"Multa o sancion contractual SECOP I (Res. {resolucion})",
                    detalle=" | ".join(detalle_parts),
                    severidad=severidad,
                    puntaje=puntaje,
                    regla_id=regla_id,
                    fecha_evento=fecha_firmeza or fecha_pub,
                    consultado_en=now_iso,
                    url_fuente=query_url,
                    coincidencia_tipo="exacta_nit",
                    referencia=f"SECOP1-{resolucion}",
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
            detalle_estado=f"Se encontraron {len(alertas)} multa(s) o sancion(es) en SECOP I.",
        )
