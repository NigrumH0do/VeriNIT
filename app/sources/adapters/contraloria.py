"""Adaptador Nivel 1: Contraloria General — Responsabilidad Fiscal y Sanciones (datos.gov.co).

Endpoint verificado (2026-12-06):
  https://www.datos.gov.co/resource/jr8e-e8tu.json
Consulta registros de sanciones y multas fiscales por NIT base usando el gateway
de salida seguro (RNF-09).
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any
from urllib.parse import urlencode

from app.core.config import get_settings
from app.sources.base import AlertaFuente, FuenteAdapter, ResultadoFuente
from app.sources.gateway import (
    CircuitOpenError,
    GatewayResponseError,
    SSRFBlockedError,
    secure_get_json,
)

_NON_DIGITS_RE = re.compile(r"\D+")


def _extract_nit_base(nit: str) -> str:
    raw_base = nit.split("-", 1)[0].strip()
    digits = _NON_DIGITS_RE.sub("", raw_base)
    if not digits.isascii() or not digits.isdigit() or not (6 <= len(digits) <= 10):
        raise ValueError("NIT invalido para consulta en Contraloria.")
    return digits


def _clean_text(value: Any, max_len: int = 300) -> str:
    if value is None:
        return ""
    return " ".join(str(value).split()).strip()[:max_len]


def _normalize_date(value: Any) -> str | None:
    text = _clean_text(value, 32)
    if not text:
        return None
    if len(text) >= 10 and re.match(r"^\d{4}-\d{2}-\d{2}", text):
        return text[:10]
    return text[:20]


class ContraloriaAdapter(FuenteAdapter):
    """Consulta de responsabilidad fiscal y sanciones en datos.gov.co (Socrata JSON)."""

    codigo: str = "contraloria"
    nombre: str = "Contraloria General — Responsabilidad Fiscal (datos.gov.co)"
    nivel: int = 1
    url_base: str = "https://www.datos.gov.co/resource/jr8e-e8tu.json"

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
            nit_base = _extract_nit_base(nit)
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

        params = {"n_mero_de_identificaci_n": nit_base, "$limit": "10"}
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
                detalle_estado="Circuit breaker abierto temporalmente para Contraloria.",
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
                detalle_estado=f"No fue posible consultar Contraloria: {exc.__class__.__name__}.",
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
                detalle_estado=f"Error inesperado consultando Contraloria ({exc.__class__.__name__}).",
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
                detalle_estado="Formato inesperado en respuesta JSON de Contraloria.",
            )

        records = [r for r in payload if isinstance(r, dict)]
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
                detalle_estado="Sin sanciones ni registros de responsabilidad fiscal en Contraloria.",
            )

        alertas: list[AlertaFuente] = []
        for idx, rec in enumerate(records[:10], start=1):
            entidad_nombre = _clean_text(rec.get("raz_n_social_de_la_entidad"), 160)
            tipo_sancion = _clean_text(rec.get("tipo_de_sanci_n_multa"), 120) or "Sancion fiscal"
            motivo = _clean_text(rec.get("tema_clasificaci_n_o_motivo"), 160)
            monto = _clean_text(rec.get("monto_de_la_multa_o_sanci"), 64)
            fecha_res = _normalize_date(rec.get("fecha_de_resoluci_n_de_la"))
            fecha_firmeza = _normalize_date(rec.get("fecha_de_firmeza_de_la_decisi"))
            resumen = _clean_text(rec.get("descripci_n_o_detalle_resumen"), 260)
            doc_ref = _clean_text(rec.get("n_mero_de_identificaci_n"), 64) or nit_base

            partes = [f"Entidad: {entidad_nombre or nit}"]
            if motivo:
                partes.append(f"Motivo: {motivo}")
            if monto:
                partes.append(f"Monto: {monto}")
            if fecha_firmeza:
                partes.append(f"Firmeza: {fecha_firmeza}")
            if resumen:
                partes.append(f"Detalle: {resumen}")

            alertas.append(
                AlertaFuente(
                    fuente=self.nombre,
                    titulo=f"Registro fiscal en Contraloria: {tipo_sancion}",
                    detalle=" | ".join(partes),
                    severidad="HIGH",
                    puntaje=70 if idx == 1 else 15,
                    regla_id="CONTRALORIA-01",
                    fecha_evento=fecha_firmeza or fecha_res,
                    consultado_en=now_iso,
                    url_fuente=query_url,
                    coincidencia_tipo="exacta_nit",
                    referencia=f"CGR-{doc_ref}-{idx}",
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
            detalle_estado=f"Se encontraron {len(alertas)} registro(s) de sanciones en Contraloria.",
        )
