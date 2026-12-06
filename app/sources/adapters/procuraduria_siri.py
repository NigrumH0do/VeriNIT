"""Adaptador Nivel 1: Procuraduria General — Antecedentes SIRI (datos.gov.co).

Endpoint verificado (2026-12-06):
  https://www.datos.gov.co/resource/iaeu-rcn6.json
El conjunto abierto SIRI publica inhabilidades y sanciones disciplinarias de
personas naturales (cedulas de ciudadania y extranjeria). En Fase 2 cruza el
numero de identificacion del representante legal reportado en RUES (cuando
corresponde a cedula) aplicando minimizacion de datos (Ley 1581 de 2012) y
enmascarando el documento en el informe.
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any

from app.core.config import get_settings
from app.sources.base import AlertaFuente, FuenteAdapter, ResultadoFuente
from app.sources.gateway import (
    CircuitOpenError,
    GatewayResponseError,
    SSRFBlockedError,
    secure_get_json,
)

_NON_DIGITS_RE = re.compile(r"\D+")


def _clean_text(value: Any, max_len: int = 240) -> str:
    if value is None:
        return ""
    return " ".join(str(value).split()).strip()[:max_len]


def _normalize_date(value: Any) -> str | None:
    text = _clean_text(value, 32)
    if not text:
        return None
    if len(text) >= 10 and re.match(r"^\d{4}[/-]\d{2}[/-]\d{2}", text):
        return text[:10].replace("/", "-")
    m = re.match(r"^(\d{2})[/-](\d{2})[/-](\d{4})", text)
    if m:
        return f"{m.group(3)}-{m.group(2)}-{m.group(1)}"
    return text[:20]


def _is_supported_doc_type(doc_type: str) -> bool:
    norm = doc_type.strip().upper()
    if not norm:
        return False
    return any(tok in norm for tok in ("CEDULA", "C.C", "CC", "C.E", "CE"))


def _mask_doc(digits: str) -> str:
    if len(digits) <= 4:
        return "****"
    return f"****{digits[-4:]}"


class ProcuraduriaSiriAdapter(FuenteAdapter):
    """Consulta de antecedentes disciplinarios SIRI (Procuraduria) del representante legal."""

    codigo: str = "procuraduria_siri"
    nombre: str = "Procuraduria — Antecedentes SIRI (datos.gov.co)"
    nivel: int = 1
    url_base: str = "https://www.datos.gov.co/resource/iaeu-rcn6.json"
    accepts_entity_context: bool = True

    def __init__(self) -> None:
        settings = get_settings()
        self.ttl_segundos = settings.source_cache_ttl_seconds
        self.max_stale_segundos = settings.source_max_stale_seconds

    async def fetch(
        self,
        nit: str,
        *,
        company_name: str | None = None,
        entity_context: dict[str, Any] | None = None,
    ) -> ResultadoFuente:
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        ctx = entity_context or {}
        doc_type = _clean_text(ctx.get("doc_type"), 64)
        doc_digits = _NON_DIGITS_RE.sub("", _clean_text(ctx.get("doc_number"), 32))

        if (
            not _is_supported_doc_type(doc_type)
            or not doc_digits.isascii()
            or not doc_digits.isdigit()
            or not (5 <= len(doc_digits) <= 12)
        ):
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="sin_hallazgos",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=self.url_base,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado=(
                    "Sin cedula de representante legal reportada en RUES para cruzar en SIRI "
                    "(el dataset SIRI solo registra personas naturales)."
                ),
            )

        params = {"$q": doc_digits, "$limit": "15"}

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
                url_fuente=self.url_base,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado="Circuit breaker abierto temporalmente para Procuraduria SIRI.",
            )
        except (SSRFBlockedError, GatewayResponseError) as exc:
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="no_disponible",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=self.url_base,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado=f"No fue posible consultar Procuraduria SIRI: {exc.__class__.__name__}.",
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
                detalle_estado=f"Error inesperado consultando Procuraduria SIRI ({exc.__class__.__name__}).",
            )

        if not isinstance(payload, list):
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="no_disponible",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=self.url_base,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado="Formato inesperado en respuesta JSON de Procuraduria SIRI.",
            )

        matched: list[dict[str, Any]] = []
        seen_siri: set[str] = set()
        for rec in payload:
            if not isinstance(rec, dict):
                continue
            rec_digits = _NON_DIGITS_RE.sub("", _clean_text(rec.get("numero_identificacion"), 32))
            if rec_digits != doc_digits:
                continue
            siri_id = _clean_text(rec.get("numero_siri"), 64) or str(len(matched) + 1)
            if siri_id in seen_siri:
                continue
            seen_siri.add(siri_id)
            matched.append(rec)

        if not matched:
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="sin_hallazgos",
                alertas=[],
                consultado_en=now_iso,
                url_fuente=self.url_base,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                detalle_estado="Representante legal registrado en RUES sin antecedentes en Procuraduria SIRI.",
            )

        masked_doc = _mask_doc(doc_digits)
        alertas: list[AlertaFuente] = []
        for idx, rec in enumerate(matched[:10], start=1):
            siri_num = _clean_text(rec.get("numero_siri"), 64) or f"SIN-SIRI-{idx}"
            tipo_inh = _clean_text(rec.get("tipo_inhabilidad"), 80) or "DISCIPLINARIO"
            sancion = _clean_text(rec.get("sanciones"), 120) or "Sancion registrada"
            autoridad = _clean_text(rec.get("autoridad"), 140)
            providencia = _clean_text(rec.get("providencia"), 80)
            fecha_ef = _normalize_date(rec.get("fecha_efectos_juridicos"))

            partes = [
                f"Representante legal RUES (doc. {masked_doc})",
                f"Registro SIRI: {siri_num}",
                f"Tipo: {tipo_inh}",
                f"Sancion: {sancion}",
            ]
            if autoridad:
                partes.append(f"Autoridad: {autoridad}")
            if providencia:
                partes.append(f"Providencia: {providencia}")
            partes.append(
                "Nota: hallazgo sobre la cedula del representante legal reportado en RUES "
                "(no sobre el NIT directamente); verificar vigencia del certificado oficial de Procuraduria."
            )

            alertas.append(
                AlertaFuente(
                    fuente=self.nombre,
                    titulo=f"Antecedente SIRI del representante legal ({tipo_inh} · {sancion})",
                    detalle=" | ".join(partes),
                    severidad="MEDIUM",
                    puntaje=50 if idx == 1 else 15,
                    regla_id="PROCURADURIA-01",
                    fecha_evento=fecha_ef,
                    consultado_en=now_iso,
                    url_fuente=self.url_base,
                    coincidencia_tipo="representante_legal",
                    referencia=f"SIRI-{siri_num}",
                )
            )

        return ResultadoFuente(
            fuente=self.nombre,
            codigo=self.codigo,
            estado="ok",
            alertas=alertas,
            consultado_en=now_iso,
            url_fuente=self.url_base,
            ttl_segundos=self.ttl_segundos,
            max_stale_segundos=self.max_stale_segundos,
            detalle_estado=(
                f"Se encontraron {len(alertas)} registro(s) en Procuraduria SIRI asociados al representante legal."
            ),
        )
