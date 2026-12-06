"""Adaptador Nivel 1: RUES — Registro Unico Empresarial y Social (datos.gov.co).

Endpoint verificado (2026-12-06):
  https://www.datos.gov.co/resource/c82u-588k.json
Resuelve razon social, camara de comercio, CIIU, matricula y vigencia mercantil
sin captcha a traves del gateway de salida seguro (RNF-09).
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
        raise ValueError("NIT invalido para consulta en RUES.")
    return digits


def _clean_text(value: Any, max_len: int = 240) -> str:
    if value is None:
        return ""
    text = " ".join(str(value).split()).strip()
    return text[:max_len]


def _extract_year(value: Any) -> int | None:
    text = _clean_text(value, 32)
    match = re.search(r"(19|20)\d{2}", text)
    if not match:
        return None
    try:
        return int(match.group(0))
    except ValueError:
        return None


def _normalize_date(value: Any) -> str | None:
    text = _clean_text(value, 32)
    if not text:
        return None
    if len(text) >= 10 and re.match(r"^\d{4}-\d{2}-\d{2}", text):
        return text[:10]
    if len(text) == 8 and text.isdigit():
        return f"{text[:4]}-{text[4:6]}-{text[6:8]}"
    return text[:16]


class RuesAdapter(FuenteAdapter):
    """Consulta de registro mercantil RUES en Datos Abiertos Colombia (Socrata JSON)."""

    codigo: str = "rues"
    nombre: str = "RUES — Registro Unico Empresarial y Social (datos.gov.co)"
    nivel: int = 1
    url_base: str = "https://www.datos.gov.co/resource/c82u-588k.json"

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
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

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

        params = {"numero_identificacion": nit_base, "$limit": "10"}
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
                detalle_estado="Circuit breaker abierto temporalmente para RUES.",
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
                detalle_estado=f"No fue posible consultar RUES: {exc.__class__.__name__}.",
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
                detalle_estado=f"Error inesperado consultando RUES ({exc.__class__.__name__}).",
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
                detalle_estado="Formato inesperado en respuesta JSON de RUES.",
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
                entidad=None,
                detalle_estado="Consulta exitosa en RUES; sin registros coincidentes para el NIT.",
            )

        # Seleccionar el registro mas recientemente renovado
        records.sort(
            key=lambda r: _extract_year(r.get("ultimo_ano_renovado")) or 0,
            reverse=True,
        )
        primary = records[0]

        razon_social = _clean_text(primary.get("razon_social"), 200)
        camara = _clean_text(primary.get("camara_comercio"), 120)
        codigo_camara = _clean_text(primary.get("codigo_camara"), 32)
        matricula = _clean_text(primary.get("matricula"), 64)
        ciiu = _clean_text(primary.get("cod_ciiu_act_econ_pri"), 32)
        fecha_matricula = _normalize_date(primary.get("fecha_matricula"))
        fecha_vigencia = _normalize_date(primary.get("fecha_vigencia"))
        ultimo_ano_raw = _clean_text(primary.get("ultimo_ano_renovado"), 16)
        ultimo_ano = _extract_year(ultimo_ano_raw)
        founded_year = _extract_year(fecha_matricula)

        current_year = now_dt.year
        alertas: list[AlertaFuente] = []

        if ultimo_ano is not None and ultimo_ano < current_year - 2:
            status_label = f"Matricula sin renovacion reciente (ultimo ano: {ultimo_ano})"
            alertas.append(
                AlertaFuente(
                    fuente=self.nombre,
                    titulo="Matricula mercantil sin renovacion por mas de dos anos",
                    detalle=(
                        f"La entidad '{razon_social or nit}' (matricula {matricula or 'N/D'}, "
                        f"camara {camara or 'N/D'}) reporta como ultimo ano renovado {ultimo_ano}. "
                        f"El atraso prolongado puede implicar depuracion o inactividad mercantil."
                    ),
                    severidad="MEDIUM",
                    puntaje=30,
                    regla_id="RUES-01",
                    fecha_evento=f"{ultimo_ano}-03-31",
                    consultado_en=now_iso,
                    url_fuente=query_url,
                    coincidencia_tipo="exacta_nit",
                    referencia=matricula or nit_base,
                )
            )
        elif ultimo_ano is not None and ultimo_ano < current_year - 1:
            status_label = f"Renovacion mercantil pendiente (ultimo ano: {ultimo_ano})"
            alertas.append(
                AlertaFuente(
                    fuente=self.nombre,
                    titulo="Atraso en renovacion de matricula mercantil",
                    detalle=(
                        f"La entidad '{razon_social or nit}' (matricula {matricula or 'N/D'}) "
                        f"presenta ultimo ano renovado {ultimo_ano} frente al periodo actual {current_year}."
                    ),
                    severidad="LOW",
                    puntaje=15,
                    regla_id="RUES-02",
                    fecha_evento=f"{ultimo_ano}-03-31",
                    consultado_en=now_iso,
                    url_fuente=query_url,
                    coincidencia_tipo="exacta_nit",
                    referencia=matricula or nit_base,
                )
            )
        else:
            status_label = (
                f"Activa (Renovado {ultimo_ano})"
                if ultimo_ano is not None
                else "Registrada en RUES"
            )

        entidad: dict[str, Any] = {
            "nit": nit,
            "legal_name": razon_social or None,
            "resolved": bool(razon_social),
            "sector": f"CIIU {ciiu}" if ciiu else None,
            "city": camara or None,
            "registration_status": status_label,
            "founded_year": founded_year,
            "codigo_camara": codigo_camara or None,
            "camara_comercio": camara or None,
            "matricula": matricula or None,
            "ultimo_ano_renovado": ultimo_ano_raw or None,
            "fecha_matricula": fecha_matricula,
            "fecha_vigencia": fecha_vigencia,
        }

        if alertas:
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="ok",
                alertas=alertas,
                consultado_en=now_iso,
                url_fuente=query_url,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                entidad=entidad,
                detalle_estado=(
                    f"Entidad ubicada en RUES con {len(alertas)} alerta(s) de vigencia mercantil."
                ),
            )

        return ResultadoFuente(
            fuente=self.nombre,
            codigo=self.codigo,
            estado="sin_hallazgos",
            alertas=[],
            consultado_en=now_iso,
            url_fuente=query_url,
            ttl_segundos=self.ttl_segundos,
            max_stale_segundos=self.max_stale_segundos,
            entidad=entidad,
            detalle_estado="Entidad encontrada en RUES con matricula vigente y sin alertas.",
        )
