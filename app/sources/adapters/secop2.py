"""Adaptador Nivel 1: SECOP II — Proveedores Registrados (datos.gov.co).

Endpoint verificado (2026-12-06):
  https://www.datos.gov.co/resource/qmzu-gj57.json
Consulta el registro de proveedores estatales en SECOP II (resolucion secundaria
de entidad y validacion de estado activo) via gateway seguro (RNF-09).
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
        raise ValueError("NIT invalido para consulta en SECOP II.")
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


def _normalize_date(value: Any) -> str | None:
    text = _clean_text(value, 32)
    if not text:
        return None
    if len(text) >= 10 and re.match(r"^\d{4}-\d{2}-\d{2}", text):
        return text[:10]
    return text[:20]


def _extract_year(value: Any) -> int | None:
    text = _clean_text(value, 32)
    match = re.search(r"(19|20)\d{2}", text)
    if not match:
        return None
    try:
        return int(match.group(0))
    except ValueError:
        return None


def _parse_active_flag(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    text = _clean_text(value, 32).lower()
    if not text:
        return None
    if text in {"si", "sí", "true", "1", "yes", "activa", "activo"}:
        return True
    if text in {"no", "false", "0", "inactiva", "inactivo"}:
        return False
    return None


class Secop2Adapter(FuenteAdapter):
    """Consulta de proveedores registrados SECOP II en datos.gov.co (Socrata JSON)."""

    codigo: str = "secop2"
    nombre: str = "SECOP II — Proveedores Registrados (datos.gov.co)"
    nivel: int = 1
    url_base: str = "https://www.datos.gov.co/resource/qmzu-gj57.json"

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
        query_url = f"{self.url_base}?{urlencode({'nit': nit_base, '$limit': '10'})}"
        records: list[dict[str, Any]] = []

        for candidate in nit_variants:
            params = {"nit": candidate, "$limit": "10"}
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
                    detalle_estado="Circuit breaker abierto temporalmente para SECOP II.",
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
                    detalle_estado=f"No fue posible consultar SECOP II: {exc.__class__.__name__}.",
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
                    detalle_estado=f"Error inesperado consultando SECOP II ({exc.__class__.__name__}).",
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
                    detalle_estado="Formato inesperado en respuesta JSON de SECOP II.",
                )

            candidate_records = [r for r in payload if isinstance(r, dict)]
            if candidate_records:
                records = candidate_records
                query_url = candidate_url
                break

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
                detalle_estado="Sin registro de proveedor estatal en SECOP II (datos.gov.co).",
            )

        # Priorizar registro activo si existen multiples registros para el mismo NIT
        records.sort(key=lambda r: 1 if _parse_active_flag(r.get("esta_activa")) is True else 0, reverse=True)
        primary = records[0]
        codigo_prov = _clean_text(primary.get("codigo"), 64)
        nombre_prov = _clean_text(primary.get("nombre"), 200)
        categoria = _clean_text(primary.get("descripcion_categoria_principal"), 160)
        fecha_creacion = _normalize_date(primary.get("fecha_creacion"))
        esta_activa = _parse_active_flag(primary.get("esta_activa"))

        entidad: dict[str, Any] = {
            "nit": nit,
            "legal_name": nombre_prov or None,
            "resolved": bool(nombre_prov),
            "sector": categoria or None,
            "registration_status": (
                "Proveedor activo en SECOP II"
                if esta_activa is True
                else ("Proveedor inactivo en SECOP II" if esta_activa is False else "Registrado en SECOP II")
            ),
            "founded_year": _extract_year(fecha_creacion),
            "secop2_codigo": codigo_prov or None,
            "secop2_activa": esta_activa,
        }

        if esta_activa is False:
            alerta = AlertaFuente(
                fuente=self.nombre,
                titulo="Proveedor reportado como inactivo en SECOP II",
                detalle=(
                    f"El proveedor '{nombre_prov or nit}' (codigo SECOP II: {codigo_prov or 'N/D'}, "
                    f"categoria: {categoria or 'N/D'}) figura con estado inactivo en el registro "
                    f"de proveedores de Colombia Compra Eficiente."
                ),
                severidad="MEDIUM",
                puntaje=30,
                regla_id="SECOP2-01",
                fecha_evento=fecha_creacion,
                consultado_en=now_iso,
                url_fuente=query_url,
                coincidencia_tipo="exacta_nit",
                referencia=f"SECOP2-{codigo_prov or nit_base}",
            )
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="ok",
                alertas=[alerta],
                consultado_en=now_iso,
                url_fuente=query_url,
                ttl_segundos=self.ttl_segundos,
                max_stale_segundos=self.max_stale_segundos,
                entidad=entidad,
                detalle_estado="Proveedor registrado en SECOP II en estado inactivo.",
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
            detalle_estado="Proveedor registrado y activo en SECOP II sin alertas.",
        )
