"""Adaptador Nivel 1: RUES — Registro Unico Empresarial y Social (datos.gov.co).

Endpoint verificado (2026-12-06):
  https://www.datos.gov.co/resource/c82u-588k.json
Resuelve razon social, camara de comercio, CIIU, matricula y vigencia mercantil
sin captcha a traves del gateway de salida seguro (RNF-09).
"""

from __future__ import annotations

from datetime import date, datetime, timezone
import re
from typing import Any
import unicodedata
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

# Expresiones legales obligatorias en razon social RUES (Decreto 4334/2008, Ley 1116/2006, C. de Co.)
_RUES_HIGH_RISK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("toma de posesion", re.compile(r"\bTOMA\s+DE\s+POSESION\b")),
    ("medida de intervencion", re.compile(r"\bMEDIDA\s+DE\s+INTERVENCION\b")),
    ("en intervencion", re.compile(r"\bEN\s+INTERVENCION\b")),
    (
        "intervencion judicial/administrativa",
        re.compile(r"\bINTERVENCION\s+(?:JUDICIAL|ADMINISTRATIVA|FORZOSA|ESTATAL)\b"),
    ),
    ("liquidacion judicial", re.compile(r"\bLIQUIDACION\s+JUDICIAL\b")),
    ("liquidacion obligatoria", re.compile(r"\bLIQUIDACION\s+OBLIGATORIA\b")),
    ("liquidacion forzosa", re.compile(r"\bLIQUIDACION\s+FORZOSA\b")),
    ("liquidacion por adjudicacion", re.compile(r"\bLIQUIDACION\s+POR\s+ADJUDICACION\b")),
)

_RUES_MEDIUM_RISK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("en liquidacion", re.compile(r"\bEN\s+LIQUIDACION\b")),
    ("en reorganizacion", re.compile(r"\bEN\s+REORGANIZACION\b")),
    ("en reestructuracion", re.compile(r"\bEN\s+REESTRUCTURACION\b")),
    ("en concordato", re.compile(r"\bEN\s+CONCORDATO\b")),
    ("sociedad disuelta", re.compile(r"\bDISUELTA\b")),
)


def _normalize_ascii_upper(value: str) -> str:
    if not value:
        return ""
    decomposed = unicodedata.normalize("NFKD", value)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    return " ".join(stripped.upper().split()).strip()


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
    if len(text) >= 10 and re.match(r"^\d{4}[/-]\d{2}[/-]\d{2}", text):
        return text[:10].replace("/", "-")
    if len(text) == 8 and text.isdigit():
        return f"{text[:4]}-{text[4:6]}-{text[6:8]}"
    return text[:16]


def _parse_iso_date(value: str | None) -> date | None:
    if not value or not re.match(r"^\d{4}-\d{2}-\d{2}$", value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _is_active_matricula(record: dict[str, Any]) -> bool:
    est = _normalize_ascii_upper(_clean_text(record.get("estado_matricula"), 80))
    return est == "ACTIVA" or est.startswith("MATRICULA NUEVA")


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

        # Priorizar matricula activa y el registro mas recientemente renovado (evita falsos positivos por traslado)
        records.sort(
            key=lambda r: (
                1 if _is_active_matricula(r) else 0,
                _extract_year(r.get("ultimo_ano_renovado")) or 0,
            ),
            reverse=True,
        )
        primary = records[0]

        razon_social = _clean_text(primary.get("razon_social"), 200)
        razon_norm = _normalize_ascii_upper(razon_social)
        camara = _clean_text(primary.get("camara_comercio"), 120)
        codigo_camara = _clean_text(primary.get("codigo_camara"), 32)
        matricula = _clean_text(primary.get("matricula"), 64)
        ciiu = _clean_text(primary.get("cod_ciiu_act_econ_pri"), 32)
        estado_matricula_raw = _clean_text(primary.get("estado_matricula"), 80)
        estado_matricula_norm = _normalize_ascii_upper(estado_matricula_raw)
        fecha_matricula = _normalize_date(primary.get("fecha_matricula"))
        fecha_vigencia = _normalize_date(primary.get("fecha_vigencia"))
        fecha_actualizacion = _normalize_date(primary.get("fecha_actualizacion"))
        ultimo_ano_raw = _clean_text(primary.get("ultimo_ano_renovado"), 16)
        ultimo_ano = _extract_year(ultimo_ano_raw)
        founded_year = _extract_year(fecha_matricula)

        current_year = now_dt.year
        alertas: list[AlertaFuente] = []

        # Regla RUES-01 / RUES-02: atraso en renovacion de matricula mercantil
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

        # Regla RUES-03 / RUES-04: medidas de intervencion, toma de posesion, liquidacion o insolvencia en razon social
        matched_high = [
            label for label, pattern in _RUES_HIGH_RISK_PATTERNS if pattern.search(razon_norm)
        ]
        if matched_high:
            matched_str = ", ".join(matched_high)
            status_label = f"Intervenida / Liquidacion judicial ({estado_matricula_raw or 'RUES'})"
            alertas.append(
                AlertaFuente(
                    fuente=self.nombre,
                    titulo="Medida de intervencion, toma de posesion o liquidacion judicial en RUES",
                    detalle=(
                        f"La razon social oficial registrada en RUES ('{razon_social}') incluye "
                        f"indicador legal critico ({matched_str}). En Colombia estas anotaciones son "
                        f"incorporadas por orden de autoridad competente (ej. Superintendencia de Sociedades, "
                        f"Decreto 4334 de 2008 sobre captacion no autorizada o Ley 1116 de 2006)."
                    ),
                    severidad="HIGH",
                    puntaje=80,
                    regla_id="RUES-03",
                    fecha_evento=fecha_actualizacion,
                    consultado_en=now_iso,
                    url_fuente=query_url,
                    coincidencia_tipo="exacta_nit",
                    referencia=matricula or nit_base,
                )
            )
        else:
            matched_medium = [
                label for label, pattern in _RUES_MEDIUM_RISK_PATTERNS if pattern.search(razon_norm)
            ]
            if matched_medium:
                matched_str = ", ".join(matched_medium)
                status_label = f"En proceso concursal o liquidacion ({estado_matricula_raw or 'RUES'})"
                alertas.append(
                    AlertaFuente(
                        fuente=self.nombre,
                        titulo="Sociedad en liquidacion, disolucion o proceso concursal (RUES)",
                        detalle=(
                            f"La razon social oficial en RUES ('{razon_social}') registra estado legal "
                            f"de alerta ({matched_str}). Requiere debida diligencia reforzada antes de contratar."
                        ),
                        severidad="MEDIUM",
                        puntaje=45,
                        regla_id="RUES-04",
                        fecha_evento=fecha_actualizacion,
                        consultado_en=now_iso,
                        url_fuente=query_url,
                        coincidencia_tipo="exacta_nit",
                        referencia=matricula or nit_base,
                    )
                )

        # Regla RUES-05: matricula mercantil cancelada o inactiva en campo `estado_matricula`
        if estado_matricula_norm and (
            "CANCELADA" in estado_matricula_norm or "INACTIVA" in estado_matricula_norm
        ):
            if not matched_high:
                status_label = estado_matricula_raw
            alertas.append(
                AlertaFuente(
                    fuente=self.nombre,
                    titulo="Matricula mercantil cancelada o inactiva en RUES",
                    detalle=(
                        f"La entidad '{razon_social or nit}' (matricula {matricula or 'N/D'}, "
                        f"camara {camara or 'N/D'}) figura en RUES con estado_matricula='{estado_matricula_raw}'."
                    ),
                    severidad="MEDIUM",
                    puntaje=40,
                    regla_id="RUES-05",
                    fecha_evento=fecha_actualizacion,
                    consultado_en=now_iso,
                    url_fuente=query_url,
                    coincidencia_tipo="exacta_nit",
                    referencia=matricula or nit_base,
                )
            )

        # Regla RUES-06: vigencia societaria vencida (excluyendo 9999-12-31 = termino indefinido)
        vigencia_dt = _parse_iso_date(fecha_vigencia)
        if vigencia_dt is not None and vigencia_dt.year < 2900 and vigencia_dt < now_dt.date():
            alertas.append(
                AlertaFuente(
                    fuente=self.nombre,
                    titulo="Termino de vigencia societaria vencido en RUES",
                    detalle=(
                        f"La entidad '{razon_social or nit}' reporta fecha_vigencia='{fecha_vigencia}', "
                        f"anterior a la fecha actual ({now_dt.date().isoformat()})."
                    ),
                    severidad="MEDIUM",
                    puntaje=30,
                    regla_id="RUES-06",
                    fecha_evento=fecha_vigencia,
                    consultado_en=now_iso,
                    url_fuente=query_url,
                    coincidencia_tipo="exacta_nit",
                    referencia=matricula or nit_base,
                )
            )

        rl_doc_type = _normalize_ascii_upper(_clean_text(primary.get("clase_identificacion_rl"), 64))
        rl_doc_number = _NON_DIGITS_RE.sub(
            "", _clean_text(primary.get("num_identificacion_representante_legal"), 32)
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
            "estado_matricula": estado_matricula_raw or None,
            "fecha_matricula": fecha_matricula,
            "fecha_vigencia": fecha_vigencia,
            "_legal_rep_doc_type": rl_doc_type or None,
            "_legal_rep_doc_number": rl_doc_number or None,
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
                    f"Entidad ubicada en RUES con {len(alertas)} alerta(s) de estado o vigencia mercantil."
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
