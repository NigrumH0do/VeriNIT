"""Adaptador simulado configurable para pruebas unitarias, scoring y modo demo.

Soporta:
- Inyeccion directa de resultados por NIT (o excepciones) para pruebas de scoring
  (verde, amarillo, rojo, fuente caida ⚪, dato desactualizado ⚪, XSS RNF-13).
- Catalogo determinista de los 15 NITs demo (`900100201-8`..`900300405-1`) cuando
  se opera en `SOURCES_MODE=simulated`.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from app.sources.base import AlertaFuente, FuenteAdapter, ResultadoFuente

DEMO_COMPANIES: dict[str, dict[str, Any]] = {
    # Riesgo Bajo (0 - 29 pts)
    "900100201-8": {
        "legal_name": "Andes Cloud Solutions S.A.S.",
        "sector": "CIIU 6201 - Tecnologia y Desarrollo de Software",
        "city": "Bogota D.C.",
        "registration_status": "Activa (Renovado 2026)",
        "founded_year": 2018,
        "tier": "LOW",
    },
    "900100202-5": {
        "legal_name": "Cafetales del Quindio S.A.",
        "sector": "CIIU 0123 - Agroindustria Cafetera",
        "city": "Armenia",
        "registration_status": "Activa (Renovado 2026)",
        "founded_year": 2012,
        "tier": "LOW",
    },
    "900100203-2": {
        "legal_name": "Biomedica del Pacifico S.A.S.",
        "sector": "CIIU 8699 - Servicios de Salud",
        "city": "Cali",
        "registration_status": "Activa (Renovado 2026)",
        "founded_year": 2016,
        "tier": "LOW",
    },
    "900100204-1": {
        "legal_name": "Energia Solar del Caribe S.A. E.S.P.",
        "sector": "CIIU 3511 - Generacion de Energia Electrica",
        "city": "Barranquilla",
        "registration_status": "Activa (Renovado 2026)",
        "founded_year": 2019,
        "tier": "LOW",
    },
    "900100205-7": {
        "legal_name": "Logistica Metropolitana Ltda.",
        "sector": "CIIU 5229 - Logistica y Transporte",
        "city": "Medellin",
        "registration_status": "Activa (Renovado 2026)",
        "founded_year": 2014,
        "tier": "LOW",
    },
    # Riesgo Medio (30 - 64 pts)
    "900200301-5": {
        "legal_name": "Constructora Valles del Norte S.A.",
        "sector": "CIIU 4290 - Construccion de Obras Civiles",
        "city": "Bucaramanga",
        "registration_status": "Activa (Renovado 2025)",
        "founded_year": 2011,
        "tier": "MEDIUM",
    },
    "900200302-2": {
        "legal_name": "Textiles e Insumos Antioquia S.A.S.",
        "sector": "CIIU 1312 - Manufactura Textil",
        "city": "Medellin",
        "registration_status": "Renovacion pendiente (ultimo ano: 2023)",
        "founded_year": 2015,
        "tier": "MEDIUM",
    },
    "900200303-1": {
        "legal_name": "Transportes Interandinos S.A.S.",
        "sector": "CIIU 4923 - Transporte de Carga",
        "city": "Bogota D.C.",
        "registration_status": "Activa (Renovado 2025)",
        "founded_year": 2013,
        "tier": "MEDIUM",
    },
    "900200304-7": {
        "legal_name": "Inversiones Portuarias del Magdalena S.A.",
        "sector": "CIIU 5222 - Comercio Exterior y Puertos",
        "city": "Santa Marta",
        "registration_status": "Activa (Renovado 2026)",
        "founded_year": 2010,
        "tier": "MEDIUM_HOMONYM",
    },
    "900200305-4": {
        "legal_name": "Suministros Hospitalarios Orion Ltda.",
        "sector": "CIIU 4645 - Distribucion Medica",
        "city": "Cali",
        "registration_status": "Activa (Renovado 2025)",
        "founded_year": 2017,
        "tier": "MEDIUM",
    },
    # Riesgo Alto (65 - 100 pts)
    "900300401-2": {
        "legal_name": "Consorcio Vial Horizonte S.A.S.",
        "sector": "CIIU 4210 - Infraestructura Vial",
        "city": "Bogota D.C.",
        "registration_status": "Activa (Renovado 2024)",
        "founded_year": 2015,
        "tier": "HIGH",
    },
    "900300402-1": {
        "legal_name": "Minera y Dragados del Darien S.A.",
        "sector": "CIIU 0722 - Extraccion Minera",
        "city": "Quibdo",
        "registration_status": "Matricula sin renovacion reciente (ultimo ano: 2022)",
        "founded_year": 2009,
        "tier": "HIGH_OFAC",
    },
    "900300403-7": {
        "legal_name": "Comercializadora Global Fenix Ltda.",
        "sector": "CIIU 4690 - Importaciones y Comercio Exterior",
        "city": "Cartagena",
        "registration_status": "Activa (Renovado 2024)",
        "founded_year": 2014,
        "tier": "HIGH",
    },
    "900300404-4": {
        "legal_name": "Grupo Financiero Pacifico Sur S.A.S.",
        "sector": "CIIU 6499 - Servicios Financieros",
        "city": "Cali",
        "registration_status": "Matricula sin renovacion reciente (ultimo ano: 2021)",
        "founded_year": 2012,
        "tier": "HIGH_OFAC",
    },
    "900300405-1": {
        "legal_name": "Ingenieria y Contratacion Estatal Alfa S.A.",
        "sector": "CIIU 4290 - Obras Publicas",
        "city": "Medellin",
        "registration_status": "Activa (Renovado 2024)",
        "founded_year": 2011,
        "tier": "HIGH",
    },
}

_SOURCE_META: dict[str, tuple[str, str]] = {
    "rues": (
        "RUES — Registro Unico Empresarial y Social (Simulado)",
        "https://www.datos.gov.co/resource/c82u-588k.json",
    ),
    "secop2": (
        "SECOP II — Proveedores Registrados (Simulado)",
        "https://www.datos.gov.co/resource/qmzu-gj57.json",
    ),
    "contraloria": (
        "Contraloria General — Responsabilidad Fiscal (Simulado)",
        "https://www.datos.gov.co/resource/jr8e-e8tu.json",
    ),
    "secop1": (
        "SECOP I — Multas y Sanciones Contractuales (Simulado)",
        "https://www.datos.gov.co/resource/4n4q-k399.json",
    ),
    "ofac_sdn": (
        "OFAC SDN — US Treasury Consolidated Sanctions List (Simulado)",
        "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML",
    ),
}


def _build_demo_result(codigo: str, nombre: str, url_base: str, nit: str, now_iso: str) -> ResultadoFuente:
    profile = DEMO_COMPANIES.get(nit)
    if profile is None:
        entidad = (
            {
                "nit": nit,
                "legal_name": f"Entidad Comercial {nit}",
                "resolved": True,
                "sector": "Servicios Generales (Demo)",
                "city": "Colombia",
                "registration_status": "Activa (Simulado)",
                "founded_year": 2020,
            }
            if codigo == "rues"
            else None
        )
        return ResultadoFuente(
            fuente=nombre,
            codigo=codigo,
            estado="sin_hallazgos",
            alertas=[],
            consultado_en=now_iso,
            url_fuente=url_base,
            entidad=entidad,
            detalle_estado="Consulta simulada exitosa sin hallazgos.",
        )

    tier = profile["tier"]
    entidad = (
        {
            "nit": nit,
            "legal_name": profile["legal_name"],
            "resolved": True,
            "sector": profile["sector"],
            "city": profile["city"],
            "registration_status": profile["registration_status"],
            "founded_year": profile["founded_year"],
        }
        if codigo in ("rues", "secop2")
        else None
    )

    alertas: list[AlertaFuente] = []

    if tier == "LOW":
        pass
    elif tier == "MEDIUM":
        if codigo == "secop1":
            alertas.append(
                AlertaFuente(
                    fuente=nombre,
                    titulo="Multa contractual menor en SECOP I (Simulado)",
                    detalle=(
                        f"Incumplimiento parcial de cronograma registrado para {profile['legal_name']}."
                    ),
                    severidad="MEDIUM",
                    puntaje=35,
                    regla_id="SECOP1-01",
                    fecha_evento="2025-08-14",
                    consultado_en=now_iso,
                    url_fuente=url_base,
                    coincidencia_tipo="exacta_nit",
                    referencia=f"SIM-SECOP1-{nit.split('-')[0]}",
                )
            )
        elif codigo == "rues" and "pendiente" in profile["registration_status"].lower():
            alertas.append(
                AlertaFuente(
                    fuente=nombre,
                    titulo="Atraso en renovacion de matricula mercantil (Simulado)",
                    detalle=f"Estado reportado: {profile['registration_status']}.",
                    severidad="LOW",
                    puntaje=15,
                    regla_id="RUES-02",
                    fecha_evento="2024-03-31",
                    consultado_en=now_iso,
                    url_fuente=url_base,
                    coincidencia_tipo="exacta_nit",
                    referencia=f"SIM-RUES-{nit.split('-')[0]}",
                )
            )
    elif tier == "MEDIUM_HOMONYM":
        if codigo == "ofac_sdn":
            alertas.append(
                AlertaFuente(
                    fuente=nombre,
                    titulo=f"Posible homonimo por razon social en OFAC SDN: {profile['legal_name']}",
                    detalle=(
                        "ADVERTENCIA DE POSIBLE HOMONIMO: coincidencia unicamente por nombre "
                        "normalizado. No coincide el NIT; requiere verificacion manual."
                    ),
                    severidad="MEDIUM",
                    puntaje=35,
                    regla_id="OFAC-HOMONIMO-01",
                    fecha_evento="2026-11-01",
                    consultado_en=now_iso,
                    url_fuente=url_base,
                    coincidencia_tipo="homonimo_nombre",
                    referencia=f"SIM-OFAC-HOM-{nit.split('-')[0]}",
                )
            )
    elif tier == "HIGH":
        if codigo == "contraloria":
            alertas.append(
                AlertaFuente(
                    fuente=nombre,
                    titulo="Fallo con responsabilidad fiscal en firme (Simulado)",
                    detalle=(
                        f"Registro de responsabilidad fiscal asociado al NIT {nit} "
                        f"({profile['legal_name']})."
                    ),
                    severidad="HIGH",
                    puntaje=70,
                    regla_id="CONTRALORIA-01",
                    fecha_evento="2025-05-20",
                    consultado_en=now_iso,
                    url_fuente=url_base,
                    coincidencia_tipo="exacta_nit",
                    referencia=f"SIM-CGR-{nit.split('-')[0]}",
                )
            )
        elif codigo == "secop1":
            alertas.append(
                AlertaFuente(
                    fuente=nombre,
                    titulo="Multa contractual de alta cuantia SECOP I (Simulado)",
                    detalle=f"Sancion ejecutoriada por incumplimiento grave para {profile['legal_name']}.",
                    severidad="MEDIUM",
                    puntaje=20,
                    regla_id="SECOP1-01",
                    fecha_evento="2025-09-10",
                    consultado_en=now_iso,
                    url_fuente=url_base,
                    coincidencia_tipo="exacta_nit",
                    referencia=f"SIM-SECOP1-{nit.split('-')[0]}",
                )
            )
    elif tier == "HIGH_OFAC":
        if codigo == "ofac_sdn":
            alertas.append(
                AlertaFuente(
                    fuente=nombre,
                    titulo=f"Coincidencia exacta por NIT en lista OFAC SDN: {profile['legal_name']}",
                    detalle=(
                        f"Coincidencia exacta de documento {nit} en lista sancionatoria internacional "
                        f"(escenario simulado de demostracion)."
                    ),
                    severidad="HIGH",
                    puntaje=85,
                    regla_id="OFAC-NIT-01",
                    fecha_evento="2026-10-15",
                    consultado_en=now_iso,
                    url_fuente=url_base,
                    coincidencia_tipo="exacta_nit",
                    referencia=f"SIM-OFAC-{nit.split('-')[0]}",
                )
            )
        elif codigo == "rues":
            alertas.append(
                AlertaFuente(
                    fuente=nombre,
                    titulo="Matricula mercantil sin renovacion por mas de dos anos (Simulado)",
                    detalle=f"Estado reportado: {profile['registration_status']}.",
                    severidad="MEDIUM",
                    puntaje=15,
                    regla_id="RUES-01",
                    fecha_evento="2023-03-31",
                    consultado_en=now_iso,
                    url_fuente=url_base,
                    coincidencia_tipo="exacta_nit",
                    referencia=f"SIM-RUES-{nit.split('-')[0]}",
                )
            )

    if alertas:
        return ResultadoFuente(
            fuente=nombre,
            codigo=codigo,
            estado="ok",
            alertas=alertas,
            consultado_en=now_iso,
            url_fuente=url_base,
            entidad=entidad,
            detalle_estado=f"Consulta simulada con {len(alertas)} alerta(s).",
        )

    return ResultadoFuente(
        fuente=nombre,
        codigo=codigo,
        estado="sin_hallazgos",
        alertas=[],
        consultado_en=now_iso,
        url_fuente=url_base,
        entidad=entidad,
        detalle_estado="Consulta simulada exitosa sin hallazgos.",
    )


class SimulatedAdapter(FuenteAdapter):
    """Adaptador configurable por diccionario de resultados para pruebas y modo demo."""

    nivel: int = 1

    def __init__(
        self,
        codigo: str = "simulated",
        nombre: str = "Fuente Simulada VeriNIT",
        results_by_nit: dict[str, ResultadoFuente | dict[str, Any] | Exception | type[Exception]] | None = None,
        *,
        url_base: str = "https://simulated.verinit.local/source",
        default_result: ResultadoFuente | dict[str, Any] | Exception | type[Exception] | None = None,
        ttl_segundos: int = 3600,
        max_stale_segundos: int = 86400,
        delay_seconds: float = 0.0,
    ) -> None:
        self.codigo = codigo
        self.nombre = nombre
        self.url_base = url_base
        self.results_by_nit = dict(results_by_nit or {})
        self.default_result = default_result
        self.ttl_segundos = ttl_segundos
        self.max_stale_segundos = max_stale_segundos
        self.delay_seconds = max(0.0, float(delay_seconds))

    def _materialize(
        self,
        configured: ResultadoFuente | dict[str, Any] | Exception | type[Exception],
        now_iso: str,
    ) -> ResultadoFuente:
        if isinstance(configured, Exception):
            raise configured
        if isinstance(configured, type) and issubclass(configured, Exception):
            raise configured(f"Fallo simulado en fuente '{self.codigo}'.")
        if isinstance(configured, ResultadoFuente):
            return ResultadoFuente.from_dict(configured.to_dict())
        if isinstance(configured, dict):
            data = dict(configured)
            data.setdefault("fuente", self.nombre)
            data.setdefault("codigo", self.codigo)
            data.setdefault("estado", "sin_hallazgos")
            data.setdefault("consultado_en", now_iso)
            data.setdefault("url_fuente", self.url_base)
            data.setdefault("ttl_segundos", self.ttl_segundos)
            data.setdefault("max_stale_segundos", self.max_stale_segundos)
            return ResultadoFuente.from_dict(data)
        raise TypeError(f"Tipo de resultado simulado no soportado: {type(configured).__name__}")

    async def fetch(
        self,
        nit: str,
        *,
        company_name: str | None = None,
    ) -> ResultadoFuente:
        if self.delay_seconds > 0:
            await asyncio.sleep(self.delay_seconds)

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        if nit in self.results_by_nit:
            return self._materialize(self.results_by_nit[nit], now_iso)
        if "*" in self.results_by_nit:
            return self._materialize(self.results_by_nit["*"], now_iso)
        if self.default_result is not None:
            return self._materialize(self.default_result, now_iso)

        return _build_demo_result(self.codigo, self.nombre, self.url_base, nit, now_iso)


def build_simulated_adapters() -> list[SimulatedAdapter]:
    """Construye los 5 adaptadores simulados equivalentes a las 5 fuentes oficiales."""
    adapters: list[SimulatedAdapter] = []
    for codigo in ("rues", "secop2", "contraloria", "secop1", "ofac_sdn"):
        nombre, url_base = _SOURCE_META[codigo]
        adapters.append(
            SimulatedAdapter(
                codigo=codigo,
                nombre=nombre,
                url_base=url_base,
            )
        )
    return adapters
