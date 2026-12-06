"""Motor determinista de riesgo empresarial colombiano sobre 5 fuentes oficiales."""

import hashlib
from typing import Any

from sqlalchemy.orm import Session

from app.models import Company

_SOURCE_CATALOG: tuple[tuple[str, str], ...] = (
    ("RUES", "Registro Mercantil (RUES)"),
    ("RAMA_JUDICIAL", "Rama Judicial (Procesos y Demandas)"),
    ("PROCURADURIA", "Procuraduría General (Sanciones Disciplinarias)"),
    ("CONTRALORIA", "Contraloría General (Responsabilidad Fiscal)"),
    ("LISTAS_RESTRICTIVAS", "Listas Restrictivas (OFAC / ONU)"),
)

_RECOMMENDATIONS: dict[str, str] = {
    "LOW": (
        "Perfil favorable para vinculacion comercial o contractual bajo controles "
        "estandar de conocimiento de contraparte (KYC)."
    ),
    "MEDIUM": (
        "Se recomienda debida diligencia ampliada, revision juridica de hallazgos "
        "activos y aprobacion previa del comite de cumplimiento."
    ),
    "HIGH": (
        "Riesgo critico detectado. Se desaconseja la vinculacion comercial o "
        "contractual sin cierre formal de hallazgos y escalamiento a Oficial de Cumplimiento."
    ),
}


def classify_risk(score: int) -> tuple[str, str]:
    """Clasifica un puntaje de riesgo (0-100) en nivel canonico y etiqueta en espanol."""
    bounded = max(0, min(100, int(score)))
    if bounded <= 29:
        return "LOW", "Riesgo Bajo"
    if bounded <= 64:
        return "MEDIUM", "Riesgo Medio"
    return "HIGH", "Riesgo Alto"


def _src(
    code: str,
    status: str,
    weight: int,
    findings_count: int,
    detail: str,
    reference_id: str,
) -> dict[str, Any]:
    source_name = dict(_SOURCE_CATALOG)[code]
    return {
        "source": source_name,
        "code": code,
        "status": status,
        "weight": weight,
        "findings_count": findings_count,
        "detail": detail,
        "reference_id": reference_id,
    }


SEED_COMPANIES: list[dict[str, Any]] = [
    # -------------------------------------------------------------------------
    # RIESGO BAJO (0 - 29)
    # -------------------------------------------------------------------------
    {
        "nit": "900100201-8",
        "legal_name": "Andes Cloud Solutions S.A.S.",
        "sector": "Tecnología",
        "city": "Bogotá",
        "registration_status": "Activa - Matrícula Renovada 2026",
        "founded_year": 2018,
        "risk_score": 8,
        "risk_level": "LOW",
        "summary": (
            "Sociedad vigente en RUES con renovacion oportuna, sin sanciones "
            "disciplinarias ni fiscales y sin coincidencias en listas restrictivas."
        ),
        "sources_json": [
            _src("RUES", "OK", 2, 0, "Matricula mercantil activa y renovada en Camara de Comercio de Bogota.", "RUES-900100201-2026"),
            _src("RAMA_JUDICIAL", "OK", 4, 0, "Sin demandas ejecutivas ni procesos judiciales adversos vigentes.", "RJ-900100201-00"),
            _src("PROCURADURIA", "OK", 0, 0, "Certificado SIRI sin sanciones ni inhabilidades registradas.", "PGN-900100201-OK"),
            _src("CONTRALORIA", "OK", 2, 0, "No figura en el Boletin de Responsables Fiscales (SIBOR).", "CGR-900100201-OK"),
            _src("LISTAS_RESTRICTIVAS", "OK", 0, 0, "Sin coincidencias en listas SDN de OFAC ni Consejo de Seguridad ONU.", "OFAC-900100201-CLEAR"),
        ],
    },
    {
        "nit": "900100202-5",
        "legal_name": "Cafetales del Quindío S.A.",
        "sector": "Agroindustria",
        "city": "Armenia",
        "registration_status": "Activa - Matrícula Renovada 2026",
        "founded_year": 2005,
        "risk_score": 12,
        "risk_level": "LOW",
        "summary": (
            "Trayectoria consolidada superior a 20 anos en el sector agroindustrial "
            "con cumplimiento mercantil y regulatorio satisfactorio."
        ),
        "sources_json": [
            _src("RUES", "OK", 2, 0, "Matricula activa en Camara de Comercio de Armenia sin anotaciones de disolucion.", "RUES-900100202-2026"),
            _src("RAMA_JUDICIAL", "OK", 6, 1, "Un proceso laboral ordinario de minima cuantia ya conciliado en archivo.", "RJ-900100202-01"),
            _src("PROCURADURIA", "OK", 2, 0, "Sin sanciones disciplinarias vigentes para la entidad o representantes.", "PGN-900100202-OK"),
            _src("CONTRALORIA", "OK", 2, 0, "Sin procesos de responsabilidad fiscal registrados en SIBOR.", "CGR-900100202-OK"),
            _src("LISTAS_RESTRICTIVAS", "OK", 0, 0, "Validacion limpia en listas restrictivas OFAC, ONU y listas vinculantes.", "OFAC-900100202-CLEAR"),
        ],
    },
    {
        "nit": "900100203-2",
        "legal_name": "Biomédica del Pacífico S.A.S.",
        "sector": "Salud",
        "city": "Cali",
        "registration_status": "Activa - Matrícula Renovada 2026",
        "founded_year": 2014,
        "risk_score": 15,
        "risk_level": "LOW",
        "summary": (
            "Operacion regular en el sector salud en Cali, con un proceso civil menor "
            "de cartera y sin antecedentes disciplinarios ni restrictivos."
        ),
        "sources_json": [
            _src("RUES", "OK", 3, 0, "Registro mercantil vigente en Camara de Comercio de Cali.", "RUES-900100203-2026"),
            _src("RAMA_JUDICIAL", "OK", 7, 1, "Un proceso declarativo comercial menor en etapa probatoria sin medidas cautelares.", "RJ-900100203-01"),
            _src("PROCURADURIA", "OK", 3, 0, "Sin antecedentes disciplinarios ni inhabilidades contractuales.", "PGN-900100203-OK"),
            _src("CONTRALORIA", "OK", 2, 0, "Sin reportes de detrimento patrimonial ante la Contraloria General.", "CGR-900100203-OK"),
            _src("LISTAS_RESTRICTIVAS", "OK", 0, 0, "Sin coincidencias en listas restrictivas internacionales OFAC / ONU.", "OFAC-900100203-CLEAR"),
        ],
    },
    {
        "nit": "900100204-1",
        "legal_name": "Energía Solar del Caribe S.A. E.S.P.",
        "sector": "Energía",
        "city": "Barranquilla",
        "registration_status": "Activa - Matrícula Renovada 2026",
        "founded_year": 2019,
        "risk_score": 20,
        "risk_level": "LOW",
        "summary": (
            "Empresa de servicios publicos activa con baja exposicion litigiosa y "
            "sin sanciones fiscales, disciplinarias ni alertas internacionales."
        ),
        "sources_json": [
            _src("RUES", "OK", 4, 0, "Matricula mercantil renovada y registro E.S.P. vigente en Barranquilla.", "RUES-900100204-2026"),
            _src("RAMA_JUDICIAL", "ALERT", 10, 2, "Dos procesos contenciosos menores por servidumbres electricas en curso.", "RJ-900100204-02"),
            _src("PROCURADURIA", "OK", 3, 0, "Sin sanciones disciplinarias vigentes en sistema SIRI.", "PGN-900100204-OK"),
            _src("CONTRALORIA", "OK", 3, 0, "Sin hallazgos con incidencia fiscal en firme.", "CGR-900100204-OK"),
            _src("LISTAS_RESTRICTIVAS", "OK", 0, 0, "Sin coincidencias en listas restrictivas OFAC / ONU.", "OFAC-900100204-CLEAR"),
        ],
    },
    {
        "nit": "900100205-7",
        "legal_name": "Logística Metropolitana Ltda.",
        "sector": "Logística",
        "city": "Medellín",
        "registration_status": "Activa - Matrícula Renovada 2026",
        "founded_year": 2011,
        "risk_score": 24,
        "risk_level": "LOW",
        "summary": (
            "Operador logistico con matricula vigente y litigiosidad laboral moderada "
            "acorde al tamano operativo, dentro del rango de riesgo bajo."
        ),
        "sources_json": [
            _src("RUES", "OK", 4, 0, "Matricula vigente en Camara de Comercio de Medellin para Antioquia.", "RUES-900100205-2026"),
            _src("RAMA_JUDICIAL", "ALERT", 12, 2, "Dos demandas laborales ordinarias activas en primera instancia.", "RJ-900100205-02"),
            _src("PROCURADURIA", "OK", 4, 0, "Sin inhabilidades ni sanciones disciplinarias vigentes.", "PGN-900100205-OK"),
            _src("CONTRALORIA", "OK", 4, 0, "No presenta reportes en el Boletin de Responsables Fiscales.", "CGR-900100205-OK"),
            _src("LISTAS_RESTRICTIVAS", "OK", 0, 0, "Sin coincidencias en listas OFAC ni resoluciones ONU.", "OFAC-900100205-CLEAR"),
        ],
    },
    # -------------------------------------------------------------------------
    # RIESGO MEDIO (30 - 64)
    # -------------------------------------------------------------------------
    {
        "nit": "900200301-5",
        "legal_name": "Constructora Valles del Norte S.A.",
        "sector": "Construcción",
        "city": "Bucaramanga",
        "registration_status": "Activa - Con Observaciones Societarias",
        "founded_year": 2009,
        "risk_score": 38,
        "risk_level": "MEDIUM",
        "summary": (
            "Presenta procesos judiciales contractuales activos y una investigacion "
            "fiscal preliminar por ejecucion de obra civil; requiere revision juridica."
        ),
        "sources_json": [
            _src("RUES", "OK", 6, 1, "Matricula renovada con anotacion de reforma estatutaria reciente.", "RUES-900200301-2026"),
            _src("RAMA_JUDICIAL", "ALERT", 16, 4, "Cuatro procesos civiles y ejecutivos por incumplimiento a subcontratistas.", "RJ-900200301-04"),
            _src("PROCURADURIA", "ALERT", 8, 1, "Un antecedente por multa contractual en licitacion departamental.", "PGN-900200301-01"),
            _src("CONTRALORIA", "ALERT", 8, 1, "Indagacion preliminar fiscal abierta sobre anticipo de obra publica.", "CGR-900200301-01"),
            _src("LISTAS_RESTRICTIVAS", "OK", 0, 0, "Sin coincidencias en listas OFAC / ONU.", "OFAC-900200301-CLEAR"),
        ],
    },
    {
        "nit": "900200302-2",
        "legal_name": "Textiles e Insumos Antioquia S.A.S.",
        "sector": "Manufactura",
        "city": "Medellín",
        "registration_status": "Activa - Renovación Tardía",
        "founded_year": 2013,
        "risk_score": 45,
        "risk_level": "MEDIUM",
        "summary": (
            "Se identifican retrasos en renovacion mercantil, multiples procesos "
            "ejecutivos comerciales y un requerimiento sancionatorio en tramite."
        ),
        "sources_json": [
            _src("RUES", "ALERT", 10, 1, "Renovacion de matricula mercantil extemporanea en el periodo anterior.", "RUES-900200302-2025"),
            _src("RAMA_JUDICIAL", "ALERT", 18, 5, "Cinco procesos ejecutivos singulares por facturas vencidas con proveedores.", "RJ-900200302-05"),
            _src("PROCURADURIA", "ALERT", 9, 1, "Sancion administrativa por incumplimiento parcial en suministro estatal.", "PGN-900200302-01"),
            _src("CONTRALORIA", "ALERT", 8, 1, "Observacion fiscal administrativa en proceso de descargos.", "CGR-900200302-01"),
            _src("LISTAS_RESTRICTIVAS", "OK", 0, 0, "Sin coincidencias en listas restrictivas internacionales.", "OFAC-900200302-CLEAR"),
        ],
    },
    {
        "nit": "900200303-1",
        "legal_name": "Transportes Interandinos S.A.S.",
        "sector": "Transporte",
        "city": "Bogotá",
        "registration_status": "Activa - En Seguimiento Regulatorio",
        "founded_year": 2010,
        "risk_score": 52,
        "risk_level": "MEDIUM",
        "summary": (
            "Alta litigiosidad civil y laboral junto con sanciones administrativas "
            "previas; amerita debida diligencia reforzada antes de contratar."
        ),
        "sources_json": [
            _src("RUES", "ALERT", 10, 1, "Activa con anotacion de embargo sobre establecimiento de comercio.", "RUES-900200303-2026"),
            _src("RAMA_JUDICIAL", "ALERT", 20, 7, "Siete procesos activos entre responsabilidad civil extracontractual y laboral.", "RJ-900200303-07"),
            _src("PROCURADURIA", "ALERT", 12, 2, "Dos registros de multas contractuales ejecutoriadas en el ultimo trienio.", "PGN-900200303-02"),
            _src("CONTRALORIA", "ALERT", 10, 1, "Proceso verbal de responsabilidad fiscal en etapa de pruebas.", "CGR-900200303-01"),
            _src("LISTAS_RESTRICTIVAS", "OK", 0, 0, "Sin coincidencias en listas OFAC ni ONU.", "OFAC-900200303-CLEAR"),
        ],
    },
    {
        "nit": "900200304-7",
        "legal_name": "Inversiones Portuarias del Magdalena S.A.",
        "sector": "Comercio Exterior",
        "city": "Santa Marta",
        "registration_status": "Activa - Requerimiento Vigente",
        "founded_year": 2007,
        "risk_score": 58,
        "risk_level": "MEDIUM",
        "summary": (
            "Exposicion media-alta derivada de controversias aduaneras y hallazgos "
            "fiscales en concesiones portuarias; requiere aprobacion de cumplimiento."
        ),
        "sources_json": [
            _src("RUES", "ALERT", 12, 2, "Cambios frecuentes de representacion legal y revisor fiscal en 18 meses.", "RUES-900200304-2026"),
            _src("RAMA_JUDICIAL", "ALERT", 20, 6, "Seis litigios contencioso-administrativos y ejecutivos aduaneros activos.", "RJ-900200304-06"),
            _src("PROCURADURIA", "ALERT", 12, 2, "Dos anotaciones por incumplimientos en contratos de operacion portuaria.", "PGN-900200304-02"),
            _src("CONTRALORIA", "ALERT", 14, 2, "Dos hallazgos fiscales trasladados por presunto detrimento en tarifas.", "CGR-900200304-02"),
            _src("LISTAS_RESTRICTIVAS", "OK", 0, 0, "Sin coincidencias directas en listas OFAC / ONU.", "OFAC-900200304-CLEAR"),
        ],
    },
    {
        "nit": "900200305-4",
        "legal_name": "Suministros Hospitalarios Orión Ltda.",
        "sector": "Distribución Médica",
        "city": "Cali",
        "registration_status": "Activa - Bajo Vigilancia Especial",
        "founded_year": 2016,
        "risk_score": 61,
        "risk_level": "MEDIUM",
        "summary": (
            "Nivel proximo al umbral alto por demandas de proveedores, multas en "
            "contratacion hospitalaria publica e investigaciones fiscales abiertas."
        ),
        "sources_json": [
            _src("RUES", "ALERT", 11, 2, "Anotaciones de medidas cautelares sobre cuotas sociales en registro mercantil.", "RUES-900200305-2026"),
            _src("RAMA_JUDICIAL", "ALERT", 22, 8, "Ocho procesos ejecutivos y declarativos por entregas de insumos medicos.", "RJ-900200305-08"),
            _src("PROCURADURIA", "ALERT", 14, 2, "Dos sanciones por incumplimiento reiterado en contratos con ESE.", "PGN-900200305-02"),
            _src("CONTRALORIA", "ALERT", 14, 2, "Dos procesos de responsabilidad fiscal abiertos por sobrecostos en insumos.", "CGR-900200305-02"),
            _src("LISTAS_RESTRICTIVAS", "OK", 0, 0, "Sin coincidencias en listas restrictivas internacionales OFAC / ONU.", "OFAC-900200305-CLEAR"),
        ],
    },
    # -------------------------------------------------------------------------
    # RIESGO ALTO (65 - 100)
    # -------------------------------------------------------------------------
    {
        "nit": "900300401-2",
        "legal_name": "Consorcio Vial Horizonte S.A.S.",
        "sector": "Infraestructura",
        "city": "Bogotá",
        "registration_status": "Activa - En Proceso de Reorganización",
        "founded_year": 2015,
        "risk_score": 88,
        "risk_level": "HIGH",
        "summary": (
            "Riesgo critico: registra inhabilidad contractual vigente en Procuraduria, "
            "fallo con responsabilidad fiscal en Contraloria y multiples embargos judiciales."
        ),
        "sources_json": [
            _src("RUES", "ALERT", 14, 2, "Inscrita en proceso de reorganizacion empresarial (Ley 1116) con embargos.", "RUES-900300401-2026"),
            _src("RAMA_JUDICIAL", "CRITICAL", 24, 14, "Catorce procesos judiciales activos incluyendo ejecutivos de mayor cuantia y medidas cautelares.", "RJ-900300401-14"),
            _src("PROCURADURIA", "CRITICAL", 20, 3, "Inhabilidad para contratar con el Estado vigente por declaratoria de caducidad.", "PGN-900300401-INH"),
            _src("CONTRALORIA", "CRITICAL", 22, 3, "Incluida en Boletin de Responsables Fiscales (SIBOR) por detrimento en corredor vial.", "CGR-900300401-SIBOR"),
            _src("LISTAS_RESTRICTIVAS", "ALERT", 8, 1, "Alerta de debida diligencia reforzada por contraparte vinculada en investigaciones transnacionales.", "OFAC-900300401-WARN"),
        ],
    },
    {
        "nit": "900300402-1",
        "legal_name": "Minera y Dragados del Darién S.A.",
        "sector": "Minería",
        "city": "Quibdó",
        "registration_status": "Suspendida - Matrícula No Renovada",
        "founded_year": 2012,
        "risk_score": 92,
        "risk_level": "HIGH",
        "summary": (
            "Riesgo severo con coincidencia en listas restrictivas internacionales, "
            "suspension mercantil, procesos penales-ambientales y fallos fiscales vigentes."
        ),
        "sources_json": [
            _src("RUES", "CRITICAL", 16, 3, "Matricula mercantil suspendida por incumplimiento de renovacion y orden judicial.", "RUES-900300402-SUSP"),
            _src("RAMA_JUDICIAL", "CRITICAL", 24, 18, "Dieciocho procesos activos incluyendo acciones populares ambientales y embargos.", "RJ-900300402-18"),
            _src("PROCURADURIA", "CRITICAL", 18, 3, "Sanciones vigentes e inhabilidad derivada de incumplimiento ambiental y contractual.", "PGN-900300402-INH"),
            _src("CONTRALORIA", "CRITICAL", 18, 2, "Responsabilidad fiscal en firme por regalias no liquidadas y dano patrimonial.", "CGR-900300402-SIBOR"),
            _src("LISTAS_RESTRICTIVAS", "CRITICAL", 16, 2, "Coincidencia confirmada en listas restrictivas internacionales vinculadas a mineria ilicita.", "OFAC-900300402-HIT"),
        ],
    },
    {
        "nit": "900300403-7",
        "legal_name": "Comercializadora Global Fénix Ltda.",
        "sector": "Importaciones",
        "city": "Cartagena",
        "registration_status": "Activa - Con Medida Cautelar Aduanera",
        "founded_year": 2017,
        "risk_score": 79,
        "risk_level": "HIGH",
        "summary": (
            "Riesgo alto por investigaciones aduaneras, multiples demandas ejecutivas, "
            "reporte fiscal vigente y alertas de coincidencia parcial en listas OFAC."
        ),
        "sources_json": [
            _src("RUES", "ALERT", 13, 2, "Anotaciones de embargo de cuentas y cambios abruptos de socios controlantes.", "RUES-900300403-2026"),
            _src("RAMA_JUDICIAL", "CRITICAL", 22, 11, "Once procesos judiciales por fraude documental, cobro coactivo y cartera vencida.", "RJ-900300403-11"),
            _src("PROCURADURIA", "ALERT", 14, 2, "Antecedentes sancionatorios por incumplimiento de garantias en importacion publica.", "PGN-900300403-02"),
            _src("CONTRALORIA", "CRITICAL", 18, 2, "Fallo fiscal vigente por evasion en liquidacion de tributos de comercio exterior.", "CGR-900300403-SIBOR"),
            _src("LISTAS_RESTRICTIVAS", "ALERT", 12, 1, "Alerta de coincidencia de beneficiario final en listas de seguimiento OFAC / ONU.", "OFAC-900300403-WARN"),
        ],
    },
    {
        "nit": "900300404-4",
        "legal_name": "Grupo Financiero Pacífico Sur S.A.S.",
        "sector": "Servicios Financieros",
        "city": "Cali",
        "registration_status": "Intervenida - Liquidación Forzosa",
        "founded_year": 2018,
        "risk_score": 95,
        "risk_level": "HIGH",
        "summary": (
            "Riesgo extremo: sociedad intervenida en liquidacion forzosa con coincidencia "
            "directa en lista SDN OFAC/ONU, fallos fiscales y alto volumen de procesos judiciales."
        ),
        "sources_json": [
            _src("RUES", "CRITICAL", 16, 4, "Sociedad en estado de intervencion administrativa y liquidacion forzosa.", "RUES-900300404-LIQ"),
            _src("RAMA_JUDICIAL", "CRITICAL", 24, 23, "Veintitres procesos penales, ejecutivos y de captacion masiva no autorizada.", "RJ-900300404-23"),
            _src("PROCURADURIA", "CRITICAL", 17, 3, "Inhabilidad permanente registrada para representantes y persona juridica.", "PGN-900300404-INH"),
            _src("CONTRALORIA", "CRITICAL", 18, 3, "Reportada en SIBOR por detrimento patrimonial en manejos de recursos publicos.", "CGR-900300404-SIBOR"),
            _src("LISTAS_RESTRICTIVAS", "CRITICAL", 20, 2, "Coincidencia directa en lista SDN de OFAC y sanciones financieras ONU.", "OFAC-900300404-HIT"),
        ],
    },
    {
        "nit": "900300405-1",
        "legal_name": "Ingeniería y Contratación Estatal Alfa S.A.",
        "sector": "Obras Públicas",
        "city": "Medellín",
        "registration_status": "Activa - Inhabilitada para Contratación Estatal",
        "founded_year": 2008,
        "risk_score": 74,
        "risk_level": "HIGH",
        "summary": (
            "Riesgo alto por inhabilidad contractual declarada por Procuraduria, "
            "responsabilidad fiscal en Contraloria y litigiosidad severa en obras publicas."
        ),
        "sources_json": [
            _src("RUES", "ALERT", 12, 2, "Activa con anotaciones de caducidad contractual y embargos judiciales vigentes.", "RUES-900300405-2026"),
            _src("RAMA_JUDICIAL", "CRITICAL", 22, 12, "Doce procesos judiciales contencioso-administrativos y ejecutivos de obra.", "RJ-900300405-12"),
            _src("PROCURADURIA", "CRITICAL", 20, 3, "Inhabilidad vigente por acumulacion de multas y declaratoria de incumplimiento grave.", "PGN-900300405-INH"),
            _src("CONTRALORIA", "CRITICAL", 20, 2, "Incluida en Boletin de Responsables Fiscales por obra inconclusa en Antioquia.", "CGR-900300405-SIBOR"),
            _src("LISTAS_RESTRICTIVAS", "OK", 0, 0, "Sin coincidencias en listas restrictivas internacionales OFAC / ONU.", "OFAC-900300405-CLEAR"),
        ],
    },
]

_SYNTH_PREFIXES = (
    "Inversiones",
    "Comercializadora",
    "Soluciones",
    "Grupo Empresarial",
    "Ingeniería",
    "Servicios Integrales",
    "Distribuidora",
    "Corporación",
)
_SYNTH_ROOTS = (
    "Andina",
    "del Caribe",
    "del Pacífico",
    "Colombiana",
    "Metropolitana",
    "del Valle",
    "Santandereana",
    "de la Sabana",
)
_SYNTH_SUFFIXES = ("S.A.S.", "S.A.", "Ltda.")
_SYNTH_SECTORS = (
    "Comercio al por Mayor",
    "Servicios Empresariales",
    "Tecnología y Software",
    "Construcción e Ingeniería",
    "Logística y Carga",
    "Alimentos y Bebidas",
    "Consultoría Financiera",
    "Manufactura Industrial",
)
_SYNTH_CITIES = (
    "Bogotá",
    "Medellín",
    "Cali",
    "Barranquilla",
    "Bucaramanga",
    "Cartagena",
    "Pereira",
    "Manizales",
)


def _synthesize_company(validated_nit: str) -> dict[str, Any]:
    """Sintetiza deterministicamente un perfil realista de 5 fuentes a partir del SHA-256 del NIT."""
    digest = hashlib.sha256(validated_nit.encode("utf-8")).digest()
    hex_tag = digest.hex()[:6].upper()
    nit_base = validated_nit.split("-", 1)[0]

    prefix = _SYNTH_PREFIXES[digest[0] % len(_SYNTH_PREFIXES)]
    root = _SYNTH_ROOTS[digest[1] % len(_SYNTH_ROOTS)]
    suffix = _SYNTH_SUFFIXES[digest[2] % len(_SYNTH_SUFFIXES)]
    legal_name = f"{prefix} {root} {suffix}"

    sector = _SYNTH_SECTORS[digest[3] % len(_SYNTH_SECTORS)]
    city = _SYNTH_CITIES[digest[4] % len(_SYNTH_CITIES)]
    founded_year = 2001 + (digest[5] % 24)

    # Pesos deterministas por fuente cuya suma define el puntaje global (6..92)
    w_rues = 2 + (digest[6] % 15)         # 2..16
    w_judicial = 3 + (digest[7] % 22)     # 3..24
    w_pgn = digest[8] % 20                # 0..19
    w_cgr = digest[9] % 20                # 0..19
    w_listas = 0 if (digest[10] % 5) < 3 else (6 + (digest[10] % 15))  # 0 o 6..20

    risk_score = min(100, w_rues + w_judicial + w_pgn + w_cgr + w_listas)
    risk_level, risk_label = classify_risk(risk_score)

    def _source_status(weight: int, alert_th: int, crit_th: int) -> str:
        if weight >= crit_th:
            return "CRITICAL"
        if weight >= alert_th:
            return "ALERT"
        return "OK"

    rues_status = _source_status(w_rues, 9, 14)
    jud_status = _source_status(w_judicial, 10, 19)
    pgn_status = _source_status(w_pgn, 7, 15)
    cgr_status = _source_status(w_cgr, 7, 15)
    list_status = _source_status(w_listas, 6, 14)

    rues_findings = 0 if rues_status == "OK" else (1 if rues_status == "ALERT" else 2)
    jud_findings = 0 if jud_status == "OK" else (1 + (digest[11] % 5) if jud_status == "ALERT" else 6 + (digest[11] % 10))
    pgn_findings = 0 if pgn_status == "OK" else (1 if pgn_status == "ALERT" else 2)
    cgr_findings = 0 if cgr_status == "OK" else (1 if cgr_status == "ALERT" else 2)
    list_findings = 0 if list_status == "OK" else (1 if list_status == "ALERT" else 2)

    rues_detail = {
        "OK": f"Matricula mercantil activa y renovada en Camara de Comercio de {city}.",
        "ALERT": f"Matricula activa en {city} con anotaciones de renovacion tardia o reformas recientes.",
        "CRITICAL": f"Matricula mercantil en {city} con alerta de suspension o medida cautelar vigente.",
    }[rues_status]
    jud_detail = {
        "OK": "Sin procesos judiciales adversos vigentes registrados en Rama Judicial.",
        "ALERT": f"Se registran {jud_findings} procesos civiles o laborales activos de cuantia moderada.",
        "CRITICAL": f"Alta litigiosidad con {jud_findings} procesos ejecutivos o contenciosos activos.",
    }[jud_status]
    pgn_detail = {
        "OK": "Sin sanciones disciplinarias ni inhabilidades vigentes en sistema SIRI.",
        "ALERT": "Se registra antecedente sancionatorio menor en contratacion estatal.",
        "CRITICAL": "Inhabilidad contractual vigente registrada ante la Procuraduria General.",
    }[pgn_status]
    cgr_detail = {
        "OK": "Sin reportes vigentes en el Boletin de Responsables Fiscales (SIBOR).",
        "ALERT": "Indagacion preliminar o proceso fiscal abierto en tramite ante Contraloria.",
        "CRITICAL": "Registro activo con responsabilidad fiscal en firme en sistema SIBOR.",
    }[cgr_status]
    list_detail = {
        "OK": "Sin coincidencias en listas restrictivas internacionales OFAC / ONU.",
        "ALERT": "Alerta de coincidencia parcial que requiere validacion de debida diligencia reforzada.",
        "CRITICAL": "Coincidencia critica detectada en listas restrictivas internacionales OFAC / ONU.",
    }[list_status]

    sources = [
        _src("RUES", rues_status, w_rues, rues_findings, rues_detail, f"RUES-{nit_base}-{hex_tag}"),
        _src("RAMA_JUDICIAL", jud_status, w_judicial, jud_findings, jud_detail, f"RJ-{nit_base}-{hex_tag}"),
        _src("PROCURADURIA", pgn_status, w_pgn, pgn_findings, pgn_detail, f"PGN-{nit_base}-{hex_tag}"),
        _src("CONTRALORIA", cgr_status, w_cgr, cgr_findings, cgr_detail, f"CGR-{nit_base}-{hex_tag}"),
        _src("LISTAS_RESTRICTIVAS", list_status, w_listas, list_findings, list_detail, f"OFAC-{nit_base}-{hex_tag}"),
    ]

    reg_status_map = {
        "LOW": "Activa - Matrícula Renovada 2026",
        "MEDIUM": "Activa - Con Observaciones de Cumplimiento",
        "HIGH": "En Alerta - Revisión de Cumplimiento Requerida",
    }
    summary_map = {
        "LOW": (
            f"Evaluacion consolidada sobre 5 fuentes oficiales para {legal_name}: "
            f"perfil de riesgo bajo ({risk_score}/100) sin alertas criticas."
        ),
        "MEDIUM": (
            f"Evaluacion consolidada sobre 5 fuentes oficiales para {legal_name}: "
            f"riesgo medio ({risk_score}/100) con hallazgos que ameritan verificacion adicional."
        ),
        "HIGH": (
            f"Evaluacion consolidada sobre 5 fuentes oficiales para {legal_name}: "
            f"riesgo alto ({risk_score}/100) con alertas criticas en fuentes oficiales."
        ),
    }

    return {
        "nit": validated_nit,
        "legal_name": legal_name,
        "sector": sector,
        "city": city,
        "registration_status": reg_status_map[risk_level],
        "founded_year": founded_year,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_label": risk_label,
        "recommendation": _RECOMMENDATIONS[risk_level],
        "summary": summary_map[risk_level],
        "sources": sources,
        "catalog_match": False,
    }


def evaluate_company(db: Session, validated_nit: str) -> dict[str, Any]:
    """Evalua una empresa por su NIT validado consultando el catalogo BD o motor determinista."""
    company = db.get(Company, validated_nit)
    if company is not None:
        risk_level, risk_label = classify_risk(company.risk_score)
        return {
            "nit": company.nit,
            "legal_name": company.legal_name,
            "sector": company.sector,
            "city": company.city,
            "registration_status": company.registration_status,
            "founded_year": company.founded_year,
            "risk_score": company.risk_score,
            "risk_level": risk_level,
            "risk_label": risk_label,
            "recommendation": _RECOMMENDATIONS[risk_level],
            "summary": company.summary,
            "sources": list(company.sources_json),
            "catalog_match": True,
        }

    return _synthesize_company(validated_nit)
