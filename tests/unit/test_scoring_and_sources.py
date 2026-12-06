"""Pruebas unitarias e integracion ligera del motor de scoring, validadores y fuentes OSINT."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from app.core.config import get_settings
from app.core.validators import (
    calculate_check_digit,
    is_valid_nit,
    validate_nit,
    validate_password_strength,
    validate_safe_name,
    validate_strict_email,
)
from app.scoring.engine import (
    LEGAL_DISCLAIMER,
    _sanitize_pdf_text,
    evaluate_scoring,
    generate_report_pdf,
)
from app.sources.adapters.contraloria import ContraloriaAdapter
from app.sources.adapters.ofac_sdn import (
    _entry_matches_homonym,
    normalize_entity_name,
    strip_legal_suffixes,
)
from app.sources.adapters.procuraduria_siri import ProcuraduriaSiriAdapter
from app.sources.adapters.rues import RuesAdapter
from app.sources.adapters.secop1 import Secop1Adapter
from app.sources.adapters.secop2 import Secop2Adapter
from app.sources.adapters.secop2_multas import Secop2MultasAdapter
from app.sources.adapters.sic import SicAdapter
from app.sources.adapters.simulated import SimulatedAdapter, build_simulated_adapters
from app.sources.base import AlertaFuente, FuenteAdapter, ResultadoFuente
from app.sources.gateway import CircuitBreaker, GatewayResponseError
from app.sources.orchestrator import query_all_sources


# ---------------------------------------------------------------------------
# Validadores base (NIT modulo 11, correo, contrasena, nombre)
# ---------------------------------------------------------------------------


def test_nit_modulo11_valid_and_invalid() -> None:
    assert calculate_check_digit("900100201") == 8
    assert validate_nit("900100201-8") == "900100201-8"
    assert validate_nit("  900300401-2  ") == "900300401-2"
    assert is_valid_nit("900200304-7") is True

    # Digito de verificacion incorrecto
    assert is_valid_nit("900100201-9") is False
    # Malformados / inyeccion / nulos / muy largos
    for bad in ("900100201", "900100201-8\x00", "900100201-8' OR 1=1", "12345-0", "A" * 50):
        assert is_valid_nit(bad) is False


def test_password_email_and_name_validators() -> None:
    min_len = get_settings().password_min_length
    assert min_len >= 12
    assert validate_password_strength("Segura#VeriNIT26") == "Segura#VeriNIT26"

    with pytest.raises(ValueError):
        validate_password_strength("Corta#1a")  # < 12 chars
    with pytest.raises(ValueError):
        validate_password_strength("sinmayusculas#2026")
    with pytest.raises(ValueError):
        validate_password_strength("SinSimbolos2026A")

    assert validate_strict_email("  Ana.Lopez@Empresa.CO ") == "ana.lopez@empresa.co"
    with pytest.raises(ValueError):
        validate_strict_email("bad-email")

    assert validate_safe_name("Laura Mendoza S.A.S.") == "Laura Mendoza S.A.S."
    with pytest.raises(ValueError):
        validate_safe_name("<script>alert(1)</script>")


# ---------------------------------------------------------------------------
# Motor de scoring 🟢🟡🔴⚪ (reglas documentadas PLAN.md Seccion 3)
# ---------------------------------------------------------------------------


def _clean_source(codigo: str, nombre: str) -> ResultadoFuente:
    return ResultadoFuente(
        fuente=nombre,
        codigo=codigo,
        estado="sin_hallazgos",
        alertas=[],
        consultado_en=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        url_fuente=f"https://www.datos.gov.co/resource/{codigo}.json",
    )


def test_scoring_low_green_when_all_sources_clean() -> None:
    sources = [
        _clean_source("rues", "RUES"),
        _clean_source("secop2", "SECOP II"),
        _clean_source("contraloria", "Contraloria"),
        _clean_source("secop1", "SECOP I"),
        _clean_source("ofac_sdn", "OFAC SDN"),
    ]
    report = evaluate_scoring("900100201-8", {"legal_name": "Andes Cloud S.A.S."}, sources)
    assessment = report["assessment"]

    assert assessment["risk_level"] == "LOW"
    assert assessment["semaforo"] == "🟢"
    assert assessment["risk_score"] == 0
    assert assessment["incomplete_verification"] is False
    assert assessment["sources_total"] == 5
    assert assessment["sources_verified"] == 5
    assert assessment["sources_unavailable"] == 0
    assert "Ley 1581" in report["disclaimer"]
    assert report["disclaimer"] == LEGAL_DISCLAIMER


def test_scoring_medium_yellow_and_homonym_warning() -> None:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    homonym_alert = AlertaFuente(
        fuente="OFAC SDN",
        titulo="Posible homonimo por razon social",
        detalle="Coincidencia unicamente por nombre normalizado.",
        severidad="MEDIUM",
        puntaje=35,
        regla_id="OFAC-HOMONIMO-01",
        fecha_evento="2026-11-01",
        consultado_en=now_iso,
        url_fuente="https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML",
        coincidencia_tipo="homonimo_nombre",
        referencia="OFAC-UID-999",
    )
    sources = [
        _clean_source("rues", "RUES"),
        ResultadoFuente(
            fuente="OFAC SDN",
            codigo="ofac_sdn",
            estado="ok",
            alertas=[homonym_alert],
            consultado_en=now_iso,
            url_fuente=homonym_alert.url_fuente,
        ),
    ]
    report = evaluate_scoring("900200304-7", {"legal_name": "Inversiones Portuarias S.A."}, sources)
    assessment = report["assessment"]

    assert assessment["risk_level"] == "MEDIUM"
    assert assessment["semaforo"] == "🟡"
    assert assessment["risk_score"] == 35
    assert assessment["homonym_warning"] is True
    assert assessment["homonym_warnings_count"] == 1
    assert "homonimo" in assessment["summary"].lower()
    assert len(report["alerts"]) == 1
    alert_dict = report["alerts"][0]
    assert alert_dict["fuente"] == "OFAC SDN"
    assert alert_dict["regla_id"] == "OFAC-HOMONIMO-01"
    assert alert_dict["url_fuente"].startswith("https://")
    assert alert_dict["consultado_en"] == now_iso

    # Multiples coincidencias solo por homonimo_nombre no deben escalar falsamente a HIGH
    homonym_alert_2 = AlertaFuente(
        fuente="OFAC SDN",
        titulo="Posible homonimo adicional por nombre en OFAC SDN",
        detalle="Segunda coincidencia preventiva unicamente por nombre.",
        severidad="MEDIUM",
        puntaje=35,
        regla_id="OFAC-HOMONIMO-01",
        fecha_evento="2026-11-01",
        consultado_en=now_iso,
        url_fuente=homonym_alert.url_fuente,
        coincidencia_tipo="homonimo_nombre",
    )
    multi_hom_report = evaluate_scoring(
        "900200304-7",
        {"legal_name": "Inversiones Portuarias S.A."},
        [
            _clean_source("rues", "RUES"),
            ResultadoFuente(
                fuente="OFAC SDN",
                codigo="ofac_sdn",
                estado="ok",
                alertas=[homonym_alert, homonym_alert_2],
                consultado_en=now_iso,
                url_fuente=homonym_alert.url_fuente,
            ),
        ],
    )
    assert multi_hom_report["assessment"]["risk_level"] == "MEDIUM"
    assert multi_hom_report["assessment"]["semaforo"] == "🟡"
    assert multi_hom_report["assessment"]["risk_score"] == 50
    assert multi_hom_report["assessment"]["homonym_warnings_count"] == 2


def test_scoring_high_red_by_exact_high_alert_and_score_cap() -> None:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    high_alert = AlertaFuente(
        fuente="Contraloria",
        titulo="Responsabilidad fiscal",
        detalle="Fallo ejecutoriado",
        severidad="HIGH",
        puntaje=50,
        regla_id="CONTRALORIA-01",
        fecha_evento="2025-05-20",
        consultado_en=now_iso,
        url_fuente="https://www.datos.gov.co/resource/jr8e-e8tu.json",
        coincidencia_tipo="exacta_nit",
    )
    extra_alert = AlertaFuente(
        fuente="OFAC SDN",
        titulo="Coincidencia exacta por NIT",
        detalle="Sancion activa",
        severidad="HIGH",
        puntaje=85,
        regla_id="OFAC-NIT-01",
        fecha_evento="2026-01-10",
        consultado_en=now_iso,
        url_fuente="https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML",
        coincidencia_tipo="exacta_nit",
    )

    # 1. Alerta HIGH exacta por NIT eleva a HIGH incluso con score < 65
    rep_single = evaluate_scoring(
        "900300401-2",
        {"legal_name": "Consorcio Horizonte"},
        [
            _clean_source("rues", "RUES"),
            ResultadoFuente(
                fuente="Contraloria",
                codigo="contraloria",
                estado="ok",
                alertas=[high_alert],
                consultado_en=now_iso,
            ),
        ],
    )
    assert rep_single["assessment"]["risk_level"] == "HIGH"
    assert rep_single["assessment"]["semaforo"] == "🔴"
    assert rep_single["assessment"]["risk_score"] == 50

    # 2. Puntaje acumulado se acota en 100
    rep_cap = evaluate_scoring(
        "900300402-1",
        {"legal_name": "Minera Darien"},
        [
            ResultadoFuente(
                fuente="Contraloria",
                codigo="contraloria",
                estado="ok",
                alertas=[high_alert],
                consultado_en=now_iso,
            ),
            ResultadoFuente(
                fuente="OFAC SDN",
                codigo="ofac_sdn",
                estado="ok",
                alertas=[extra_alert],
                consultado_en=now_iso,
            ),
        ],
    )
    assert rep_cap["assessment"]["risk_level"] == "HIGH"
    assert rep_cap["assessment"]["risk_score"] == 100


def test_scoring_unverified_white_never_false_green() -> None:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Caso A: 1 fuente caida (no_disponible) -> UNVERIFIED ⚪
    rep_down = evaluate_scoring(
        "900100201-8",
        {"legal_name": "Andes Cloud S.A.S."},
        [
            _clean_source("rues", "RUES"),
            ResultadoFuente(
                fuente="Contraloria",
                codigo="contraloria",
                estado="no_disponible",
                alertas=[],
                consultado_en=now_iso,
                detalle_estado="Timeout",
            ),
        ],
    )
    assert rep_down["assessment"]["risk_level"] == "UNVERIFIED"
    assert rep_down["assessment"]["semaforo"] == "⚪"
    assert rep_down["assessment"]["risk_level"] != "LOW"
    assert rep_down["assessment"]["incomplete_verification"] is True

    # Caso B: 1 fuente desactualizada -> UNVERIFIED ⚪
    rep_stale = evaluate_scoring(
        "900100201-8",
        {"legal_name": "Andes Cloud S.A.S."},
        [
            _clean_source("rues", "RUES"),
            ResultadoFuente(
                fuente="OFAC SDN",
                codigo="ofac_sdn",
                estado="desactualizado",
                alertas=[],
                consultado_en=now_iso,
            ),
        ],
    )
    assert rep_stale["assessment"]["risk_level"] == "UNVERIFIED"
    assert rep_stale["assessment"]["semaforo"] == "⚪"

    # Caso C: 0 fuentes -> UNVERIFIED ⚪
    rep_empty = evaluate_scoring("900100201-8", {}, [])
    assert rep_empty["assessment"]["risk_level"] == "UNVERIFIED"
    assert rep_empty["assessment"]["semaforo"] == "⚪"

    # Caso D: hallazgo HIGH + fuente caida mantiene HIGH y marca incomplete_verification
    high_alert = AlertaFuente(
        fuente="Contraloria",
        titulo="Fallo fiscal",
        detalle="Sancion activa",
        severidad="HIGH",
        puntaje=70,
        regla_id="CONTRALORIA-01",
        fecha_evento="2025-05-20",
        consultado_en=now_iso,
        url_fuente="https://www.datos.gov.co/resource/jr8e-e8tu.json",
    )
    rep_mixed = evaluate_scoring(
        "900300401-2",
        {"legal_name": "Consorcio Horizonte"},
        [
            ResultadoFuente(
                fuente="Contraloria",
                codigo="contraloria",
                estado="ok",
                alertas=[high_alert],
                consultado_en=now_iso,
            ),
            ResultadoFuente(
                fuente="RUES",
                codigo="rues",
                estado="no_disponible",
                alertas=[],
                consultado_en=now_iso,
            ),
        ],
    )
    assert rep_mixed["assessment"]["risk_level"] == "HIGH"
    assert rep_mixed["assessment"]["incomplete_verification"] is True


def test_pdf_generation_and_sanitization() -> None:
    assert "&lt;script&gt;" in _sanitize_pdf_text("<script>alert(1)</script>")
    assert "<script>" not in _sanitize_pdf_text("<script>alert(1)</script>")

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    xss_alert = AlertaFuente(
        fuente="Fuente Externa",
        titulo="Alerta <script>alert('xss')</script>",
        detalle="Detalle malicioso <img src=x onerror=alert(1)>",
        severidad="MEDIUM",
        puntaje=35,
        regla_id="TEST-XSS",
        fecha_evento="2026-01-01",
        consultado_en=now_iso,
        url_fuente="https://www.datos.gov.co/resource/test.json",
    )
    payload = evaluate_scoring(
        "900200301-5",
        {"legal_name": "Empresa Demo S.A.S."},
        [
            ResultadoFuente(
                fuente="Fuente Externa",
                codigo="secop1",
                estado="ok",
                alertas=[xss_alert],
                consultado_en=now_iso,
            )
        ],
    )
    pdf_bytes = generate_report_pdf(
        payload,
        {
            "algorithm": "Ed25519 + SHA-256",
            "payload_sha256": "a" * 64,
            "signature_b64": "c2lnbmF0dXJl",
            "public_key_fingerprint": "b" * 64,
        },
    )
    assert pdf_bytes.startswith(b"%PDF-")
    assert b"%%EOF" in pdf_bytes[-64:]
    assert b"<script>" not in pdf_bytes


# ---------------------------------------------------------------------------
# Orquestador paralelo, adaptadores simulados y frescura
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_orchestrator_green_yellow_red_and_failed_source() -> None:
    sim_adapters = build_simulated_adapters()

    # Verde
    res_low = await query_all_sources("900100201-8", adapters=sim_adapters, use_cache=False)
    rep_low = evaluate_scoring("900100201-8", res_low["entity"], res_low["sources"])
    assert rep_low["assessment"]["risk_level"] == "LOW"
    assert rep_low["company"]["resolved"] is True

    # Amarillo
    res_med = await query_all_sources("900200301-5", adapters=sim_adapters, use_cache=False)
    rep_med = evaluate_scoring("900200301-5", res_med["entity"], res_med["sources"])
    assert rep_med["assessment"]["risk_level"] == "MEDIUM"

    # Rojo
    res_high = await query_all_sources("900300401-2", adapters=sim_adapters, use_cache=False)
    rep_high = evaluate_scoring("900300401-2", res_high["entity"], res_high["sources"])
    assert rep_high["assessment"]["risk_level"] == "HIGH"

    # Fuente caida (lanza excepcion) -> informe sale igual con semaforo ⚪ UNVERIFIED
    broken_adapters = [
        SimulatedAdapter(codigo="rues", nombre="RUES Simulado"),
        SimulatedAdapter(
            codigo="contraloria",
            nombre="Contraloria Caida",
            default_result=RuntimeError("Fallo de red simulado"),
        ),
    ]
    res_broken = await query_all_sources("900100201-8", adapters=broken_adapters, use_cache=False)
    states = {s["codigo"]: s["estado"] for s in res_broken["sources"]}
    assert states["rues"] == "sin_hallazgos"
    assert states["contraloria"] == "no_disponible"
    rep_broken = evaluate_scoring("900100201-8", res_broken["entity"], res_broken["sources"])
    assert rep_broken["assessment"]["risk_level"] == "UNVERIFIED"
    assert rep_broken["assessment"]["semaforo"] == "⚪"


@pytest.mark.asyncio
async def test_orchestrator_passes_resolved_company_name_to_phase2_and_detects_stale() -> None:
    captured_company_names: list[str | None] = []

    class CapturingPhase2Adapter(FuenteAdapter):
        codigo = "ofac_sdn"
        nombre = "OFAC Captura"
        max_stale_segundos = 3600

        async def fetch(self, nit: str, *, company_name: str | None = None) -> ResultadoFuente:
            captured_company_names.append(company_name)
            old_ts = (datetime.now(timezone.utc) - timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
            return ResultadoFuente(
                fuente=self.nombre,
                codigo=self.codigo,
                estado="sin_hallazgos",
                alertas=[],
                consultado_en=old_ts,
                max_stale_segundos=3600,
            )

    adapters: list[FuenteAdapter] = [
        SimulatedAdapter(codigo="rues", nombre="RUES"),
        CapturingPhase2Adapter(),
    ]
    result = await query_all_sources("900100201-8", adapters=adapters, use_cache=False)
    assert captured_company_names == ["Andes Cloud Solutions S.A.S."]
    ofac_src = next(s for s in result["sources"] if s["codigo"] == "ofac_sdn")
    assert ofac_src["estado"] == "desactualizado"
    report = evaluate_scoring("900100201-8", result["entity"], result["sources"])
    assert report["assessment"]["risk_level"] == "UNVERIFIED"


# ---------------------------------------------------------------------------
# Adaptadores reales con respuestas simuladas y CircuitBreaker
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_real_adapters_parsing_and_error_degradation(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. RUES con atraso > 2 anos -> alerta RUES-01
    async def fake_rues_json(*args: Any, **kwargs: Any) -> Any:
        return [
            {
                "razon_social": "CONSTRUCTORA DEMO S.A.S.",
                "camara_comercio": "BOGOTA",
                "matricula": "00123456",
                "cod_ciiu_act_econ_pri": "4290",
                "fecha_matricula": "2015-04-10",
                "ultimo_ano_renovado": "2020",
            }
        ]

    monkeypatch.setattr("app.sources.adapters.rues.secure_get_json", fake_rues_json)
    rues_res = await RuesAdapter().fetch("900100201-8")
    assert rues_res.estado == "ok"
    assert rues_res.entidad is not None and rues_res.entidad["legal_name"] == "CONSTRUCTORA DEMO S.A.S."
    assert rues_res.alertas[0].regla_id == "RUES-01"

    # 1b. RUES con toma de posesion / medida de intervencion -> RUES-03 (HIGH, 80 pts -> semaforo ROJO)
    async def fake_rues_intervenida(*args: Any, **kwargs: Any) -> Any:
        return [
            {
                "razon_social": "MAS RAPIDO MOTOS S.A.S. EN TOMA DE POSESIÓN COMO MEDIDA DE INTERVENCIÓN",
                "camara_comercio": "ABURRA SUR",
                "matricula": "239879",
                "estado_matricula": "ACTIVA",
                "ultimo_ano_renovado": "2026",
                "fecha_vigencia": "99991231",
                "fecha_actualizacion": "2026/01/17 19:50:19.817000000",
            }
        ]

    monkeypatch.setattr("app.sources.adapters.rues.secure_get_json", fake_rues_intervenida)
    rues_int = await RuesAdapter().fetch("901480064-8")
    assert rues_int.estado == "ok"
    rues_03 = next(a for a in rues_int.alertas if a.regla_id == "RUES-03")
    assert rues_03.severidad == "HIGH" and rues_03.puntaje >= 80
    assert rues_03.fecha_evento == "2026-01-17"
    scored_int = evaluate_scoring("901480064-8", rues_int.entidad, [rues_int])
    assert scored_int["assessment"]["risk_level"] == "HIGH"
    assert scored_int["assessment"]["semaforo"] == "🔴"

    # 1c. RUES en reorganizacion, matricula cancelada y vigencia vencida -> RUES-04 + RUES-05 + RUES-06
    async def fake_rues_cancelada(*args: Any, **kwargs: Any) -> Any:
        return [
            {
                "razon_social": "COMERCIALIZADORA EJEMPLO S.A.S. EN REORGANIZACION",
                "camara_comercio": "BOGOTA",
                "matricula": "999111",
                "estado_matricula": "CANCELADA",
                "ultimo_ano_renovado": "2026",
                "fecha_vigencia": "20201231",
            }
        ]

    monkeypatch.setattr("app.sources.adapters.rues.secure_get_json", fake_rues_cancelada)
    rues_canc = await RuesAdapter().fetch("900100201-8")
    rule_ids = {a.regla_id for a in rues_canc.alertas}
    assert {"RUES-04", "RUES-05", "RUES-06"}.issubset(rule_ids)

    # 1d. Sin falso positivo por palabra "INTERVENCION" en nombre comercial ni por traslado de domicilio con matricula activa
    async def fake_rues_no_fp(*args: Any, **kwargs: Any) -> Any:
        return [
            {
                "razon_social": "CLINICA DE INTERVENCION CARDIACA S.A.S.",
                "camara_comercio": "CALI",
                "matricula": "111222",
                "estado_matricula": "MATRÍCULA CANCELADA POR TRASLADO DE DOMICILIO",
                "ultimo_ano_renovado": "2025",
            },
            {
                "razon_social": "CLINICA DE INTERVENCION CARDIACA S.A.S.",
                "camara_comercio": "BOGOTA",
                "matricula": "333444",
                "estado_matricula": "ACTIVA",
                "ultimo_ano_renovado": "2026",
                "fecha_vigencia": "99991231",
            },
        ]

    monkeypatch.setattr("app.sources.adapters.rues.secure_get_json", fake_rues_no_fp)
    rues_clean = await RuesAdapter().fetch("900100201-8")
    assert rues_clean.estado == "sin_hallazgos"
    assert rues_clean.alertas == []
    assert rues_clean.entidad is not None and rues_clean.entidad["matricula"] == "333444"

    # 2. SECOP II inactivo -> alerta SECOP2-01
    async def fake_secop2_json(*args: Any, **kwargs: Any) -> Any:
        return [
            {
                "codigo": "70001",
                "nombre": "PROVEEDOR INACTIVO S.A.",
                "esta_activa": "No",
                "fecha_creacion": "2020-01-15",
            }
        ]

    monkeypatch.setattr("app.sources.adapters.secop2.secure_get_json", fake_secop2_json)
    secop2_res = await Secop2Adapter().fetch("900100201-8")
    assert secop2_res.estado == "ok"
    assert secop2_res.alertas[0].regla_id == "SECOP2-01"

    # 3. Contraloria fallo gateway -> degradacion elegante a no_disponible
    async def fail_gateway(*args: Any, **kwargs: Any) -> Any:
        raise GatewayResponseError("HTTP 503 simulado")

    monkeypatch.setattr("app.sources.adapters.contraloria.secure_get_json", fail_gateway)
    cgr_res = await ContraloriaAdapter().fetch("900100201-8")
    assert cgr_res.estado == "no_disponible"
    assert cgr_res.alertas == []

    # 4. SECOP I sancion alta (>= 50M COP) -> HIGH SECOP1-02
    async def fake_secop1_json(*args: Any, **kwargs: Any) -> Any:
        return [
            {
                "nombre_entidad": "INVIAS",
                "numero_de_resolucion": "RES-998",
                "numero_de_contrato": "CT-2025-1",
                "nombre_contratista": "CONSORCIO DEMO",
                "valor_sancion": "85000000",
                "fecha_de_firmeza": "2025-07-01",
            }
        ]

    monkeypatch.setattr("app.sources.adapters.secop1.secure_get_json", fake_secop1_json)
    secop1_res = await Secop1Adapter().fetch("900100201-8")
    assert secop1_res.estado == "ok"
    assert secop1_res.alertas[0].severidad == "HIGH"
    assert secop1_res.alertas[0].regla_id == "SECOP1-02"


def test_ofac_name_normalization_and_homonym_matching() -> None:
    norm = normalize_entity_name("Inversiónes Portuárias del Magdalena S.A.S.")
    assert norm == "INVERSIONES PORTUARIAS DEL MAGDALENA S A S"
    core = strip_legal_suffixes(norm)
    assert core == "INVERSIONES PORTUARIAS DEL MAGDALENA"
    assert _entry_matches_homonym("INVERSIONES PORTUARIAS DEL MAGDALENA LTDA", norm, core) is True
    assert _entry_matches_homonym("OTRA COMPANIA COMPLETAMENTE DISTINTA", norm, core) is False


def test_circuit_breaker_lifecycle() -> None:
    now_t = [1000.0]
    cb = CircuitBreaker(failure_threshold=3, recovery_timeout_seconds=60.0, clock=lambda: now_t[0])

    assert cb.allow_request("rues") is True
    cb.record_failure("rues")
    cb.record_failure("rues")
    assert cb.allow_request("rues") is True
    cb.record_failure("rues")
    assert cb.allow_request("rues") is False  # Abierto tras 3 fallos

    # Antes de los 60s sigue abierto
    now_t[0] += 30.0
    assert cb.allow_request("rues") is False

    # Tras 60s permite half-open y vuelve a cerrar en exito
    now_t[0] += 31.0
    assert cb.allow_request("rues") is True
    cb.record_success("rues")
    assert cb.allow_request("rues") is True


@pytest.mark.asyncio
async def test_nit_10digit_variants_and_new_sanctions_adapters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Contraloria encuentra sancion guardada con 10 digitos (NIT + DV) cuando 9 digitos viene vacio
    async def fake_cgr_10d(url: str, *, source_name: str, params: dict[str, Any] | None = None, **kwargs: Any) -> Any:
        if params and params.get("n_mero_de_identificaci_n") == "8600345941":
            return [
                {
                    "raz_n_social_de_la_entidad": "ENTIDAD DEMO FISCAL",
                    "n_mero_de_identificaci_n": "8600345941",
                    "tipo_de_sanci_n_multa": "Fallo con Responsabilidad Fiscal",
                    "monto_de_la_multa_o_sanci": "$ 100,000,000",
                    "fecha_de_firmeza_de_la_decisi": "2024-05-10T00:00:00.000",
                }
            ]
        return []

    monkeypatch.setattr("app.sources.adapters.contraloria.secure_get_json", fake_cgr_10d)
    cgr_10 = await ContraloriaAdapter().fetch("860034594-1")
    assert cgr_10.estado == "ok"
    assert len(cgr_10.alertas) == 1
    assert cgr_10.alertas[0].regla_id == "CONTRALORIA-01"
    assert "8600345941" in cgr_10.url_fuente

    # 2. SECOP I encuentra sancion guardada con 10 digitos (NIT + DV) y deduplica
    async def fake_s1_10d(url: str, *, source_name: str, params: dict[str, Any] | None = None, **kwargs: Any) -> Any:
        if params and params.get("documento_contratista") == "8000999501":
            return [
                {
                    "nombre_entidad": "ALCALDIA DEMO",
                    "numero_de_resolucion": "RES-10D",
                    "numero_de_contrato": "CT-10D",
                    "nombre_contratista": "EMPRESA 10D SAS",
                    "valor_sancion": "12064000",
                    "fecha_de_firmeza": "2024-02-01",
                }
            ]
        return []

    monkeypatch.setattr("app.sources.adapters.secop1.secure_get_json", fake_s1_10d)
    s1_10 = await Secop1Adapter().fetch("800099950-1")
    assert s1_10.estado == "ok"
    assert len(s1_10.alertas) == 1
    assert s1_10.alertas[0].regla_id == "SECOP1-01"

    # 3. SECOP II Multas: solo acepta 'Publicado por el administrador de la plataforma', rechaza Borrador/Rechazado
    async def fake_s2m(*args: Any, **kwargs: Any) -> Any:
        return [
            {
                "nombre_proveedor_objeto_de": "PRAN CONSTRUCCIONES SAS",
                "nombre_entidad_creadora": "ENTIDAD A",
                "tipo_de_sancion": "Multa",
                "numero_de_acto": "ACT-BORRADOR",
                "id_contrato": "C-1",
                "valor": "90000000",
                "fecha_evento": "2024-01-10T00:00:00.000",
                "estado": "Borrador",
            },
            {
                "nombre_proveedor_objeto_de": "PRAN CONSTRUCCIONES SAS",
                "nombre_entidad_creadora": "ENTIDAD B",
                "tipo_de_sancion": "Multa",
                "numero_de_acto": "ACT-RECH",
                "id_contrato": "C-2",
                "valor": "90000000",
                "fecha_evento": "2024-01-11T00:00:00.000",
                "estado": "Rechazado por el administrador de la plataforma",
            },
            {
                "nombre_proveedor_objeto_de": "PRAN CONSTRUCCIONES SAS",
                "nombre_entidad_creadora": "ENTIDAD C",
                "tipo_de_sancion": "Multa",
                "numero_de_acto": "ACT-PUB-1",
                "id_contrato": "C-3",
                "valor": "162506622.000000",
                "fecha_evento": "2023-04-21T00:00:00.000",
                "estado": "Publicado por el administrador de la plataforma",
            },
        ]

    monkeypatch.setattr("app.sources.adapters.secop2_multas.secure_get_json", fake_s2m)
    s2m_res = await Secop2MultasAdapter().fetch("900535486-7", company_name="PRAN CONSTRUCCIONES SAS -")
    assert s2m_res.estado == "ok"
    assert len(s2m_res.alertas) == 1
    assert s2m_res.alertas[0].regla_id == "SECOP2-MULTA-02"
    assert s2m_res.alertas[0].coincidencia_tipo == "homonimo_nombre"

    # 4. SIC Sanciones en firme: coincidencia exacta normalizada (incluye formato 'NOMBRE - SIGLA')
    async def fake_sic(*args: Any, **kwargs: Any) -> Any:
        return [
            {
                "radicado": "24 503714",
                "res_sancion": "40639",
                "fecha_emitida": "2026-05-29T00:00:00.000",
                "multado": "MICREDITOYA MICROFINANCIERA SAS - MICREDITOYA",
                "valor": "353999520",
                "conducta": "Usura",
                "sector": "Servicios de financiación",
            },
            {
                "radicado": "24 999999",
                "res_sancion": "99999",
                "fecha_emitida": "2026-05-29T00:00:00.000",
                "multado": "OTRA MICROFINANCIERA COMPLETAMENTE DISTINTA SAS",
                "valor": "10000000",
                "conducta": "Otra",
                "sector": "Otro",
            },
        ]

    monkeypatch.setattr("app.sources.adapters.sic.secure_get_json", fake_sic)
    sic_res = await SicAdapter().fetch("901082203-8", company_name="MICREDITOYA MICROFINANCIERA S.A.S.")
    assert sic_res.estado == "ok"
    assert len(sic_res.alertas) == 1
    assert sic_res.alertas[0].regla_id == "SIC-02"
    assert sic_res.alertas[0].coincidencia_tipo == "homonimo_nombre"

    # 5. Procuraduria SIRI + orquestador: cruza cedula RL desde RUES, enmascara documento y no lo filtra en salida publica
    async def fake_rues_with_rl(*args: Any, **kwargs: Any) -> Any:
        return [
            {
                "razon_social": "EMPRESA CON RL SANCIONADO S.A.S.",
                "camara_comercio": "BOGOTA",
                "matricula": "555666",
                "estado_matricula": "ACTIVA",
                "ultimo_ano_renovado": "2026",
                "clase_identificacion_rl": "CEDULA DE CIUDADANIA",
                "num_identificacion_representante_legal": "7534386",
            }
        ]

    async def fake_siri(*args: Any, **kwargs: Any) -> Any:
        return [
            {
                "numero_siri": "100011730",
                "tipo_inhabilidad": "DISCIPLINARIO",
                "numero_identificacion": "7534386        ",
                "sanciones": "MULTA",
                "autoridad": "PROCURADURIA",
                "fecha_efectos_juridicos": "15/06/2023",
            }
        ]

    monkeypatch.setattr("app.sources.adapters.rues.secure_get_json", fake_rues_with_rl)
    monkeypatch.setattr("app.sources.adapters.procuraduria_siri.secure_get_json", fake_siri)
    orch_res = await query_all_sources(
        "900100201-8",
        adapters=[RuesAdapter(), ProcuraduriaSiriAdapter()],
        use_cache=False,
    )
    siri_out = next(s for s in orch_res["sources"] if s["codigo"] == "procuraduria_siri")
    rues_out = next(s for s in orch_res["sources"] if s["codigo"] == "rues")
    assert siri_out["estado"] == "ok"
    assert siri_out["alertas"][0]["regla_id"] == "PROCURADURIA-01"
    assert siri_out["alertas"][0]["coincidencia_tipo"] == "representante_legal"
    # Ley 1581: cedula completa nunca expuesta en detalle, URL ni campos publicos de entidad
    assert "7534386" not in siri_out["alertas"][0]["detalle"]
    assert "****4386" in siri_out["alertas"][0]["detalle"]
    assert "7534386" not in siri_out["url_fuente"]
    assert not any(k.startswith("_") for k in (rues_out.get("entidad") or {}))

    # Sin cedula (ej. pasaporte) retorna sin_hallazgos limpio
    siri_pass = await ProcuraduriaSiriAdapter().fetch(
        "901325322-0",
        company_name="REAL S.A.S.",
        entity_context={"doc_type": "PASAPORTE", "doc_number": "105598"},
    )
    assert siri_pass.estado == "sin_hallazgos"
    assert siri_pass.alertas == []

