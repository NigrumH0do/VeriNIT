"""Pruebas de seguridad RNF-17: Ventana TOTP +-1 paso, anti-replay y frescura de datos OSINT (nunca falso verde)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import uuid

import pyotp
import pytest
from sqlalchemy.orm import Session

from app.auth.tokens import auth_clock
from app.auth.totp import generate_totp_secret, verify_totp_code
from app.core.config import get_settings
from app.scoring.engine import evaluate_scoring
from app.sources.adapters.ofac_sdn import OfacSdnAdapter
from app.sources.adapters.simulated import SimulatedAdapter
from app.sources.base import ResultadoFuente
from app.sources.orchestrator import query_all_sources


@pytest.mark.rnf("RNF-17")
def test_rnf17_totp_window_plus_minus_one_step_and_replay_rejection() -> None:
    """TOTP aceptado solo en ventana [-30, 0, +30], rechazado en +-90s y bloqueado ante replay."""
    secret = generate_totp_secret()
    totp = pyotp.TOTP(secret)
    base_dt = auth_clock.now()
    base_ts = int(base_dt.timestamp())

    # 1. Ventana permitida: -30s, 0s, +30s (con user_id distintos para probar cada paso aislado)
    for offset in (-30, 0, 30):
        code = totp.at(base_ts + offset)
        ok, timestep = verify_totp_code(secret, code, user_id=uuid.uuid4(), now=base_dt)
        assert ok is True and timestep is not None, f"TOTP en offset {offset}s debio ser aceptado"

    # 2. Fuera de ventana (+-1 paso): -90s y +90s -> rechazados
    for out_offset in (-90, 90):
        old_or_future_code = totp.at(base_ts + out_offset)
        ok, timestep = verify_totp_code(secret, old_or_future_code, user_id=uuid.uuid4(), now=base_dt)
        assert ok is False and timestep is None, (
            f"TOTP fuera de ventana (offset {out_offset}s) debio ser rechazado"
        )

    # 3. Anti-replay: reutilizar el mismo codigo en el mismo paso para el mismo usuario -> rechazado
    uid = uuid.uuid4()
    current_code = totp.at(base_ts)
    first_ok, first_step = verify_totp_code(secret, current_code, user_id=uid, now=base_dt)
    assert first_ok is True and first_step is not None

    replay_ok, replay_step = verify_totp_code(
        secret,
        current_code,
        user_id=uid,
        last_timestep=first_step,
        now=base_dt,
    )
    assert replay_ok is False and replay_step is None


@pytest.mark.rnf("RNF-17")
@pytest.mark.asyncio
async def test_rnf17_stale_source_data_marked_desactualizado_and_unverified_never_low(
    db_session: Session,
) -> None:
    """Con reloj simulado, un dato mas viejo que `max_stale_segundos` se marca ⚪ desactualizado y UNVERIFIED, NUNCA LOW."""
    settings = get_settings()
    max_stale = int(settings.source_max_stale_seconds)
    now_dt = datetime.now(timezone.utc)
    stale_dt = now_dt - timedelta(seconds=max_stale + 120)
    stale_iso = stale_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Orquestador + motor de scoring con una fuente vencida y una vigente limpia
    adapters = [
        SimulatedAdapter(
            codigo="rues",
            nombre="RUES Vigente",
            default_result=ResultadoFuente(
                fuente="RUES Vigente",
                codigo="rues",
                estado="sin_hallazgos",
                alertas=[],
                consultado_en=fresh_iso,
                max_stale_segundos=max_stale,
                entidad={"legal_name": "Andes Cloud Solutions S.A.S.", "resolved": True},
            ),
        ),
        SimulatedAdapter(
            codigo="contraloria",
            nombre="Contraloria Desactualizada",
            default_result=ResultadoFuente(
                fuente="Contraloria Desactualizada",
                codigo="contraloria",
                estado="sin_hallazgos",
                alertas=[],
                consultado_en=stale_iso,
                max_stale_segundos=max_stale,
            ),
        ),
    ]

    bundle = await query_all_sources("900100201-8", adapters=adapters, now=now_dt, use_cache=False)
    by_code = {s["codigo"]: s for s in bundle["sources"]}
    assert by_code["rues"]["estado"] == "sin_hallazgos"
    assert by_code["contraloria"]["estado"] == "desactualizado"

    report = evaluate_scoring("900100201-8", bundle["entity"], bundle["sources"])
    assert report["assessment"]["risk_level"] == "UNVERIFIED"
    assert report["assessment"]["semaforo"] == "⚪"
    assert report["assessment"]["risk_level"] != "LOW"

    # 2. Adaptador real OFAC SDN evaluado en el futuro mas alla de source_max_stale_seconds -> desactualizado
    ofac_adapter = OfacSdnAdapter(max_stale_segundos=max_stale)
    future_now = now_dt + timedelta(seconds=max_stale + 3600)
    ofac_res = await ofac_adapter.fetch("900100201-8", db=db_session, now=future_now)
    assert ofac_res.estado == "desactualizado"
