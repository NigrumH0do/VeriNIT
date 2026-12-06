"""Pruebas de seguridad RNF-08: Rate limiting por usuario e IP (429 + Retry-After), timeouts, semaforo y carga /health."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.sources.adapters.simulated import build_simulated_adapters
from app.sources.gateway import outbound_semaphore
from tests.conftest import create_temp_user_in_db, login_with_totp, make_fresh_client


@pytest.mark.rnf("RNF-08")
@pytest.mark.asyncio
async def test_rnf08_user_query_rate_limit_returns_429_and_retry_after(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Superar `rate_limit_user_queries_per_min` (10) consultas/min por usuario devuelve 429 + Retry-After."""
    monkeypatch.setattr(
        "app.sources.orchestrator.get_default_adapters",
        build_simulated_adapters,
    )
    settings = get_settings()
    user_limit = int(settings.rate_limit_user_queries_per_min)

    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf08_user")
    ip_headers = {"X-Real-IP": "198.51.100.81"}

    async with await make_fresh_client() as ac:
        auth_info = await login_with_totp(ac, user.email, raw_pwd, totp_secret, headers=ip_headers)
        headers = {
            "Authorization": f"Bearer {auth_info['access_token']}",
            **ip_headers,
        }

        for idx in range(user_limit):
            resp = await ac.post("/api/consulta", json={"nit": "900100201-8"}, headers=headers)
            assert resp.status_code == 201, (
                f"Consulta {idx + 1}/{user_limit} debio pasar, recibido {resp.status_code}: {resp.text}"
            )

        over_resp = await ac.post("/api/consulta", json={"nit": "900100201-8"}, headers=headers)
        assert over_resp.status_code == 429, (
            f"Consulta {user_limit + 1} debio responder 429, recibido {over_resp.status_code}"
        )
        retry_after = over_resp.headers.get("retry-after")
        assert retry_after is not None and int(retry_after) >= 1


@pytest.mark.rnf("RNF-08")
@pytest.mark.asyncio
async def test_rnf08_ip_rate_limit_returns_429_and_retry_after() -> None:
    """Superar `rate_limit_ip_per_min` (60) solicitudes/min por IP devuelve 429 + Retry-After."""
    settings = get_settings()
    ip_limit = int(settings.rate_limit_ip_per_min)
    ip_headers = {"X-Real-IP": "198.51.100.82"}

    async with await make_fresh_client() as ac:
        for idx in range(ip_limit):
            resp = await ac.get("/api/captcha", headers=ip_headers)
            assert resp.status_code == 200, (
                f"Solicitud IP {idx + 1}/{ip_limit} debio pasar, recibido {resp.status_code}"
            )

        blocked = await ac.get("/api/captcha", headers=ip_headers)
        assert blocked.status_code == 429, (
            f"Solicitud IP {ip_limit + 1} debio responder 429, recibido {blocked.status_code}"
        )
        retry_after = blocked.headers.get("retry-after")
        assert retry_after is not None and int(retry_after) >= 1


@pytest.mark.rnf("RNF-08")
def test_rnf08_outbound_timeout_and_concurrency_semaphore_limits() -> None:
    """Los limites salientes deben corresponder a config.py (timeout 10s y semaforo de 5 concurrentes)."""
    settings = get_settings()
    assert int(settings.outbound_timeout_seconds) == 10
    assert int(settings.outbound_max_concurrent) == 5
    assert outbound_semaphore._value == int(settings.outbound_max_concurrent)


@pytest.mark.rnf("RNF-08")
@pytest.mark.asyncio
async def test_rnf08_100_concurrent_health_requests_all_return_200(
    client: httpx.AsyncClient,
) -> None:
    """100 solicitudes concurrentes contra /health deben responder todas 200 OK sin degradar el servicio."""
    responses = await asyncio.gather(*(client.get("/health") for _ in range(100)))
    statuses = [r.status_code for r in responses]
    assert len(statuses) == 100
    assert all(code == 200 for code in statuses), f"Algunas respuestas /health fallaron: {set(statuses)}"
