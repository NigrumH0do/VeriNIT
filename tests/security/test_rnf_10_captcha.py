"""Pruebas de seguridad RNF-10: CAPTCHA obligatorio en registro/login, un solo uso y modo test."""

from __future__ import annotations

import uuid

import httpx
import pytest
from sqlalchemy.orm import Session

from app.core.config import get_settings
from tests.conftest import create_temp_user_in_db, generate_valid_totp, solve_captcha


@pytest.mark.rnf("RNF-10")
@pytest.mark.asyncio
async def test_rnf10_register_and_login_without_captcha_are_rejected(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """Registro y login publico sin CAPTCHA deben ser rechazados."""
    reg_resp = await client.post(
        "/api/auth/register",
        json={
            "email": f"nocaptcha_{uuid.uuid4().hex[:8]}@verinit.local",
            "full_name": "Sin Captcha",
            "password": "ValidPass#VeriNIT2026",
        },
    )
    assert reg_resp.status_code == 400, f"Registro sin CAPTCHA debio rechazarse: {reg_resp.status_code}"

    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf10_nocap")
    login_resp = await client.post(
        "/api/auth/login",
        json={
            "email": user.email,
            "password": raw_pwd,
            "totp_code": generate_valid_totp(totp_secret),
        },
    )
    assert login_resp.status_code == 400, f"Login sin CAPTCHA debio rechazarse: {login_resp.status_code}"


@pytest.mark.rnf("RNF-10")
@pytest.mark.asyncio
async def test_rnf10_invalid_or_reused_captcha_is_rejected(client: httpx.AsyncClient) -> None:
    """Un CAPTCHA con respuesta invalida o reutilizado tras consumirse debe ser rechazado."""
    # 1. Respuesta invalida
    cid_bad, ans_bad = await solve_captcha(client)
    wrong_answer = "AAAAAA" if ans_bad != "AAAAAA" else "BBBBBB"
    bad_resp = await client.post(
        "/api/auth/register",
        json={
            "email": f"badcap_{uuid.uuid4().hex[:8]}@verinit.local",
            "full_name": "Captcha Incorrecto",
            "password": "ValidPass#VeriNIT2026",
            "captcha_id": cid_bad,
            "captcha_answer": wrong_answer,
        },
    )
    assert bad_resp.status_code == 400

    # 2. Consumo valido y posterior reutilizacion rechazada (GETDEL atomico en Redis)
    cid_ok, ans_ok = await solve_captcha(client)
    first_reg = await client.post(
        "/api/auth/register",
        json={
            "email": f"firstcap_{uuid.uuid4().hex[:8]}@verinit.local",
            "full_name": "Primer Uso Captcha",
            "password": "ValidPass#VeriNIT2026",
            "captcha_id": cid_ok,
            "captcha_answer": ans_ok,
        },
    )
    assert first_reg.status_code == 201

    replay_reg = await client.post(
        "/api/auth/register",
        json={
            "email": f"replaycap_{uuid.uuid4().hex[:8]}@verinit.local",
            "full_name": "Reuso Captcha",
            "password": "ValidPass#VeriNIT2026",
            "captcha_id": cid_ok,
            "captcha_answer": ans_ok,
        },
    )
    assert replay_reg.status_code == 400, (
        f"CAPTCHA reutilizado debio rechazarse, recibido {replay_reg.status_code}"
    )


@pytest.mark.rnf("RNF-10")
@pytest.mark.asyncio
async def test_rnf10_captcha_provider_test_mode_accepts_valid_token_and_rejects_wrong(
    client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """En modo test (`captcha_test_mode=True`), acepta `captcha_test_token` valido y rechaza token incorrecto."""
    settings = get_settings()
    monkeypatch.setattr(settings, "captcha_test_mode", True)

    valid_token_resp = await client.post(
        "/api/auth/register",
        json={
            "email": f"testmode_ok_{uuid.uuid4().hex[:8]}@verinit.local",
            "full_name": "Modo Test Valido",
            "password": "ValidPass#VeriNIT2026",
            "captcha_token": settings.captcha_test_token,
        },
    )
    assert valid_token_resp.status_code == 201, valid_token_resp.text

    invalid_token_resp = await client.post(
        "/api/auth/register",
        json={
            "email": f"testmode_bad_{uuid.uuid4().hex[:8]}@verinit.local",
            "full_name": "Modo Test Invalido",
            "password": "ValidPass#VeriNIT2026",
            "captcha_token": "token-invalido-rnf10",
        },
    )
    assert invalid_token_resp.status_code == 400
