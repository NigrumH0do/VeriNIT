"""Pruebas de seguridad RNF-02: Autenticacion fuerte con contrasena >= 12 chars y 2FA TOTP obligatorio."""

from __future__ import annotations

import uuid

import httpx
import pytest
from sqlalchemy.orm import Session

from app.auth.totp import verify_totp_code
from app.core.config import get_settings
from tests.conftest import (
    create_temp_user_in_db,
    generate_valid_totp,
    login_with_totp,
    make_fresh_client,
    solve_captcha,
)


@pytest.mark.rnf("RNF-02")
@pytest.mark.asyncio
async def test_rnf02_short_password_below_min_length_is_rejected(client: httpx.AsyncClient) -> None:
    """Contrasenas menores a `password_min_length` (12 chars) deben ser rechazadas en el registro."""
    min_len = get_settings().password_min_length
    short_password = ("Aa1#" + "x" * min_len)[: min_len - 1]
    assert len(short_password) == min_len - 1

    cid, ans = await solve_captcha(client)
    resp = await client.post(
        "/api/auth/register",
        json={
            "email": f"shortpwd_{uuid.uuid4().hex[:8]}@verinit.local",
            "full_name": "Usuario Clave Corta",
            "password": short_password,
            "captcha_id": cid,
            "captcha_answer": ans,
        },
    )
    assert resp.status_code in (400, 422), (
        f"Se esperaba rechazo de contrasena < {min_len} chars, recibido {resp.status_code}"
    )


@pytest.mark.rnf("RNF-02")
@pytest.mark.asyncio
async def test_rnf02_access_without_session_returns_401(client: httpx.AsyncClient) -> None:
    """Acceso a /api/reports sin sesion autenticada debe responder 401."""
    resp = await client.get("/api/reports")
    assert resp.status_code == 401


@pytest.mark.rnf("RNF-02")
@pytest.mark.asyncio
async def test_rnf02_login_without_totp_cannot_access_reports(db_session: Session) -> None:
    """Iniciar sesion solo con contrasena (sin completar TOTP) NO otorga acceso a /api/reports (401)."""
    user, raw_pwd, _totp_secret = create_temp_user_in_db(db_session, prefix="rnf02_nototp")
    async with await make_fresh_client() as ac:
        cid, ans = await solve_captcha(ac)
        login_resp = await ac.post(
            "/api/auth/login",
            json={
                "email": user.email,
                "password": raw_pwd,
                "captcha_id": cid,
                "captcha_answer": ans,
            },
        )
        headers: dict[str, str] = {}
        if login_resp.status_code == 200:
            body = login_resp.json()
            pending = body.get("mfa_token") or body.get("pending_token") or body.get("access_token")
            if pending:
                headers["Authorization"] = f"Bearer {pending}"

        reports_resp = await ac.get("/api/reports", headers=headers)
        assert reports_resp.status_code == 401, (
            f"Una sesion sin 2FA completo nunca debe acceder a /api/reports: {reports_resp.status_code}"
        )


@pytest.mark.rnf("RNF-02")
@pytest.mark.asyncio
async def test_rnf02_wrong_totp_rejected_valid_totp_accepted_and_replay_blocked(
    db_session: Session,
) -> None:
    """TOTP incorrecto -> rechazado; contrasena + TOTP valido -> 200; mismo TOTP reutilizado -> rechazado."""
    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf02_totp")
    valid_code = generate_valid_totp(totp_secret)
    wrong_code = "000000" if valid_code != "000000" else "999999"

    # 1. TOTP incorrecto rechazado
    async with await make_fresh_client() as ac_wrong:
        cid, ans = await solve_captcha(ac_wrong)
        step1 = await ac_wrong.post(
            "/api/auth/login",
            json={
                "email": user.email,
                "password": raw_pwd,
                "totp_code": wrong_code,
                "captcha_id": cid,
                "captcha_answer": ans,
            },
        )
        if step1.status_code == 200:
            data1 = step1.json()
            pending = data1.get("mfa_token") or data1.get("pending_token") or data1.get("access_token")
            step2_headers = {"Authorization": f"Bearer {pending}"} if pending else {}
            step2 = await ac_wrong.post("/api/auth/2fa/verify", json={"code": wrong_code}, headers=step2_headers)
            assert step2.status_code in (400, 401), f"TOTP incorrecto aceptado: {step2.status_code}"
        else:
            assert step1.status_code in (400, 401), f"TOTP incorrecto produjo estado inesperado: {step1.status_code}"

    # 2. Contrasena + TOTP valido -> 200 y acceso a /api/reports
    async with await make_fresh_client() as ac_ok:
        auth_info = await login_with_totp(
            ac_ok,
            user.email,
            raw_pwd,
            totp_secret,
            totp_code=valid_code,
        )
        ok_reports = await ac_ok.get(
            "/api/reports",
            headers={"Authorization": f"Bearer {auth_info['access_token']}"},
        )
        assert ok_reports.status_code == 200

    # 3. Reutilizar el MISMO codigo TOTP en la misma ventana -> rechazado (anti-replay)
    replay_ok, _ts = verify_totp_code(totp_secret, valid_code, user_id=user.id)
    assert replay_ok is False, "verify_totp_code debe bloquear reutilizacion en la misma ventana"

    async with await make_fresh_client() as ac_replay:
        cid, ans = await solve_captcha(ac_replay)
        r1 = await ac_replay.post(
            "/api/auth/login",
            json={
                "email": user.email,
                "password": raw_pwd,
                "totp_code": valid_code,
                "captcha_id": cid,
                "captcha_answer": ans,
            },
        )
        if r1.status_code == 200:
            body_r1 = r1.json()
            pending = body_r1.get("mfa_token") or body_r1.get("pending_token") or body_r1.get("access_token")
            r2_headers = {"Authorization": f"Bearer {pending}"} if pending else {}
            r2 = await ac_replay.post("/api/auth/2fa/verify", json={"code": valid_code}, headers=r2_headers)
            assert r2.status_code in (400, 401), (
                f"El codigo TOTP reutilizado en la misma ventana debio rechazarse, recibido {r2.status_code}"
            )
        else:
            assert r1.status_code in (400, 401)
