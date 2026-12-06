"""Pruebas de seguridad RNF-20: Revocacion inmediata (<5s) tras logout o desactivacion via Redis."""

from __future__ import annotations

import time

import pytest
from sqlalchemy.orm import Session

from app.auth.tokens import verify_access_token
from app.core.redis_client import get_redis
from tests.conftest import (
    DEMO_USERS_BY_EMAIL,
    create_temp_user_in_db,
    login_with_totp,
    make_fresh_client,
)


@pytest.mark.rnf("RNF-20")
@pytest.mark.asyncio
async def test_rnf20_logout_revokes_valid_token_immediately_via_redis(
    db_session: Session,
) -> None:
    """Tras /api/auth/logout, el token vigente anterior devuelve 401 inmediatamente (<5s) via Redis."""
    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf20_logout")

    async with await make_fresh_client() as ac:
        auth_info = await login_with_totp(ac, user.email, raw_pwd, totp_secret)
        token = auth_info["access_token"]
        claims = verify_access_token(token)
        jti = claims["jti"]
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Antes de logout, el token concede acceso (200)
        before_resp = await ac.get("/api/reports", headers=headers)
        assert before_resp.status_code == 200

        # 2. Ejecutar logout y medir tiempo hasta rechazo inmediato
        t0 = time.monotonic()
        logout_resp = await ac.post("/api/auth/logout", headers=headers)
        assert logout_resp.status_code == 200

        after_resp = await ac.get("/api/reports", headers=headers)
        elapsed = time.monotonic() - t0
        assert after_resp.status_code == 401, (
            f"Token revocado tras logout debio devolver 401, recibido {after_resp.status_code}"
        )
        assert elapsed < 5.0, f"La revocacion tardo demasiado: {elapsed:.2f}s"

        # 3. Verificar persistencia de revocacion en Redis
        assert get_redis().exists(f"revoked:jti:{jti}") == 1

    # 4. Sesion pending_2fa puede cancelarse limpiamente en POST /logout sin bucle hacia /2fa
    from app.auth.tokens import create_access_token
    from app.core.config import get_settings

    pending_tok, pending_claims = create_access_token(user, mfa_verified=False, ip_address="127.0.0.1")
    async with await make_fresh_client() as pending_ac:
        pending_ac.cookies.set(get_settings().session_cookie_name, pending_tok)
        cancel_resp = await pending_ac.post(
            "/logout",
            data={"csrf_token": pending_claims["csrf"]},
            follow_redirects=False,
        )
        assert cancel_resp.status_code == 303
        assert cancel_resp.headers.get("location") == "/login"
        assert get_redis().exists(f"revoked:jti:{pending_claims['jti']}") == 1


@pytest.mark.rnf("RNF-20")
@pytest.mark.asyncio
async def test_rnf20_admin_deactivation_revokes_user_tokens_immediately_via_redis(
    db_session: Session,
) -> None:
    """Tras /api/admin/users/{id}/deactivate, el token vigente del usuario devuelve 401 en <5s via Redis."""
    target_user, target_pwd, target_totp = create_temp_user_in_db(db_session, prefix="rnf20_deact")
    admin_info = DEMO_USERS_BY_EMAIL["admin@verinit.local"]

    async with await make_fresh_client() as target_ac, await make_fresh_client() as admin_ac:
        target_auth = await login_with_totp(target_ac, target_user.email, target_pwd, target_totp)
        target_headers = {"Authorization": f"Bearer {target_auth['access_token']}"}
        assert (await target_ac.get("/api/reports", headers=target_headers)).status_code == 200

        admin_auth = await login_with_totp(
            admin_ac,
            admin_info["email"],
            admin_info["password"],
            admin_info["totp_secret"],
        )
        admin_headers = {"Authorization": f"Bearer {admin_auth['access_token']}"}

        t0 = time.monotonic()
        deact_resp = await admin_ac.post(
            f"/api/admin/users/{target_user.id}/deactivate",
            headers=admin_headers,
        )
        assert deact_resp.status_code == 200, deact_resp.text
        assert deact_resp.json()["is_active"] is False

        # El token aun vigente del usuario desactivado debe ser rechazado inmediatamente con 401
        revoked_resp = await target_ac.get("/api/reports", headers=target_headers)
        elapsed = time.monotonic() - t0
        assert revoked_resp.status_code == 401, (
            f"Token de usuario desactivado debio devolver 401, recibido {revoked_resp.status_code}"
        )
        assert elapsed < 5.0, f"La revocacion por desactivacion tardo {elapsed:.2f}s (>= 5s)"

        # Confirmar llave de revocacion en Redis
        assert get_redis().exists(f"revoked:user:{target_user.id}") == 1
