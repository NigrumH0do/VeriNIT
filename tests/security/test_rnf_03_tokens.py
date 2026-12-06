"""Pruebas de seguridad RNF-03: Expiracion de tokens de sesion y tokens de reset de un solo uso hasheados."""

from __future__ import annotations

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.auth.tokens import (
    auth_clock,
    create_password_reset_token,
    hash_token,
)
from app.core.config import get_settings
from tests.conftest import create_temp_user_in_db, login_with_totp


@pytest.mark.rnf("RNF-03")
@pytest.mark.asyncio
async def test_rnf03_access_token_expires_after_configured_ttl(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """Al avanzar el reloj simulado mas alla de `access_token_ttl_minutes`, el token devuelve 401."""
    settings = get_settings()
    ttl_seconds = int(settings.access_token_ttl_minutes) * 60

    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf03_ttl")
    auth_info = await login_with_totp(client, user.email, raw_pwd, totp_secret)
    headers = {"Authorization": f"Bearer {auth_info['access_token']}"}

    # Vigente antes de expirar
    ok_resp = await client.get("/api/reports", headers=headers)
    assert ok_resp.status_code == 200

    # Avanzar reloj simulado por encima del TTL configurado (15 min)
    auth_clock.set_offset(ttl_seconds + 5)

    expired_resp = await client.get("/api/reports", headers=headers)
    assert expired_resp.status_code == 401, (
        f"Token vencido debio devolver 401 tras {ttl_seconds + 5}s, recibido {expired_resp.status_code}"
    )


@pytest.mark.rnf("RNF-03")
@pytest.mark.asyncio
async def test_rnf03_password_reset_token_hashed_single_use_and_expiring(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """El token de reset se guarda solo como hash SHA-256, es de un solo uso y vence tras `password_reset_ttl_minutes`."""
    settings = get_settings()
    reset_ttl_seconds = int(settings.password_reset_ttl_minutes) * 60

    user, _raw_pwd, _totp_secret = create_temp_user_in_db(db_session, prefix="rnf03_reset")

    # 1. Crear token de reset y comprobar almacenamiento unicamente hasheado en PostgreSQL
    raw_token, record = create_password_reset_token(db_session, user)
    assert record.token_hash.strip() == hash_token(raw_token)
    assert record.token_hash.strip() != raw_token

    raw_rows = db_session.execute(
        text("SELECT token_hash FROM password_reset_tokens WHERE user_id = :uid"),
        {"uid": str(user.id)},
    ).fetchall()
    assert raw_rows
    for (stored_hash,) in raw_rows:
        assert raw_token not in stored_hash
        assert len(stored_hash.strip()) == 64

    # 2. Uso valido del token -> 200
    reset_resp = await client.post(
        "/api/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": "NuevaClaveSegura#2026",
        },
    )
    assert reset_resp.status_code == 200, f"Fallo reset valido: {reset_resp.status_code} {reset_resp.text}"

    # 3. Reutilizacion del mismo token -> rechazado
    reuse_resp = await client.post(
        "/api/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": "OtraClaveSegura#2026",
        },
    )
    assert reuse_resp.status_code in (400, 401, 404, 422), (
        f"Token de reset reutilizado debio rechazarse, recibido {reuse_resp.status_code}"
    )

    # 4. Token expirado tras password_reset_ttl_minutes -> rechazado
    raw_token_2, _record_2 = create_password_reset_token(db_session, user)
    auth_clock.advance(reset_ttl_seconds + 10)

    expired_reset = await client.post(
        "/api/auth/reset-password",
        json={
            "token": raw_token_2,
            "new_password": "ClaveExpirada#2026!",
        },
    )
    assert expired_reset.status_code in (400, 401, 404, 422), (
        f"Token de reset vencido debio rechazarse, recibido {expired_reset.status_code}"
    )
