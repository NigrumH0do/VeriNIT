"""Pruebas de seguridad RNF-04: Bloqueo temporal de cuenta (5 intentos), bloqueo por IP (20) y auditoria."""

from __future__ import annotations

import uuid

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.tokens import auth_clock
from app.core.config import get_settings
from app.core.models import AuditLog
from tests.conftest import (
    create_temp_user_in_db,
    generate_valid_totp,
    login_with_totp,
    make_fresh_client,
    solve_captcha,
)


@pytest.mark.rnf("RNF-04")
@pytest.mark.asyncio
async def test_rnf04_account_lockout_after_max_attempts_unlocks_after_timeout_and_audits(
    db_session: Session,
) -> None:
    """5 intentos fallidos bloquean la cuenta (6to rechazado aun con clave real), se levanta tras 15m y audita."""
    settings = get_settings()
    max_attempts = int(settings.lockout_max_attempts)
    lockout_seconds = int(settings.lockout_minutes) * 60

    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf04_acct")
    ip_headers = {"X-Real-IP": "198.51.100.41"}

    async with await make_fresh_client() as ac:
        # 1. Realizar `lockout_max_attempts` (5) intentos con contrasena incorrecta
        for attempt in range(max_attempts):
            cid, ans = await solve_captcha(ac, headers=ip_headers)
            resp = await ac.post(
                "/api/auth/login",
                json={
                    "email": user.email,
                    "password": f"WrongPass#{attempt}VeriNIT",
                    "captcha_id": cid,
                    "captcha_answer": ans,
                },
                headers=ip_headers,
            )
            assert resp.status_code in (401, 423, 429), (
                f"Intento fallido {attempt + 1} devolvio estado inesperado: {resp.status_code}"
            )

        # 2. 6to intento CON la contrasena CORRECTA y TOTP valido debe ser RECHAZADO por bloqueo
        cid, ans = await solve_captcha(ac, headers=ip_headers)
        sixth_resp = await ac.post(
            "/api/auth/login",
            json={
                "email": user.email,
                "password": raw_pwd,
                "totp_code": generate_valid_totp(totp_secret),
                "captcha_id": cid,
                "captcha_answer": ans,
            },
            headers=ip_headers,
        )
        assert sixth_resp.status_code in (423, 429, 403, 401), (
            f"6to intento con clave correcta debio bloquearse, recibido {sixth_resp.status_code}"
        )
        assert sixth_resp.status_code != 200

        # 3. Verificar registro ACCOUNT_LOCKED en audit_logs
        db_session.expire_all()
        audit_lock = db_session.scalar(
            select(AuditLog)
            .where(
                AuditLog.action == "ACCOUNT_LOCKED",
                AuditLog.actor_email == user.email,
            )
            .order_by(AuditLog.id.desc())
            .limit(1)
        )
        assert audit_lock is not None, "El bloqueo de cuenta debe registrarse en audit_logs"

        # 4. Avanzar reloj simulado > lockout_minutes (15 min) -> bloqueo temporal se levanta
        auth_clock.advance(lockout_seconds + 10)
        auth_info = await login_with_totp(
            ac,
            user.email,
            raw_pwd,
            totp_secret,
            headers=ip_headers,
        )
        assert auth_info["access_token"]


@pytest.mark.rnf("RNF-04")
@pytest.mark.asyncio
async def test_rnf04_ip_lockout_after_20_failures_across_distinct_users_and_audited(
    db_session: Session,
) -> None:
    """20 intentos fallidos desde 1 IP contra distintos usuarios bloquean la IP y quedan en audit_logs."""
    settings = get_settings()
    ip_max = int(settings.lockout_ip_max_attempts)
    attacker_ip = "198.51.100.42"
    ip_headers = {"X-Real-IP": attacker_ip}

    legit_user, legit_pwd, legit_totp = create_temp_user_in_db(db_session, prefix="rnf04_ip_legit")

    async with await make_fresh_client() as ac:
        for idx in range(ip_max):
            fake_email = f"spray_{idx}_{uuid.uuid4().hex[:6]}@verinit.local"
            cid, ans = await solve_captcha(ac, headers=ip_headers)
            resp = await ac.post(
                "/api/auth/login",
                json={
                    "email": fake_email,
                    "password": "BadPassword#2026!",
                    "captcha_id": cid,
                    "captcha_answer": ans,
                },
                headers=ip_headers,
            )
            assert resp.status_code in (401, 423, 429)

        # Siguiente intento desde esa IP, incluso con usuario valido distinto, debe ser rechazado
        cid, ans = await solve_captcha(ac, headers=ip_headers)
        blocked_resp = await ac.post(
            "/api/auth/login",
            json={
                "email": legit_user.email,
                "password": legit_pwd,
                "totp_code": generate_valid_totp(legit_totp),
                "captcha_id": cid,
                "captcha_answer": ans,
            },
            headers=ip_headers,
        )
        assert blocked_resp.status_code in (423, 429, 403), (
            f"La IP bloqueada debio ser rechazada tras {ip_max} fallos, recibido {blocked_resp.status_code}"
        )

    db_session.expire_all()
    ip_audit = db_session.scalar(
        select(AuditLog)
        .where(
            AuditLog.action == "IP_LOCKED",
            AuditLog.ip_address == attacker_ip,
        )
        .order_by(AuditLog.id.desc())
        .limit(1)
    )
    assert ip_audit is not None, "El bloqueo por IP debe quedar registrado en audit_logs"
