"""Pruebas de seguridad RNF-21: Informar al actor (avisos de bloqueo/nueva IP y panel critico de admin)."""

from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.tokens import auth_clock
from app.core.config import get_settings
from app.core.models import UserNotification
from app.security.events import record_security_event
from tests.conftest import (
    DEMO_USERS_BY_EMAIL,
    create_temp_user_in_db,
    login_with_totp,
    make_fresh_client,
    solve_captcha,
)


@pytest.mark.rnf("RNF-21")
@pytest.mark.asyncio
async def test_rnf21_user_receives_visible_notifications_on_lockout_and_new_ip_login(
    db_session: Session,
) -> None:
    """Tras un bloqueo y un login desde IP nueva, el usuario recibe avisos en BD y visibles en /dashboard."""
    settings = get_settings()
    max_attempts = int(settings.lockout_max_attempts)
    lockout_seconds = int(settings.lockout_minutes) * 60

    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf21_notify")
    first_ip = "198.51.100.211"
    attack_ip = "198.51.100.212"
    new_ip = "198.51.100.213"

    async with await make_fresh_client() as ac:
        # 1. Primer login exitoso desde `first_ip` (establece IP habitual)
        await login_with_totp(
            ac,
            user.email,
            raw_pwd,
            totp_secret,
            headers={"X-Real-IP": first_ip},
        )

        # 2. Provocar bloqueo de cuenta (5 intentos fallidos) desde `attack_ip` -> genera aviso ACCOUNT_LOCKED
        for idx in range(max_attempts):
            cid, ans = await solve_captcha(ac, headers={"X-Real-IP": attack_ip})
            await ac.post(
                "/api/auth/login",
                json={
                    "email": user.email,
                    "password": f"WrongLock#{idx}2026",
                    "captcha_id": cid,
                    "captcha_answer": ans,
                },
                headers={"X-Real-IP": attack_ip},
            )

        # 3. Avanzar reloj simulado para levantar bloqueo y cambiar paso TOTP; ingresar desde `new_ip`
        auth_clock.advance(lockout_seconds + 60)
        auth_info = await login_with_totp(
            ac,
            user.email,
            raw_pwd,
            totp_secret,
            headers={"X-Real-IP": new_ip},
        )

        # 4. Verificar avisos persistidos en user_notifications
        db_session.expire_all()
        notifs = list(
            db_session.scalars(
                select(UserNotification).where(UserNotification.user_id == user.id)
            ).all()
        )
        event_types = {n.event_type for n in notifs}
        assert "ACCOUNT_LOCKED" in event_types, f"Falta notificacion ACCOUNT_LOCKED: {event_types}"
        assert "NEW_IP_LOGIN" in event_types, f"Falta notificacion NEW_IP_LOGIN: {event_types}"

        # 5. Verificar renderizado visible en /dashboard
        dash_resp = await ac.get(
            "/dashboard",
            headers={
                "Authorization": f"Bearer {auth_info['access_token']}",
                "X-Real-IP": new_ip,
            },
        )
        assert dash_resp.status_code == 200
        assert new_ip in dash_resp.text or "nueva direccion IP" in dash_resp.text.lower() or "bloqueada" in dash_resp.text.lower()


@pytest.mark.rnf("RNF-21")
@pytest.mark.asyncio
async def test_rnf21_admin_sees_critical_events_in_api_and_html_panel(
    db_session: Session,
) -> None:
    """El administrador visualiza eventos criticos e IPs marcadas en /api/admin/security-events y /admin/security-events."""
    settings = get_settings()
    threshold = int(settings.security_event_alert_threshold)
    alert_ip = "203.0.113.219"

    for idx in range(threshold + 1):
        record_security_event(
            db_session,
            event_type="SSRF_BLOCKED",
            severity="HIGH",
            ip_address=alert_ip,
            path="/api/consulta",
            details={"probe_idx": idx + 1},
        )

    admin = DEMO_USERS_BY_EMAIL["admin@verinit.local"]
    async with await make_fresh_client() as ac:
        auth_info = await login_with_totp(ac, admin["email"], admin["password"], admin["totp_secret"])
        headers = {"Authorization": f"Bearer {auth_info['access_token']}"}

        # 1. API JSON de eventos de seguridad
        api_resp = await ac.get("/api/admin/security-events?sync_waf=false", headers=headers)
        assert api_resp.status_code == 200, api_resp.text
        body = api_resp.json()
        assert any(
            ev["ip_address"] == alert_ip and ev["severity"] == "CRITICAL" and ev["alert_triggered"]
            for ev in body["events"]
        ), "El evento CRITICAL no aparece en /api/admin/security-events"
        assert any(item["ip_address"] == alert_ip for item in body["flagged_ips"]), (
            "La IP marcada no aparece en flagged_ips"
        )

        # 2. Panel HTML /admin/security-events
        html_resp = await ac.get("/admin/security-events", headers=headers)
        assert html_resp.status_code == 200
        assert alert_ip in html_resp.text
        assert "CRITICAL" in html_resp.text
