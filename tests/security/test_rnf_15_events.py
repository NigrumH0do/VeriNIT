"""Pruebas de seguridad RNF-15: Registro de eventos de seguridad (SSRF, lockout, 429) y regla >10 eventos/5min."""

from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.models import SecurityEvent
from app.security.events import get_flagged_ips, record_security_event
from app.sources.gateway import SSRFBlockedError, secure_request
from tests.conftest import create_temp_user_in_db, make_fresh_client, solve_captcha


@pytest.mark.rnf("RNF-15")
@pytest.mark.asyncio
async def test_rnf15_ssrf_lockout_and_429_burst_recorded_in_security_events(
    db_session: Session,
) -> None:
    """SSRF bloqueado, bloqueo de cuenta y rafaga 429 deben persistirse en `security_events`."""
    settings = get_settings()

    # 1. SSRF bloqueado -> SSRF_BLOCKED
    with pytest.raises(SSRFBlockedError):
        await secure_request(
            "GET",
            "http://169.254.169.254/latest/meta-data/",
            source_name="rues",
        )

    db_session.expire_all()
    ssrf_evt = db_session.scalar(
        select(SecurityEvent)
        .where(SecurityEvent.event_type == "SSRF_BLOCKED")
        .order_by(SecurityEvent.id.desc())
        .limit(1)
    )
    assert ssrf_evt is not None, "SSRF_BLOCKED no quedo registrado en security_events"

    # 2. Bloqueo de cuenta -> ACCOUNT_LOCKED
    user, _pwd, _totp = create_temp_user_in_db(db_session, prefix="rnf15_lock")
    lock_ip = "198.51.100.151"
    async with await make_fresh_client() as ac:
        for idx in range(int(settings.lockout_max_attempts)):
            cid, ans = await solve_captcha(ac, headers={"X-Real-IP": lock_ip})
            await ac.post(
                "/api/auth/login",
                json={
                    "email": user.email,
                    "password": f"Wrong#{idx}Pass2026",
                    "captcha_id": cid,
                    "captcha_answer": ans,
                },
                headers={"X-Real-IP": lock_ip},
            )

    db_session.expire_all()
    lock_evt = db_session.scalar(
        select(SecurityEvent)
        .where(
            SecurityEvent.event_type == "ACCOUNT_LOCKED",
            SecurityEvent.actor_email == user.email,
        )
        .order_by(SecurityEvent.id.desc())
        .limit(1)
    )
    assert lock_evt is not None, "ACCOUNT_LOCKED no quedo registrado en security_events"

    # 3. Rafaga 429 por IP -> RATE_LIMIT_EXCEEDED
    burst_ip = "198.51.100.152"
    ip_limit = int(settings.rate_limit_ip_per_min)
    async with await make_fresh_client() as ac:
        for _ in range(ip_limit + 1):
            resp = await ac.get("/api/captcha", headers={"X-Real-IP": burst_ip})
        assert resp.status_code == 429

    db_session.expire_all()
    rl_evt = db_session.scalar(
        select(SecurityEvent)
        .where(
            SecurityEvent.event_type == "RATE_LIMIT_EXCEEDED",
            SecurityEvent.ip_address == burst_ip,
        )
        .order_by(SecurityEvent.id.desc())
        .limit(1)
    )
    assert rl_evt is not None, "RATE_LIMIT_EXCEEDED no quedo registrado en security_events"


@pytest.mark.rnf("RNF-15")
def test_rnf15_alert_rule_flags_ip_exceeding_threshold_in_window(db_session: Session) -> None:
    """Superar `security_event_alert_threshold` (10) eventos de una IP en 5 min dispara alert_triggered y get_flagged_ips."""
    settings = get_settings()
    threshold = int(settings.security_event_alert_threshold)
    suspect_ip = "203.0.113.155"
    db_session.query(SecurityEvent).filter(SecurityEvent.ip_address == suspect_ip).delete()
    db_session.commit()

    # Generar exactamente `threshold` eventos (aun no supera el umbral)
    for i in range(threshold):
        evt = record_security_event(
            db_session,
            event_type="WAF_BLOCKED",
            severity="HIGH",
            ip_address=suspect_ip,
            path="/api/consulta",
            details={"seq": i + 1},
        )
        assert evt.alert_triggered is False

    # Evento threshold + 1 (11) -> supera umbral -> alert_triggered=True y severidad CRITICAL
    alert_evt = record_security_event(
        db_session,
        event_type="WAF_BLOCKED",
        severity="HIGH",
        ip_address=suspect_ip,
        path="/api/consulta",
        details={"seq": threshold + 1},
    )
    assert alert_evt.alert_triggered is True
    assert alert_evt.severity == "CRITICAL"

    flagged = get_flagged_ips(db_session)
    flagged_map = {item["ip_address"]: item for item in flagged}
    assert suspect_ip in flagged_map, f"IP anomala {suspect_ip} no aparece en get_flagged_ips()"
    assert flagged_map[suspect_ip]["event_count"] > threshold
