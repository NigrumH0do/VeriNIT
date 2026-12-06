"""Pruebas de seguridad RNF-13: Escape XSS en HTML y PDF, proteccion CSRF, cookies seguras y CSP estricta."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx
import pytest
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.services.report_service import create_report
from app.sources.adapters.simulated import SimulatedAdapter
from app.sources.base import AlertaFuente, ResultadoFuente
from tests.conftest import (
    create_temp_user_in_db,
    login_with_totp,
    make_fresh_client,
)


@pytest.mark.rnf("RNF-13")
@pytest.mark.asyncio
async def test_rnf13_xss_alert_is_escaped_in_html_and_sanitized_in_pdf(
    db_session: Session,
) -> None:
    """Una alerta simulada con <script>alert(1)</script> debe renderizarse escapada en HTML y sanitizada en PDF."""
    xss_payload = "<script>alert(1)</script>"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    xss_adapter = SimulatedAdapter(
        codigo="secop1",
        nombre="Fuente Externa Simulada XSS",
        default_result=ResultadoFuente(
            fuente="Fuente Externa Simulada XSS",
            codigo="secop1",
            estado="ok",
            alertas=[
                AlertaFuente(
                    fuente="Fuente Externa Simulada XSS",
                    titulo=f"Hallazgo {xss_payload}",
                    detalle=f"Texto externo malicioso: {xss_payload}",
                    severidad="MEDIUM",
                    puntaje=35,
                    regla_id="XSS-TEST-01",
                    fecha_evento="2026-01-15",
                    consultado_en=now_iso,
                    url_fuente="https://www.datos.gov.co/resource/4n4q-k399.json",
                    referencia="REF-XSS-01",
                )
            ],
            consultado_en=now_iso,
            url_fuente="https://www.datos.gov.co/resource/4n4q-k399.json",
            detalle_estado=f"Alerta recibida con {xss_payload}",
        ),
    )

    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf13_xss")
    rep = await create_report(
        db_session,
        user,
        "900200301-5",
        adapters=[xss_adapter],
        use_cache=False,
    )

    async with await make_fresh_client() as ac:
        auth_info = await login_with_totp(ac, user.email, raw_pwd, totp_secret)
        headers = {"Authorization": f"Bearer {auth_info['access_token']}"}

        # 1. Vista HTML: <script> escapado como &lt;script&gt;
        html_resp = await ac.get(f"/reports/{rep.id}", headers=headers)
        assert html_resp.status_code == 200
        assert xss_payload not in html_resp.text, "Se inyecto etiqueta <script> sin escapar en HTML"
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_resp.text, (
            "El texto de alerta escapado (&lt;script&gt;) debe aparecer en el HTML renderizado"
        )

        # 2. Exportacion PDF: <script> neutralizado/sanitizado
        pdf_resp = await ac.get(f"/api/reports/{rep.id}/pdf", headers=headers)
        assert pdf_resp.status_code == 200
        assert pdf_resp.content.startswith(b"%PDF-")
        assert xss_payload.encode("utf-8") not in pdf_resp.content


@pytest.mark.rnf("RNF-13")
@pytest.mark.asyncio
async def test_rnf13_html_post_without_csrf_token_returns_403(db_session: Session) -> None:
    """Todo POST HTML sin token CSRF valido debe devolver 403 Forbidden."""
    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf13_csrf")

    async with await make_fresh_client() as ac:
        # 1. POST /login sin csrf_token -> 403
        no_csrf_login = await ac.post(
            "/login",
            data={"email": user.email, "password": raw_pwd},
        )
        assert no_csrf_login.status_code == 403

        # 2. POST autenticado /logout y /consulta sin csrf_token -> 403
        await login_with_totp(ac, user.email, raw_pwd, totp_secret)
        no_csrf_consulta = await ac.post(
            "/consulta",
            data={"nit": "900100201-8"},
        )
        assert no_csrf_consulta.status_code == 403

        no_csrf_logout = await ac.post("/logout", data={})
        assert no_csrf_logout.status_code == 403


@pytest.mark.rnf("RNF-13")
@pytest.mark.asyncio
async def test_rnf13_session_cookie_flags_and_strict_csp(db_session: Session) -> None:
    """Cookie de sesion lleva HttpOnly, Secure y SameSite; CSP carece de unsafe-inline en script-src."""
    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf13_cookie")
    cookie_name = get_settings().session_cookie_name

    async with await make_fresh_client() as ac:
        cid_resp = await ac.get("/api/captcha")
        assert cid_resp.status_code == 200
        csp = cid_resp.headers.get("content-security-policy", "")
        assert csp, "Falta cabecera Content-Security-Policy"

        directives = {
            part.strip().split(" ", 1)[0].lower(): part.strip()
            for part in csp.split(";")
            if part.strip()
        }
        assert "script-src" in directives, f"CSP sin directiva script-src: {csp}"
        assert "unsafe-inline" not in directives["script-src"].lower(), (
            f"CSP script-src no debe permitir unsafe-inline: {directives['script-src']}"
        )

        # Verificar banderas de Set-Cookie en login completo
        from app.auth.captcha import captcha_store
        from tests.conftest import generate_valid_totp

        cid = cid_resp.json()["captcha_id"]
        ans = captcha_store.peek_answer_for_testing(cid)
        assert ans is not None

        login_resp = await ac.post(
            "/api/auth/login",
            json={
                "email": user.email,
                "password": raw_pwd,
                "totp_code": generate_valid_totp(totp_secret),
                "captcha_id": cid,
                "captcha_answer": ans,
            },
        )
        assert login_resp.status_code == 200
        set_cookies = login_resp.headers.get_list("set-cookie")
        session_headers = [c for c in set_cookies if c.startswith(f"{cookie_name}=")]
        assert session_headers, f"No se emitio cookie de sesion '{cookie_name}': {set_cookies}"
        cookie_hdr = session_headers[-1].lower()
        assert "httponly" in cookie_hdr, f"Cookie sin HttpOnly: {cookie_hdr}"
        assert "secure" in cookie_hdr, f"Cookie sin Secure: {cookie_hdr}"
        assert "samesite=" in cookie_hdr, f"Cookie sin SameSite: {cookie_hdr}"
