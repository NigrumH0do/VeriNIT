"""Pruebas de seguridad RNF-01: Validacion estricta de entrada en el borde (siempre 422, nunca 500)."""

from __future__ import annotations

import uuid

import httpx
import pytest
from sqlalchemy.orm import Session

from tests.conftest import create_temp_user_in_db, login_with_totp, solve_captcha

_MALICIOUS_NITS: list[tuple[str, str]] = [
    ("sqli_or", "900100201-8' OR '1'='1"),
    ("sqli_drop", "900100201-8; DROP TABLE users;--"),
    ("sqli_union", "900100201-8' UNION SELECT 1,2,3--"),
    ("xss_script", "<script>alert(1)</script>"),
    ("xss_img", '"><img src=x onerror=alert(1)>'),
    ("overlong_1500", "9" * 1500 + "-8"),
    ("null_byte", "900100201-8\x00"),
    ("unicode_fullwidth", "９００１００２０１-８"),
    ("unicode_rtl_override", "900100201\u202e-8"),
    ("unicode_zero_width", "900100201-8\u200b"),
    ("bad_check_digit_1", "900100201-9"),
    ("bad_check_digit_2", "900300401-9"),
    ("letters_in_nit", "ABC123456-0"),
]


@pytest.mark.rnf("RNF-01")
@pytest.mark.asyncio
async def test_rnf01_malicious_and_invalid_nits_return_422_never_500(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """SQLi, XSS, >1000 chars, bytes nulos, unicode raro y NIT con DV incorrecto deben responder 422 y nunca 500."""
    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf01_nit")
    auth_info = await login_with_totp(client, user.email, raw_pwd, totp_secret)
    headers = {"Authorization": f"Bearer {auth_info['access_token']}"}

    for label, bad_nit in _MALICIOUS_NITS:
        cid, ans = await solve_captcha(client)
        resp = await client.post(
            "/api/reports/query",
            json={
                "nit": bad_nit,
                "captcha_id": cid,
                "captcha_answer": ans,
            },
            headers=headers,
        )
        assert resp.status_code != 500, f"Error 500 ante entrada maliciosa ({label})"
        assert resp.status_code == 422, (
            f"Se esperaba 422 para NIT invalido ({label}={bad_nit!r}), recibido {resp.status_code}: {resp.text}"
        )


@pytest.mark.rnf("RNF-01")
@pytest.mark.asyncio
async def test_rnf01_malicious_inputs_on_auth_endpoints_return_422_never_500(
    client: httpx.AsyncClient,
) -> None:
    """Entradas SQLi, XSS, >1000 chars, nulos y unicode raro en registro/login deben devolver 422 y nunca 500."""
    # 1. Registro con payloads maliciosos en email / full_name / password
    bad_register_cases: list[tuple[str, dict[str, str]]] = [
        (
            "xss_full_name",
            {
                "email": f"rnf01_xss_{uuid.uuid4().hex[:6]}@verinit.local",
                "full_name": "<script>alert(1)</script>",
                "password": "SafePass#VeriNIT2026",
            },
        ),
        (
            "overlong_full_name",
            {
                "email": f"rnf01_long_{uuid.uuid4().hex[:6]}@verinit.local",
                "full_name": "A" * 1200,
                "password": "SafePass#VeriNIT2026",
            },
        ),
        (
            "null_byte_full_name",
            {
                "email": f"rnf01_null_{uuid.uuid4().hex[:6]}@verinit.local",
                "full_name": "Usuario\x00Admin",
                "password": "SafePass#VeriNIT2026",
            },
        ),
        (
            "sqli_email",
            {
                "email": "admin@verinit.local' OR '1'='1",
                "full_name": "Usuario Valido",
                "password": "SafePass#VeriNIT2026",
            },
        ),
        (
            "unicode_weird_email",
            {
                "email": "usuario\u202e@verinit.local",
                "full_name": "Usuario Valido",
                "password": "SafePass#VeriNIT2026",
            },
        ),
    ]

    for label, payload in bad_register_cases:
        cid, ans = await solve_captcha(client)
        body = {**payload, "captcha_id": cid, "captcha_answer": ans}
        resp = await client.post("/api/auth/register", json=body)
        assert resp.status_code != 500, f"Error 500 en registro ({label})"
        assert resp.status_code == 422, (
            f"Se esperaba 422 en registro ({label}), recibido {resp.status_code}: {resp.text}"
        )

    # 2. Login con SQLi, >1000 chars y byte nulo
    bad_login_cases: list[tuple[str, dict[str, str]]] = [
        ("sqli_login_email", {"email": "admin@verinit.local' OR '1'='1", "password": "SafePass#VeriNIT2026"}),
        ("overlong_login_email", {"email": ("a" * 1200) + "@verinit.local", "password": "SafePass#VeriNIT2026"}),
        ("null_byte_login_pwd", {"email": "analista1@verinit.local", "password": "Safe\x00Pass#VeriNIT2026"}),
    ]
    for label, payload in bad_login_cases:
        cid, ans = await solve_captcha(client)
        body = {**payload, "captcha_id": cid, "captcha_answer": ans}
        resp = await client.post("/api/auth/login", json=body)
        assert resp.status_code != 500, f"Error 500 en login ({label})"
        assert resp.status_code == 422, (
            f"Se esperaba 422 en login ({label}), recibido {resp.status_code}: {resp.text}"
        )
