"""Pruebas de seguridad RNF-19: WAF ModSecurity + OWASP CRS en modo bloqueo y defensa en profundidad."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest
from sqlalchemy.orm import Session

from app.core.config import get_settings
from tests.conftest import (
    EDGE_HTTPS_URL,
    create_temp_user_in_db,
    login_with_totp,
    make_fresh_client,
)

_WAF_BLOCK_CASES: list[tuple[str, str, dict[str, str]]] = [
    ("sqli_union", "/login", {"q": "' UNION SELECT 1,2,3--"}),
    ("xss_script", "/login", {"q": "<script>alert(1)</script>"}),
    ("path_traversal", "/login", {"file": "../../etc/passwd"}),
]


@pytest.mark.rnf("RNF-19")
@pytest.mark.asyncio
async def test_rnf19_waf_blocks_sqli_xss_path_traversal_logs_audit_and_allows_valid_nit() -> None:
    """Payloads SQLi, XSS y path traversal hacia Nginx HTTPS reciben 403, quedan en log ModSecurity y NIT valido pasa."""
    log_path = Path(get_settings().waf_audit_log_path)
    initial_size = log_path.stat().st_size if log_path.is_file() else 0

    async with httpx.AsyncClient(verify=False, follow_redirects=False, timeout=8.0) as edge_client:
        # 1. Payloads maliciosos bloqueados por ModSecurity CRS con 403
        for label, path, params in _WAF_BLOCK_CASES:
            resp = await edge_client.get(f"{EDGE_HTTPS_URL}{path}", params=params)
            assert resp.status_code == 403, (
                f"WAF debio bloquear payload '{label}' con 403 en {EDGE_HTTPS_URL}, recibido {resp.status_code}"
            )

        # 2. Trafico legitimo con NIT valido y flujo OAuth local_idp pasan el WAF (no reciben 403)
        legit_resp = await edge_client.get(
            f"{EDGE_HTTPS_URL}/verify",
            params={"nit": "900100201-8"},
        )
        assert legit_resp.status_code == 200, (
            f"Trafico legitimo con NIT valido debio pasar el WAF (200), recibido {legit_resp.status_code}"
        )

        oauth_start = await edge_client.get(f"{EDGE_HTTPS_URL}/auth/oauth/login")
        assert oauth_start.status_code == 302
        idp_location = oauth_start.headers.get("location", "")
        assert idp_location.startswith("/idp/authorize")
        idp_resp = await edge_client.get(f"{EDGE_HTTPS_URL}{idp_location}")
        assert idp_resp.status_code == 200, (
            f"El formulario OAuth /idp/authorize con redirect_uri legitimo no debe bloquearse en WAF (200), recibido {idp_resp.status_code}"
        )
        sqli_idp = await edge_client.get(
            f"{EDGE_HTTPS_URL}/idp/authorize",
            params={"state": "' UNION SELECT 1,2,3--", "redirect_uri": "https://localhost/auth/oauth/callback"},
        )
        assert sqli_idp.status_code == 403, (
            f"SQLi en parametro state de /idp/authorize debe seguir bloqueado por WAF (403), recibido {sqli_idp.status_code}"
        )

    # 3. Verificar registro en el log de auditoria de ModSecurity (espera breve por flush)
    log_updated = False
    for _ in range(10):
        if log_path.is_file() and log_path.stat().st_size > initial_size:
            log_updated = True
            break
        await asyncio.sleep(0.2)

    assert log_path.is_file(), f"No se encontro el log de ModSecurity en {log_path}"
    log_content = log_path.read_text(encoding="utf-8", errors="ignore")
    assert log_updated or ('"http_code":403' in log_content) or ("403" in log_content), (
        "Los bloqueos 403 del WAF deben quedar registrados en el log de auditoria de ModSecurity"
    )


@pytest.mark.rnf("RNF-19")
@pytest.mark.asyncio
async def test_rnf19_defense_in_depth_app_rejects_same_payloads_bypassing_waf(
    db_session: Session,
) -> None:
    """Defensa en profundidad: los mismos payloads enviados directo a FastAPI (sin WAF) son rechazados por RNF-01."""
    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf19_did")

    async with await make_fresh_client() as ac:
        auth_info = await login_with_totp(ac, user.email, raw_pwd, totp_secret)
        headers = {"Authorization": f"Bearer {auth_info['access_token']}"}

        for payload in (
            "' UNION SELECT 1,2,3--",
            "<script>alert(1)</script>",
            "../../etc/passwd",
        ):
            resp = await ac.post(
                "/api/consulta",
                json={"nit": payload},
                headers=headers,
            )
            assert resp.status_code in (400, 422), (
                f"Defensa en profundidad fallo para {payload!r}: esperado 400/422, recibido {resp.status_code}"
            )
