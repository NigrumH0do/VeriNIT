"""Suite automatizada de seguridad VeriNIT: CP-SEG-01 a CP-SEG-12.

Cubre todos los requerimientos RNF-01 a RNF-10 y la inmutabilidad real de
audit_logs en PostgreSQL 16 ejecutando contra la aplicacion FastAPI real,
la base de datos PostgreSQL real (rol verinit_app) y los sockets TLS/HTTP vivos.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import socket
import ssl
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import httpx
import pyotp
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import AuditLog, PasswordResetToken, Report, User, UserSession
from app.security.aes_gcm import decrypt_secret
from app.security.captcha import captcha_store
from app.security.rate_limit import rate_limiter
from app.security.session import hash_token
from app.services.audit_service import verify_audit_chain
from tests.conftest import LIVE_HTTPS_URL, LIVE_HTTP_URL, solve_captcha


async def _register_temp_user(
    ac: httpx.AsyncClient,
    *,
    prefix: str = "segtest",
    password: str = "TempPass#VeriNIT26",
) -> tuple[str, str]:
    email = f"{prefix}_{uuid.uuid4().hex[:8]}@verinit.local"
    cid, ans = await solve_captcha(ac)
    resp = await ac.post(
        "/api/auth/register",
        json={
            "email": email,
            "full_name": f"Usuario Prueba {prefix}",
            "password": password,
            "captcha_id": cid,
            "captcha_answer": ans,
        },
    )
    assert resp.status_code in (200, 201), resp.text
    return email, password


async def _login_api(
    ac: httpx.AsyncClient,
    email: str,
    password: str,
    *,
    captcha_id: str | None = None,
    captcha_answer: str | None = None,
) -> httpx.Response:
    payload: dict[str, str] = {"email": email, "password": password}
    if captcha_id is not None:
        payload["captcha_id"] = captcha_id
    if captcha_answer is not None:
        payload["captcha_answer"] = captcha_answer
    return await ac.post("/api/auth/login", json=payload)


# =============================================================================
# CP-SEG-01 — Validacion de entradas, SQLi y XSS (RNF-01)
# =============================================================================
@pytest.mark.asyncio
async def test_cp_seg_01_sqli_xss_and_nit_validation(client: httpx.AsyncClient) -> None:
    """CP-SEG-01: Rechaza SQLi, XSS y NITs con formato/DV invalido; autoescapa HTML."""
    # 1. SQLi en login debe ser rechazado (nunca 200 ni 500)
    sqli_login = await _login_api(client, "admin@verinit.local' OR '1'='1", "anything")
    assert sqli_login.status_code in (400, 401, 422)

    # 2. Autenticar analista1 para probar validacion estricta de NIT
    ok = await _login_api(client, "analista1@verinit.local", "Analista1#VeriNIT26")
    assert ok.status_code == 200

    malicious_nits = [
        "900100201-8' OR '1'='1",
        "900100201-8; DROP TABLE users;--",
        "<script>alert(1)</script>",
        "900100201-9",  # Digito de verificacion modulo 11 incorrecto (el correcto es 8)
        "ABC123456-0",
    ]
    for bad_nit in malicious_nits:
        cid, ans = await solve_captcha(client)
        r = await client.post(
            "/api/reports/query",
            json={"nit": bad_nit, "captcha_id": cid, "captcha_answer": ans},
        )
        assert r.status_code in (400, 422), f"NIT malicioso aceptado: {bad_nit} -> {r.status_code}"

    # 3. Payload XSS en nombre completo durante registro es bloqueado por validacion estricta
    cid, ans = await solve_captcha(client)
    xss_reg = await client.post(
        "/api/auth/register",
        json={
            "email": f"xss_{uuid.uuid4().hex[:6]}@verinit.local",
            "full_name": "<script>alert('xss')</script>",
            "password": "SafePass#VeriNIT26",
            "captcha_id": cid,
            "captcha_answer": ans,
        },
    )
    assert xss_reg.status_code in (400, 422)

    # 4. NIT valido con modulo 11 correcto si genera informe
    cid, ans = await solve_captcha(client)
    valid_q = await client.post(
        "/api/reports/query",
        json={"nit": "900999888-5", "captcha_id": cid, "captcha_answer": ans},
    )
    assert valid_q.status_code == 201, valid_q.text
    assert valid_q.json()["nit"] == "900999888-5"


# =============================================================================
# CP-SEG-02 — Cadena criptografica SHA-256 en audit_logs (RNF-02)
# =============================================================================
@pytest.mark.asyncio
async def test_cp_seg_02_audit_log_sha256_chain(
    client: httpx.AsyncClient, db_session: Session
) -> None:
    """CP-SEG-02: Registra eventos de seguridad con encadenamiento SHA-256 verificable."""
    # Generar eventos auditables
    login_resp = await _login_api(client, "admin@verinit.local", "AdminVeriNIT#2026")
    assert login_resp.status_code == 200

    # Verificar via endpoint de administrador
    verify_resp = await client.post("/api/admin/audit/verify")
    assert verify_resp.status_code == 200, verify_resp.text
    body = verify_resp.json()
    assert body["valid"] is True
    assert body["total_records"] >= 2
    assert body["broken_at_id"] is None

    # Verificar enlace directo prev_hash -> entry_hash en PostgreSQL
    rows = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    assert len(rows) >= 2
    assert rows[0].prev_hash == "0" * 64
    for prev_row, cur_row in zip(rows, rows[1:]):
        assert cur_row.prev_hash == prev_row.entry_hash
        assert len(cur_row.entry_hash) == 64

    # Verificacion directa del servicio
    direct = verify_audit_chain(db_session)
    assert direct["valid"] is True


# =============================================================================
# CP-SEG-03 — HTTPS/TLS 1.2-1.3, rechazo TLS 1.0/1.1, redireccion y cabeceras (RNF-03)
# =============================================================================
@pytest.mark.asyncio
async def test_cp_seg_03_tls_redirect_headers_and_cookies() -> None:
    """CP-SEG-03: TLS 1.2/1.3 activo, TLS 1.0/1.1 rechazados, HTTP->HTTPS 301 y cookies seguras."""
    # 1. Verificar redireccion HTTP (8080) -> HTTPS (8443)
    async with httpx.AsyncClient(follow_redirects=False, timeout=5.0) as raw_http:
        r_http = await raw_http.get(f"{LIVE_HTTP_URL}/login")
        assert r_http.status_code in (301, 308)
        location = r_http.headers.get("location", "")
        assert location.startswith("https://")
        assert ":8443/login" in location

    # 2. Verificar HTTPS vivo (8443) y cabeceras de seguridad
    async with httpx.AsyncClient(verify=False, follow_redirects=False, timeout=5.0) as live_https:
        r_https = await live_https.get(f"{LIVE_HTTPS_URL}/login")
        assert r_https.status_code == 200
        h = {k.lower(): v for k, v in r_https.headers.items()}
        assert "max-age=" in h.get("strict-transport-security", "")
        assert h.get("x-frame-options") == "DENY"
        assert h.get("x-content-type-options") == "nosniff"
        assert "default-src 'self'" in h.get("content-security-policy", "")
        assert "script-src 'self'" in h.get("content-security-policy", "")
        assert "frame-ancestors 'none'" in h.get("content-security-policy", "")

        # Verificar banderas seguras en cookies emitidas por HTTPS
        set_cookies = r_https.headers.get_list("set-cookie")
        assert set_cookies, "Debe emitirse cookie CSRF segura en /login"
        joined = " ; ".join(set_cookies).lower()
        assert "httponly" in joined
        assert "secure" in joined
        assert "samesite=lax" in joined

    # 3. Verificar protocolo TLS negociado >= TLSv1.2
    ctx_ok = ssl.create_default_context()
    ctx_ok.check_hostname = False
    ctx_ok.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", 8443), timeout=5) as sock:
        with ctx_ok.wrap_socket(sock, server_hostname="localhost") as ssock:
            proto = ssock.version()
            assert proto in ("TLSv1.2", "TLSv1.3"), f"Protocolo inesperado: {proto}"

    # 4. Verificar que TLS 1.0 y TLS 1.1 son rechazados
    for legacy_ver in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
        ctx_old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_old.check_hostname = False
        ctx_old.verify_mode = ssl.CERT_NONE
        try:
            ctx_old.minimum_version = legacy_ver
            ctx_old.maximum_version = legacy_ver
        except ValueError:
            # OpenSSL deshabilita completamente TLS 1.0/1.1 en nivel de compilacion/politica
            continue
        with pytest.raises((ssl.SSLError, OSError)):
            with socket.create_connection(("127.0.0.1", 8443), timeout=5) as sock:
                with ctx_old.wrap_socket(sock, server_hostname="localhost"):
                    pass


# =============================================================================
# CP-SEG-04 — OAuth 2.0 + PKCE (S256) + rechazo de state invalido (RNF-04)
# =============================================================================
@pytest.mark.asyncio
async def test_cp_seg_04_oauth2_pkce_and_state_protection(
    client: httpx.AsyncClient,
) -> None:
    """CP-SEG-04: Flujo completo OAuth2+PKCE local_idp, rechazo de state invalido y PKCE erroneo."""
    settings = get_settings()

    # 1. Callback con state invalido debe rechazarse con 400 (anti-CSRF)
    bad_cb = await client.get("/auth/oauth/callback?code=fake&state=estado-forjado-123")
    assert bad_cb.status_code == 400

    # 2. Iniciar flujo OAuth2 + PKCE
    start = await client.get("/auth/oauth/login")
    assert start.status_code in (302, 307)
    auth_loc = start.headers["location"]
    parsed = urlparse(auth_loc)
    qs = parse_qs(parsed.query)
    assert parsed.path == "/idp/authorize"
    assert qs["code_challenge_method"][0] == "S256"
    state = qs["state"][0]
    code_challenge = qs["code_challenge"][0]

    # 3. Cargar pantalla de consentimiento del IdP local (emite cookie CSRF)
    consent_get = await client.get(auth_loc)
    assert consent_get.status_code == 200
    csrf_cookie = client.cookies.get(settings.preauth_csrf_cookie_name)
    assert csrf_cookie

    # 4. Aprobar consentimiento en /idp/authorize
    consent_post = await client.post(
        "/idp/authorize",
        data={
            "csrf_token": csrf_cookie,
            "client_id": qs["client_id"][0],
            "redirect_uri": qs["redirect_uri"][0],
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "scope": qs.get("scope", ["openid profile email"])[0],
            "account_email": "analista1@verinit.local",
            "decision": "approve",
        },
    )
    assert consent_post.status_code in (302, 303, 307)
    cb_loc = consent_post.headers["location"]
    cb_qs = parse_qs(urlparse(cb_loc).query)
    assert cb_qs["state"][0] == state
    code = cb_qs["code"][0]

    # 5. Probar que /idp/token rechaza un code_verifier PKCE incorrecto
    wrong_pkce = await client.post(
        "/idp/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": settings.oauth_client_id,
            "client_secret": settings.oauth_client_secret,
            "redirect_uri": settings.oauth_redirect_uri,
            "code_verifier": "verifier-incorrecto-para-romper-pkce-s256",
        },
    )
    assert wrong_pkce.status_code == 400

    # 6. Completar callback legitimo (valida state + cookie binding + PKCE S256)
    cb_ok = await client.get(f"/auth/oauth/callback?code={code}&state={state}")
    assert cb_ok.status_code in (302, 303, 307)
    assert cb_ok.headers["location"] in ("/dashboard", "/2fa")
    assert settings.session_cookie_name in client.cookies

    # 7. Reutilizar el mismo state/code debe rechazarse (un solo uso)
    replay_cb = await client.get(f"/auth/oauth/callback?code={code}&state={state}")
    assert replay_cb.status_code == 400


# =============================================================================
# CP-SEG-05 — Mitigacion DoS: Rate Limiting (429 + Retry-After) y limite 512KB (RNF-05)
# =============================================================================
@pytest.mark.asyncio
async def test_cp_seg_05_dos_rate_limiting_and_body_size(
    client: httpx.AsyncClient,
) -> None:
    """CP-SEG-05: Rafaga en login (>5/min) y consulta NIT (>10/min) -> 429 + Retry-After; >512KB -> 413."""
    # 1. Limite de tamano de cuerpo > 512 KB -> 413 Payload Too Large
    oversized = b"A" * (512 * 1024 + 1024)
    r_big = await client.post(
        "/api/reports/verify",
        content=oversized,
        headers={"Content-Type": "application/json"},
    )
    assert r_big.status_code == 413

    # 2. Rafaga sobre login (max 5/min por IP -> el 6to intento debe devolver 429 + Retry-After)
    rate_limiter.reset()
    statuses = []
    retry_after = None
    for idx in range(7):
        r = await _login_api(client, f"nobody{idx}@verinit.local", "WrongPass#123")
        statuses.append(r.status_code)
        if r.status_code == 429:
            retry_after = r.headers.get("retry-after")
            break
    assert 429 in statuses, f"No se activo HTTP 429 en rafaga de login: {statuses}"
    assert retry_after is not None and int(retry_after) >= 1

    # 3. Rafaga sobre consulta de NIT (max 10/min -> el 11vo devuelve 429 + Retry-After)
    rate_limiter.reset()
    ok = await _login_api(client, "analista1@verinit.local", "Analista1#VeriNIT26")
    assert ok.status_code == 200

    query_statuses = []
    q_retry = None
    for _ in range(12):
        cid, ans = await solve_captcha(client)
        r = await client.post(
            "/api/reports/query",
            json={"nit": "900100201-8", "captcha_id": cid, "captcha_answer": ans},
        )
        query_statuses.append(r.status_code)
        if r.status_code == 429:
            q_retry = r.headers.get("retry-after")
            break
    assert 429 in query_statuses, f"No se activo HTTP 429 en rafaga de consultas: {query_statuses}"
    assert q_retry is not None and int(q_retry) >= 1


# =============================================================================
# CP-SEG-06 — Cambio de clave con tokens que expiran, hash SHA-256 e invalidacion (RNF-06)
# =============================================================================
@pytest.mark.asyncio
async def test_cp_seg_06_password_reset_token_lifecycle(
    client: httpx.AsyncClient, db_session: Session
) -> None:
    """CP-SEG-06: Token SHA-256 en BD, un solo uso, expiracion 15 min e invalidacion de sesiones."""
    email, old_pass = await _register_temp_user(client, prefix="pwdreset")
    user = db_session.query(User).filter(User.email == email).one()

    # Verificar que la sesion previa esta activa
    pre_check = await client.get("/api/reports")
    assert pre_check.status_code == 200
    old_session_cookie = client.cookies.get(get_settings().session_cookie_name)
    assert old_session_cookie

    # 1. Solicitar cambio de clave
    req = await client.post("/api/auth/forgot-password", json={"email": email})
    assert req.status_code == 200

    # Obtener enlace desde demo outbox
    outbox = await client.get("/api/demo/outbox")
    assert outbox.status_code == 200
    matching = [m for m in outbox.json() if m["recipient_email"] == email]
    assert matching
    reset_url = matching[0]["reset_url"]
    raw_token = parse_qs(urlparse(reset_url).query)["token"][0]

    # Verificar que en BD se almacena SOLO el hash SHA-256 (nunca el token en claro)
    token_row = (
        db_session.query(PasswordResetToken)
        .filter(PasswordResetToken.user_id == user.id)
        .order_by(PasswordResetToken.created_at.desc())
        .first()
    )
    assert token_row is not None
    assert token_row.token_hash == hash_token(raw_token)
    assert token_row.token_hash != raw_token

    # 2. Completar cambio de clave
    new_pass = "NewStrongPass#2026!"
    reset_ok = await client.post(
        "/api/auth/reset-password",
        json={"token": raw_token, "new_password": new_pass},
    )
    assert reset_ok.status_code == 200, reset_ok.text

    # 3. Sesiones previas deben quedar inmediatamente invalidadas
    post_check = await client.get("/api/reports")
    assert post_check.status_code == 401

    # 4. Reutilizar el mismo token debe fallar (un solo uso)
    reuse = await client.post(
        "/api/auth/reset-password",
        json={"token": raw_token, "new_password": "AnotherStrong#2026!"},
    )
    assert reuse.status_code == 400

    # 5. Probar token expirado (>15 min)
    rate_limiter.reset()
    req2 = await client.post("/api/auth/forgot-password", json={"email": email})
    assert req2.status_code == 200
    outbox2 = await client.get("/api/demo/outbox")
    raw_token2 = parse_qs(
        urlparse([m for m in outbox2.json() if m["recipient_email"] == email][0]["reset_url"]).query
    )["token"][0]

    db_session.expire_all()
    tok2 = (
        db_session.query(PasswordResetToken)
        .filter(PasswordResetToken.token_hash == hash_token(raw_token2))
        .one()
    )
    tok2.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db_session.commit()

    expired_resp = await client.post(
        "/api/auth/reset-password",
        json={"token": raw_token2, "new_password": "ExpiredTry#2026!"},
    )
    assert expired_resp.status_code == 400

    # 6. Confirmar que la nueva clave funciona y la anterior no
    rate_limiter.reset()
    old_login = await _login_api(client, email, old_pass)
    assert old_login.status_code == 401
    new_login = await _login_api(client, email, new_pass)
    assert new_login.status_code == 200


# =============================================================================
# CP-SEG-07 — Autenticacion de doble factor 2FA TOTP + AES-256-GCM + Backup Codes (RNF-07)
# =============================================================================
@pytest.mark.asyncio
async def test_cp_seg_07_totp_2fa_aes_gcm_and_pending_session(
    client: httpx.AsyncClient, db_session: Session
) -> None:
    """CP-SEG-07: Enrolamiento QR, cifrado AES-256-GCM en BD, pending_2fa bloqueado y backup codes."""
    email, password = await _register_temp_user(client, prefix="totp2fa")

    # 1. Iniciar enrolamiento 2FA
    start = await client.post("/api/auth/2fa/enroll/start")
    assert start.status_code == 200, start.text
    start_data = start.json()
    assert start_data["qr_data_uri"].startswith("data:image/svg+xml;base64,")
    manual_secret = start_data["manual_secret"]
    assert len(manual_secret) >= 16

    # 2. Confirmar enrolamiento con codigo TOTP valido
    totp_code = pyotp.TOTP(manual_secret).now()
    confirm = await client.post("/api/auth/2fa/enroll/confirm", json={"code": totp_code})
    assert confirm.status_code == 200, confirm.text
    backup_codes = confirm.json()["backup_codes"]
    assert len(backup_codes) == 6

    # 3. Verificar en PostgreSQL que el secreto TOTP esta cifrado con AES-256-GCM (NO en claro)
    db_session.expire_all()
    user = db_session.query(User).filter(User.email == email).one()
    assert user.totp_enabled is True
    assert user.totp_secret_encrypted is not None
    assert manual_secret not in user.totp_secret_encrypted
    assert decrypt_secret(user.totp_secret_encrypted) == manual_secret
    # Los 6 codigos de respaldo deben almacenarse hasheados con Argon2id
    assert len(user.backup_codes_hashes) == 6
    assert all(h.startswith("$argon2id$") for h in user.backup_codes_hashes)

    # 4. Cerrar sesion y volver a iniciar sesion -> debe quedar en pending_2fa
    await client.post("/api/auth/logout")
    login_r = await _login_api(client, email, password)
    assert login_r.status_code == 200
    assert login_r.json()["status"] == "pending_2fa"

    # 5. En estado pending_2fa NO se puede acceder a rutas protegidas
    blocked = await client.get("/api/reports")
    assert blocked.status_code == 403
    blocked_html = await client.get("/dashboard")
    assert blocked_html.status_code in (302, 303, 307)
    assert blocked_html.headers["location"] == "/2fa"

    # 6. Codigo 2FA invalido debe rechazarse
    bad_2fa = await client.post("/api/auth/2fa/verify", json={"code": "000000"})
    assert bad_2fa.status_code == 401

    # 7. Usar un codigo de respaldo de un solo uso desbloquea la sesion
    first_backup = backup_codes[0]
    ok_2fa = await client.post("/api/auth/2fa/verify", json={"code": first_backup})
    assert ok_2fa.status_code == 200, ok_2fa.text

    allowed = await client.get("/api/reports")
    assert allowed.status_code == 200

    # 8. Reutilizar el mismo codigo de respaldo en un nuevo login debe fallar (un solo uso)
    await client.post("/api/auth/logout")
    rate_limiter.reset()
    login_r2 = await _login_api(client, email, password)
    assert login_r2.json()["status"] == "pending_2fa"
    replay_backup = await client.post("/api/auth/2fa/verify", json={"code": first_backup})
    assert replay_backup.status_code == 401


# =============================================================================
# CP-SEG-08 — Captcha SVG: faltante, invalido, reutilizado y tras 2 fallos de login (RNF-08)
# =============================================================================
@pytest.mark.asyncio
async def test_cp_seg_08_captcha_enforcement_and_single_use(
    client: httpx.AsyncClient,
) -> None:
    """CP-SEG-08: Captcha obligatorio en registro, consulta NIT y login tras 2 intentos fallidos."""
    # 1. Verificar generacion SVG valida
    c_resp = await client.get("/api/captcha")
    assert c_resp.status_code == 200
    cid = c_resp.json()["captcha_id"]
    svg_resp = await client.get(f"/captcha/{cid}.svg")
    assert svg_resp.status_code == 200
    assert "image/svg+xml" in svg_resp.headers["content-type"]
    assert "<svg" in svg_resp.text and "<script" not in svg_resp.text.lower()

    # 2. Registro con Captcha invalido es rechazado
    bad_reg = await client.post(
        "/api/auth/register",
        json={
            "email": f"capfail_{uuid.uuid4().hex[:6]}@verinit.local",
            "full_name": "Usuario Captcha",
            "password": "StrongPass#2026!",
            "captcha_id": cid,
            "captcha_answer": "WRONG1",
        },
    )
    assert bad_reg.status_code == 400

    # 3. Consulta de NIT sin Captcha o con Captcha reutilizado es rechazada
    ok = await _login_api(client, "analista1@verinit.local", "Analista1#VeriNIT26")
    assert ok.status_code == 200

    missing_cap = await client.post("/api/reports/query", json={"nit": "900100201-8"})
    assert missing_cap.status_code == 422

    # Usar un Captcha valido una vez (exito) y luego reutilizar el mismo ID (debe fallar!)
    cid2, ans2 = await solve_captcha(client)
    first_use = await client.post(
        "/api/reports/query",
        json={"nit": "900100201-8", "captcha_id": cid2, "captcha_answer": ans2},
    )
    assert first_use.status_code == 201

    second_use = await client.post(
        "/api/reports/query",
        json={"nit": "900100201-8", "captcha_id": cid2, "captcha_answer": ans2},
    )
    assert second_use.status_code == 400

    # 4. Login tras 2 intentos fallidos exige Captcha obligatorio
    await client.post("/api/auth/logout")
    rate_limiter.reset()
    email_tmp, pass_tmp = await _register_temp_user(client, prefix="caplogin")
    await client.post("/api/auth/logout")
    rate_limiter.reset()

    f1 = await _login_api(client, email_tmp, "WrongPass#1")
    assert f1.status_code == 401
    f2 = await _login_api(client, email_tmp, "WrongPass#2")
    assert f2.status_code == 401

    # Tercer intento SIN captcha aunque la clave sea correcta -> rechazado (400)
    no_cap = await _login_api(client, email_tmp, pass_tmp)
    assert no_cap.status_code == 400

    # Con captcha valido -> autentica correctamente
    cid3, ans3 = await solve_captcha(client)
    with_cap = await _login_api(
        client, email_tmp, pass_tmp, captcha_id=cid3, captcha_answer=ans3
    )
    assert with_cap.status_code == 200


# =============================================================================
# CP-SEG-09 — OWASP A01: Bloqueo de IDOR y control RBAC (RNF-09)
# =============================================================================
@pytest.mark.asyncio
async def test_cp_seg_09_idor_and_rbac_enforcement(
    client: httpx.AsyncClient, db_session: Session
) -> None:
    """CP-SEG-09: analista1 no puede ver/descargar informe de analista2 (IDOR) ni entrar a /admin/audit."""
    analista2 = db_session.query(User).filter(User.email == "analista2@verinit.local").one()
    a2_report = (
        db_session.query(Report).filter(Report.owner_id == analista2.id).first()
    )
    assert a2_report is not None, "analista2 debe tener al menos 1 informe semilla"

    # Autenticar como analista1
    ok1 = await _login_api(client, "analista1@verinit.local", "Analista1#VeriNIT26")
    assert ok1.status_code == 200

    # Intentos IDOR sobre el informe de analista2 (HTML, API y descarga JSON)
    assert (await client.get(f"/reports/{a2_report.id}")).status_code == 403
    assert (await client.get(f"/reports/{a2_report.id}/download")).status_code == 403
    assert (await client.get(f"/api/reports/{a2_report.id}")).status_code == 403
    assert (await client.get(f"/api/reports/{a2_report.id}/download")).status_code == 403

    # Intento RBAC: rol user no puede acceder a /admin/audit ni /api/admin/audit
    assert (await client.get("/admin/audit")).status_code == 403
    assert (await client.get("/api/admin/audit")).status_code == 403
    assert (await client.post("/api/admin/audit/verify")).status_code == 403

    # Confirmar que los intentos IDOR quedaron registrados como ACCESS_DENIED en audit_logs
    db_session.expire_all()
    denied = (
        db_session.query(AuditLog)
        .filter(
            AuditLog.actor_email == "analista1@verinit.local",
            AuditLog.action == "ACCESS_DENIED",
            AuditLog.outcome == "DENIED",
        )
        .count()
    )
    assert denied >= 2

    # Autenticar como admin -> si tiene acceso a /admin/audit
    await client.post("/api/auth/logout")
    ok_admin = await _login_api(client, "admin@verinit.local", "AdminVeriNIT#2026")
    assert ok_admin.status_code == 200
    assert (await client.get("/admin/audit")).status_code == 200
    assert (await client.get("/api/admin/audit")).status_code == 200


# =============================================================================
# CP-SEG-10 — OWASP A02/A05: Argon2id, CSP estricta y CSRF en formularios (RNF-09)
# =============================================================================
@pytest.mark.asyncio
async def test_cp_seg_10_argon2id_csp_and_csrf_protection(
    client: httpx.AsyncClient, db_session: Session
) -> None:
    """CP-SEG-10: Contrasenas en Argon2id, CSP estricta sin CDNs/inline y CSRF obligatorio en POST HTML."""
    # 1. Todas las contrasenas en BD usan Argon2id
    users = db_session.query(User).all()
    assert len(users) >= 3
    for u in users:
        assert u.password_hash.startswith("$argon2id$"), f"Hash no Argon2id para {u.email}"

    # 2. Verificar CSP estricta y ausencia de inline scripts/CDNs en HTML renderizado
    login_page = await client.get("/login")
    assert login_page.status_code == 200
    csp = login_page.headers.get("content-security-policy", "")
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp
    assert "cdn." not in login_page.text.lower()
    assert "onclick=" not in login_page.text.lower()

    # 3. POST HTML sin token CSRF valido debe ser rechazado con 403
    bad_csrf = await client.post(
        "/login",
        data={
            "email": "analista1@verinit.local",
            "password": "Analista1#VeriNIT26",
            "csrf_token": "token-csrf-invalido-000",
        },
    )
    assert bad_csrf.status_code == 403


# =============================================================================
# CP-SEG-11 — Integridad y autenticidad criptografica Ed25519 + SHA-256 (RNF-10)
# =============================================================================
@pytest.mark.asyncio
async def test_cp_seg_11_ed25519_report_signature_and_tamper_detection(
    client: httpx.AsyncClient, db_session: Session
) -> None:
    """CP-SEG-11: Informe intacto valida True; alterar 1 solo caracter invalida SHA-256 y Ed25519."""
    ok = await _login_api(client, "analista1@verinit.local", "Analista1#VeriNIT26")
    assert ok.status_code == 200

    analista1 = db_session.query(User).filter(User.email == "analista1@verinit.local").one()
    rep = db_session.query(Report).filter(Report.owner_id == analista1.id).first()
    assert rep is not None

    # 1. Descargar JSON firmado
    dl = await client.get(f"/api/reports/{rep.id}/download")
    assert dl.status_code == 200
    envelope = dl.json()
    assert "payload" in envelope and "integrity" in envelope
    assert "Ed25519" in envelope["integrity"]["algorithm"]

    # 2. Verificar informe intacto -> valid == True
    v_ok = await client.post("/api/reports/verify", json=envelope)
    assert v_ok.status_code == 200
    res_ok = v_ok.json()
    assert res_ok["valid"] is True
    assert res_ok["sha256_valid"] is True
    assert res_ok["signature_valid"] is True

    # 3. Alterar un solo valor (ej. puntaje de riesgo) -> debe fallar SHA-256 y Ed25519
    tampered = copy.deepcopy(envelope)
    tampered["payload"]["assessment"]["risk_score"] = (
        int(tampered["payload"]["assessment"]["risk_score"]) + 1
    )
    v_bad = await client.post("/api/reports/verify", json=tampered)
    assert v_bad.status_code == 200
    res_bad = v_bad.json()
    assert res_bad["valid"] is False
    assert res_bad["sha256_valid"] is False
    assert res_bad["signature_valid"] is False

    # 4. Alterar payload Y recalcular SHA-256 sin llave privada -> SHA-256 coincide pero Ed25519 FALLA!
    rehashed = copy.deepcopy(tampered)
    from app.security.ed25519 import canonicalize_payload, compute_sha256

    rehashed["integrity"]["sha256"] = compute_sha256(canonicalize_payload(rehashed["payload"]))
    v_forged = await client.post("/api/reports/verify", json=rehashed)
    assert v_forged.status_code == 200
    res_forged = v_forged.json()
    assert res_forged["sha256_valid"] is True
    assert res_forged["signature_valid"] is False
    assert res_forged["valid"] is False


# =============================================================================
# CP-SEG-12 — Seguridad real en PostgreSQL: minimo privilegio e inmutabilidad (Seccion 4)
# =============================================================================
def test_cp_seg_12_postgres_least_privilege_and_audit_immutability(
    db_session: Session,
) -> None:
    """CP-SEG-12: verinit_app sin privilegios elevados y bloqueo real de UPDATE/DELETE en audit_logs."""
    # 1. Confirmar identidad y minimo privilegio del rol de aplicacion
    role_info = db_session.execute(
        text(
            "SELECT current_user, rolsuper, rolcreatedb, rolcreaterole "
            "FROM pg_roles WHERE rolname = current_user"
        )
    ).mappings().one()
    assert role_info["current_user"] == "verinit_app"
    assert role_info["rolsuper"] is False
    assert role_info["rolcreatedb"] is False
    assert role_info["rolcreaterole"] is False

    # Asegurar que exista al menos un registro en audit_logs
    first_id = db_session.execute(text("SELECT id FROM audit_logs ORDER BY id ASC LIMIT 1")).scalar()
    assert first_id is not None

    # 2. Intentar UPDATE directo sobre audit_logs -> DEBE fallar en PostgreSQL
    with pytest.raises((ProgrammingError, DBAPIError)):
        db_session.execute(
            text("UPDATE audit_logs SET outcome = 'SUCCESS' WHERE id = :id"),
            {"id": first_id},
        )
        db_session.commit()
    db_session.rollback()

    # 3. Intentar DELETE directo sobre audit_logs -> DEBE fallar en PostgreSQL
    with pytest.raises((ProgrammingError, DBAPIError)):
        db_session.execute(
            text("DELETE FROM audit_logs WHERE id = :id"),
            {"id": first_id},
        )
        db_session.commit()
    db_session.rollback()

    # 4. Intentar TRUNCATE sobre audit_logs -> DEBE fallar en PostgreSQL
    with pytest.raises((ProgrammingError, DBAPIError)):
        db_session.execute(text("TRUNCATE TABLE audit_logs"))
        db_session.commit()
    db_session.rollback()
