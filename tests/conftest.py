"""Fixtures y helpers compartidos para la suite de pruebas unitarias y de seguridad VeriNIT."""

from __future__ import annotations

from collections.abc import AsyncGenerator, Generator
import os
import re
from typing import Any
import uuid

import httpx
import pyotp
import pytest
import pytest_asyncio
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.auth.captcha import captcha_store
from app.auth.lockout import reset_lockouts_for_testing
from app.auth.tokens import auth_clock
from app.auth.totp import generate_backup_codes, generate_totp_secret
from app.core.config import get_settings
from app.core.crypto import encrypt_field, hash_password
from app.core.database import SessionLocal
from app.core.models import User
from app.core.redis_client import get_redis
from app.main import app
from app.security.rate_limit import reset_rate_limits_for_testing
from app.services.seed import DEMO_USERS, seed_database
from app.sources.gateway import circuit_breaker

# URLs del borde Nginx WAF (dentro de verinit-app via red `edge`, o override en host)
EDGE_HTTPS_URL = os.environ.get("EDGE_HTTPS_URL", "https://nginx:8443")
EDGE_HTTP_URL = os.environ.get("EDGE_HTTP_URL", "http://nginx:8080")

# Mapa rapido de usuarios demo sembrados (nunca mutar destructivamente en pruebas)
DEMO_USERS_BY_EMAIL: dict[str, dict[str, str]] = {
    email: {
        "email": email,
        "password": password,
        "role": role,
        "full_name": full_name,
        "totp_secret": totp_secret,
    }
    for email, password, role, full_name, totp_secret in DEMO_USERS
}

_CSRF_INPUT_RE = re.compile(
    r'name=["\']csrf_token["\'][^>]*value=["\']([0-9a-fA-F]{32,128})["\']'
    r'|value=["\']([0-9a-fA-F]{32,128})["\'][^>]*name=["\']csrf_token["\']'
)


def _clear_ephemeral_auth_redis_keys() -> None:
    """Limpia llaves efimeras de TOTP anti-replay entre casos de prueba para aislar suites."""
    try:
        r = get_redis()
        for pattern in ("totp:used:*",):
            keys = list(r.scan_iter(match=pattern))
            if keys:
                r.delete(*keys)
    except Exception:
        pass


def _reset_demo_totp_timesteps() -> None:
    """Reinicia totp_last_timestep de cuentas demo entre tests para evitar colisiones en la misma ventana de 30s."""
    try:
        with SessionLocal() as db:
            db.execute(
                update(User)
                .where(User.email.in_(list(DEMO_USERS_BY_EMAIL.keys())))
                .values(totp_last_timestep=None)
            )
            db.commit()
    except Exception:
        pass


@pytest.fixture(scope="session", autouse=True)
def ensure_seed_data() -> None:
    """Asegura que los usuarios demo, semillas OFAC e informes iniciales existan antes de la suite."""
    with SessionLocal() as db:
        seed_database(db)


@pytest.fixture(autouse=True)
def reset_security_controls() -> Generator[None, None, None]:
    """Aisla reloj simulado, rate limiting, bloqueos, captcha y circuit breaker antes y despues de cada test."""
    auth_clock.reset()
    reset_rate_limits_for_testing()
    reset_lockouts_for_testing()
    captcha_store.reset()
    circuit_breaker.reset()
    _clear_ephemeral_auth_redis_keys()
    _reset_demo_totp_timesteps()
    yield
    auth_clock.reset()
    reset_rate_limits_for_testing()
    reset_lockouts_for_testing()
    captcha_store.reset()
    circuit_breaker.reset()
    _clear_ephemeral_auth_redis_keys()
    _reset_demo_totp_timesteps()


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """Sesion SQLAlchemy conectada a PostgreSQL real con el rol verinit_app."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest_asyncio.fixture
async def client() -> AsyncGenerator[httpx.AsyncClient, None]:
    """Cliente ASGI HTTPS contra la aplicacion FastAPI real, PostgreSQL real y Redis real."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="https://localhost",
        follow_redirects=False,
    ) as ac:
        yield ac


async def make_fresh_client() -> httpx.AsyncClient:
    """Crea un cliente ASGI independiente con su propio almacen de cookies."""
    transport = httpx.ASGITransport(app=app)
    return httpx.AsyncClient(
        transport=transport,
        base_url="https://localhost",
        follow_redirects=False,
    )


async def solve_captcha(
    ac: httpx.AsyncClient,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[str, str]:
    """Solicita un reto CAPTCHA via API y obtiene su respuesta solo en proceso de pruebas."""
    resp = await ac.get("/api/captcha", headers=headers)
    assert resp.status_code == 200, f"Fallo al solicitar CAPTCHA: {resp.status_code} {resp.text}"
    cid = resp.json()["captcha_id"]
    answer = captcha_store.peek_answer_for_testing(cid)
    assert answer is not None, f"Respuesta CAPTCHA no encontrada para {cid}"
    return cid, answer


def generate_valid_totp(totp_secret: str, *, offset_seconds: int = 0) -> str:
    """Genera un codigo TOTP valido respecto a `auth_clock.now()`."""
    ts = int(auth_clock.now().timestamp()) + int(offset_seconds)
    return pyotp.TOTP(totp_secret).at(ts)


def create_temp_user_in_db(
    db: Session,
    *,
    prefix: str = "tmpuser",
    password: str = "TempPass#VeriNIT2026",
    role: str = "user",
    full_name: str | None = None,
    is_active: bool = True,
) -> tuple[User, str, str]:
    """Crea un usuario temporal unico (uuid4) con Argon2id y TOTP cifrado AES-256-GCM.

    Retorna `(user, raw_password, raw_totp_secret)`.
    """
    uid = uuid.uuid4()
    email = f"{prefix}_{uid.hex[:10]}@verinit.local"
    totp_secret = generate_totp_secret()
    totp_encrypted = encrypt_field(
        totp_secret,
        table="users",
        column="totp_secret_encrypted",
        row_id=str(uid),
    )
    _plain_codes, backup_hashes = generate_backup_codes(4)
    user = User(
        id=uid,
        email=email,
        full_name=full_name or f"Usuario Temporal {uid.hex[:6]}",
        password_hash=hash_password(password),
        role=role,
        is_active=is_active,
        totp_enabled=True,
        totp_secret_encrypted=totp_encrypted,
        backup_codes_hashes=backup_hashes,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user, password, totp_secret


async def login_with_totp(
    ac: httpx.AsyncClient,
    email: str,
    password: str,
    totp_secret: str,
    *,
    headers: dict[str, str] | None = None,
    totp_code: str | None = None,
) -> dict[str, Any]:
    """Ejecuta autenticacion completa (CAPTCHA + clave + TOTP) retornando token y metadatos."""
    cid, ans = await solve_captcha(ac, headers=headers)
    code = totp_code if totp_code is not None else generate_valid_totp(totp_secret)

    login_resp = await ac.post(
        "/api/auth/login",
        json={
            "email": email,
            "password": password,
            "captcha_id": cid,
            "captcha_answer": ans,
            "totp_code": code,
        },
        headers=headers,
    )
    assert login_resp.status_code == 200, (
        f"Fallo login paso 1 para {email}: {login_resp.status_code} {login_resp.text}"
    )
    data = login_resp.json()

    needs_step2 = bool(
        data.get("mfa_required")
        or data.get("requires_2fa")
        or data.get("two_factor_required")
        or data.get("status") in ("mfa_required", "2fa_required", "pending_2fa")
        or (data.get("mfa_verified") is False)
    )

    if needs_step2:
        step2_headers = dict(headers or {})
        pending_token = (
            data.get("mfa_token")
            or data.get("pending_token")
            or data.get("access_token")
        )
        if pending_token:
            step2_headers["Authorization"] = f"Bearer {pending_token}"

        verify_resp = await ac.post(
            "/api/auth/2fa/verify",
            json={"code": code},
            headers=step2_headers,
        )
        assert verify_resp.status_code == 200, (
            f"Fallo verificacion 2FA para {email}: {verify_resp.status_code} {verify_resp.text}"
        )
        data = verify_resp.json()

    token = (
        data.get("access_token")
        or data.get("token")
        or ac.cookies.get(get_settings().session_cookie_name)
    )
    assert token, f"No se recibio token de sesion tras login_with_totp: {data}"
    return {"access_token": token, "data": data}


def extract_csrf_from_html(html_text: str) -> str:
    """Extrae el valor de `csrf_token` de un formulario HTML renderizado."""
    match = _CSRF_INPUT_RE.search(html_text)
    assert match is not None, "No se encontro input hidden csrf_token en el HTML."
    return match.group(1) or match.group(2)
