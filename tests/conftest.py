"""Fixtures compartidos para la suite de pruebas de seguridad VeriNIT."""

from collections.abc import AsyncGenerator, Generator
import os
import pytest
import pytest_asyncio
import httpx
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.main import app
from app.security.captcha import captcha_store
from app.security.rate_limit import rate_limiter
from app.services.seed import seed_database


LIVE_HTTPS_URL = os.environ.get("VERINIT_LIVE_HTTPS_URL", "https://127.0.0.1:8443")
LIVE_HTTP_URL = os.environ.get("VERINIT_LIVE_HTTP_URL", "http://127.0.0.1:8080")


@pytest.fixture(scope="session", autouse=True)
def ensure_seed_data() -> None:
    """Asegura que los datos semilla existan antes de correr la suite."""
    with SessionLocal() as db:
        seed_database(db)


@pytest.fixture(autouse=True)
def reset_in_memory_controls() -> Generator[None, None, None]:
    """Aisla contadores en memoria (rate limit y captcha) entre casos de prueba."""
    rate_limiter.reset()
    captcha_store.reset()
    yield
    rate_limiter.reset()
    captcha_store.reset()


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest_asyncio.fixture
async def client() -> AsyncGenerator[httpx.AsyncClient, None]:
    """Cliente HTTPS ASGI directo contra la app FastAPI real y PostgreSQL real."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="https://localhost:8443",
        follow_redirects=False,
    ) as ac:
        yield ac


async def solve_captcha(ac: httpx.AsyncClient) -> tuple[str, str]:
    """Solicita un Captcha via API y obtiene su respuesta solo en proceso de pruebas."""
    resp = await ac.get("/api/captcha")
    assert resp.status_code == 200
    cid = resp.json()["captcha_id"]
    answer = captcha_store.peek_answer_for_testing(cid)
    assert answer is not None
    return cid, answer
