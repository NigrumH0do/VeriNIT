"""Pruebas de seguridad RNF-12: Configuracion segura por defecto, CORS, cabeceras, errores genericos y no-root."""

from __future__ import annotations

import os

import httpx
import pytest

from app.core.config import get_settings
from app.main import app


@pytest.mark.rnf("RNF-12")
@pytest.mark.asyncio
async def test_rnf12_openapi_docs_disabled_outside_development(client: httpx.AsyncClient) -> None:
    """Fuera de desarrollo, /docs, /redoc y /openapi.json deben devolver 404 y debug debe estar apagado."""
    settings = get_settings()
    assert settings.app_env.strip().lower() != "development", (
        "APP_ENV no debe ser 'development' en el entorno productivo verificado"
    )
    assert settings.app_debug is False
    assert app.debug is False

    for doc_path in ("/docs", "/redoc", "/openapi.json"):
        resp = await client.get(doc_path)
        assert resp.status_code == 404, (
            f"{doc_path} debio retornar 404 fuera de desarrollo, recibido {resp.status_code}"
        )


@pytest.mark.rnf("RNF-12")
@pytest.mark.asyncio
async def test_rnf12_generic_errors_without_traceback_and_security_headers(
    client: httpx.AsyncClient,
) -> None:
    """Errores son genericos sin Traceback y las cabeceras de seguridad estan presentes."""
    for path in ("/health", "/login", "/ruta-inexistente-rnf12", "/api/ruta-inexistente-rnf12"):
        resp = await client.get(path)
        assert "Traceback" not in resp.text
        assert "File \"/" not in resp.text
        assert resp.headers.get("x-content-type-options", "").lower() == "nosniff"
        assert resp.headers.get("x-frame-options", "").upper() == "DENY"
        assert resp.headers.get("referrer-policy"), f"Falta Referrer-Policy en {path}"
        if path == "/ruta-inexistente-rnf12":
            assert resp.status_code == 404
            assert "Error 404" in resp.text
            assert ">404<" in resp.text


@pytest.mark.rnf("RNF-12")
@pytest.mark.asyncio
async def test_rnf12_cors_blocks_disallowed_origin_and_allows_configured_origin(
    client: httpx.AsyncClient,
) -> None:
    """CORS debe bloquear origenes no autorizados y permitir unicamente los configurados."""
    evil_origin = "https://untrusted-origin.example.com"
    resp_evil = await client.options(
        "/health",
        headers={
            "Origin": evil_origin,
            "Access-Control-Request-Method": "GET",
        },
    )
    acao_evil = resp_evil.headers.get("access-control-allow-origin", "")
    assert acao_evil != evil_origin, f"CORS permitio origen no autorizado: {acao_evil}"
    assert acao_evil != "*", "CORS no debe permitir wildcard '*'"

    allowed_origins = get_settings().parsed_cors_origins()
    if allowed_origins:
        good_origin = allowed_origins[0]
        resp_good = await client.get("/health", headers={"Origin": good_origin})
        assert resp_good.headers.get("access-control-allow-origin") == good_origin


@pytest.mark.rnf("RNF-12")
def test_rnf12_process_runs_as_non_root_user() -> None:
    """El contenedor / proceso de aplicacion debe ejecutarse como usuario no-root (UID != 0)."""
    assert os.geteuid() != 0, "El proceso esta ejecutandose como root (UID 0)"
    assert os.getuid() != 0, "El usuario real es root (UID 0)"
