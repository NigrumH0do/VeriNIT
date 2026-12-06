"""Pruebas de seguridad RNF-06: Canal seguro (TLS 1.2/1.3, 301 HTTP->HTTPS, HSTS, sin cifrados debiles)."""

from __future__ import annotations

import re
import socket
import ssl
from urllib.parse import urlparse

import httpx
import pytest

from tests.conftest import EDGE_HTTP_URL, EDGE_HTTPS_URL

_WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANULL", "ENULL", "CBC")


def _extract_host_port(url: str, default_port: int) -> tuple[str, int]:
    parsed = urlparse(url)
    host = parsed.hostname or "nginx"
    port = parsed.port or default_port
    return host, port


@pytest.mark.rnf("RNF-06")
@pytest.mark.asyncio
async def test_rnf06_http_redirects_301_to_https() -> None:
    """Todo trafico HTTP en el borde debe redirigir con 301 permanente hacia HTTPS."""
    async with httpx.AsyncClient(follow_redirects=False, timeout=5.0) as raw_client:
        resp = await raw_client.get(f"{EDGE_HTTP_URL}/health")
    assert resp.status_code == 301, f"Se esperaba 301 desde {EDGE_HTTP_URL}, obtenido {resp.status_code}"
    location = resp.headers.get("location", "")
    assert location.startswith("https://"), f"Location no apunta a HTTPS: {location!r}"


@pytest.mark.rnf("RNF-06")
@pytest.mark.asyncio
async def test_rnf06_https_hsts_header_min_max_age() -> None:
    """HTTPS debe responder con cabecera HSTS Strict-Transport-Security max-age >= 15552000."""
    async with httpx.AsyncClient(verify=False, follow_redirects=False, timeout=5.0) as tls_client:
        resp = await tls_client.get(f"{EDGE_HTTPS_URL}/health")
    assert resp.status_code == 200
    hsts = resp.headers.get("strict-transport-security", "")
    assert hsts, "Cabecera Strict-Transport-Security ausente en respuesta HTTPS"
    match = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
    assert match is not None, f"Cabecera HSTS sin max-age valido: {hsts!r}"
    max_age = int(match.group(1))
    assert max_age >= 15552000, f"HSTS max-age insuficiente ({max_age} < 15552000)"


@pytest.mark.rnf("RNF-06")
def test_rnf06_tls_negotiates_only_modern_versions_and_strong_ciphers() -> None:
    """Nginx debe negociar unicamente TLSv1.2 o TLSv1.3 con cifrados AEAD fuertes y rechazar TLS 1.0/1.1."""
    host, port = _extract_host_port(EDGE_HTTPS_URL, 8443)

    # 1. Conexion estandar -> TLSv1.2 o TLSv1.3 y cifrado fuerte
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=5.0) as sock:
        with ctx.wrap_socket(sock, server_hostname="localhost") as ssock:
            version = ssock.version()
            cipher = ssock.cipher()

    assert version in ("TLSv1.2", "TLSv1.3"), f"Version TLS no autorizada: {version}"
    assert cipher is not None
    cipher_name = cipher[0].upper()
    for weak in _WEAK_CIPHER_TOKENS:
        assert weak not in cipher_name, f"Cifrado debil negociado: {cipher_name}"
    assert any(strong in cipher_name for strong in ("GCM", "CHACHA20", "AES_256", "AES_128")), (
        f"Se esperaba cifrado moderno AEAD, obtenido: {cipher_name}"
    )

    # 2. Intento explicito con TLSv1.0 y TLSv1.1 debe ser rechazado
    for legacy_ver in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
        legacy_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        legacy_ctx.check_hostname = False
        legacy_ctx.verify_mode = ssl.CERT_NONE
        try:
            legacy_ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        legacy_ctx.minimum_version = legacy_ver
        legacy_ctx.maximum_version = legacy_ver

        rejected = False
        try:
            with socket.create_connection((host, port), timeout=5.0) as sock:
                with legacy_ctx.wrap_socket(sock, server_hostname="localhost"):
                    rejected = False
        except (ssl.SSLError, OSError, ValueError):
            rejected = True
        assert rejected, f"El servidor acepto protocolo obsoleto {legacy_ver.name}"
