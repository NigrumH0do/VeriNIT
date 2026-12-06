"""Pruebas de seguridad RNF-09: Anti-SSRF, allowlist de salida y analisis estatico del gateway."""

from __future__ import annotations

import ast
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.models import AuditLog, SecurityEvent
from app.sources.gateway import (
    SSRFBlockedError,
    secure_request,
    validate_outbound_url,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.rnf("RNF-09")
@pytest.mark.parametrize(
    "bad_url",
    [
        "https://127.0.0.1/",
        "http://127.0.0.1:8000/health",
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/internal",
        "https://192.168.1.10/admin",
        "https://localhost/api/reports",
        "http://db:5432/",
        "https://evil.example.com/payload.json",
    ],
)
def test_rnf09_validate_outbound_url_blocks_forbidden_destinations(bad_url: str) -> None:
    """validate_outbound_url debe rechazar loopback, metadatos, IPs privadas, localhost y dominios fuera de allowlist."""
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url(bad_url, source_name="rues")


@pytest.mark.rnf("RNF-09")
@pytest.mark.asyncio
async def test_rnf09_blocks_dns_resolving_to_private_ip_and_logs_event(db_session: Session) -> None:
    """Un dominio de la allowlist cuyo DNS resuelve a IP privada/metadatos debe bloquearse y registrarse."""
    for forbidden_ip in ("127.0.0.1", "169.254.169.254", "10.0.0.5", "172.16.0.10"):
        with pytest.raises(SSRFBlockedError):
            await secure_request(
                "GET",
                "https://www.datos.gov.co/resource/c82u-588k.json",
                source_name="rues",
                dns_resolver=lambda _host, ip=forbidden_ip: [ip],
            )

    db_session.expire_all()
    sec_evt = db_session.execute(
        select(SecurityEvent)
        .where(SecurityEvent.event_type == "SSRF_BLOCKED")
        .order_by(SecurityEvent.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    assert sec_evt is not None, "Debe registrarse SSRF_BLOCKED en security_events"

    audit_evt = db_session.execute(
        select(AuditLog)
        .where(AuditLog.action == "SSRF_BLOCKED")
        .order_by(AuditLog.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    assert audit_evt is not None, "Debe registrarse SSRF_BLOCKED en audit_logs"


@pytest.mark.rnf("RNF-09")
@pytest.mark.asyncio
async def test_rnf09_blocks_redirect_to_metadata_endpoint(db_session: Session) -> None:
    """Un redirect 302 desde un host permitido hacia 169.254.169.254 debe revalidarse y bloquearse."""

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
        )

    transport = httpx.MockTransport(redirect_handler)
    with pytest.raises(SSRFBlockedError):
        await secure_request(
            "GET",
            "https://www.datos.gov.co/resource/c82u-588k.json",
            source_name="rues",
            dns_resolver=lambda _host: ["93.184.216.34"],
            transport=transport,
            retries=0,
        )

    db_session.expire_all()
    evt = db_session.execute(
        select(SecurityEvent)
        .where(SecurityEvent.event_type == "SSRF_BLOCKED")
        .order_by(SecurityEvent.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    assert evt is not None
    assert "169.254.169.254" in str(evt.details)


@pytest.mark.rnf("RNF-09")
@pytest.mark.asyncio
async def test_rnf09_allows_ofac_govcloud_redirect_and_strips_sensitive_headers() -> None:
    """Una redireccion 302 de OFAC hacia su bucket oficial GovCloud debe permitirse y limpiar cabeceras sensibles."""
    seen_headers: list[dict[str, str]] = []

    def ofac_redirect_handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append({k.lower(): v for k, v in request.headers.items()})
        if request.url.host == "sanctionslistservice.ofac.treas.gov":
            return httpx.Response(
                status_code=302,
                headers={
                    "Location": "https://wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com/Published/SDN.XML"
                },
            )
        return httpx.Response(
            status_code=200,
            headers={"Content-Type": "text/xml"},
            content=b"<?xml version='1.0'?><sdnList></sdnList>",
        )

    transport = httpx.MockTransport(ofac_redirect_handler)
    status_code, body, media_type = await secure_request(
        "GET",
        "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML",
        source_name="ofac_sdn",
        headers={"Authorization": "Bearer secret-token", "Cookie": "sid=abc"},
        expected_content_types=("text/xml", "application/xml"),
        dns_resolver=lambda _host: ["93.184.216.34"],
        transport=transport,
        retries=0,
    )

    assert status_code == 200
    assert media_type == "text/xml"
    assert b"<sdnList>" in body
    assert len(seen_headers) == 2
    assert "authorization" not in seen_headers[1]
    assert "cookie" not in seen_headers[1]

    # El bucket GovCloud de OFAC sigue bloqueado para otras fuentes y buckets S3 ajenos bloqueados para ofac_sdn
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url(
            "https://wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com/Published/SDN.XML",
            source_name="rues",
        )
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url(
            "https://evil-bucket.s3.us-gov-west-1.amazonaws.com/SDN.XML",
            source_name="ofac_sdn",
        )


@pytest.mark.rnf("RNF-09")
def test_rnf09_static_scan_only_gateway_uses_httpx_and_zero_requests() -> None:
    """Prueba estatica: CERO archivos en app/ usan requests y SOLO app/sources/gateway.py importa httpx."""
    app_dir = REPO_ROOT / "app"
    assert app_dir.is_dir()

    allowed_httpx_file = (app_dir / "sources" / "gateway.py").resolve()
    forbidden_modules = {"requests", "aiohttp", "urllib3", "http.client"}

    violations: list[str] = []
    httpx_importers: list[str] = []

    for py_file in sorted(app_dir.rglob("*.py")):
        resolved = py_file.resolve()
        rel = str(py_file.relative_to(REPO_ROOT))
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=rel)

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".", 1)[0]
                    if alias.name in forbidden_modules or root_mod == "requests":
                        violations.append(f"{rel}: import {alias.name}")
                    if root_mod == "httpx":
                        httpx_importers.append(rel)
                        if resolved != allowed_httpx_file:
                            violations.append(f"{rel}: import httpx fuera del gateway")
                    if alias.name == "urllib.request":
                        violations.append(f"{rel}: import urllib.request")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                root_mod = mod.split(".", 1)[0]
                if mod in forbidden_modules or root_mod == "requests":
                    violations.append(f"{rel}: from {mod} import ...")
                if root_mod == "httpx":
                    httpx_importers.append(rel)
                    if resolved != allowed_httpx_file:
                        violations.append(f"{rel}: from {mod} import ... fuera del gateway")
                if mod == "urllib.request" or (
                    mod == "urllib" and any(a.name == "request" for a in node.names)
                ):
                    violations.append(f"{rel}: uso de urllib.request fuera del gateway")

    assert not violations, f"Se detectaron clientes HTTP directos fuera del gateway: {violations}"
    assert httpx_importers == ["app/sources/gateway.py"], (
        f"Solo app/sources/gateway.py debe importar httpx; encontrado en: {httpx_importers}"
    )
