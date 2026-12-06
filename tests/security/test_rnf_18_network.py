"""Pruebas de seguridad RNF-18: Reverse proxy, segmentacion de redes, ocultacion de version y limite de cuerpo 1 MB."""

from __future__ import annotations

from pathlib import Path
import re

import httpx
import pytest

from app.core.config import get_settings
from tests.conftest import EDGE_HTTPS_URL

REPO_ROOT = Path(__file__).resolve().parents[2]


def _extract_top_section(lines: list[str], section_name: str) -> list[str]:
    """Extrae un bloque raiz de docker-compose.yml sin requerir PyYAML."""
    in_section = False
    captured: list[str] = []
    for line in lines:
        if re.match(rf"^{re.escape(section_name)}:\s*$", line):
            in_section = True
            continue
        if in_section:
            if line and not line[0].isspace() and not line.lstrip().startswith("#"):
                break
            captured.append(line)
    return captured


def _split_indented_blocks(section_lines: list[str], indent: int = 2) -> dict[str, list[str]]:
    blocks: dict[str, list[str]] = {}
    current_key: str | None = None
    header_re = re.compile(rf"^{' ' * indent}([A-Za-z0-9_-]+):\s*(?:#.*)?$")
    for line in section_lines:
        m = header_re.match(line)
        if m:
            current_key = m.group(1)
            blocks[current_key] = []
        elif current_key is not None:
            blocks[current_key].append(line)
    return blocks


def _extract_list_under_key(block_lines: list[str], key: str) -> list[str]:
    items: list[str] = []
    capturing = False
    key_indent = 0
    for line in block_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        leading = len(line) - len(line.lstrip(" "))
        if not capturing:
            if stripped == f"{key}:":
                capturing = True
                key_indent = leading
        else:
            if leading <= key_indent:
                break
            if stripped.startswith("- "):
                items.append(stripped[2:].strip().strip('"').strip("'"))
    return items


@pytest.mark.rnf("RNF-18")
def test_rnf18_docker_compose_network_segmentation_and_no_exposed_internal_ports() -> None:
    """docker-compose.yml debe aislar data (internal: true), limitar nginx a edge y no publicar puertos en app/db/redis."""
    compose_path = REPO_ROOT / "docker-compose.yml"
    assert compose_path.is_file(), f"No se encontro {compose_path}"
    lines = compose_path.read_text(encoding="utf-8").splitlines()

    services = _split_indented_blocks(_extract_top_section(lines, "services"), indent=2)
    networks = _split_indented_blocks(_extract_top_section(lines, "networks"), indent=2)

    for svc in ("nginx", "app", "db", "redis"):
        assert svc in services, f"Servicio '{svc}' faltante en docker-compose.yml"

    # 1. app, db y redis NO deben publicar puertos
    for internal_svc in ("app", "db", "redis"):
        ports = _extract_list_under_key(services[internal_svc], "ports")
        assert not ports, f"El servicio interno '{internal_svc}' no debe publicar puertos: {ports}"

    # 2. Solo nginx publica 80 y 443
    nginx_ports = _extract_list_under_key(services["nginx"], "ports")
    assert any(p.startswith("80:") for p in nginx_ports), f"Nginx debe publicar puerto 80: {nginx_ports}"
    assert any(p.startswith("443:") for p in nginx_ports), f"Nginx debe publicar puerto 443: {nginx_ports}"

    # 3. Red data debe ser internal: true
    assert "data" in networks, "Red 'data' no definida en docker-compose.yml"
    assert any(re.match(r"^\s+internal:\s*true\s*$", ln) for ln in networks["data"]), (
        "La red 'data' debe declarar `internal: true`"
    )

    # 4. Segmentacion estricta: nginx solo en edge; db/redis solo en data
    nginx_nets = _extract_list_under_key(services["nginx"], "networks")
    db_nets = _extract_list_under_key(services["db"], "networks")
    redis_nets = _extract_list_under_key(services["redis"], "networks")
    assert nginx_nets == ["edge"], f"nginx solo debe pertenecer a red edge: {nginx_nets}"
    assert db_nets == ["data"], f"db solo debe pertenecer a red data: {db_nets}"
    assert redis_nets == ["data"], f"redis solo debe pertenecer a red data: {redis_nets}"


@pytest.mark.rnf("RNF-18")
def test_rnf18_nginx_config_hides_version_and_enforces_1mb_body_limit() -> None:
    """nginx/default.conf.template debe tener server_tokens off y client_max_body_size 1m."""
    nginx_conf = REPO_ROOT / "nginx" / "default.conf.template"
    assert nginx_conf.is_file(), f"No se encontro {nginx_conf}"
    content = nginx_conf.read_text(encoding="utf-8")

    assert re.search(r"^\s*server_tokens\s+off;", content, re.MULTILINE), (
        "Falta `server_tokens off;` en nginx/default.conf.template"
    )
    assert re.search(r"^\s*client_max_body_size\s+1m;", content, re.MULTILINE), (
        "Falta `client_max_body_size 1m;` en nginx/default.conf.template"
    )


@pytest.mark.rnf("RNF-18")
@pytest.mark.asyncio
async def test_rnf18_live_nginx_hides_server_version_and_rejects_body_over_1mb() -> None:
    """En vivo contra Nginx HTTPS: cabecera Server sin version y payload > 1 MB responde 413."""
    settings = get_settings()
    async with httpx.AsyncClient(verify=False, follow_redirects=False, timeout=10.0) as tls_client:
        health_resp = await tls_client.get(f"{EDGE_HTTPS_URL}/health")
        assert health_resp.status_code == 200
        server_hdr = health_resp.headers.get("server", "")
        assert "nginx/" not in server_hdr.lower(), f"Cabecera Server expone version: {server_hdr!r}"
        assert "uvicorn" not in server_hdr.lower(), f"Cabecera Server expone backend: {server_hdr!r}"
        assert "x-powered-by" not in {k.lower() for k in health_resp.headers.keys()}

        oversized_body = b"A" * (int(settings.max_request_body_bytes) + 8192)
        big_resp = await tls_client.post(
            f"{EDGE_HTTPS_URL}/api/reports/verify",
            content=oversized_body,
            headers={"Content-Type": "application/json"},
        )
        assert big_resp.status_code == 413, (
            f"Se esperaba 413 Request Entity Too Large para cuerpo >1MB, recibido {big_resp.status_code}"
        )
