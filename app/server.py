"""Servidor monolítico dual HTTPS (TLS >= 1.2) + redirección HTTP 301 (RNF-03)."""

import asyncio
import logging
import re
import signal
import ssl
from urllib.parse import quote

from starlette.types import Receive, Scope, Send
import uvicorn

from app.config import get_settings
from app.main import app

logger = logging.getLogger("verinit.server")
settings = get_settings()

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_TLS_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM"


def sanitize_redirect_host(raw_host: str | None) -> str:
    """Valida y sanea la cabecera Host para impedir ataques de Host Header Injection."""
    if not raw_host:
        return "localhost"
    cleaned = raw_host.strip()
    if not cleaned or cleaned.startswith("["):
        return "localhost"
    host_only = cleaned.split(":", 1)[0].strip()
    if (
        not _SAFE_HOST_RE.fullmatch(host_only)
        or ".." in host_only
        or host_only.startswith(("-", "."))
        or host_only.endswith(("-", "."))
    ):
        return "localhost"
    return host_only


def sanitize_redirect_path(raw_path: str | None) -> str:
    """Normaliza la ruta y elimina dobles barras iniciales o saltos de línea."""
    path = (raw_path or "/").replace("\r", "").replace("\n", "")
    path = re.sub(r"^/+", "/", path)
    if not path.startswith("/"):
        path = "/" + path
    return quote(path, safe="/:@!$&'()*+,;=-._~%")


async def http_redirect_app(scope: Scope, receive: Receive, send: Send) -> None:
    """Aplicación ASGI minimalista que redirige todo el tráfico HTTP a HTTPS con 301."""
    scope_type = scope.get("type")

    if scope_type == "lifespan":
        while True:
            message = await receive()
            msg_type = message.get("type")
            if msg_type == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif msg_type == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
        return

    if scope_type != "http":
        return

    raw_host: str | None = None
    for header_name, header_value in scope.get("headers", []):
        if header_name.lower() == b"host":
            raw_host = header_value.decode("latin-1", errors="ignore")
            break

    safe_host = sanitize_redirect_host(raw_host)
    safe_path = sanitize_redirect_path(scope.get("path", "/"))
    raw_qs = (
        scope.get("query_string", b"")
        .decode("latin-1", errors="ignore")
        .replace("\r", "")
        .replace("\n", "")
    )

    https_port = get_settings().https_port
    port_suffix = "" if https_port == 443 else f":{https_port}"
    location = f"https://{safe_host}{port_suffix}{safe_path}"
    if raw_qs:
        safe_qs = quote(raw_qs, safe="=&/?:@!$'()*+,;=-._~%")
        location = f"{location}?{safe_qs}"

    await send(
        {
            "type": "http.response.start",
            "status": 301,
            "headers": [
                (b"location", location.encode("ascii")),
                (b"content-length", b"0"),
                (b"cache-control", b"no-store"),
                (b"x-content-type-options", b"nosniff"),
                (b"strict-transport-security", b"max-age=31536000; includeSubDomains"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": b""})


class _ManagedUvicornServer(uvicorn.Server):
    """Subclase de Uvicorn que delega el manejo de señales al bucle asyncio principal."""

    def install_signal_handlers(self) -> None:
        return


def build_https_config() -> uvicorn.Config:
    """Construye y endurece la configuración TLS 1.2/1.3 del listener HTTPS."""
    cfg = get_settings()
    https_config = uvicorn.Config(
        app,
        host="0.0.0.0",
        port=cfg.https_port,
        ssl_keyfile=cfg.tls_key_path,
        ssl_certfile=cfg.tls_cert_path,
        ssl_ciphers=_TLS_CIPHERS,
        timeout_keep_alive=15,
        limit_concurrency=100,
        server_header=False,
    )
    https_config.load()
    if https_config.ssl is None:
        raise RuntimeError("No se pudo inicializar el contexto SSL para el servidor HTTPS.")
    https_config.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    return https_config


def build_http_redirect_config() -> uvicorn.Config:
    """Construye la configuración del listener HTTP de redirección 301 a HTTPS."""
    cfg = get_settings()
    return uvicorn.Config(
        http_redirect_app,
        host="0.0.0.0",
        port=cfg.http_port,
        timeout_keep_alive=10,
        limit_concurrency=100,
        server_header=False,
    )


async def run_dual_servers() -> None:
    """Ejecuta de forma concurrente los servidores HTTPS (8443) y HTTP redirect (8080)."""
    https_config = build_https_config()
    http_config = build_http_redirect_config()

    https_server = _ManagedUvicornServer(https_config)
    http_server = _ManagedUvicornServer(http_config)

    loop = asyncio.get_running_loop()

    def _trigger_shutdown() -> None:
        logger.info("Señal de apagado recibida; cerrando listeners HTTPS y HTTP...")
        https_server.should_exit = True
        http_server.should_exit = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _trigger_shutdown)
        except NotImplementedError:
            pass

    cfg = get_settings()
    logger.info(
        "Iniciando VeriNIT dual-listener: HTTPS en 0.0.0.0:%d y HTTP->HTTPS 301 en 0.0.0.0:%d",
        cfg.https_port,
        cfg.http_port,
    )
    await asyncio.gather(https_server.serve(), http_server.serve())


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    asyncio.run(run_dual_servers())


if __name__ == "__main__":
    main()
