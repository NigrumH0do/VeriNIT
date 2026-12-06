"""Aplicacion principal FastAPI endurecida de VeriNIT (RNF-01..RNF-23)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import logging
from pathlib import Path
import time
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import OperationalError
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.api import admin_routes, auth_routes, page_routes, query_routes
from app.api.deps import render_template
from app.auth.dependencies import RedirectRequired, get_client_ip
from app.core.config import get_settings
from app.core.database import SessionLocal
from app.security.events import record_security_event
from app.security.rate_limit import check_rate_limit
from app.services.seed import seed_database
from app.sources.sync import start_scheduler, stop_scheduler

logger = logging.getLogger("verinit")
settings = get_settings()

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

_BASE_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": CSP_POLICY,
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}

_HTTP_ERROR_TITLES: dict[int, str] = {
    400: "Solicitud invalida",
    401: "Autenticacion requerida",
    403: "Acceso denegado",
    404: "Recurso no encontrado",
    405: "Metodo no permitido",
    409: "Conflicto de estado",
    413: "Carga util demasiado grande",
    422: "Datos invalidos",
    423: "Cuenta bloqueada temporalmente",
    429: "Demasiadas solicitudes",
    500: "Error interno del servidor",
    504: "Tiempo de espera agotado",
}


class PayloadTooLargeError(Exception):
    """Excepcion interna cuando el cuerpo de la solicitud supera el maximo configurado (1 MB)."""


def _is_json_endpoint(path: str) -> bool:
    return (
        path.startswith("/api/")
        or path == "/idp/token"
        or path == "/idp/userinfo"
        or path == "/health"
    )


def _merge_security_headers(
    headers: dict[str, str] | None = None,
    *,
    is_static: bool = False,
) -> dict[str, str]:
    merged = dict(_BASE_SECURITY_HEADERS)
    if not is_static:
        merged["Cache-Control"] = "no-store"
    if headers:
        merged.update(headers)
    return merged


def _render_error_response(
    request: Request,
    status_code: int,
    detail: str,
    *,
    headers: dict[str, str] | None = None,
) -> Response:
    safe_headers = _merge_security_headers(headers)
    if _is_json_endpoint(request.url.path):
        return JSONResponse(
            content={"detail": detail},
            status_code=status_code,
            headers=safe_headers,
        )
    title = _HTTP_ERROR_TITLES.get(status_code, f"Error {status_code}")
    return render_template(
        request,
        "error.html",
        "",
        status_code=status_code,
        current_user=None,
        headers=safe_headers,
        title=title,
        message=detail,
    )


def _record_ip_rate_limit_event(ip: str, path: str, retry_after: int, limit_per_min: int) -> None:
    """Persiste evento `RATE_LIMIT_EXCEEDED` en `security_events` (RNF-15) sin interrumpir la respuesta 429."""
    db = SessionLocal()
    try:
        record_security_event(
            db,
            event_type="RATE_LIMIT_EXCEEDED",
            severity="MEDIUM",
            ip_address=ip,
            path=path[:255],
            details={
                "scope": "ip_general",
                "limit_per_min": limit_per_min,
                "retry_after": retry_after,
            },
        )
    except Exception as exc:
        logger.warning(
            "No se pudo persistir evento RATE_LIMIT_EXCEEDED: %s",
            exc.__class__.__name__,
        )
        try:
            db.rollback()
        except Exception:
            pass
    finally:
        db.close()


class SecurityHeadersMiddleware:
    """Capa mas externa: inyecta cabeceras de seguridad estrictas en toda respuesta HTTP (RNF-12, RNF-13)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        is_static = path.startswith("/static")

        async def send_with_security_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for key, value in _BASE_SECURITY_HEADERS.items():
                    headers[key] = value
                if not is_static:
                    headers["Cache-Control"] = "no-store"
                if "server" in headers:
                    del headers["server"]
                if "x-powered-by" in headers:
                    del headers["x-powered-by"]
            await send(message)

        await self.app(scope, receive, send_with_security_headers)


class RequestGuardMiddleware:
    """Aplica limite de cuerpo 1 MB (413), rate limit general por IP (429 + RNF-15) y timeout global (504)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        cfg = get_settings()
        request = Request(scope)
        path = scope.get("path", "")
        max_bytes = int(cfg.max_request_body_bytes)

        # 1. Validacion temprana de tamano de cuerpo por cabecera Content-Length
        content_length_raw = request.headers.get("content-length")
        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw)
            except ValueError:
                resp = _render_error_response(request, 400, "Cabecera Content-Length invalida.")
                await resp(scope, receive, send)
                return
            if content_length < 0:
                resp = _render_error_response(request, 400, "Cabecera Content-Length invalida.")
                await resp(scope, receive, send)
                return
            if content_length > max_bytes:
                resp = _render_error_response(
                    request,
                    413,
                    "El tamano de la solicitud excede el limite maximo permitido (1 MB).",
                )
                await resp(scope, receive, send)
                return

        # 2. Rate limiting general por IP (excluye /health y /static para disponibilidad RNF-08)
        if path != "/health" and not path.startswith("/static"):
            ip = get_client_ip(request)
            allowed, retry_after = await asyncio.to_thread(
                check_rate_limit,
                "ip_general",
                ip,
                int(cfg.rate_limit_ip_per_min),
                int(cfg.rate_limit_window_seconds),
            )
            if not allowed:
                await asyncio.to_thread(
                    _record_ip_rate_limit_event,
                    ip,
                    path,
                    retry_after,
                    int(cfg.rate_limit_ip_per_min),
                )
                resp = _render_error_response(
                    request,
                    429,
                    f"Demasiadas solicitudes desde tu direccion IP. Intenta nuevamente en {retry_after} segundos.",
                    headers={"Retry-After": str(retry_after)},
                )
                await resp(scope, receive, send)
                return

        # 3. Guard de tamano en streaming (Transfer-Encoding: chunked) + timeout global
        total_bytes = 0
        response_started = False

        async def guarded_receive() -> Message:
            nonlocal total_bytes
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body", b"")
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise PayloadTooLargeError()
            return message

        async def tracked_send(message: Message) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await asyncio.wait_for(
                self.app(scope, guarded_receive, tracked_send),
                timeout=float(cfg.request_timeout_seconds),
            )
        except PayloadTooLargeError:
            if not response_started:
                resp = _render_error_response(
                    request,
                    413,
                    "El tamano de la solicitud excede el limite maximo permitido (1 MB).",
                )
                await resp(scope, receive, send)
        except asyncio.TimeoutError:
            logger.warning("Timeout global excedido en ruta %s", path)
            if not response_started:
                resp = _render_error_response(
                    request,
                    504,
                    "La solicitud supero el tiempo maximo de procesamiento.",
                )
                await resp(scope, receive, send)


def _run_startup_seed() -> None:
    """Reintenta la conexion inicial a PostgreSQL y ejecuta el sembrado idempotente."""
    max_attempts = 10
    for attempt in range(1, max_attempts + 1):
        db = SessionLocal()
        try:
            seed_database(db)
            logger.info("Inicializacion y sembrado de base de datos VeriNIT completados.")
            return
        except OperationalError as exc:
            logger.warning(
                "Base de datos aun no disponible (intento %d/%d): %s",
                attempt,
                max_attempts,
                exc.__class__.__name__,
            )
            if attempt == max_attempts:
                raise
        finally:
            db.close()
        time.sleep(min(1.5, 0.5 * attempt))


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    await asyncio.to_thread(_run_startup_seed)
    start_scheduler(run_immediately=(settings.sources_mode.strip().lower() == "live"))
    try:
        yield
    finally:
        stop_scheduler()


is_dev = settings.app_env.strip().lower() == "development"

app = FastAPI(
    title=settings.app_name,
    debug=False,
    docs_url="/docs" if is_dev else None,
    redoc_url="/redoc" if is_dev else None,
    openapi_url="/openapi.json" if is_dev else None,
    lifespan=lifespan,
)

# Orden LIFO de middlewares en Starlette:
# SecurityHeadersMiddleware (externo) -> RequestGuardMiddleware -> CORSMiddleware -> App
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.parsed_cors_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
)
app.add_middleware(RequestGuardMiddleware)
app.add_middleware(SecurityHeadersMiddleware)

# Archivos estaticos propios (sin CDNs externos, CSP estricta)
static_dir = Path(__file__).resolve().parent / "static"
if static_dir.is_dir():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

# Routers HTTP/REST protegidos por Authentication Enforcer (RNF-11)
app.include_router(page_routes.router)
app.include_router(auth_routes.router)
app.include_router(query_routes.router)
app.include_router(admin_routes.router)


# -----------------------------------------------------------------------------
# Manejadores globales de excepciones (RNF-12: errores genericos sin stack trace)
# -----------------------------------------------------------------------------


@app.exception_handler(RedirectRequired)
async def handle_redirect_required(_request: Request, exc: RedirectRequired) -> RedirectResponse:
    return RedirectResponse(url=exc.location, status_code=exc.status_code)


@app.exception_handler(PayloadTooLargeError)
async def handle_payload_too_large(request: Request, _exc: PayloadTooLargeError) -> Response:
    return _render_error_response(
        request,
        413,
        "El tamano de la solicitud excede el limite maximo permitido (1 MB).",
    )


@app.exception_handler(StarletteHTTPException)
async def handle_http_exception(request: Request, exc: StarletteHTTPException) -> Response:
    detail = (
        exc.detail
        if isinstance(exc.detail, str)
        else _HTTP_ERROR_TITLES.get(exc.status_code, "Error en la solicitud.")
    )
    return _render_error_response(
        request,
        exc.status_code,
        detail,
        headers=dict(exc.headers) if exc.headers else None,
    )


@app.exception_handler(RequestValidationError)
async def handle_validation_error(request: Request, exc: RequestValidationError) -> Response:
    if _is_json_endpoint(request.url.path):
        sanitized: list[dict[str, Any]] = []
        for err in exc.errors():
            sanitized.append(
                {
                    "loc": [str(part) for part in err.get("loc", [])],
                    "msg": str(err.get("msg", "Valor invalido")),
                    "type": str(err.get("type", "validation_error")),
                }
            )
        return JSONResponse(
            content={"detail": sanitized},
            status_code=422,
            headers=_merge_security_headers(),
        )

    return _render_error_response(
        request,
        422,
        "Los datos enviados no cumplen con el formato esperado.",
    )


@app.exception_handler(Exception)
async def handle_unexpected_exception(request: Request, exc: Exception) -> Response:
    logger.exception(
        "Error interno no controlado en %s: %s",
        request.url.path,
        exc.__class__.__name__,
    )
    return _render_error_response(
        request,
        500,
        "Ocurrio un error interno inesperado. Intenta nuevamente mas tarde.",
    )
