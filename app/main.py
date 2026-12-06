"""Aplicación principal FastAPI de VeriNIT: middlewares de seguridad, rutas y manejo de errores."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import logging
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import OperationalError
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.config import get_settings
from app.database import SessionLocal
from app.routers import admin, auth, oauth, pages, reports
from app.routers.deps import RedirectRequired, render_template
from app.security.rate_limit import rate_limiter
from app.security.session import get_client_ip
from app.services.seed import seed_database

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

_HTTP_ERROR_TITLES: dict[int, str] = {
    400: "Solicitud inválida",
    401: "Autenticación requerida",
    403: "Acceso denegado",
    404: "Recurso no encontrado",
    405: "Método no permitido",
    413: "Carga útil demasiado grande",
    422: "Datos inválidos",
    429: "Demasiadas solicitudes",
    500: "Error interno del servidor",
    504: "Tiempo de espera agotado",
}


class PayloadTooLargeError(Exception):
    """Excepción interna lanzada cuando el cuerpo excede el límite configurado."""


def _is_json_endpoint(path: str) -> bool:
    return (
        path.startswith("/api/")
        or path == "/idp/token"
        or path == "/idp/userinfo"
        or path == "/health"
    )


def _render_error_response(
    request: Request,
    status_code: int,
    detail: str,
    *,
    headers: dict[str, str] | None = None,
) -> Response:
    if _is_json_endpoint(request.url.path):
        return JSONResponse(
            content={"detail": detail},
            status_code=status_code,
            headers=headers,
        )
    title = _HTTP_ERROR_TITLES.get(status_code, f"Error {status_code}")
    return render_template(
        request,
        "error.html",
        "",
        status_code=status_code,
        current_user=None,
        headers=headers,
        title=title,
        message=detail,
    )


class SecurityHeadersMiddleware:
    """Inyecta cabeceras de seguridad HTTP estrictas en absolutamente todas las respuestas."""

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
                headers["Content-Security-Policy"] = CSP_POLICY
                headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
                headers["X-Frame-Options"] = "DENY"
                headers["X-Content-Type-Options"] = "nosniff"
                headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
                headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
                if not is_static:
                    headers["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_with_security_headers)


class RequestGuardMiddleware:
    """Aplica límite de tamaño de payload (413), rate limit general (429) y timeout (504)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        cfg = get_settings()
        request = Request(scope)
        path = scope.get("path", "")
        max_bytes = cfg.max_request_body_bytes

        # 1. Validación temprana por cabecera Content-Length
        content_length_raw = request.headers.get("content-length")
        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw)
            except ValueError:
                resp = _render_error_response(request, 400, "Cabecera Content-Length inválida.")
                await resp(scope, receive, send)
                return
            if content_length < 0:
                resp = _render_error_response(request, 400, "Cabecera Content-Length inválida.")
                await resp(scope, receive, send)
                return
            if content_length > max_bytes:
                resp = _render_error_response(
                    request,
                    413,
                    "El tamaño de la solicitud excede el límite máximo permitido (512 KB).",
                )
                await resp(scope, receive, send)
                return

        # 2. Rate limiting general por IP (excluye /static y /health)
        if not path.startswith("/static") and path != "/health":
            ip = get_client_ip(request)
            allowed, retry_after = rate_limiter.check(
                "general",
                ip,
                cfg.rate_limit_general_max,
                cfg.rate_limit_window_seconds,
            )
            if not allowed:
                resp = _render_error_response(
                    request,
                    429,
                    f"Demasiadas solicitudes desde tu dirección IP. Intenta en {retry_after} segundos.",
                    headers={"Retry-After": str(retry_after)},
                )
                await resp(scope, receive, send)
                return

        # 3. Guard de tamaño en lectura streaming (chunked transfer) + timeout de solicitud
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
                timeout=cfg.request_timeout_seconds,
            )
        except PayloadTooLargeError:
            if not response_started:
                resp = _render_error_response(
                    request,
                    413,
                    "El tamaño de la solicitud excede el límite máximo permitido (512 KB).",
                )
                await resp(scope, receive, send)
        except asyncio.TimeoutError:
            logger.warning("Timeout de solicitud excedido en %s", path)
            if not response_started:
                resp = _render_error_response(
                    request,
                    504,
                    "La solicitud superó el tiempo máximo de procesamiento.",
                )
                await resp(scope, receive, send)


def _run_startup_seed() -> None:
    """Conecta a PostgreSQL con reintentos breves y ejecuta el sembrado idempotente."""
    max_attempts = 10
    for attempt in range(1, max_attempts + 1):
        db = SessionLocal()
        try:
            seed_database(db)
            logger.info("Inicialización y sembrado de base de datos VeriNIT completados.")
            return
        except OperationalError as exc:
            logger.warning(
                "Base de datos aún no disponible (intento %d/%d): %s",
                attempt,
                max_attempts,
                exc.__class__.__name__,
            )
            if attempt == max_attempts:
                raise
        finally:
            db.close()

        # Espera progresiva acotada solo si la BD aún está iniciando
        import time

        time.sleep(min(1.5, 0.5 * attempt))


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    await asyncio.to_thread(_run_startup_seed)
    yield


is_dev = settings.app_env.strip().lower() == "development"
app = FastAPI(
    title=settings.app_name,
    docs_url="/docs" if is_dev else None,
    redoc_url="/redoc" if is_dev else None,
    openapi_url="/openapi.json" if is_dev else None,
    lifespan=lifespan,
)

# Orden de middlewares: SecurityHeadersMiddleware queda más externo para cubrir 413/429/504/500.
app.add_middleware(RequestGuardMiddleware)
app.add_middleware(SecurityHeadersMiddleware)

# Recursos estáticos propios (sin CDNs externos)
static_dir = Path(__file__).resolve().parent / "static"
if static_dir.is_dir():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

# Registro de routers
app.include_router(pages.router)
app.include_router(auth.router)
app.include_router(oauth.router)
app.include_router(reports.router)
app.include_router(admin.router)


# -----------------------------------------------------------------------------
# Manejadores globales de excepciones (nunca exponen trazas internas)
# -----------------------------------------------------------------------------


@app.exception_handler(RedirectRequired)
async def handle_redirect_required(_request: Request, exc: RedirectRequired) -> RedirectResponse:
    return RedirectResponse(url=exc.location, status_code=exc.status_code)


@app.exception_handler(PayloadTooLargeError)
async def handle_payload_too_large(request: Request, _exc: PayloadTooLargeError) -> Response:
    return _render_error_response(
        request,
        413,
        "El tamaño de la solicitud excede el límite máximo permitido (512 KB).",
    )


@app.exception_handler(StarletteHTTPException)
async def handle_http_exception(request: Request, exc: StarletteHTTPException) -> Response:
    detail = exc.detail if isinstance(exc.detail, str) else _HTTP_ERROR_TITLES.get(
        exc.status_code,
        "Error en la solicitud.",
    )
    return _render_error_response(
        request,
        exc.status_code,
        detail,
        headers=exc.headers,
    )


@app.exception_handler(RequestValidationError)
async def handle_validation_error(request: Request, exc: RequestValidationError) -> Response:
    if _is_json_endpoint(request.url.path):
        sanitized: list[dict[str, Any]] = []
        for err in exc.errors():
            sanitized.append(
                {
                    "loc": list(err.get("loc", [])),
                    "msg": str(err.get("msg", "Valor inválido")),
                    "type": str(err.get("type", "validation_error")),
                }
            )
        return JSONResponse(content={"detail": sanitized}, status_code=422)

    return _render_error_response(
        request,
        422,
        "Los datos enviados no cumplen con el formato esperado.",
    )


@app.exception_handler(Exception)
async def handle_unexpected_exception(request: Request, exc: Exception) -> Response:
    logger.exception("Error interno no controlado en %s: %s", request.url.path, exc.__class__.__name__)
    return _render_error_response(
        request,
        500,
        "Ocurrió un error interno inesperado. Intenta nuevamente más tarde.",
    )
