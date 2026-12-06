"""Gateway de salida HTTP seguro anti-SSRF (RNF-08, RNF-09, RNF-15, RNF-16).

UNICO modulo autorizado en todo `app/` para importar `httpx` y emitir trafico
saliente hacia internet. Aplica:
- Allowlist estricta de dominios por fuente y esquema HTTPS obligatorio.
- Resolucion DNS con bloqueo de IPs privadas, loopback, link-local, metadatos y
  rangos no globales, con revalidacion en cada salto de redireccion.
- Verificacion TLS siempre activa (`verify=True`).
- Limite de concurrencia global (`outbound_semaphore`), timeouts acotados,
  reintentos con backoff exponencial y circuit breaker por fuente.
- Validacion de `Content-Type`, limite estricto de bytes en streaming y parseo
  XML seguro con `defusedxml` (anti-XXE y anti-billion-laughs).
- Registro de eventos `SSRF_BLOCKED` en `security_events` y `audit_logs`.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
import hashlib
import inspect
import ipaddress
import json
import logging
import socket
import threading
import time
from typing import Any
from urllib.parse import urljoin, urlsplit
import uuid
import xml.etree.ElementTree as StdET

from defusedxml import DefusedXmlException
from defusedxml import ElementTree as DefusedET
import httpx
from sqlalchemy import func, select, text

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.core.models import AuditLog, SecurityEvent

logger = logging.getLogger("verinit.gateway")

ALLOWED_SOURCE_HOSTS: dict[str, set[str]] = {
    "rues": {"www.datos.gov.co"},
    "contraloria": {"www.datos.gov.co"},
    "secop1": {"www.datos.gov.co"},
    "secop2": {"www.datos.gov.co"},
    "secop2_multas": {"www.datos.gov.co"},
    "sic": {"www.datos.gov.co"},
    "procuraduria_siri": {"www.datos.gov.co"},
    "ofac_sdn": {
        "sanctionslistservice.ofac.treas.gov",
        "wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com",
    },
    "oauth_google": {
        "accounts.google.com",
        "oauth2.googleapis.com",
        "openidconnect.googleapis.com",
    },
    "oauth_github": {"github.com", "api.github.com"},
}

ALL_ALLOWED_HOSTS: set[str] = set().union(*ALLOWED_SOURCE_HOSTS.values())

_ALLOWED_HTTP_METHODS = {"GET", "POST", "HEAD"}
_REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
_RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}
_FORBIDDEN_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
_AUDIT_GENESIS_HASH = "0" * 64


class SSRFBlockedError(Exception):
    """Peticion saliente bloqueada por politica anti-SSRF o fuera de allowlist."""

    def __init__(
        self,
        message: str,
        *,
        url: str = "",
        source_name: str = "",
        reason: str = "",
    ) -> None:
        super().__init__(message)
        self.url = url
        self.source_name = source_name
        self.reason = reason or message


class CircuitOpenError(Exception):
    """El circuit breaker de la fuente esta abierto por fallos consecutivos."""


class GatewayResponseError(Exception):
    """Error controlado en respuesta externa (timeout, HTTP 4xx/5xx, tamaño o MIME)."""


class _RetryableGatewayError(GatewayResponseError):
    """Error transitorio interno elegible para reintento con backoff."""


def _is_single_ip_forbidden(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return True

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _is_single_ip_forbidden(ip.ipv4_mapped):
            return True
        if ip.sixtofour is not None and _is_single_ip_forbidden(ip.sixtofour):
            return True
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            if _is_single_ip_forbidden(server_ip) or _is_single_ip_forbidden(client_ip):
                return True

    return False


def is_ip_forbidden(ip_str: str) -> bool:
    """Devuelve True si la IP es privada, loopback, link-local, metadatos o invalida."""
    if not isinstance(ip_str, str):
        return True
    cleaned = ip_str.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    if not cleaned:
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return True
    return _is_single_ip_forbidden(ip)


def _extract_ips_from_dns_result(raw_result: Any) -> list[str]:
    """Normaliza salidas de `socket.getaddrinfo` o iterables de cadenas IP."""
    if raw_result is None:
        return []
    if isinstance(raw_result, str):
        return [raw_result.strip()] if raw_result.strip() else []

    ips: list[str] = []
    seen: set[str] = set()
    for item in raw_result:
        ip_candidate: str | None = None
        if isinstance(item, str):
            ip_candidate = item.strip()
        elif isinstance(item, (tuple, list)) and len(item) >= 5:
            sockaddr = item[4]
            if isinstance(sockaddr, (tuple, list)) and sockaddr:
                ip_candidate = str(sockaddr[0]).strip()
        if ip_candidate and ip_candidate not in seen:
            seen.add(ip_candidate)
            ips.append(ip_candidate)
    return ips


def validate_outbound_url(
    url: str,
    *,
    source_name: str | None = None,
    dns_resolver: Callable[[str], Any] | None = None,
) -> tuple[str, list[str]]:
    """Valida esquema HTTPS, host en allowlist y resolucion DNS sin IPs prohibidas."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError(
            "URL saliente vacia o invalida.",
            url=str(url),
            source_name=source_name or "",
            reason="empty_url",
        )

    normalized_url = url.strip()
    if any(ch in normalized_url for ch in ("\x00", "\r", "\n", "\t")):
        raise SSRFBlockedError(
            "URL saliente contiene caracteres de control no permitidos.",
            url=normalized_url,
            source_name=source_name or "",
            reason="control_chars",
        )

    parsed = urlsplit(normalized_url)
    scheme = (parsed.scheme or "").lower()
    if scheme != "https":
        raise SSRFBlockedError(
            f"Esquema '{scheme or 'vacio'}' bloqueado; solo se permite HTTPS.",
            url=normalized_url,
            source_name=source_name or "",
            reason="forbidden_scheme",
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError(
            "Credenciales embebidas en la URL saliente no estan permitidas.",
            url=normalized_url,
            source_name=source_name or "",
            reason="embedded_credentials",
        )

    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError(
            f"Puerto invalido en URL saliente: {exc}",
            url=normalized_url,
            source_name=source_name or "",
            reason="invalid_port",
        ) from exc

    if port not in (None, 443):
        raise SSRFBlockedError(
            f"Puerto saliente '{port}' bloqueado; solo se permite 443.",
            url=normalized_url,
            source_name=source_name or "",
            reason="forbidden_port",
        )

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError(
            "URL saliente sin nombre de host.",
            url=normalized_url,
            source_name=source_name or "",
            reason="missing_hostname",
        )

    if hostname == "localhost" or any(hostname.endswith(sfx) for sfx in _FORBIDDEN_HOST_SUFFIXES):
        raise SSRFBlockedError(
            f"Host local '{hostname}' bloqueado por politica anti-SSRF.",
            url=normalized_url,
            source_name=source_name or "",
            reason="localhost_blocked",
        )

    # Rechazar cualquier IP literal (privada o publica; allowlist solo permite FQDN)
    bare_host = hostname[1:-1] if hostname.startswith("[") and hostname.endswith("]") else hostname
    try:
        ipaddress.ip_address(bare_host.split("%", 1)[0])
        is_literal_ip = True
    except ValueError:
        is_literal_ip = False

    if is_literal_ip:
        raise SSRFBlockedError(
            f"Destino por direccion IP literal '{hostname}' bloqueado por politica anti-SSRF.",
            url=normalized_url,
            source_name=source_name or "",
            reason="ip_literal_blocked",
        )

    # Validar contra allowlist por fuente o global
    if source_name is not None:
        allowed_hosts = ALLOWED_SOURCE_HOSTS.get(source_name)
        if not allowed_hosts or hostname not in allowed_hosts:
            raise SSRFBlockedError(
                f"Host '{hostname}' no autorizado para la fuente '{source_name}'.",
                url=normalized_url,
                source_name=source_name,
                reason="host_not_in_source_allowlist",
            )
    elif hostname not in ALL_ALLOWED_HOSTS:
        raise SSRFBlockedError(
            f"Host '{hostname}' fuera de la allowlist global de salida.",
            url=normalized_url,
            source_name="",
            reason="host_not_in_global_allowlist",
        )

    # Resolucion DNS y verificacion de cada IP resuelta
    try:
        if dns_resolver is not None:
            raw_dns = dns_resolver(hostname)
        else:
            raw_dns = socket.getaddrinfo(hostname, port or 443, type=socket.SOCK_STREAM)
    except SSRFBlockedError:
        raise
    except OSError as exc:
        raise GatewayResponseError(
            f"Fallo la resolucion DNS para '{hostname}': {exc.__class__.__name__}"
        ) from exc

    resolved_ips = _extract_ips_from_dns_result(raw_dns)
    if not resolved_ips:
        raise SSRFBlockedError(
            f"La resolucion DNS de '{hostname}' no devolvio direcciones IP verificables.",
            url=normalized_url,
            source_name=source_name or "",
            reason="empty_dns_resolution",
        )

    for ip_str in resolved_ips:
        if is_ip_forbidden(ip_str):
            raise SSRFBlockedError(
                f"DNS de '{hostname}' resolvio a IP prohibida '{ip_str}'.",
                url=normalized_url,
                source_name=source_name or "",
                reason="forbidden_resolved_ip",
            )

    return normalized_url, resolved_ips


class CircuitBreaker:
    """Circuit breaker en memoria por fuente (3 fallos consecutivos -> abre 60s)."""

    def __init__(
        self,
        failure_threshold: int = 3,
        recovery_timeout_seconds: float = 60.0,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_timeout_seconds = max(1.0, float(recovery_timeout_seconds))
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._failures: dict[str, int] = {}
        self._opened_until: dict[str, float] = {}

    def allow_request(self, source: str) -> bool:
        with self._lock:
            opened_until = self._opened_until.get(source)
            if opened_until is None:
                return True
            if self._clock() < opened_until:
                return False
            # Ventana vencida: transicion half-open para un intento de prueba
            del self._opened_until[source]
            self._failures[source] = max(0, self.failure_threshold - 1)
            return True

    def record_success(self, source: str) -> None:
        with self._lock:
            self._failures.pop(source, None)
            self._opened_until.pop(source, None)

    def record_failure(self, source: str) -> None:
        with self._lock:
            count = self._failures.get(source, 0) + 1
            self._failures[source] = count
            if count >= self.failure_threshold:
                self._opened_until[source] = self._clock() + self.recovery_timeout_seconds

    def reset(self, source: str | None = None) -> None:
        with self._lock:
            if source is None:
                self._failures.clear()
                self._opened_until.clear()
            else:
                self._failures.pop(source, None)
                self._opened_until.pop(source, None)


circuit_breaker = CircuitBreaker(failure_threshold=3, recovery_timeout_seconds=60.0)
outbound_semaphore = asyncio.Semaphore(get_settings().outbound_max_concurrent)


def _compute_fallback_audit_hash(
    event_id: str,
    event_timestamp: str,
    user_id: str | None,
    actor_email: str | None,
    ip_address: str,
    action: str,
    resource: str | None,
    nit_blind_index: str | None,
    outcome: str,
    details: dict[str, Any],
    prev_hash: str,
) -> str:
    payload = {
        "event_id": str(event_id),
        "event_timestamp": event_timestamp,
        "user_id": str(user_id) if user_id is not None else None,
        "actor_email": actor_email,
        "ip_address": ip_address,
        "action": action,
        "resource": resource,
        "nit_blind_index": nit_blind_index,
        "outcome": outcome,
        "details": details if isinstance(details, dict) else {},
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _persist_ssrf_blocked_event(blocked_url: str, source_name: str, reason: str) -> None:
    """Registra `SSRF_BLOCKED` en `security_events` y `audit_logs` de forma segura."""
    settings = get_settings()
    safe_details = {
        "source_name": source_name or "unknown",
        "blocked_url": blocked_url[:500],
        "reason": reason[:500],
    }
    db = SessionLocal()
    try:
        # 1. Registrar en security_events (RNF-15)
        recorded_sec = False
        try:
            from app.security.events import record_security_event

            record_security_event(
                db,
                event_type="SSRF_BLOCKED",
                severity="HIGH",
                ip_address="internal-gateway",
                path=f"gateway/{source_name or 'unknown'}",
                details=safe_details,
            )
            recorded_sec = True
        except Exception:
            try:
                db.rollback()
            except Exception:
                pass
            recorded_sec = False

        if not recorded_sec:
            window_start = datetime.now(timezone.utc) - timedelta(
                minutes=settings.security_event_alert_window_minutes
            )
            recent_count = (
                db.execute(
                    select(func.count(SecurityEvent.id)).where(
                        SecurityEvent.ip_address == "internal-gateway",
                        SecurityEvent.created_at >= window_start,
                    )
                ).scalar_one()
                or 0
            )
            alert_triggered = (int(recent_count) + 1) > settings.security_event_alert_threshold
            sec_event = SecurityEvent(
                event_type="SSRF_BLOCKED",
                severity="CRITICAL" if alert_triggered else "HIGH",
                ip_address="internal-gateway",
                path=f"gateway/{source_name or 'unknown'}",
                details=safe_details,
                alert_triggered=alert_triggered,
            )
            db.add(sec_event)
            db.commit()

        # 2. Registrar en audit_logs encadenado con el servicio oficial (RNF-07, RNF-16)
        recorded_audit = False
        try:
            from app.audit.service import log_event

            log_event(
                db,
                action="SSRF_BLOCKED",
                outcome="DENIED",
                ip_address="internal-gateway",
                resource=source_name or "outbound_gateway",
                details=safe_details,
            )
            recorded_audit = True
        except Exception:
            try:
                db.rollback()
            except Exception:
                pass
            recorded_audit = False

        if not recorded_audit:
            try:
                db.execute(text("SELECT pg_advisory_xact_lock(90210)"))
            except Exception:
                pass
            last_entry = db.execute(
                select(AuditLog.entry_hash).order_by(AuditLog.id.desc()).limit(1)
            ).scalar_one_or_none()
            prev_hash = (
                last_entry.strip()
                if isinstance(last_entry, str) and last_entry.strip()
                else _AUDIT_GENESIS_HASH
            )
            event_id = uuid.uuid4()
            now_dt = datetime.now(timezone.utc)
            event_ts = now_dt.isoformat()
            entry_hash = _compute_fallback_audit_hash(
                event_id=str(event_id),
                event_timestamp=event_ts,
                user_id=None,
                actor_email=None,
                ip_address="internal-gateway",
                action="SSRF_BLOCKED",
                resource=source_name or "outbound_gateway",
                nit_blind_index=None,
                outcome="DENIED",
                details=safe_details,
                prev_hash=prev_hash,
            )
            db.add(
                AuditLog(
                    event_id=event_id,
                    event_timestamp=event_ts,
                    created_at=now_dt,
                    user_id=None,
                    actor_email=None,
                    ip_address="internal-gateway",
                    action="SSRF_BLOCKED",
                    resource=source_name or "outbound_gateway",
                    nit_blind_index=None,
                    nit_encrypted=None,
                    outcome="DENIED",
                    details=safe_details,
                    prev_hash=prev_hash,
                    entry_hash=entry_hash,
                )
            )
            db.commit()
    except Exception as exc:
        logger.warning(
            "No se pudo persistir evento SSRF_BLOCKED en BD (fuente=%s): %s",
            source_name,
            exc.__class__.__name__,
        )
        try:
            db.rollback()
        except Exception:
            pass
    finally:
        db.close()


async def _notify_ssrf_blocked(
    blocked_url: str,
    source_name: str,
    reason: str,
    on_ssrf_blocked: Callable[..., Any] | None,
) -> None:
    logger.warning(
        "SSRF_BLOCKED fuente=%s url=%s razon=%s",
        source_name,
        blocked_url[:200],
        reason[:200],
    )
    if on_ssrf_blocked is not None:
        try:
            sig = inspect.signature(on_ssrf_blocked)
            params = [
                p
                for p in sig.parameters.values()
                if p.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
            ]
            has_varargs = any(
                p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values()
            )
            if has_varargs or len(params) >= 3:
                result = on_ssrf_blocked(blocked_url, source_name, reason)
            elif len(params) == 2:
                result = on_ssrf_blocked(blocked_url, reason)
            elif len(params) == 1:
                result = on_ssrf_blocked(
                    {"url": blocked_url, "source_name": source_name, "reason": reason}
                )
            else:
                result = on_ssrf_blocked()
            if inspect.isawaitable(result):
                await result
        except Exception as exc:
            logger.warning("Error en callback on_ssrf_blocked: %s", exc.__class__.__name__)
        return

    await asyncio.to_thread(_persist_ssrf_blocked_event, blocked_url, source_name, reason)


async def secure_request(
    method: str,
    url: str,
    *,
    source_name: str,
    params: dict[str, Any] | None = None,
    data: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    expected_content_types: tuple[str, ...] = ("application/json",),
    max_bytes: int | None = None,
    timeout: float | None = None,
    retries: int = 2,
    max_redirects: int = 3,
    dns_resolver: Callable[[str], Any] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    on_ssrf_blocked: Callable[..., Any] | None = None,
) -> tuple[int, bytes, str]:
    """Ejecuta una peticion saliente verificada con anti-SSRF, TLS, limites y reintentos."""
    method_upper = method.strip().upper()
    if method_upper not in _ALLOWED_HTTP_METHODS:
        raise GatewayResponseError(f"Metodo HTTP saliente no permitido: '{method_upper}'.")

    settings = get_settings()
    effective_max_bytes = (
        int(max_bytes) if max_bytes is not None else int(settings.outbound_max_response_bytes)
    )
    effective_timeout = (
        float(timeout) if timeout is not None else float(settings.outbound_timeout_seconds)
    )
    expected_ct_set = {ct.strip().lower() for ct in expected_content_types if ct.strip()}

    # 1. Validacion inicial anti-SSRF (antes de tocar red o semaforo)
    try:
        validated_url, _resolved_ips = validate_outbound_url(
            url,
            source_name=source_name,
            dns_resolver=dns_resolver,
        )
    except SSRFBlockedError as exc:
        await _notify_ssrf_blocked(url, source_name, str(exc), on_ssrf_blocked)
        raise

    # 2. Circuit breaker por fuente (RNF-08)
    if not circuit_breaker.allow_request(source_name):
        raise CircuitOpenError(f"Circuit breaker abierto para la fuente '{source_name}'.")

    req_headers: dict[str, str] = {
        "User-Agent": "VeriNIT-OSINT-Gateway/2.0 (+https://localhost)",
    }
    if headers:
        req_headers.update(headers)

    last_error: Exception | None = None

    # 3. Control de concurrencia global (max 5 consultas concurrentes a fuentes externas)
    async with outbound_semaphore:
        for attempt in range(max(0, int(retries)) + 1):
            try:
                # AUD-05: revalidar DNS en cada reintento para reducir ventana de DNS rebinding
                if attempt > 0:
                    try:
                        validated_url, _resolved_ips = validate_outbound_url(
                            url,
                            source_name=source_name,
                            dns_resolver=dns_resolver,
                        )
                    except SSRFBlockedError as exc:
                        await _notify_ssrf_blocked(url, source_name, str(exc), on_ssrf_blocked)
                        raise

                # AUD-06: trust_env=False impide secuestro via HTTP_PROXY / HTTPS_PROXY
                async with httpx.AsyncClient(
                    follow_redirects=False,
                    verify=True,
                    trust_env=False,
                    timeout=httpx.Timeout(effective_timeout),
                    transport=transport,
                ) as client:
                    current_url = validated_url
                    current_method = method_upper
                    current_params = params
                    current_data = data
                    current_json = json_body
                    current_headers = dict(req_headers)

                    for redirect_hop in range(max(0, int(max_redirects)) + 1):
                        async with client.stream(
                            current_method,
                            current_url,
                            params=current_params,
                            data=current_data,
                            json=current_json,
                            headers=current_headers,
                        ) as resp:
                            if resp.status_code in _REDIRECT_STATUS_CODES:
                                location = resp.headers.get("location")
                                if not location:
                                    raise GatewayResponseError(
                                        f"Redireccion HTTP {resp.status_code} sin cabecera Location."
                                    )
                                if redirect_hop >= max_redirects:
                                    raise GatewayResponseError(
                                        f"Se excedio el limite de {max_redirects} redirecciones en '{source_name}'."
                                    )
                                next_url = urljoin(current_url, location)
                                # Revalidacion obligatoria anti-SSRF en CADA salto
                                try:
                                    next_validated_url, _ = validate_outbound_url(
                                        next_url,
                                        source_name=source_name,
                                        dns_resolver=dns_resolver,
                                    )
                                except SSRFBlockedError as exc:
                                    await _notify_ssrf_blocked(
                                        next_url,
                                        source_name,
                                        f"Redireccion bloqueada: {exc}",
                                        on_ssrf_blocked,
                                    )
                                    raise

                                # AUD-07: limpiar cabeceras sensibles y cuerpo POST en redirecciones cross-host
                                prev_host = (urlsplit(current_url).hostname or "").lower()
                                next_host = (urlsplit(next_validated_url).hostname or "").lower()
                                if prev_host != next_host:
                                    current_headers = {
                                        k: v
                                        for k, v in current_headers.items()
                                        if k.lower() not in {"authorization", "cookie", "proxy-authorization"}
                                    }
                                    if current_method == "POST":
                                        current_method = "GET"
                                        current_data = None
                                        current_json = None

                                current_url = next_validated_url
                                current_params = None
                                if resp.status_code == 303 or (
                                    resp.status_code in (301, 302) and current_method == "POST"
                                ):
                                    current_method = "GET"
                                    current_data = None
                                    current_json = None
                                continue

                            if resp.status_code in _RETRYABLE_STATUS_CODES:
                                raise _RetryableGatewayError(
                                    f"Respuesta transitoria HTTP {resp.status_code} de '{source_name}'."
                                )

                            if resp.status_code >= 400:
                                raise GatewayResponseError(
                                    f"Respuesta HTTP {resp.status_code} de '{source_name}'."
                                )

                            raw_ct = resp.headers.get("content-type", "")
                            media_type = raw_ct.split(";", 1)[0].strip().lower()
                            if expected_ct_set and media_type not in expected_ct_set:
                                raise GatewayResponseError(
                                    f"Content-Type '{media_type or 'vacio'}' no permitido para "
                                    f"'{source_name}' (esperados: {sorted(expected_ct_set)})."
                                )

                            content_length_raw = resp.headers.get("content-length")
                            if content_length_raw is not None:
                                try:
                                    declared_len = int(content_length_raw)
                                except ValueError:
                                    declared_len = -1
                                if declared_len > effective_max_bytes:
                                    raise GatewayResponseError(
                                        f"Content-Length ({declared_len} bytes) excede el limite "
                                        f"de {effective_max_bytes} bytes para '{source_name}'."
                                    )

                            buffer = bytearray()
                            async for chunk in resp.aiter_bytes():
                                buffer.extend(chunk)
                                if len(buffer) > effective_max_bytes:
                                    raise GatewayResponseError(
                                        f"Respuesta de '{source_name}' excede el limite de "
                                        f"{effective_max_bytes} bytes."
                                    )

                            circuit_breaker.record_success(source_name)
                            return resp.status_code, bytes(buffer), media_type

                    raise GatewayResponseError(
                        f"Bucle de redirecciones agotado para '{source_name}'."
                    )

            except SSRFBlockedError:
                raise
            except (
                _RetryableGatewayError,
                httpx.TimeoutException,
                httpx.NetworkError,
                httpx.RemoteProtocolError,
            ) as exc:
                last_error = exc
                if attempt < retries:
                    backoff = min(2.0, 0.25 * (2**attempt))
                    await asyncio.sleep(backoff)
                    continue
                circuit_breaker.record_failure(source_name)
                raise GatewayResponseError(
                    f"Fallo de comunicacion con '{source_name}' tras {attempt + 1} intento(s): "
                    f"{exc.__class__.__name__}"
                ) from exc
            except GatewayResponseError:
                circuit_breaker.record_failure(source_name)
                raise
            except httpx.HTTPError as exc:
                circuit_breaker.record_failure(source_name)
                raise GatewayResponseError(
                    f"Error HTTP en gateway para '{source_name}': {exc.__class__.__name__}"
                ) from exc

    circuit_breaker.record_failure(source_name)
    raise GatewayResponseError(
        f"No se pudo completar la consulta a '{source_name}': {last_error}"
    )


async def secure_get_json(
    url: str,
    *,
    source_name: str,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    max_bytes: int | None = None,
    timeout: float | None = None,
    retries: int = 2,
    max_redirects: int = 3,
    dns_resolver: Callable[[str], Any] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    on_ssrf_blocked: Callable[..., Any] | None = None,
) -> Any:
    """GET HTTPS seguro que exige `application/json` y parsea el payload sin eval."""
    merged_headers = {"Accept": "application/json"}
    if headers:
        merged_headers.update(headers)
    _status, body, _ct = await secure_request(
        "GET",
        url,
        source_name=source_name,
        params=params,
        headers=merged_headers,
        expected_content_types=("application/json",),
        max_bytes=max_bytes,
        timeout=timeout,
        retries=retries,
        max_redirects=max_redirects,
        dns_resolver=dns_resolver,
        transport=transport,
        on_ssrf_blocked=on_ssrf_blocked,
    )
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GatewayResponseError(
            f"JSON invalido recibido desde '{source_name}': {exc.__class__.__name__}"
        ) from exc


async def secure_post_json(
    url: str,
    *,
    source_name: str,
    data: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    expected_content_types: tuple[str, ...] = ("application/json",),
    max_bytes: int | None = None,
    timeout: float | None = None,
    retries: int = 2,
    max_redirects: int = 3,
    dns_resolver: Callable[[str], Any] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    on_ssrf_blocked: Callable[..., Any] | None = None,
) -> Any:
    """POST HTTPS seguro (ej. intercambio OAuth) con validacion anti-SSRF y JSON estricto."""
    merged_headers = {"Accept": "application/json"}
    if headers:
        merged_headers.update(headers)
    _status, body, _ct = await secure_request(
        "POST",
        url,
        source_name=source_name,
        data=data,
        json_body=json_body,
        headers=merged_headers,
        expected_content_types=expected_content_types,
        max_bytes=max_bytes,
        timeout=timeout,
        retries=retries,
        max_redirects=max_redirects,
        dns_resolver=dns_resolver,
        transport=transport,
        on_ssrf_blocked=on_ssrf_blocked,
    )
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GatewayResponseError(
            f"JSON invalido en respuesta POST de '{source_name}': {exc.__class__.__name__}"
        ) from exc


async def secure_get_bytes(
    url: str,
    *,
    source_name: str,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    expected_content_types: tuple[str, ...] = ("text/xml", "application/xml"),
    max_bytes: int | None = None,
    timeout: float | None = None,
    retries: int = 2,
    max_redirects: int = 3,
    dns_resolver: Callable[[str], Any] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    on_ssrf_blocked: Callable[..., Any] | None = None,
) -> bytes:
    """GET HTTPS seguro para descargas binarias/XML controladas por MIME y tamano."""
    _status, body, _ct = await secure_request(
        "GET",
        url,
        source_name=source_name,
        params=params,
        headers=headers,
        expected_content_types=expected_content_types,
        max_bytes=max_bytes,
        timeout=timeout,
        retries=retries,
        max_redirects=max_redirects,
        dns_resolver=dns_resolver,
        transport=transport,
        on_ssrf_blocked=on_ssrf_blocked,
    )
    return body


def parse_safe_xml(xml_bytes: bytes) -> StdET.Element:
    """Parsea XML de fuentes externas bloqueando DTD, XXE y billion laughs."""
    if not isinstance(xml_bytes, (bytes, bytearray)) or not xml_bytes:
        raise ValueError("El contenido XML esta vacio o no es binario.")
    try:
        return DefusedET.fromstring(
            bytes(xml_bytes),
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except DefusedXmlException:
        raise
    except StdET.ParseError as exc:
        raise ValueError(f"XML malformado: {exc}") from exc
