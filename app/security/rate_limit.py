"""Limitador de tasa por ventana deslizante y control de intentos fallidos (RNF-08)."""

from collections import deque
import math
import threading
import time

from app.config import get_settings

_MAX_TRACKED_KEYS = 20000


class RateLimiter:
    """Limitador de tasa en memoria con ventana deslizante seguro para hilos."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], deque[float]] = {}
        self._failed_by_ip: dict[str, deque[float]] = {}
        self._failed_by_email: dict[str, deque[float]] = {}

    @staticmethod
    def _prune(dq: deque[float], cutoff: float) -> None:
        while dq and dq[0] <= cutoff:
            dq.popleft()

    def _evict_if_oversized(self, store: dict, cutoff: float) -> None:
        if len(store) <= _MAX_TRACKED_KEYS:
            return
        stale_keys = [k for k, dq in store.items() if not dq or dq[-1] <= cutoff]
        for k in stale_keys:
            store.pop(k, None)

    def check(
        self,
        bucket: str,
        key: str,
        limit: int,
        window_seconds: int,
    ) -> tuple[bool, int]:
        """Evalua si una peticion entra en la cuota de la ventana deslizante."""
        now = time.monotonic()
        cutoff = now - window_seconds
        composite_key = (bucket, key)

        with self._lock:
            self._evict_if_oversized(self._buckets, cutoff)
            dq = self._buckets.get(composite_key)
            if dq is None:
                dq = deque()
                self._buckets[composite_key] = dq
            else:
                self._prune(dq, cutoff)

            if len(dq) >= limit:
                if dq:
                    remaining = window_seconds - (now - dq[0])
                    retry_after = max(1, math.ceil(remaining))
                else:
                    retry_after = max(1, int(window_seconds))
                return False, retry_after

            dq.append(now)
            return True, 0

    def _failed_window_seconds(self) -> int:
        return max(60, int(get_settings().lockout_minutes) * 60)

    def record_failed_login(self, ip: str, email: str) -> int:
        """Registra un intento fallido por IP y correo en ventana de 15 minutos."""
        now = time.monotonic()
        cutoff = now - self._failed_window_seconds()
        norm_email = email.strip().lower()

        with self._lock:
            self._evict_if_oversized(self._failed_by_ip, cutoff)
            self._evict_if_oversized(self._failed_by_email, cutoff)

            ip_dq = self._failed_by_ip.setdefault(ip, deque())
            self._prune(ip_dq, cutoff)
            ip_dq.append(now)

            email_dq = self._failed_by_email.setdefault(norm_email, deque())
            self._prune(email_dq, cutoff)
            email_dq.append(now)

            return max(len(ip_dq), len(email_dq))

    def get_failed_login_count(self, ip: str, email: str | None = None) -> int:
        """Retorna el maximo de intentos fallidos recientes para la IP y/o correo."""
        now = time.monotonic()
        cutoff = now - self._failed_window_seconds()

        with self._lock:
            ip_count = 0
            ip_dq = self._failed_by_ip.get(ip)
            if ip_dq is not None:
                self._prune(ip_dq, cutoff)
                ip_count = len(ip_dq)
                if not ip_dq:
                    self._failed_by_ip.pop(ip, None)

            email_count = 0
            if email:
                norm_email = email.strip().lower()
                email_dq = self._failed_by_email.get(norm_email)
                if email_dq is not None:
                    self._prune(email_dq, cutoff)
                    email_count = len(email_dq)
                    if not email_dq:
                        self._failed_by_email.pop(norm_email, None)

            return max(ip_count, email_count)

    def clear_failed_logins(self, ip: str, email: str) -> None:
        """Limpia el contador de fallos tras un inicio de sesion exitoso."""
        norm_email = email.strip().lower()
        with self._lock:
            self._failed_by_ip.pop(ip, None)
            self._failed_by_email.pop(norm_email, None)

    def reset(self) -> None:
        """Reinicia todos los contadores en memoria (util para pruebas)."""
        with self._lock:
            self._buckets.clear()
            self._failed_by_ip.clear()
            self._failed_by_email.clear()


rate_limiter = RateLimiter()
