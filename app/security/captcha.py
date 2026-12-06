"""CAPTCHA SVG local generado en servidor sin dependencias externas (RNF-08)."""

from dataclasses import dataclass
import hmac
import secrets
import threading
import time

from app.config import get_settings

CAPTCHA_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
CAPTCHA_LENGTH = 6
MAX_STORE_SIZE = 5000

_LINE_COLORS = ("#94a3b8", "#64748b", "#93c5fd", "#a5b4fc", "#cbd5e1")
_DOT_COLORS = ("#64748b", "#94a3b8", "#475569", "#818cf8", "#38bdf8")
_TEXT_COLORS = ("#0f172a", "#1e293b", "#1e3a8a", "#0f766e", "#312e81", "#334155")
_RNG = secrets.SystemRandom()


@dataclass(slots=True)
class _CaptchaEntry:
    answer: str
    svg: str
    expires_at: float


def _render_svg(code: str) -> str:
    """Genera un SVG 200x64 con lineas de interferencia, ruido y caracteres rotados."""
    elements: list[str] = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="200" height="64" '
        'viewBox="0 0 200 64" role="img" aria-label="Codigo de verificacion CAPTCHA">',
        '<rect width="200" height="64" rx="8" fill="#f1f5f9" stroke="#cbd5e1" stroke-width="1"/>',
    ]

    # 5 lineas curvas de interferencia
    for _ in range(5):
        x1 = _RNG.randint(4, 38)
        y1 = _RNG.randint(8, 56)
        cx = _RNG.randint(55, 145)
        cy = _RNG.randint(4, 60)
        x2 = _RNG.randint(162, 196)
        y2 = _RNG.randint(8, 56)
        color = _RNG.choice(_LINE_COLORS)
        stroke_width = round(_RNG.uniform(1.2, 2.0), 1)
        elements.append(
            f'<path d="M {x1} {y1} Q {cx} {cy} {x2} {y2}" fill="none" '
            f'stroke="{color}" stroke-width="{stroke_width}" opacity="0.72"/>'
        )

    # 28 puntos aleatorios de ruido
    for _ in range(28):
        cx = _RNG.randint(6, 194)
        cy = _RNG.randint(6, 58)
        radius = round(_RNG.uniform(1.0, 2.2), 1)
        color = _RNG.choice(_DOT_COLORS)
        opacity = round(_RNG.uniform(0.45, 0.78), 2)
        elements.append(
            f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="{color}" opacity="{opacity}"/>'
        )

    # Caracteres del reto con desplazamiento, rotacion y tamano aleatorio
    for idx, ch in enumerate(code):
        x = 20 + idx * 28 + _RNG.randint(-3, 3)
        y = _RNG.randint(39, 48)
        angle = _RNG.randint(-18, 18)
        font_size = _RNG.randint(24, 30)
        color = _RNG.choice(_TEXT_COLORS)
        elements.append(
            f'<text x="{x}" y="{y}" font-family="monospace, DejaVu Sans Mono, sans-serif" '
            f'font-size="{font_size}" font-weight="700" fill="{color}" '
            f'transform="rotate({angle} {x} {y})">{ch}</text>'
        )

    elements.append("</svg>")
    return "".join(elements)


class CaptchaStore:
    """Almacen en memoria seguro para hilos de retos CAPTCHA de un solo uso."""

    def __init__(self, max_entries: int = MAX_STORE_SIZE) -> None:
        self._lock = threading.Lock()
        self._store: dict[str, _CaptchaEntry] = {}
        self._max_entries = max_entries
        self._last_cleanup = time.monotonic()

    def _cleanup_locked(self, now: float, force: bool = False) -> None:
        if not force and (now - self._last_cleanup) < 15.0 and len(self._store) < self._max_entries:
            return
        expired_keys = [cid for cid, entry in self._store.items() if entry.expires_at <= now]
        for cid in expired_keys:
            self._store.pop(cid, None)
        while len(self._store) >= self._max_entries:
            oldest_key = next(iter(self._store))
            self._store.pop(oldest_key, None)
        self._last_cleanup = now

    def create_challenge(self) -> tuple[str, str]:
        """Crea y almacena un nuevo reto CAPTCHA, devolviendo (captcha_id, svg_markup)."""
        code = "".join(secrets.choice(CAPTCHA_ALPHABET) for _ in range(CAPTCHA_LENGTH))
        svg_markup = _render_svg(code)
        captcha_id = secrets.token_urlsafe(24)
        now = time.monotonic()
        ttl = max(1, int(get_settings().captcha_ttl_seconds))
        entry = _CaptchaEntry(answer=code, svg=svg_markup, expires_at=now + ttl)

        with self._lock:
            self._cleanup_locked(now)
            self._store[captcha_id] = entry

        return captcha_id, svg_markup

    def get_svg(self, captcha_id: str) -> str | None:
        """Recupera el SVG de un reto vigente o None si no existe o expiro."""
        if not captcha_id:
            return None
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(captcha_id)
            if entry is None:
                return None
            if entry.expires_at <= now:
                self._store.pop(captcha_id, None)
                return None
            return entry.svg

    def verify_and_consume(self, captcha_id: str | None, answer: str | None) -> bool:
        """Verifica la respuesta y consume inmediatamente el reto (estricto un solo uso)."""
        if not captcha_id:
            return False

        now = time.monotonic()
        with self._lock:
            entry = self._store.pop(captcha_id, None)

        if entry is None or entry.expires_at <= now:
            return False
        if not answer or not isinstance(answer, str):
            return False

        provided = answer.strip().upper()
        return hmac.compare_digest(entry.answer, provided)

    def reset(self) -> None:
        """Vacia el almacen de retos (util en pruebas automatizadas)."""
        with self._lock:
            self._store.clear()
            self._last_cleanup = time.monotonic()

    def peek_answer_for_testing(self, captcha_id: str) -> str | None:
        """Helper interno exclusivo para pruebas automatizadas (nunca expuesto en rutas)."""
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(captcha_id)
            if entry is None or entry.expires_at <= now:
                return None
            return entry.answer


captcha_store = CaptchaStore()
