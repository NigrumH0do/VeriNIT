"""CAPTCHA SVG puro en Python almacenado en Redis con consumo atomico GETDEL y modo test (RNF-10)."""

from __future__ import annotations

import hmac
import json
import logging
import re
import secrets

from app.core.config import get_settings
from app.core.redis_client import get_redis

logger = logging.getLogger("verinit.auth.captcha")

CAPTCHA_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
CAPTCHA_LENGTH = 6
_CAPTCHA_KEY_PREFIX = "captcha:"
_CAPTCHA_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")

_LINE_COLORS = ("#94a3b8", "#64748b", "#93c5fd", "#a5b4fc", "#cbd5e1")
_DOT_COLORS = ("#64748b", "#94a3b8", "#475569", "#818cf8", "#38bdf8")
_TEXT_COLORS = ("#0f172a", "#1e293b", "#1e3a8a", "#0f766e", "#312e81", "#334155")
_RNG = secrets.SystemRandom()


def _render_svg(code: str) -> str:
    """Genera un SVG 200x64 puro (sin scripts) con ruido visual y caracteres rotados."""
    elements: list[str] = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="200" height="64" '
        'viewBox="0 0 200 64" role="img" aria-label="Codigo de verificacion CAPTCHA">',
        '<rect width="200" height="64" rx="8" fill="#f1f5f9" stroke="#cbd5e1" stroke-width="1"/>',
    ]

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

    for _ in range(28):
        cx = _RNG.randint(6, 194)
        cy = _RNG.randint(6, 58)
        radius = round(_RNG.uniform(1.0, 2.2), 1)
        color = _RNG.choice(_DOT_COLORS)
        opacity = round(_RNG.uniform(0.45, 0.78), 2)
        elements.append(
            f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="{color}" opacity="{opacity}"/>'
        )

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
    """Almacen de retos CAPTCHA en Redis con TTL y consumo atomico de un solo uso."""

    def create_challenge(self) -> tuple[str, str]:
        """Genera un reto CAPTCHA SVG, lo persiste en Redis y retorna (captcha_id, svg_markup)."""
        code = "".join(secrets.choice(CAPTCHA_ALPHABET) for _ in range(CAPTCHA_LENGTH))
        svg_markup = _render_svg(code)
        captcha_id = secrets.token_urlsafe(24)
        ttl = max(1, int(get_settings().captcha_ttl_seconds))
        payload = json.dumps({"answer": code, "svg": svg_markup}, separators=(",", ":"))
        get_redis().set(f"{_CAPTCHA_KEY_PREFIX}{captcha_id}", payload, ex=ttl)
        return captcha_id, svg_markup

    def get_svg(self, captcha_id: str) -> str | None:
        """Obtiene el SVG vigente del reto o None si no existe o expiro."""
        if not captcha_id or not isinstance(captcha_id, str) or not _CAPTCHA_ID_RE.fullmatch(captcha_id):
            return None
        try:
            raw = get_redis().get(f"{_CAPTCHA_KEY_PREFIX}{captcha_id}")
            if raw is None:
                return None
            data = json.loads(raw)
            svg = data.get("svg")
            return svg if isinstance(svg, str) else None
        except Exception as exc:
            logger.error("Error al leer SVG de CAPTCHA en Redis: %s", exc.__class__.__name__)
            return None

    def verify_and_consume(
        self,
        captcha_id: str | None,
        answer: str | None,
        *,
        captcha_token: str | None = None,
    ) -> bool:
        """Valida el modo test (si habilitado) o consume atomicamente el reto en Redis (GETDEL)."""
        settings = get_settings()
        if (
            settings.captcha_test_mode
            and captcha_token
            and isinstance(captcha_token, str)
            and settings.captcha_test_token
            and hmac.compare_digest(
                captcha_token.encode("utf-8"),
                settings.captcha_test_token.encode("utf-8"),
            )
        ):
            return True

        if not captcha_id or not isinstance(captcha_id, str) or not _CAPTCHA_ID_RE.fullmatch(captcha_id):
            return False

        try:
            raw = get_redis().getdel(f"{_CAPTCHA_KEY_PREFIX}{captcha_id}")
        except Exception as exc:
            logger.error(
                "Error al consumir CAPTCHA en Redis (fail-secure): %s",
                exc.__class__.__name__,
            )
            return False

        if raw is None:
            return False

        try:
            data = json.loads(raw)
            expected = data.get("answer")
        except (ValueError, TypeError, AttributeError):
            return False

        if not expected or not isinstance(expected, str):
            return False
        if not answer or not isinstance(answer, str):
            return False

        provided = answer.strip().upper()
        return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))

    def peek_answer_for_testing(self, captcha_id: str) -> str | None:
        """Helper exclusivo para pruebas automatizadas (nunca expuesto en endpoints)."""
        if not captcha_id or not isinstance(captcha_id, str) or not _CAPTCHA_ID_RE.fullmatch(captcha_id):
            return None
        try:
            raw = get_redis().get(f"{_CAPTCHA_KEY_PREFIX}{captcha_id}")
            if raw is None:
                return None
            data = json.loads(raw)
            ans = data.get("answer")
            return ans if isinstance(ans, str) else None
        except Exception:
            return None

    def reset(self) -> None:
        """Elimina todas las llaves captcha:* en Redis (para aislamiento de pruebas)."""
        try:
            r = get_redis()
            keys = list(r.scan_iter(match=f"{_CAPTCHA_KEY_PREFIX}*"))
            if keys:
                r.delete(*keys)
        except Exception as exc:
            logger.warning("No se pudo limpiar llaves CAPTCHA en Redis: %s", exc.__class__.__name__)


captcha_store = CaptchaStore()
