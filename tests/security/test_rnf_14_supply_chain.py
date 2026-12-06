"""Pruebas de seguridad RNF-14: Cadena de suministro, versiones fijadas y auditoria de dependencias."""

from __future__ import annotations

from pathlib import Path
import re

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

_PINNED_REQ_RE = re.compile(r"^[A-Za-z0-9._-]+(?:\[[A-Za-z0-9._,-]+\])?==[A-Za-z0-9.+!_-]+$")
_FROM_LINE_RE = re.compile(r"^FROM\s+(?:--platform=\S+\s+)?([^\s]+)", re.IGNORECASE)


@pytest.mark.rnf("RNF-14")
def test_rnf14_requirements_all_pinned_exact_versions() -> None:
    """Todas las dependencias de requirements.txt deben estar fijadas con version exacta (==)."""
    req_path = REPO_ROOT / "requirements.txt"
    assert req_path.is_file(), f"No se encontro {req_path}"

    unpinned: list[str] = []
    pinned_count = 0
    for idx, raw_line in enumerate(req_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if not _PINNED_REQ_RE.match(line):
            unpinned.append(f"L{idx}: {line}")
        else:
            pinned_count += 1

    assert pinned_count > 0, "requirements.txt no contiene dependencias"
    assert not unpinned, f"Dependencias sin version fijada (==) en requirements.txt: {unpinned}"


@pytest.mark.rnf("RNF-14")
def test_rnf14_nginx_dockerfile_uses_pinned_image_tag() -> None:
    """nginx/Dockerfile debe fijar un tag especifico de owasp/modsecurity-crs (nunca :latest)."""
    dockerfile_path = REPO_ROOT / "nginx" / "Dockerfile"
    assert dockerfile_path.is_file(), f"No se encontro {dockerfile_path}"

    from_images: list[str] = []
    for raw_line in dockerfile_path.read_text(encoding="utf-8").splitlines():
        match = _FROM_LINE_RE.match(raw_line.strip())
        if match:
            from_images.append(match.group(1))

    assert from_images, "No se encontro instruccion FROM en nginx/Dockerfile"
    for image in from_images:
        assert ":" in image or "@sha256:" in image, f"Imagen sin tag especifico: {image}"
        assert not image.lower().endswith(":latest"), f"Tag :latest prohibido en {image}"
        assert "owasp/modsecurity-crs:" in image, (
            f"Se esperaba imagen oficial fijada owasp/modsecurity-crs, encontrado: {image}"
        )


@pytest.mark.rnf("RNF-14")
def test_rnf14_pip_audit_evidence_has_no_unacknowledged_critical_or_high() -> None:
    """Si evidence/rnf14_pipaudit.txt existe, no debe reportar vulnerabilidades sin excepcion."""
    evidence_file = REPO_ROOT / "evidence" / "rnf14_pipaudit.txt"
    if not evidence_file.is_file():
        # La existencia obligatoria del archivo se valida en generate_rnf_report.py (regla 4b)
        return

    content = evidence_file.read_text(encoding="utf-8", errors="ignore")
    assert content.strip(), "evidence/rnf14_pipaudit.txt esta vacio"
    lowered = content.lower()
    if "no known vulnerabilities found" in lowered:
        return

    # Si pip-audit encontro vulnerabilidades, verificar que no haya CRITICAL/HIGH sin excepcion documentada
    has_documented_exception = "excepcion" in lowered or "exception" in lowered or "mitigacion" in lowered
    has_high_or_crit = bool(re.search(r"\b(critical|high)\b", lowered))
    assert (not has_high_or_crit) or has_documented_exception, (
        "evidence/rnf14_pipaudit.txt reporta vulnerabilidades altas/criticas sin excepcion justificada."
    )
