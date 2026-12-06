"""Pruebas de seguridad RNF-05: Almacenamiento seguro de credenciales y secretos."""

from __future__ import annotations

from pathlib import Path
import re

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.crypto import hash_password, verify_password

REPO_ROOT = Path(__file__).resolve().parents[2]

_HARDCODED_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "Bloque de clave privada PEM",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    ),
    ("Clave de acceso AWS", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Token personal GitHub", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("API Key Google", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
]

_WEAK_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")


@pytest.mark.rnf("RNF-05")
def test_rnf05_all_user_password_hashes_use_argon2id(db_session: Session) -> None:
    """Todos los hashes de la tabla users deben usar Argon2id (sin texto plano ni MD5/SHA1)."""
    rows = db_session.execute(text("SELECT email, password_hash FROM users")).fetchall()
    assert len(rows) > 0, "Debe existir al menos un usuario sembrado en la BD."

    for email, pwd_hash in rows:
        assert isinstance(pwd_hash, str) and pwd_hash.startswith("$argon2id$"), (
            f"El usuario {email} no usa Argon2id: prefijo={str(pwd_hash)[:16]!r}"
        )
        assert not _WEAK_HASH_RE.match(pwd_hash), f"Hash rapido debil detectado para {email}"
        assert "AdminVeriNIT" not in pwd_hash
        assert "Analista1" not in pwd_hash
        assert "Analista2" not in pwd_hash

    sample_hash = hash_password("ClaveSegura#VeriNIT2026")
    assert sample_hash.startswith("$argon2id$")
    assert verify_password(sample_hash, "ClaveSegura#VeriNIT2026") is True
    assert verify_password(sample_hash, "ClaveIncorrecta#2026") is False


@pytest.mark.rnf("RNF-05")
def test_rnf05_env_is_gitignored() -> None:
    """El archivo .env y llaves privadas deben estar excluidos en .gitignore."""
    gitignore_path = REPO_ROOT / ".gitignore"
    assert gitignore_path.is_file(), f"No se encontro {gitignore_path}"
    lines = [
        line.strip()
        for line in gitignore_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert ".env" in lines, ".env debe figurar explicitamente en .gitignore"
    assert any(entry in lines for entry in ("secrets/", "secrets", "*.pem", "*.key")), (
        "Los archivos de secretos/llaves deben estar ignorados en .gitignore"
    )


@pytest.mark.rnf("RNF-05")
def test_rnf05_no_hardcoded_secrets_in_app_code() -> None:
    """Ningun archivo Python en app/ debe contener secretos reales ni llaves privadas hardcodeadas."""
    app_dir = REPO_ROOT / "app"
    assert app_dir.is_dir()

    settings = get_settings()
    runtime_secrets: list[tuple[str, str]] = []
    if settings.secret_key and set(settings.secret_key) != {"0"} and len(settings.secret_key) >= 16:
        runtime_secrets.append(("SECRET_KEY", settings.secret_key))
    if settings.blind_index_key and set(settings.blind_index_key) != {"b"} and len(settings.blind_index_key) >= 16:
        runtime_secrets.append(("BLIND_INDEX_KEY", settings.blind_index_key))
    for kid, key_bytes in settings.parsed_encryption_keys().items():
        key_hex = key_bytes.hex()
        if len(set(key_hex)) > 2:
            runtime_secrets.append((f"ENCRYPTION_KEY[{kid}]", key_hex))

    findings: list[str] = []
    for py_file in sorted(app_dir.rglob("*.py")):
        rel = py_file.relative_to(REPO_ROOT)
        content = py_file.read_text(encoding="utf-8", errors="ignore")

        for label, pattern in _HARDCODED_SECRET_PATTERNS:
            if pattern.search(content):
                findings.append(f"{rel}: {label}")

        for label, secret_val in runtime_secrets:
            if secret_val in content:
                findings.append(f"{rel}: contiene el valor real de {label}")

    assert not findings, f"Se detectaron posibles secretos hardcodeados en app/: {findings}"
