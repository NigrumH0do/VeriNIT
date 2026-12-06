#!/usr/bin/env bash
# ==============================================================================
# VeriNIT - Ejecutor de Suite de Pruebas de Seguridad (CP-SEG-01 .. CP-SEG-12)
# Ejecuta pytest dentro del contenedor verinit-app contra PostgreSQL real y
# genera el reporte Markdown consolidado en reports/security_report.md.
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="${ROOT_DIR}/docker-compose.yml"
REPORTS_DIR="${ROOT_DIR}/reports"
REPORT_FILE="${REPORTS_DIR}/security_report.md"

echo "============================================================"
echo "  VeriNIT - Ejecución de Pruebas de Seguridad (Pytest)"
echo "============================================================"

# 1. Verificar herramientas requeridas
for tool in docker python3; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "[ERROR] Herramienta requerida no disponible en el host: ${tool}" >&2
    exit 1
  fi
done

# 2. Verificar que los contenedores verinit-app y verinit-db esten corriendo
APP_RUNNING="$(docker inspect -f '{{.State.Running}}' verinit-app 2>/dev/null || echo 'false')"
DB_RUNNING="$(docker inspect -f '{{.State.Running}}' verinit-db 2>/dev/null || echo 'false')"

if [ "${APP_RUNNING}" != "true" ] || [ "${DB_RUNNING}" != "true" ]; then
  echo "[ERROR] Los contenedores requeridos no están en ejecución." >&2
  echo "        Estado actual: verinit-app=${APP_RUNNING}, verinit-db=${DB_RUNNING}" >&2
  echo "" >&2
  echo "        Inicialice y levante el entorno antes de ejecutar la suite:" >&2
  echo "          ./scripts/setup.sh" >&2
  echo "          docker compose up -d --build" >&2
  exit 1
fi

echo "[INFO] Contenedores activos verificados: verinit-app (running), verinit-db (running)"

mkdir -p "${REPORTS_DIR}"

PYTEST_LOG_FILE="$(mktemp)"
JUNIT_LOCAL_FILE="$(mktemp)"
cleanup() {
  rm -f "${PYTEST_LOG_FILE}" "${JUNIT_LOCAL_FILE}"
}
trap cleanup EXIT

TIMESTAMP_UTC="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
TIMESTAMP_LOCAL="$(date '+%Y-%m-%d %H:%M:%S %Z')"

echo "[INFO] Ejecutando: docker compose exec -T app pytest -v tests/security/ --junitxml=/tmp/security_junit.xml"
echo ""

# 3. Ejecutar pytest dentro de verinit-app capturando salida completa y codigo de salida exacto
set +e
docker compose -f "${COMPOSE_FILE}" exec -T app \
  pytest -v tests/security/ -o cache_dir=/tmp/pytest_cache --junitxml=/tmp/security_junit.xml \
  2>&1 | tee "${PYTEST_LOG_FILE}"
PYTEST_EXIT_CODE="${PIPESTATUS[0]}"
set -e

# 4. Recuperar JUnit XML generado en el tmpfs /tmp del contenedor
docker compose -f "${COMPOSE_FILE}" exec -T app cat /tmp/security_junit.xml > "${JUNIT_LOCAL_FILE}" 2>/dev/null || true

# 5. Generar reporte Markdown estructurado en reports/security_report.md
python3 - "${JUNIT_LOCAL_FILE}" "${PYTEST_LOG_FILE}" "${REPORT_FILE}" "${PYTEST_EXIT_CODE}" "${TIMESTAMP_UTC}" "${TIMESTAMP_LOCAL}" <<'PYEOF'
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

junit_path = Path(sys.argv[1])
log_path = Path(sys.argv[2])
report_path = Path(sys.argv[3])
exit_code = int(sys.argv[4])
ts_utc = sys.argv[5]
ts_local = sys.argv[6]

raw_output = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""

# Catálogo oficial CP-SEG-01 .. CP-SEG-12 -> RNF-01 .. RNF-10 + Inmutabilidad BD
CP_CATALOG = [
    (
        "CP-SEG-01",
        "RNF-01",
        "Validación de entradas, bloqueo de SQLi/XSS y algoritmo NIT DIAN módulo 11",
        (r"cp[_-]?seg[_-]?0?1(?![0-9])", r"sqli|xss|nit_validation"),
    ),
    (
        "CP-SEG-02",
        "RNF-02",
        "Auditoría inmutable con encadenamiento criptográfico SHA-256 en audit_logs",
        (r"cp[_-]?seg[_-]?0?2(?![0-9])", r"audit_log_sha256_chain"),
    ),
    (
        "CP-SEG-03",
        "RNF-03",
        "HTTPS/TLS 1.2–1.3, rechazo TLS 1.0/1.1, redirección HTTP 301, cabeceras y cookies seguras",
        (r"cp[_-]?seg[_-]?0?3(?![0-9])", r"tls_redirect_headers_and_cookies"),
    ),
    (
        "CP-SEG-04",
        "RNF-04",
        "OAuth 2.0 + PKCE (S256) + protección anti-CSRF con state (local_idp)",
        (r"cp[_-]?seg[_-]?0?4(?![0-9])", r"oauth2_pkce_and_state"),
    ),
    (
        "CP-SEG-05",
        "RNF-05",
        "Mitigación DoS: Rate Limiting (429 + Retry-After) y límite de cuerpo 512 KB (413)",
        (r"cp[_-]?seg[_-]?0?5(?![0-9])", r"dos_rate_limiting_and_body_size"),
    ),
    (
        "CP-SEG-06",
        "RNF-06",
        "Cambio de contraseña seguro: token SHA-256 single-use, TTL 15 min e invalidación de sesiones",
        (r"cp[_-]?seg[_-]?0?6(?![0-9])", r"password_reset_token_lifecycle"),
    ),
    (
        "CP-SEG-07",
        "RNF-07",
        "Autenticación 2FA TOTP (QR SVG, cifrado AES-256-GCM, pending_2fa bloqueado, backup codes)",
        (r"cp[_-]?seg[_-]?0?7(?![0-9])", r"totp_2fa_aes_gcm"),
    ),
    (
        "CP-SEG-08",
        "RNF-08",
        "CAPTCHA SVG local sin CDN: obligatorio, un solo uso y adaptativo tras 2 fallos de login",
        (r"cp[_-]?seg[_-]?0?8(?![0-9])", r"captcha_enforcement"),
    ),
    (
        "CP-SEG-09",
        "RNF-09",
        "OWASP A01: Bloqueo de IDOR/BOLA entre analistas y control RBAC en /admin/audit",
        (r"cp[_-]?seg[_-]?0?9(?![0-9])", r"idor_and_rbac"),
    ),
    (
        "CP-SEG-10",
        "RNF-09",
        "OWASP A02/A05: Hashing Argon2id, CSP estricta sin CDNs/inline y CSRF en POST HTML",
        (r"cp[_-]?seg[_-]?10(?![0-9])", r"argon2id_csp_and_csrf"),
    ),
    (
        "CP-SEG-11",
        "RNF-10",
        "Integridad y autenticidad de informes: firma digital Ed25519 + SHA-256 y detección de alteración",
        (r"cp[_-]?seg[_-]?11(?![0-9])", r"ed25519_report_signature"),
    ),
    (
        "CP-SEG-12",
        "BD (Inmutabilidad)",
        "Seguridad real en PostgreSQL 16: rol verinit_app de mínimo privilegio e inmutabilidad de audit_logs",
        (r"cp[_-]?seg[_-]?12(?![0-9])", r"postgres_least_privilege_and_audit_immutability"),
    ),
]

testcases = []
total_time = 0.0
parse_error = None

if junit_path.exists() and junit_path.stat().st_size > 0:
    try:
        tree = ET.parse(junit_path)
        root = tree.getroot()
        suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
        for suite in suites:
            try:
                total_time += float(suite.attrib.get("time", "0") or 0.0)
            except ValueError:
                pass
            for tc in suite.findall("testcase"):
                name = tc.attrib.get("name", "")
                classname = tc.attrib.get("classname", "")
                t_sec = float(tc.attrib.get("time", "0") or 0.0)
                if tc.find("failure") is not None:
                    status = "FAIL"
                elif tc.find("error") is not None:
                    status = "ERROR"
                elif tc.find("skipped") is not None:
                    status = "SKIPPED"
                else:
                    status = "PASS"
                testcases.append(
                    {
                        "classname": classname,
                        "name": name,
                        "full_id": f"{classname}.{name}" if classname else name,
                        "time": t_sec,
                        "status": status,
                    }
                )
    except Exception as exc:
        parse_error = str(exc)

total_count = len(testcases)
passed_count = sum(1 for t in testcases if t["status"] == "PASS")
failed_count = sum(1 for t in testcases if t["status"] == "FAIL")
error_count = sum(1 for t in testcases if t["status"] == "ERROR")
skipped_count = sum(1 for t in testcases if t["status"] == "SKIPPED")

overall_status = "APROBADO" if (exit_code == 0 and failed_count == 0 and error_count == 0 and total_count > 0) else "FALLIDO"


def match_cases(exact_pattern: str, fallback_pattern: str):
    exact_re = re.compile(exact_pattern, re.IGNORECASE)
    matched = [t for t in testcases if exact_re.search(t["full_id"])]
    if matched:
        return matched
    fb_re = re.compile(fallback_pattern, re.IGNORECASE)
    return [t for t in testcases if fb_re.search(t["full_id"])]


def aggregate_status(matched):
    if not matched:
        return "SIN COINCIDENCIA DIRECTA" if total_count > 0 else "NO EJECUTADO"
    statuses = {t["status"] for t in matched}
    if "FAIL" in statuses:
        return "FAIL"
    if "ERROR" in statuses:
        return "ERROR"
    if statuses == {"SKIPPED"}:
        return "SKIPPED"
    return "PASS"


def badge(status: str) -> str:
    if status == "PASS":
        return "PASS"
    if status in ("FAIL", "ERROR"):
        return f"**{status}**"
    return status


lines = [
    "# Reporte de Pruebas Automatizadas de Seguridad — VeriNIT",
    "",
    f"- **Estado general:** **{overall_status}** (código de salida pytest: `{exit_code}`)",
    f"- **Fecha de ejecución (UTC):** `{ts_utc}`",
    f"- **Fecha de ejecución (Local):** `{ts_local}`",
    "- **Entorno:** Contenedores Docker `verinit-app` + `verinit-db` (PostgreSQL 16)",
    "- **Comando ejecutado:** `docker compose exec -T app pytest -v tests/security/ --junitxml=/tmp/security_junit.xml`",
    "",
    "## 1. Resumen Ejecutivo",
    "",
    "| Métrica | Valor |",
    "| :--- | :---: |",
    f"| Total de casos ejecutados | **{total_count}** |",
    f"| Aprobados (`PASS`) | **{passed_count}** |",
    f"| Fallidos (`FAIL`) | **{failed_count}** |",
    f"| Errores (`ERROR`) | **{error_count}** |",
    f"| Omitidos (`SKIPPED`) | **{skipped_count}** |",
    f"| Duración total | `{total_time:.2f} s` |",
    "",
]

if parse_error:
    lines.extend(
        [
            f"> **Aviso:** No se pudo analizar completamente el XML JUnit: `{parse_error}`",
            "",
        ]
    )

lines.extend(
    [
        "## 2. Matriz de Cumplimiento (`CP-SEG-01` a `CP-SEG-12` → `RNF-01`..`RNF-10` + BD PostgreSQL)",
        "",
        "| Caso | RNF Asociado | Control Evaluado | Pruebas Pytest Vinculadas | Estado |",
        "| :--- | :--- | :--- | :--- | :---: |",
    ]
)

for cp_id, rnf, desc, (exact_pat, fb_pat) in CP_CATALOG:
    matched = match_cases(exact_pat, fb_pat)
    st = aggregate_status(matched)
    if matched:
        names_preview = ", ".join(f"`{t['name']}`" for t in matched[:4])
        if len(matched) > 4:
            names_preview += f" (+{len(matched) - 4} más)"
    else:
        names_preview = "_(ver detalle completo abajo)_"
    lines.append(f"| `{cp_id}` | `{rnf}` | {desc} | {names_preview} | {badge(st)} |")

lines.extend(
    [
        "",
        "## 3. Detalle de Casos Ejecutados (JUnit XML)",
        "",
    ]
)

if testcases:
    lines.extend(
        [
            "| # | Módulo | Caso de Prueba | Duración (s) | Estado |",
            "| :---: | :--- | :--- | :---: | :---: |",
        ]
    )
    for idx, tc in enumerate(testcases, start=1):
        lines.append(
            f"| {idx} | `{tc['classname']}` | `{tc['name']}` | `{tc['time']:.3f}` | {badge(tc['status'])} |"
        )
else:
    lines.append("_No se encontraron casos registrados en `/tmp/security_junit.xml`._")

lines.extend(
    [
        "",
        "## 4. Salida Completa de Pytest",
        "",
        "```text",
        raw_output.rstrip("\n"),
        "```",
        "",
    ]
)

report_path.write_text("\n".join(lines), encoding="utf-8")
PYEOF

echo ""
echo "============================================================"
echo "  Reporte generado en: reports/security_report.md"
echo "  Código de salida pytest: ${PYTEST_EXIT_CODE}"
echo "============================================================"

exit "${PYTEST_EXIT_CODE}"
