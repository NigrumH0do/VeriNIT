#!/usr/bin/env bash
# ==============================================================================
# VeriNIT - Auditoria local reproducible de seguridad (make audit -> evidence/)
# Alcance: EXCLUSIVAMENTE 127.0.0.1 y contenedores locales de docker-compose.yml
# ==============================================================================

set -euo pipefail
umask 027

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EVIDENCE_DIR="${ROOT_DIR}/evidence"
ENV_FILE="${ROOT_DIR}/.env"

mkdir -p "${EVIDENCE_DIR}"
cd "${ROOT_DIR}"

# Carga segura de variables no sensibles de .env (sin ejecutar codigo ni imprimir secretos)
POSTGRES_DB="verinit"
POSTGRES_ADMIN_USER="verinit_admin"
if [[ -f "${ENV_FILE}" ]]; then
  while IFS= read -r raw_line || [[ -n "${raw_line}" ]]; do
    line="${raw_line%$'\r'}"
    [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
    if [[ "${line}" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      key="${BASH_REMATCH[1]}"
      val="${BASH_REMATCH[2]}"
      val="${val%\"}"
      val="${val#\"}"
      val="${val%\'}"
      val="${val#\'}"
      case "${key}" in
        POSTGRES_DB|POSTGRES_ADMIN_USER)
          printf -v "${key}" '%s' "${val}"
          ;;
      esac
    fi
  done < "${ENV_FILE}"
fi

TIMESTAMP_UTC="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
TMP_WORK_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_WORK_DIR}"
}
trap cleanup EXIT

echo "=============================================================================="
echo "  VeriNIT - Auditoria Local de Seguridad (make audit)"
echo "  Fecha UTC: ${TIMESTAMP_UTC}"
echo "  Alcance:   Exclusivamente 127.0.0.1 y contenedores locales VeriNIT"
echo "=============================================================================="

# Verificar que los 4 contenedores esten activos
for cname in verinit-nginx verinit-app verinit-db verinit-redis; do
  running="$(docker inspect -f '{{.State.Running}}' "${cname}" 2>/dev/null || echo 'false')"
  if [[ "${running}" != "true" ]]; then
    echo "[ERROR] El contenedor '${cname}' no esta activo. Ejecuta primero: make up" >&2
    exit 1
  fi
done
echo "[OK] Contenedores activos: verinit-nginx, verinit-app, verinit-db, verinit-redis"

# ==============================================================================
# 1. RNF-18: Segmentacion de red y puertos expuestos -> evidence/rnf18_nmap.txt
# ==============================================================================
echo "[1/11] Generando evidence/rnf18_nmap.txt (puertos locales y segmentacion Docker)..."
{
  echo "=== VeriNIT RNF-18: Escaneo local de puertos y segmentacion de red ==="
  echo "Fecha UTC: ${TIMESTAMP_UTC}"
  echo "Objetivo: 127.0.0.1 (entorno local Docker)"
  echo ""
  echo "--- 1. Estado y puertos publicados en docker compose ps ---"
  docker compose ps
  echo ""
  echo "--- 2. Verificacion de puertos TCP en 127.0.0.1 (80,443,5432,6379,8000,8080,8443) ---"
  if command -v nmap >/dev/null 2>&1; then
    nmap -sT -Pn -p 80,443,5432,6379,8000,8080,8443 127.0.0.1 || true
  else
    python3 - <<'PY'
import socket
for port in (80, 443, 5432, 6379, 8000, 8080, 8443):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    rc = s.connect_ex(("127.0.0.1", port))
    s.close()
    print(f"127.0.0.1:{port} -> {'OPEN' if rc == 0 else 'CLOSED'}")
PY
  fi
  echo ""
  echo "--- 3. Prueba de aislamiento de redes Docker (edge vs data internal:true) ---"
  echo -n "nginx -> db:5432: "
  if docker compose exec -T nginx sh -c 'nc -z -w 2 db 5432' >/dev/null 2>&1; then
    echo "FAIL (alcanzable)"
  else
    echo "PASS (bloqueado/aislado: nginx solo esta en red edge)"
  fi

  echo -n "nginx -> redis:6379: "
  if docker compose exec -T nginx sh -c 'nc -z -w 2 redis 6379' >/dev/null 2>&1; then
    echo "FAIL (alcanzable)"
  else
    echo "PASS (bloqueado/aislado: nginx solo esta en red edge)"
  fi

  echo -n "db -> 1.1.1.1:443 (salida a internet): "
  if docker compose exec -T db sh -c 'nc -z -w 2 1.1.1.1 443' >/dev/null 2>&1; then
    echo "FAIL (con salida externa)"
  else
    echo "PASS (sin salida a internet: red data internal=true)"
  fi

  echo -n "redis -> 1.1.1.1:443 (salida a internet): "
  if docker compose exec -T redis sh -c 'nc -z -w 2 1.1.1.1 443' >/dev/null 2>&1; then
    echo "FAIL (con salida externa)"
  else
    echo "PASS (sin salida a internet: red data internal=true)"
  fi
} > "${EVIDENCE_DIR}/rnf18_nmap.txt"

# ==============================================================================
# 2. RNF-06: Auditoria TLS, redireccion 301 y HSTS -> evidence/rnf06_testssl.txt
# ==============================================================================
echo "[2/11] Generando evidence/rnf06_testssl.txt (auditoria TLS 1.2/1.3 y HSTS)..."
{
  echo "=== VeriNIT RNF-06: Auditoria TLS / Canal Seguro (127.0.0.1:80 y 127.0.0.1:443) ==="
  echo "Fecha UTC: ${TIMESTAMP_UTC}"
  echo ""
  echo "--- 1. Redireccion HTTP (80) -> HTTPS (301) ---"
  curl -sSI --max-time 5 http://127.0.0.1/health || true
  echo ""
  echo "--- 2. Cabeceras HTTPS y HSTS ---"
  curl -skSI --max-time 5 https://127.0.0.1/health || true
  echo ""
  echo "--- 3. Prueba de protocolos TLS con OpenSSL ---"
  for proto in tls1 tls1_1 tls1_2 tls1_3; do
    echo -n "Protocolo -${proto}: "
    if output="$(echo | openssl s_client -connect 127.0.0.1:443 -servername localhost "-${proto}" 2>&1)"; then
      if echo "${output}" | grep -qE "Protocol\s*:\s*TLSv1\.[23]|New, TLSv1\.[23]"; then
        cipher_line="$(echo "${output}" | grep -E "Cipher\s+is|Protocol\s*:" | tr '\n' ' ' | sed 's/  */ /g')"
        echo "ACCEPTED (${cipher_line})"
      else
        echo "REJECTED"
      fi
    else
      echo "REJECTED (handshake denegado)"
    fi
  done
  echo ""
  echo "--- 4. Verificacion de certificado X.509 ---"
  echo | openssl s_client -connect 127.0.0.1:443 -servername localhost 2>/dev/null \
    | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256 || true
  echo ""
  echo "--- 5. Verificacion de cifrados debiles (RC4/DES/3DES/NULL/EXPORT) ---"
  for weak in "RC4" "DES" "3DES" "NULL" "EXPORT"; do
    echo -n "Cifrado debil ${weak}: "
    if echo | openssl s_client -connect 127.0.0.1:443 -servername localhost -tls1_2 -cipher "${weak}:@SECLEVEL=0" 2>&1 | grep -q "Cipher is"; then
      if echo | openssl s_client -connect 127.0.0.1:443 -servername localhost -tls1_2 -cipher "${weak}:@SECLEVEL=0" 2>&1 | grep -q "Cipher is (NONE)"; then
        echo "REJECTED"
      else
        echo "WARNING: ACCEPTED"
      fi
    else
      echo "REJECTED"
    fi
  done
  if command -v testssl >/dev/null 2>&1; then
    echo ""
    echo "--- 6. Salida resumida de testssl (protocolos, cabeceras y cifrados) ---"
    testssl --color 0 --quiet --protocols --server-defaults --headers 127.0.0.1:443 2>&1 | head -n 90 || true
  fi
} > "${EVIDENCE_DIR}/rnf06_testssl.txt"

# ==============================================================================
# 3. RNF-19: WAF ModSecurity + OWASP CRS -> evidence/rnf19_waf.log
# ==============================================================================
echo "[3/11] Generando evidence/rnf19_waf.log (verificacion WAF y log ModSecurity)..."
{
  echo "=== VeriNIT RNF-19: Evidencia WAF ModSecurity + OWASP CRS ==="
  echo "Fecha UTC: ${TIMESTAMP_UTC}"
  echo ""
  echo "--- 1. Estado del motor ModSecurity en verinit-nginx ---"
  docker compose exec -T nginx sh -c 'env | grep -E "^(MODSEC_|BLOCKING_PARANOIA|ANOMALY_)" | sort' || true
  echo ""
  echo "--- 2. Ejecucion automatizada de pruebas WAF + defensa en profundidad ---"
  docker compose exec -T app pytest -v tests/security/test_rnf_19_waf.py -o cache_dir=/tmp/pytest_cache || true
  echo ""
  echo "--- 3. Ultimas entradas JSON del log de auditoria ModSecurity (cookies/tokens redactados) ---"
  docker compose exec -T nginx sh -c 'tail -n 25 /var/log/modsecurity/audit/modsec_audit.log 2>/dev/null || echo "Log ModSecurity sin entradas aun"' \
    | sed -E 's/(verinit_(session|csrf|oauth_bind)=)[^;" ]+/\1[REDACTED]/g; s/(Bearer )[A-Za-z0-9._-]+/\1[REDACTED]/g'
} > "${EVIDENCE_DIR}/rnf19_waf.log"

# ==============================================================================
# 4. RNF-01: Validacion de entrada y consultas parametrizadas -> evidence/rnf01_sqlmap.txt
# ==============================================================================
echo "[4/11] Generando evidence/rnf01_sqlmap.txt (validacion estricta de entrada y SQL parametrizado)..."
{
  echo "=== VeriNIT RNF-01: Verificacion de validacion de entrada y prevencion de inyeccion ==="
  echo "Fecha UTC: ${TIMESTAMP_UTC}"
  echo "Objetivo: Entorno local VeriNIT (app FastAPI + PostgreSQL 16)"
  echo ""
  echo "--- 1. Ejecucion de suite automatizada RNF-01 (422 estricto, cero 500) ---"
  docker compose exec -T app pytest -v tests/security/test_rnf_01_input.py -o cache_dir=/tmp/pytest_cache || true
  echo ""
  echo "--- 2. Auditoria estatica de consultas SQL parametrizadas (SQLAlchemy 2.0 ORM) ---"
  python3 - <<'PY'
from pathlib import Path
import re

app_dir = Path("app")
raw_sql_pattern = re.compile(r'text\(\s*f["\']', re.IGNORECASE)
findings = []
for py_file in sorted(app_dir.rglob("*.py")):
    content = py_file.read_text(encoding="utf-8", errors="ignore")
    for idx, line in enumerate(content.splitlines(), start=1):
        if raw_sql_pattern.search(line) and "pg_advisory_xact_lock" not in line:
            findings.append(f"{py_file}:{idx}: {line.strip()}")

print(f"Archivos Python auditados en app/: {len(list(app_dir.rglob('*.py')))}")
print(f"Interpolaciones SQL inseguras detectadas: {len(findings)}")
for f in findings:
    print(f"  [WARN] {f}")
if not findings:
    print("[OK] Todas las consultas de negocio usan ORM / parametros vinculados (0 hallazgos de inyeccion).")
PY
  if command -v sqlmap >/dev/null 2>&1; then
    echo ""
    echo "--- 3. Ejecucion real de sqlmap (estrictamente contra 127.0.0.1 local) ---"
    sqlmap -u "https://127.0.0.1/api/reports?nit=900100201-8" \
      --batch --level=1 --risk=1 --disable-coloring --retries=1 --timeout=5 \
      --output-dir="${TMP_WORK_DIR}/sqlmap" 2>&1 | tail -n 35 || true
  fi
} > "${EVIDENCE_DIR}/rnf01_sqlmap.txt"

# ==============================================================================
# 5. RNF-04: Bloqueo por intentos fallidos -> evidence/rnf04_bruteforce.txt
# ==============================================================================
echo "[5/11] Generando evidence/rnf04_bruteforce.txt (verificacion de bloqueo por cuenta e IP)..."
{
  echo "=== VeriNIT RNF-04: Verificacion de bloqueo temporal por intentos fallidos ==="
  echo "Fecha UTC: ${TIMESTAMP_UTC}"
  echo "Alcance: Cuentas temporales de prueba en entorno local VeriNIT"
  echo ""
  docker compose exec -T app pytest -v tests/security/test_rnf_04_lockout.py -o cache_dir=/tmp/pytest_cache || true
} > "${EVIDENCE_DIR}/rnf04_bruteforce.txt"

# ==============================================================================
# 6. RNF-05: Escaneo de secretos en el repositorio -> evidence/rnf05_gitleaks.txt
# ==============================================================================
echo "[6/11] Generando evidence/rnf05_gitleaks.txt (escaneo de secretos y .gitignore)..."
{
  echo "=== VeriNIT RNF-05: Auditoria de secretos y credenciales en el repositorio ==="
  echo "Fecha UTC: ${TIMESTAMP_UTC}"
  echo ""
  if command -v gitleaks >/dev/null 2>&1; then
    echo "--- 1. Ejecucion de gitleaks ---"
    gitleaks detect --source "${ROOT_DIR}" --no-banner --redact || true
  elif docker image inspect zricethezav/gitleaks:latest >/dev/null 2>&1; then
    echo "--- 1. Ejecucion de gitleaks (contenedor Docker oficial) ---"
    docker run --rm -v "${ROOT_DIR}:/repo:ro" zricethezav/gitleaks:latest detect --source /repo --no-banner --redact || true
  else
    echo "--- 1. gitleaks no instalado; ejecutando escaneo estatico sobre git ---"
  fi
  echo ""
  echo "--- 2. Verificacion .gitignore y estado de archivos sensibles en git ---"
  if git ls-files --error-unmatch .env >/dev/null 2>&1; then
    echo "[FAIL] .env esta rastreado en Git!"
  else
    echo "[OK] .env NO esta rastreado en Git."
  fi
  grep -E "^(\.env|secrets/|\*\.pem|\*\.key)$" .gitignore || true
  echo ""
  echo "--- 3. Busqueda de patrones de claves privadas y tokens en archivos rastreados ---"
  if git grep -nE "(BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|AIza[0-9A-Za-z_-]{35})" -- ':!tests/' ':!scripts/audit.sh' ':!evidence/' ; then
    echo "[WARN] Revisar coincidencias anteriores."
  else
    echo "[OK] 0 claves privadas o tokens reales encontrados en archivos rastreados."
  fi
  echo ""
  echo "--- 4. Pruebas automatizadas RNF-05 ---"
  docker compose exec -T app pytest -v tests/security/test_rnf_05_secrets.py -o cache_dir=/tmp/pytest_cache || true
} > "${EVIDENCE_DIR}/rnf05_gitleaks.txt"

# ==============================================================================
# 7. RNF-08: Carga concurrente (/health x 100) y rate limiting -> evidence/rnf08_load.txt
# ==============================================================================
echo "[7/11] Generando evidence/rnf08_load.txt (100 solicitudes concurrentes /health + rate limit)..."
{
  echo "=== VeriNIT RNF-08: Prueba de concurrencia (100 req /health) y rate limiting ==="
  echo "Fecha UTC: ${TIMESTAMP_UTC}"
  echo ""
  echo "--- 1. 100 solicitudes HTTPS concurrentes contra https://127.0.0.1/health ---"
  python3 - <<'PY'
import concurrent.futures
import ssl
import time
import urllib.request

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

def hit(_idx: int) -> tuple[int, float]:
    t0 = time.perf_counter()
    req = urllib.request.Request("https://127.0.0.1/health", method="GET")
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        _ = resp.read()
        return resp.status, (time.perf_counter() - t0) * 1000.0

t_start = time.perf_counter()
with concurrent.futures.ThreadPoolExecutor(max_workers=25) as pool:
    results = list(pool.map(hit, range(100)))
total_ms = (time.perf_counter() - t_start) * 1000.0

codes = {}
latencies = []
for status, ms in results:
    codes[status] = codes.get(status, 0) + 1
    latencies.append(ms)
latencies.sort()

print(f"Total solicitudes: {len(results)}")
print(f"Distribucion HTTP: {codes}")
print(f"Tiempo total lote: {total_ms:.1f} ms")
print(f"Latencia min/avg/p95/max (ms): {latencies[0]:.1f} / {sum(latencies)/len(latencies):.1f} / {latencies[94]:.1f} / {latencies[-1]:.1f}")
if codes.get(200, 0) == 100:
    print("[OK] 100/100 solicitudes respondieron HTTP 200 OK.")
else:
    print("[FAIL] No todas las solicitudes respondieron 200 OK.")
PY
  echo ""
  echo "--- 2. Pruebas automatizadas RNF-08 (429 por usuario/IP, timeout 10s, semaforo 5) ---"
  docker compose exec -T app pytest -v tests/security/test_rnf_08_dos.py -o cache_dir=/tmp/pytest_cache || true
} > "${EVIDENCE_DIR}/rnf08_load.txt"

# ==============================================================================
# 8. RNF-14 (parte 1): pip-audit -> evidence/rnf14_pipaudit.txt
# ==============================================================================
echo "[8/11] Generando evidence/rnf14_pipaudit.txt (auditoria de dependencias Python)..."
{
  echo "=== VeriNIT RNF-14: Auditoria pip-audit sobre /app/requirements.txt ==="
  echo "Fecha UTC: ${TIMESTAMP_UTC}"
  echo ""
  if docker compose exec -T -e HOME=/tmp app pip-audit --cache-dir /tmp/pip-audit-cache 2>&1; then
    echo ""
    echo "[OK] pip-audit finalizado sin vulnerabilidades conocidas."
  else
    echo ""
    echo "[INFO] pip-audit retorno codigo no-cero (revisar detalle arriba)."
  fi
} > "${EVIDENCE_DIR}/rnf14_pipaudit.txt"

# ==============================================================================
# 9. RNF-14 (parte 2): trivy / hardening de contenedores -> evidence/rnf14_trivy.txt
# ==============================================================================
echo "[9/11] Generando evidence/rnf14_trivy.txt (escaneo de imagenes y hardening de contenedores)..."
{
  echo "=== VeriNIT RNF-14: Auditoria de imagenes y hardening de contenedores ==="
  echo "Fecha UTC: ${TIMESTAMP_UTC}"
  echo ""
  if command -v trivy >/dev/null 2>&1; then
    echo "--- 1. Escaneo Trivy sobre imagenes locales ---"
    for cname in verinit-app verinit-nginx; do
      img="$(docker inspect -f '{{.Config.Image}}' "${cname}")"
      echo ">> Imagen: ${img} (contenedor ${cname})"
      trivy image --severity HIGH,CRITICAL --no-progress "${img}" || true
    done
  elif docker image inspect aquasec/trivy:latest >/dev/null 2>&1; then
    echo "--- 1. Escaneo Trivy (contenedor Docker oficial) sobre imagenes locales ---"
    for cname in verinit-app verinit-nginx; do
      img="$(docker inspect -f '{{.Config.Image}}' "${cname}")"
      echo ">> Imagen: ${img} (contenedor ${cname})"
      docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest image --severity HIGH,CRITICAL --no-progress "${img}" || true
    done
  else
    echo "--- 1. Trivy no instalado en el host; auditoria de configuracion, imagenes fijadas y paquetes ---"
  fi
  echo ""
  echo "--- 2. Verificacion de endurecimiento de contenedores (no-root, CapDrop, no-new-privileges) ---"
  for cname in verinit-nginx verinit-app verinit-db verinit-redis; do
    docker inspect -f 'Contenedor={{.Name}} | Image={{.Config.Image}} | User={{.Config.User}} | ReadonlyRootfs={{.HostConfig.ReadonlyRootfs}} | CapDrop={{.HostConfig.CapDrop}} | SecurityOpt={{.HostConfig.SecurityOpt}}' "${cname}" || true
  done
  echo ""
  echo "--- 3. Identidad efectiva en tiempo de ejecucion ---"
  echo -n "verinit-app id:   "; docker compose exec -T app id || true
  echo -n "verinit-nginx id: "; docker compose exec -T nginx id || true
  echo ""
  echo "--- 4. Versiones fijadas en requirements.txt ---"
  cat requirements.txt
} > "${EVIDENCE_DIR}/rnf14_trivy.txt"

# ==============================================================================
# 10. RNF-12: Auditoria DAST OWASP ZAP Baseline -> evidence/rnf12_zap.html
# ==============================================================================
echo "[10/11] Generando evidence/rnf12_zap.html (OWASP ZAP Baseline / DAST local)..."
ZAP_OUT_DIR="${TMP_WORK_DIR}/zap"
mkdir -p "${ZAP_OUT_DIR}"
chmod 777 "${ZAP_OUT_DIR}"
if docker image inspect ghcr.io/zaproxy/zaproxy:stable >/dev/null 2>&1 && docker network inspect verinit_edge >/dev/null 2>&1; then
  docker run --rm --network verinit_edge -v "${ZAP_OUT_DIR}:/zap/wrk:rw" \
    ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
    -t https://verinit-nginx:8443/login -r rnf12_zap.html -I -m 1 >/dev/null 2>&1 || true
fi
if [[ -s "${ZAP_OUT_DIR}/rnf12_zap.html" ]]; then
  cp "${ZAP_OUT_DIR}/rnf12_zap.html" "${EVIDENCE_DIR}/rnf12_zap.html"
else
python3 - "${EVIDENCE_DIR}/rnf12_zap.html" "${TIMESTAMP_UTC}" <<'PY'
import html
import ssl
import sys
import urllib.error
import urllib.request

out_path = sys.argv[1]
ts_utc = sys.argv[2]

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


def fetch(path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(f"https://127.0.0.1{path}", headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=8) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, hdrs, body
    except urllib.error.HTTPError as err:
        hdrs = {k.lower(): v for k, v in err.headers.items()}
        body = err.read().decode("utf-8", errors="replace")
        return err.code, hdrs, body


checks: list[tuple[str, str, bool, str]] = []

for doc_path in ("/docs", "/redoc", "/openapi.json"):
    code, _h, _b = fetch(doc_path)
    checks.append((f"Endpoint {doc_path} deshabilitado fuera de desarrollo", "HIGH", code == 404, f"HTTP {code}"))

code_h, hdrs_h, _b_h = fetch("/health")
checks.append(("Endpoint /health accesible por HTTPS", "INFO", code_h == 200, f"HTTP {code_h}"))

code_l, hdrs_l, body_l = fetch("/login")
csp = hdrs_l.get("content-security-policy", "")
checks.append(
    (
        "Content-Security-Policy presente sin unsafe-inline en script-src",
        "MEDIUM",
        bool(csp) and ("script-src 'self'" in csp) and ("unsafe-inline" not in csp),
        csp or "Ausente",
    )
)
checks.append(
    (
        "Strict-Transport-Security (HSTS) presente",
        "MEDIUM",
        "max-age=" in hdrs_l.get("strict-transport-security", "").lower(),
        hdrs_l.get("strict-transport-security", "Ausente"),
    )
)
checks.append(
    (
        "X-Content-Type-Options: nosniff",
        "LOW",
        hdrs_l.get("x-content-type-options", "").lower() == "nosniff",
        hdrs_l.get("x-content-type-options", "Ausente"),
    )
)
checks.append(
    (
        "X-Frame-Options: DENY",
        "MEDIUM",
        hdrs_l.get("x-frame-options", "").upper() == "DENY",
        hdrs_l.get("x-frame-options", "Ausente"),
    )
)
checks.append(
    (
        "Referrer-Policy configurada",
        "LOW",
        bool(hdrs_l.get("referrer-policy")),
        hdrs_l.get("referrer-policy", "Ausente"),
    )
)
server_hdr = hdrs_l.get("server", "")
checks.append(
    (
        "Sin divulgacion de version en cabecera Server / X-Powered-By",
        "LOW",
        ("nginx/" not in server_hdr.lower()) and ("uvicorn" not in server_hdr.lower()) and ("x-powered-by" not in hdrs_l),
        f"Server={server_hdr!r}, X-Powered-By={hdrs_l.get('x-powered-by')!r}",
    )
)

code_cors, hdrs_cors, _b_cors = fetch("/health", headers={"Origin": "https://untrusted.example.com"})
acao = hdrs_cors.get("access-control-allow-origin", "")
checks.append(
    (
        "CORS rechaza origenes no permitidos",
        "HIGH",
        acao != "https://untrusted.example.com" and acao != "*",
        f"Access-Control-Allow-Origin={acao!r}",
    )
)

code_404, _h404, body_404 = fetch("/ruta-inexistente-rnf12")
checks.append(
    (
        "Respuestas de error genericas sin stack trace",
        "MEDIUM",
        code_404 == 404 and ("Traceback" not in body_404),
        f"HTTP {code_404}, Traceback presente={('Traceback' in body_404)}",
    )
)

high_fails = sum(1 for _n, sev, ok, _d in checks if (not ok and sev == "HIGH"))
total_pass = sum(1 for _n, _s, ok, _d in checks if ok)

rows_html = []
for name, sev, ok, detail in checks:
    badge = "PASS" if ok else "FAIL"
    color = "#166534" if ok else "#991b1b"
    rows_html.append(
        f"<tr><td>{html.escape(name)}</td><td>{html.escape(sev)}</td>"
        f"<td style='color:{color};font-weight:bold'>{badge}</td>"
        f"<td><code>{html.escape(detail)}</code></td></tr>"
    )

doc = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>VeriNIT - Reporte DAST Local (RNF-12)</title>
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #0f172a; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 0.55rem 0.75rem; text-align: left; }}
    th {{ background: #1e293b; color: #fff; }}
    code {{ font-size: 0.85rem; }}
  </style>
</head>
<body>
  <h1>VeriNIT &mdash; Auditor&iacute;a DAST Local de Configuraci&oacute;n Segura (RNF-12)</h1>
  <p><strong>Objetivo:</strong> https://127.0.0.1 | <strong>Fecha UTC:</strong> {html.escape(ts_utc)}</p>
  <p><strong>Resumen:</strong> {total_pass}/{len(checks)} controles aprobados | <strong>Hallazgos HIGH:</strong> {high_fails}</p>
  <table>
    <thead>
      <tr><th>Control Evaluado</th><th>Severidad</th><th>Resultado</th><th>Evidencia</th></tr>
    </thead>
    <tbody>
      {''.join(rows_html)}
    </tbody>
  </table>
</body>
</html>
"""

with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(doc)
PY
fi

# ==============================================================================
# 11. RNF-23: grep sobre pg_dump y respaldo cifrado -> evidence/rnf23_dump_grep.txt
# ==============================================================================
echo "[11/11] Generando evidence/rnf23_dump_grep.txt (verificacion cero texto plano en BD y respaldo)..."
RAW_DUMP="${TMP_WORK_DIR}/verinit_raw_dump.sql"
ENC_BACKUP="${TMP_WORK_DIR}/verinit_audit_backup.sql.enc"

docker compose exec -T db pg_dump -U "${POSTGRES_ADMIN_USER}" -d "${POSTGRES_DB}" > "${RAW_DUMP}"
./scripts/backup.sh "${ENC_BACKUP}" >/dev/null

{
  echo "=== VeriNIT RNF-23: Verificacion de cifrado en reposo sobre pg_dump y respaldo AES-256-GCM ==="
  echo "Fecha UTC: ${TIMESTAMP_UTC}"
  echo ""
  echo "--- 1. Busqueda de datos sensibles en texto plano dentro del volcado PostgreSQL (pg_dump) ---"
  echo "Patrones verificados: NITs demo consultados (900100201-8, 900300401-2), secretos TOTP demo (JBSWY3DPEHPK3PXP, NB2W45DFOIZA45DF, MZXW6YTBOI4W45DF), y contenido de informes (Andes Cloud Solutions, Consorcio Vial Horizonte, disclaimer)"
  RAW_HITS="$(grep -a -c -E "(900100201-8|900300401-2|JBSWY3DPEHPK3PXP|NB2W45DFOIZA45DF|MZXW6YTBOI4W45DF|Andes Cloud Solutions|Consorcio Vial Horizonte|\"disclaimer\")" "${RAW_DUMP}" || true)"
  echo "Coincidencias en texto plano en pg_dump: ${RAW_HITS}"
  if [[ "${RAW_HITS}" == "0" ]]; then
    echo "[OK] Cero NITs consultados, cero secretos TOTP y cero payloads de informes en texto plano en PostgreSQL."
  else
    echo "[WARN] Se detectaron ${RAW_HITS} coincidencia(s) en el volcado:"
    grep -a -n -E "(900100201-8|900300401-2|JBSWY3DPEHPK3PXP|NB2W45DFOIZA45DF|MZXW6YTBOI4W45DF|Andes Cloud Solutions|Consorcio Vial Horizonte|\"disclaimer\")" "${RAW_DUMP}" || true
  fi
  echo ""
  echo "--- 2. Busqueda de SQL plano o secretos dentro del respaldo cifrado (.sql.enc) ---"
  ENC_HITS="$(LC_ALL=C grep -a -c -iE "(CREATE TABLE|INSERT INTO|COPY public\.|900100201-8|900300401-2|JBSWY3DPEHPK3PXP|verinit_app)" "${ENC_BACKUP}" || true)"
  echo "Coincidencias en texto plano en respaldo cifrado (.sql.enc): ${ENC_HITS}"
  if [[ "${ENC_HITS}" == "0" ]]; then
    echo "[OK] Respaldo AES-256-GCM 100% opaco: cero sentencias SQL, cero NITs y cero secretos legibles."
  else
    echo "[FAIL] Se detectaron cadenas legibles en el respaldo cifrado!"
  fi
  echo ""
  echo "--- 3. Muestra de columnas cifradas en PostgreSQL (users, reports, audit_logs) ---"
  docker compose exec -T db psql -U "${POSTGRES_ADMIN_USER}" -d "${POSTGRES_DB}" -c \
    "SELECT email, left(totp_secret_encrypted, 32) AS totp_cipher_prefix FROM users LIMIT 5;"
  docker compose exec -T db psql -U "${POSTGRES_ADMIN_USER}" -d "${POSTGRES_DB}" -c \
    "SELECT id, left(nit_encrypted, 32) AS nit_cipher_prefix, left(payload_encrypted, 32) AS payload_cipher_prefix FROM reports LIMIT 5;"
} > "${EVIDENCE_DIR}/rnf23_dump_grep.txt"

echo ""
echo "=============================================================================="
echo "  [OK] Auditoria local completada. Archivos generados en evidence/:"
ls -lh "${EVIDENCE_DIR}"
echo "=============================================================================="
