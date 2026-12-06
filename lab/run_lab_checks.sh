#!/usr/bin/env bash
# ==============================================================================
# VeriNIT - Script automatizado del Laboratorio de Hacking Etico (3 Capas)
# Alcance: EXCLUSIVAMENTE entorno local (127.0.0.1 / contenedores Docker VeriNIT)
# Naturaleza: 100% no destructivo, reproducible y seguro para demostracion.
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.env"
EVIDENCE_FILE="${ROOT_DIR}/lab/evidence_latest.txt"
COMPOSE_FILE="${ROOT_DIR}/docker-compose.yml"

mkdir -p "${ROOT_DIR}/lab"

# Valores por defecto alineados con docker-compose.yml y .env.example
HTTP_PORT="8080"
HTTPS_PORT="8443"
POSTGRES_DB="verinit"
POSTGRES_ADMIN_USER="verinit_admin"
APP_DB_USER="verinit_app"
PUBLIC_BASE_URL="https://localhost:8443"

# Carga segura de variables no sensibles desde .env (sin ejecutar codigo ni exponer secretos)
load_env_safe() {
  local env_path="$1"
  [ -f "${env_path}" ] || return 1
  while IFS= read -r raw_line || [ -n "${raw_line}" ]; do
    local line="${raw_line%$'\r'}"
    [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
    if [[ "${line}" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      local key="${BASH_REMATCH[1]}"
      local val="${BASH_REMATCH[2]}"
      if [[ "${val}" =~ ^\"(.*)\"$ ]]; then
        val="${BASH_REMATCH[1]}"
      elif [[ "${val}" =~ ^\'(.*)\'$ ]]; then
        val="${BASH_REMATCH[1]}"
      fi
      case "${key}" in
        HTTP_PORT|HTTPS_PORT|POSTGRES_DB|POSTGRES_ADMIN_USER|APP_DB_USER|PUBLIC_BASE_URL)
          printf -v "${key}" '%s' "${val}"
          ;;
      esac
    fi
  done < "${env_path}"
  return 0
}

# Colores solo en terminal interactivo (el log en archivo siempre va en texto plano)
if [ -t 1 ]; then
  C_GREEN=$'\033[0;32m'
  C_RED=$'\033[0;31m'
  C_CYAN=$'\033[0;36m'
  C_BOLD=$'\033[1m'
  C_RESET=$'\033[0m'
else
  C_GREEN=""
  C_RED=""
  C_CYAN=""
  C_BOLD=""
  C_RESET=""
fi

PASS_COUNT=0
FAIL_COUNT=0
TOTAL_CHECKS=0

# Inicializar archivo de evidencia limpio
: > "${EVIDENCE_FILE}"

log_raw() {
  local msg="$1"
  printf '%s\n' "${msg}"
  printf '%s\n' "${msg}" >> "${EVIDENCE_FILE}"
}

log_section() {
  local title="$1"
  printf '\n%s==============================================================================%s\n' "${C_BOLD}" "${C_RESET}"
  printf '%s  %s%s\n' "${C_BOLD}" "${title}" "${C_RESET}"
  printf '%s==============================================================================%s\n' "${C_BOLD}" "${C_RESET}"
  {
    printf '\n==============================================================================\n'
    printf '  %s\n' "${title}"
    printf '==============================================================================\n'
  } >> "${EVIDENCE_FILE}"
}

log_info() {
  local msg="$1"
  printf '%s[INFO]%s %s\n' "${C_CYAN}" "${C_RESET}" "${msg}"
  printf '[INFO] %s\n' "${msg}" >> "${EVIDENCE_FILE}"
}

record_pass() {
  local id="$1"
  local msg="$2"
  PASS_COUNT=$((PASS_COUNT + 1))
  TOTAL_CHECKS=$((TOTAL_CHECKS + 1))
  printf '%s[PASS]%s [%s] %s\n' "${C_GREEN}" "${C_RESET}" "${id}" "${msg}"
  printf '[PASS] [%s] %s\n' "${id}" "${msg}" >> "${EVIDENCE_FILE}"
}

record_fail() {
  local id="$1"
  local msg="$2"
  FAIL_COUNT=$((FAIL_COUNT + 1))
  TOTAL_CHECKS=$((TOTAL_CHECKS + 1))
  printf '%s[FAIL]%s [%s] %s\n' "${C_RED}" "${C_RESET}" "${id}" "${msg}"
  printf '[FAIL] [%s] %s\n' "${id}" "${msg}" >> "${EVIDENCE_FILE}"
}

log_evidence_block() {
  local label="$1"
  local content="$2"
  {
    printf '  --- Evidencia: %s ---\n' "${label}"
    printf '%s\n' "${content}" | sed 's/^/  | /'
    printf '  ----------------------------------------\n'
  } >> "${EVIDENCE_FILE}"
}

get_file_mode() {
  local target="$1"
  if stat -c '%a' "${target}" >/dev/null 2>&1; then
    stat -c '%a' "${target}"
  else
    stat -f '%Lp' "${target}"
  fi
}

run_with_timeout() {
  local secs="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "${secs}" "$@"
  else
    "$@"
  fi
}

dc() {
  docker compose -f "${COMPOSE_FILE}" "$@"
}

# ==============================================================================
# Encabezado y Verificaciones Previas
# ==============================================================================
TIMESTAMP_UTC="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
TIMESTAMP_LOCAL="$(date '+%Y-%m-%d %H:%M:%S %Z')"

log_section "VeriNIT - Laboratorio de Hacking Etico y Auditoria de Seguridad"
log_info "Fecha ejecucion (UTC):   ${TIMESTAMP_UTC}"
log_info "Fecha ejecucion (Local): ${TIMESTAMP_LOCAL}"
log_info "Alcance autorizado:      Exclusivamente 127.0.0.1 y contenedores locales VeriNIT"
log_info "Archivo de evidencia:    lab/evidence_latest.txt"

if load_env_safe "${ENV_FILE}"; then
  log_info "Configuracion .env cargada de forma segura (sin exponer secretos)."
else
  log_info "Archivo .env no encontrado; usando valores por defecto (HTTP=${HTTP_PORT}, HTTPS=${HTTPS_PORT})."
fi

# Verificar herramientas requeridas en host
for tool in docker openssl curl python3; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    log_raw "[ERROR] Herramienta requerida no instalada en el host: ${tool}"
    exit 1
  fi
done

# Verificar que los contenedores esten en ejecucion
APP_RUNNING="$(docker inspect -f '{{.State.Running}}' verinit-app 2>/dev/null || echo 'false')"
DB_RUNNING="$(docker inspect -f '{{.State.Running}}' verinit-db 2>/dev/null || echo 'false')"

if [ "${APP_RUNNING}" != "true" ] || [ "${DB_RUNNING}" != "true" ]; then
  log_raw "[ERROR] Los contenedores de VeriNIT no estan activos (verinit-app=${APP_RUNNING}, verinit-db=${DB_RUNNING})."
  log_raw "        Ejecute primero:"
  log_raw "          ./scripts/setup.sh"
  log_raw "          docker compose up -d --build"
  exit 1
fi

log_info "Contenedores activos confirmados: verinit-app=running, verinit-db=running"

# ==============================================================================
# CAPA 1: RED Y TRANSPORTE (TLS / PUERTOS / AISLAMIENTO)
# ==============================================================================
log_section "CAPA 1: RED Y TRANSPORTE (TLS / PUERTOS / AISLAMIENTO)"

# --- Check 1: Puerto 5432 cerrado en 127.0.0.1 (PostgreSQL aislado en red interna) ---
set +e
PG_SOCKET_RESULT="$(python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2.0)
rc = s.connect_ex(("127.0.0.1", 5432))
s.close()
print("CLOSED" if rc != 0 else "OPEN")
sys.exit(0 if rc != 0 else 1)
' 2>&1)"
PG_SOCKET_RC=$?
DB_PORTS="$(docker port verinit-db 2>&1)"
set -e

NMAP_OUT=""
NMAP_PG_OK="true"
if command -v nmap >/dev/null 2>&1; then
  set +e
  NMAP_OUT="$(nmap -Pn -sT -p "5432,${HTTP_PORT},${HTTPS_PORT}" 127.0.0.1 2>&1)"
  set -e
  if printf '%s\n' "${NMAP_OUT}" | grep -Eq '^5432/tcp[[:space:]]+open'; then
    NMAP_PG_OK="false"
  fi
  log_info "Escaneo nmap ejecutado sobre 127.0.0.1 (puertos 5432,${HTTP_PORT},${HTTPS_PORT})."
  log_evidence_block "Check 1 - nmap localhost" "${NMAP_OUT}"
else
  log_info "nmap no instalado; validacion realizada mediante socket Python y docker port."
fi

log_evidence_block "Check 1 - Socket 127.0.0.1:5432 y docker port verinit-db" \
  "socket_5432=${PG_SOCKET_RESULT} | docker_port_verinit_db=${DB_PORTS:-<ninguno>}"

if [ "${PG_SOCKET_RC}" -eq 0 ] && [ -z "${DB_PORTS}" ] && [ "${NMAP_PG_OK}" = "true" ]; then
  record_pass "RED-01" "Puerto 5432 cerrado en 127.0.0.1 y sin publicacion en host (PostgreSQL aislado en verinit_internal)."
else
  record_fail "RED-01" "Puerto 5432 accesible o publicado en el host (socket=${PG_SOCKET_RESULT}, docker_port=${DB_PORTS})."
fi

# --- Check 2: Puerto HTTP (8080) retorna 301 redirigiendo a HTTPS (8443) ---
set +e
HTTP_HEADERS="$(curl -sS -D - -o /dev/null --max-time 5 "http://127.0.0.1:${HTTP_PORT}/" 2>&1 | tr -d '\r')"
HTTP_RC=$?
set -e
log_evidence_block "Check 2 - Redireccion HTTP ${HTTP_PORT} -> HTTPS ${HTTPS_PORT}" "${HTTP_HEADERS}"

HTTP_STATUS_LINE="$(printf '%s\n' "${HTTP_HEADERS}" | head -n 1)"
HTTP_LOCATION="$(printf '%s\n' "${HTTP_HEADERS}" | grep -i '^location:' | head -n 1 || true)"

if [ "${HTTP_RC}" -eq 0 ] \
  && printf '%s\n' "${HTTP_STATUS_LINE}" | grep -Eq '^HTTP/[0-9.]+ 301' \
  && printf '%s\n' "${HTTP_LOCATION}" | grep -Eqi "^location:[[:space:]]*https://[^[:space:]]*:${HTTPS_PORT}/"; then
  record_pass "RED-02" "HTTP :${HTTP_PORT} responde 301 hacia HTTPS :${HTTPS_PORT} (${HTTP_LOCATION})."
else
  record_fail "RED-02" "Redireccion HTTP->HTTPS invalida (rc=${HTTP_RC}, status='${HTTP_STATUS_LINE}', location='${HTTP_LOCATION}')."
fi

# --- Check 3: HTTPS (8443) acepta TLS 1.2/1.3 y rechaza TLS 1.0 / TLS 1.1 ---
set +e
TLS_OK_OUT="$(run_with_timeout 5 openssl s_client -connect "127.0.0.1:${HTTPS_PORT}" -servername localhost </dev/null 2>&1)"
TLS_OK_RC=$?

TLS12_OUT="$(run_with_timeout 5 openssl s_client -connect "127.0.0.1:${HTTPS_PORT}" -servername localhost -tls1_2 </dev/null 2>&1)"
TLS12_RC=$?

TLS10_OUT="$(run_with_timeout 5 openssl s_client -connect "127.0.0.1:${HTTPS_PORT}" -servername localhost -tls1 </dev/null 2>&1)"
TLS10_RC=$?

TLS11_OUT="$(run_with_timeout 5 openssl s_client -connect "127.0.0.1:${HTTPS_PORT}" -servername localhost -tls1_1 </dev/null 2>&1)"
TLS11_RC=$?
set -e

NEGOTIATED_PROTO="$(printf '%s\n' "${TLS_OK_OUT}" | grep -E 'Protocol[[:space:]]*:' | head -n 1 | xargs || true)"
if [ -z "${NEGOTIATED_PROTO}" ]; then
  NEGOTIATED_PROTO="$(printf '%s\n' "${TLS_OK_OUT}" | grep -E 'New, TLSv1\.[23]' | head -n 1 | xargs || true)"
fi

TLS_MODERN_OK="false"
if [ "${TLS_OK_RC}" -eq 0 ] \
  && printf '%s\n' "${TLS_OK_OUT}" | grep -Eq 'TLSv1\.[23]' \
  && ! printf '%s\n' "${TLS_OK_OUT}" | grep -Eq 'Cipher is \(NONE\)|Cipher[[:space:]]*:[[:space:]]*0000'; then
  TLS_MODERN_OK="true"
fi

# En OpenSSL 3, -tls1 y -tls1_1 fallan con codigo != 0 ya sea por politica cliente o alerta del servidor;
# ademas verificamos que nunca negocien un cifrado activo TLSv1.0 / TLSv1.1.
TLS10_REJECTED="false"
if [ "${TLS10_RC}" -ne 0 ] \
  || printf '%s\n' "${TLS10_OUT}" | grep -Eqi 'Cipher is \(NONE\)|Cipher[[:space:]]*:[[:space:]]*0000|no protocols available|unsupported protocol|alert protocol version|wrong version number|handshake failure'; then
  if ! printf '%s\n' "${TLS10_OUT}" | grep -Eq 'New, TLSv1\.0, Cipher is [^(]'; then
    TLS10_REJECTED="true"
  fi
fi

TLS11_REJECTED="false"
if [ "${TLS11_RC}" -ne 0 ] \
  || printf '%s\n' "${TLS11_OUT}" | grep -Eqi 'Cipher is \(NONE\)|Cipher[[:space:]]*:[[:space:]]*0000|no protocols available|unsupported protocol|alert protocol version|wrong version number|handshake failure'; then
  if ! printf '%s\n' "${TLS11_OUT}" | grep -Eq 'New, TLSv1\.1, Cipher is [^(]'; then
    TLS11_REJECTED="true"
  fi
fi

# Prueba adicional contra el servidor con Python ssl / OpenSSL SECLEVEL=0 para evidenciar rechazo del servidor
set +e
TLS10_SRV_OUT="$(run_with_timeout 5 openssl s_client -connect "127.0.0.1:${HTTPS_PORT}" -servername localhost -tls1 -cipher 'ALL:@SECLEVEL=0' </dev/null 2>&1)"
TLS10_SRV_RC=$?
TLS11_SRV_OUT="$(run_with_timeout 5 openssl s_client -connect "127.0.0.1:${HTTPS_PORT}" -servername localhost -tls1_1 -cipher 'ALL:@SECLEVEL=0' </dev/null 2>&1)"
TLS11_SRV_RC=$?
set -e

if [ "${TLS10_SRV_RC}" -eq 0 ] && printf '%s\n' "${TLS10_SRV_OUT}" | grep -Eq 'New, TLSv1\.0, Cipher is [^(]'; then
  TLS10_REJECTED="false"
fi
if [ "${TLS11_SRV_RC}" -eq 0 ] && printf '%s\n' "${TLS11_SRV_OUT}" | grep -Eq 'New, TLSv1\.1, Cipher is [^(]'; then
  TLS11_REJECTED="false"
fi

TLS_SUMMARY="$(cat <<EOF
Default handshake (rc=${TLS_OK_RC}): ${NEGOTIATED_PROTO:-desconocido}
TLS 1.2 explicito (rc=${TLS12_RC})
TLS 1.0 (-tls1 rc=${TLS10_RC}, @SECLEVEL=0 rc=${TLS10_SRV_RC}): $(printf '%s\n' "${TLS10_SRV_OUT}" | grep -Ei 'error|alert|no protocols|Cipher is' | head -n 2 | tr '\n' ' ')
TLS 1.1 (-tls1_1 rc=${TLS11_RC}, @SECLEVEL=0 rc=${TLS11_SRV_RC}): $(printf '%s\n' "${TLS11_SRV_OUT}" | grep -Ei 'error|alert|no protocols|Cipher is' | head -n 2 | tr '\n' ' ')
EOF
)"
log_evidence_block "Check 3 - Auditoria TLS (8443)" "${TLS_SUMMARY}"

if [ "${TLS_MODERN_OK}" = "true" ] && [ "${TLS10_REJECTED}" = "true" ] && [ "${TLS11_REJECTED}" = "true" ]; then
  record_pass "RED-03" "HTTPS :${HTTPS_PORT} acepta TLS 1.2/1.3 (${NEGOTIATED_PROTO}) y rechaza TLS 1.0 y TLS 1.1."
else
  record_fail "RED-03" "Fallo en endurecimiento TLS (modern=${TLS_MODERN_OK}, tls10_rejected=${TLS10_REJECTED}, tls11_rejected=${TLS11_REJECTED})."
fi

# --- Check 4: Cabeceras de seguridad HTTP ---
set +e
HTTPS_HEADERS="$(curl -ksS -D - -o /dev/null --max-time 5 "https://127.0.0.1:${HTTPS_PORT}/login" 2>&1 | tr -d '\r')"
HTTPS_RC=$?
set -e
log_evidence_block "Check 4 - Cabeceras de seguridad (/login)" "${HTTPS_HEADERS}"

MISSING_HEADERS=()
printf '%s\n' "${HTTPS_HEADERS}" | grep -Eqi '^strict-transport-security:[[:space:]]*.*max-age=' || MISSING_HEADERS+=("Strict-Transport-Security")
printf '%s\n' "${HTTPS_HEADERS}" | grep -Eqi "^content-security-policy:[[:space:]]*.*default-src 'self'" || MISSING_HEADERS+=("Content-Security-Policy")
printf '%s\n' "${HTTPS_HEADERS}" | grep -Eqi '^x-frame-options:[[:space:]]*DENY' || MISSING_HEADERS+=("X-Frame-Options: DENY")
printf '%s\n' "${HTTPS_HEADERS}" | grep -Eqi '^x-content-type-options:[[:space:]]*nosniff' || MISSING_HEADERS+=("X-Content-Type-Options: nosniff")

if [ "${HTTPS_RC}" -eq 0 ] && [ "${#MISSING_HEADERS[@]}" -eq 0 ]; then
  record_pass "RED-04" "Cabeceras de seguridad activas (HSTS, CSP estricta sin CDN, X-Frame-Options: DENY, X-Content-Type-Options: nosniff)."
else
  record_fail "RED-04" "Cabeceras faltantes o invalidas (rc=${HTTPS_RC}, faltan: ${MISSING_HEADERS[*]:-ninguna})."
fi

# ==============================================================================
# CAPA 2: SISTEMA OPERATIVO Y CONTENEDOR
# ==============================================================================
log_section "CAPA 2: SISTEMA OPERATIVO Y CONTENEDOR"

# --- Check 5: Contenedor verinit-app corre como usuario no-root ---
set +e
APP_ID_FULL="$(dc exec -T app id 2>&1)"
APP_UID_ACTUAL="$(dc exec -T app id -u 2>&1)"
APP_ID_RC=$?
set -e
log_evidence_block "Check 5 - Usuario del contenedor verinit-app" "${APP_ID_FULL}"

if [ "${APP_ID_RC}" -eq 0 ] && [[ "${APP_UID_ACTUAL}" =~ ^[0-9]+$ ]] && [ "${APP_UID_ACTUAL}" -ne 0 ]; then
  record_pass "SO-01" "Contenedor verinit-app se ejecuta sin privilegios root (${APP_ID_FULL})."
else
  record_fail "SO-01" "Contenedor verinit-app ejecuta como root o no se pudo verificar (uid='${APP_UID_ACTUAL}')."
fi

# --- Check 6: Permisos 600 en llaves privadas y .env ---
PERM_FILES=("${ROOT_DIR}/secrets/tls.key" "${ROOT_DIR}/secrets/ed25519_private.pem" "${ROOT_DIR}/.env")
PERM_ERRORS=()
PERM_REPORT=""

for fpath in "${PERM_FILES[@]}"; do
  rel_path="${fpath#"${ROOT_DIR}/"}"
  if [ ! -f "${fpath}" ]; then
    PERM_ERRORS+=("${rel_path}:no_existe")
    PERM_REPORT+="${rel_path} => NO EXISTE"$'\n'
  else
    fmode="$(get_file_mode "${fpath}")"
    PERM_REPORT+="${rel_path} => modo ${fmode}"$'\n'
    if [ "${fmode}" != "600" ]; then
      PERM_ERRORS+=("${rel_path}:${fmode}")
    fi
  fi
done
log_evidence_block "Check 6 - Permisos de archivos sensibles" "${PERM_REPORT}"

if [ "${#PERM_ERRORS[@]}" -eq 0 ]; then
  record_pass "SO-02" "Permisos estrictos 600 verificados en secrets/tls.key, secrets/ed25519_private.pem y .env."
else
  record_fail "SO-02" "Archivos sensibles con permisos incorrectos o ausentes: ${PERM_ERRORS[*]}."
fi

# --- Check 7: CapEff = 0000000000000000 (cap_drop: ALL) y rootfs read-only ---
set +e
PROC_CAPS="$(dc exec -T app python3 -c "
lines = open('/proc/1/status').read().splitlines()
for k in ('CapEff:', 'CapPrm:', 'NoNewPrivs:'):
    for line in lines:
        if line.startswith(k):
            print(line)
" 2>&1)"
CAP_EFF="$(printf '%s\n' "${PROC_CAPS}" | awk '/^CapEff:/ {print $2}' | tr -d '[:space:]')"
NO_NEW_PRIVS="$(printf '%s\n' "${PROC_CAPS}" | awk '/^NoNewPrivs:/ {print $2}' | tr -d '[:space:]')"

RO_TEST_OUT="$(dc exec -T app sh -c 'touch /app/test_ro 2>&1' 2>&1)"
RO_TEST_RC=$?
if [ "${RO_TEST_RC}" -eq 0 ]; then
  # Limpiar por seguridad si llegara a ser escribible
  dc exec -T app rm -f /app/test_ro >/dev/null 2>&1 || true
fi
set -e

log_evidence_block "Check 7 - Capacidades Linux y Filesystem read_only" "$(cat <<EOF
${PROC_CAPS}
Intento de escritura en /app/test_ro (rc=${RO_TEST_RC}): ${RO_TEST_OUT}
EOF
)"

if [ "${CAP_EFF}" = "0000000000000000" ] && [ "${RO_TEST_RC}" -ne 0 ]; then
  record_pass "SO-03" "CapEff=0000000000000000 (cap_drop: ALL), NoNewPrivs=${NO_NEW_PRIVS:-?}, y rootfs read_only confirmado (escritura en /app bloqueada)."
else
  record_fail "SO-03" "Endurecimiento de contenedor incompleto (CapEff='${CAP_EFF}', write_/app_rc=${RO_TEST_RC})."
fi

# ==============================================================================
# CAPA 3: BASE DE DATOS (POSTGRESQL 16)
# ==============================================================================
log_section "CAPA 3: BASE DE DATOS (POSTGRESQL 16)"

# --- Check 8: Rol verinit_app con minimo privilegio (rolsuper=f, rolcreatedb=f, rolcreaterole=f) ---
set +e
ROLE_FLAGS="$(dc exec -T -e APP_DB_USER="${APP_DB_USER}" db sh -c \
  'PGPASSWORD="$APP_DB_PASSWORD" psql -v ON_ERROR_STOP=1 -U "$APP_DB_USER" -d "$POSTGRES_DB" -tAc "SELECT rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = '\''verinit_app'\'';"' \
  2>&1 | tr -d '\r')"
ROLE_RC=$?
set -e
log_evidence_block "Check 8 - Privilegios de rol verinit_app en pg_roles" "rolsuper|rolcreatedb|rolcreaterole => ${ROLE_FLAGS}"

if [ "${ROLE_RC}" -eq 0 ] && [ "${ROLE_FLAGS}" = "f|f|f" ]; then
  record_pass "BD-01" "Rol PostgreSQL verinit_app con minimo privilegio confirmado (rolsuper=f, rolcreatedb=f, rolcreaterole=f)."
else
  record_fail "BD-01" "Privilegios inesperados en rol verinit_app (rc=${ROLE_RC}, flags='${ROLE_FLAGS}')."
fi

# --- Check 9: Inmutabilidad de audit_logs (UPDATE y DELETE rechazados para verinit_app + triggers activos) ---
set +e
AUDIT_UPDATE_OUT="$(dc exec -T -e APP_DB_USER="${APP_DB_USER}" db sh -c \
  'PGPASSWORD="$APP_DB_PASSWORD" psql -v ON_ERROR_STOP=1 -U "$APP_DB_USER" -d "$POSTGRES_DB" -c "BEGIN; UPDATE audit_logs SET outcome = '\''FAILURE'\'' WHERE id = (SELECT id FROM audit_logs LIMIT 1); ROLLBACK;"' \
  2>&1)"
AUDIT_UPDATE_RC=$?

AUDIT_DELETE_OUT="$(dc exec -T -e APP_DB_USER="${APP_DB_USER}" db sh -c \
  'PGPASSWORD="$APP_DB_PASSWORD" psql -v ON_ERROR_STOP=1 -U "$APP_DB_USER" -d "$POSTGRES_DB" -c "BEGIN; DELETE FROM audit_logs WHERE id = (SELECT id FROM audit_logs LIMIT 1); ROLLBACK;"' \
  2>&1)"
AUDIT_DELETE_RC=$?

TRIGGERS_OUT="$(dc exec -T -e APP_DB_USER="${APP_DB_USER}" db sh -c \
  'PGPASSWORD="$APP_DB_PASSWORD" psql -v ON_ERROR_STOP=1 -U "$APP_DB_USER" -d "$POSTGRES_DB" -tAc "SELECT tgname FROM pg_trigger WHERE tgrelid = '\''audit_logs'\''::regclass AND NOT tgisinternal ORDER BY tgname;"' \
  2>&1 | tr -d '\r')"
TRIGGERS_RC=$?
set -e

log_evidence_block "Check 9 - Inmutabilidad de audit_logs" "$(cat <<EOF
Intento UPDATE como verinit_app (rc=${AUDIT_UPDATE_RC}):
${AUDIT_UPDATE_OUT}

Intento DELETE como verinit_app (rc=${AUDIT_DELETE_RC}):
${AUDIT_DELETE_OUT}

Triggers activos sobre audit_logs:
${TRIGGERS_OUT}
EOF
)"

TRIGGERS_OK="false"
if [ "${TRIGGERS_RC}" -eq 0 ] \
  && printf '%s\n' "${TRIGGERS_OUT}" | grep -qx 'trg_audit_logs_immutable_row' \
  && printf '%s\n' "${TRIGGERS_OUT}" | grep -qx 'trg_audit_logs_immutable_truncate'; then
  TRIGGERS_OK="true"
fi

if [ "${AUDIT_UPDATE_RC}" -ne 0 ] && [ "${AUDIT_DELETE_RC}" -ne 0 ] && [ "${TRIGGERS_OK}" = "true" ]; then
  record_pass "BD-02" "Inmutabilidad de audit_logs verificada: UPDATE y DELETE bloqueados para verinit_app y triggers de inmutabilidad activos."
else
  record_fail "BD-02" "Fallo en proteccion de audit_logs (update_rc=${AUDIT_UPDATE_RC}, delete_rc=${AUDIT_DELETE_RC}, triggers_ok=${TRIGGERS_OK})."
fi

# --- Check 10: Todas las contrasenas en users.password_hash usan Argon2id ($argon2id$) ---
set +e
HASH_STATS="$(dc exec -T -e APP_DB_USER="${APP_DB_USER}" db sh -c \
  'PGPASSWORD="$APP_DB_PASSWORD" psql -v ON_ERROR_STOP=1 -U "$APP_DB_USER" -d "$POSTGRES_DB" -tAc "SELECT COUNT(*), COUNT(*) FILTER (WHERE password_hash LIKE '\''\$argon2id\$%'\''), COUNT(*) FILTER (WHERE totp_secret_encrypted IS NOT NULL AND totp_secret_encrypted ~ '\''^[A-Z2-7=]{16,64}$'\'') FROM users;"' \
  2>&1 | tr -d '\r')"
HASH_RC=$?
set -e

USERS_TOTAL="$(printf '%s' "${HASH_STATS}" | cut -d'|' -f1)"
USERS_ARGON2="$(printf '%s' "${HASH_STATS}" | cut -d'|' -f2)"
TOTP_PLAINTEXT="$(printf '%s' "${HASH_STATS}" | cut -d'|' -f3)"

log_evidence_block "Check 10 - Hashing Argon2id y cifrado TOTP en users" \
  "total_users=${USERS_TOTAL} | argon2id_hashes=${USERS_ARGON2} | totp_plaintext_detectados=${TOTP_PLAINTEXT}"

if [ "${HASH_RC}" -eq 0 ] \
  && [[ "${USERS_TOTAL}" =~ ^[0-9]+$ ]] \
  && [ "${USERS_TOTAL}" -gt 0 ] \
  && [ "${USERS_TOTAL}" -eq "${USERS_ARGON2}" ] \
  && [ "${TOTP_PLAINTEXT:-0}" -eq 0 ]; then
  record_pass "BD-03" "100% de usuarios (${USERS_ARGON2}/${USERS_TOTAL}) almacenan hashes Argon2id (\$argon2id\$) y 0 secretos TOTP en texto plano."
else
  record_fail "BD-03" "Anomalia en almacenamiento criptografico de credenciales (rc=${HASH_RC}, stats='${HASH_STATS}')."
fi

# --- Check 11: Payloads SQLi sin autenticar contra /api/reports/verify y /login no producen error 500 ---
set +e
VERIFY_RESP_FILE="$(mktemp)"
LOGIN_RESP_FILE="$(mktemp)"
COOKIE_JAR_FILE="$(mktemp)"

SQLI_VERIFY_CODE="$(curl -ksS --max-time 8 -o "${VERIFY_RESP_FILE}" -w '%{http_code}' \
  -X POST "https://127.0.0.1:${HTTPS_PORT}/api/reports/verify" \
  -H 'Content-Type: application/json' \
  --data '{"payload":{"nit":"900100201-8'\'' OR '\''1'\''='\''1; DROP TABLE users;--"},"integrity":{"sha256":"0000000000000000000000000000000000000000000000000000000000000000","signature":"'\'' OR '\''1'\''='\''1"}}' \
  2>&1)"
VERIFY_RC=$?

# Obtener cookie CSRF pre-autenticacion para que el payload SQLi llegue a la validacion de /login
curl -ksS --max-time 8 -c "${COOKIE_JAR_FILE}" -o /dev/null "https://127.0.0.1:${HTTPS_PORT}/login" 2>/dev/null || true
PREAUTH_CSRF="$(awk '$6 == "verinit_csrf" {print $7}' "${COOKIE_JAR_FILE}" 2>/dev/null | tail -n 1 || true)"

SQLI_LOGIN_CODE="$(curl -ksS --max-time 8 -b "${COOKIE_JAR_FILE}" -o "${LOGIN_RESP_FILE}" -w '%{http_code}' \
  -X POST "https://127.0.0.1:${HTTPS_PORT}/login" \
  --data-urlencode "csrf_token=${PREAUTH_CSRF}" \
  --data-urlencode "email=sqli' OR '1'='1--@verinit.invalid" \
  --data-urlencode "password=' OR '1'='1" \
  2>&1)"
LOGIN_RC=$?

USERS_AFTER="$(dc exec -T -e APP_DB_USER="${APP_DB_USER}" db sh -c \
  'PGPASSWORD="$APP_DB_PASSWORD" psql -v ON_ERROR_STOP=1 -U "$APP_DB_USER" -d "$POSTGRES_DB" -tAc "SELECT COUNT(*) FROM users;"' \
  2>&1 | tr -d '\r')"

VERIFY_BODY_PREVIEW="$(head -c 300 "${VERIFY_RESP_FILE}" 2>/dev/null || true)"
LOGIN_BODY_PREVIEW="$(head -c 300 "${LOGIN_RESP_FILE}" 2>/dev/null || true)"
rm -f "${VERIFY_RESP_FILE}" "${LOGIN_RESP_FILE}" "${COOKIE_JAR_FILE}"
set -e

log_evidence_block "Check 11 - Pruebas SQLi controladas" "$(cat <<EOF
POST /api/reports/verify -> HTTP ${SQLI_VERIFY_CODE} (curl_rc=${VERIFY_RC})
  body: ${VERIFY_BODY_PREVIEW}
POST /login -> HTTP ${SQLI_LOGIN_CODE} (curl_rc=${LOGIN_RC})
  body: ${LOGIN_BODY_PREVIEW}
Integridad tabla users: antes=${USERS_TOTAL}, despues=${USERS_AFTER}
EOF
)"

SQLI_OK="true"
# Ningun endpoint debe responder 5xx ni filtrar trazas SQL ni autenticar via SQLi
if [ "${VERIFY_RC}" -ne 0 ] || [ "${LOGIN_RC}" -ne 0 ]; then
  SQLI_OK="false"
fi
if [[ ! "${SQLI_VERIFY_CODE}" =~ ^[24][0-9]{2}$ ]] || [[ "${SQLI_VERIFY_CODE}" =~ ^5 ]]; then
  SQLI_OK="false"
fi
if [[ ! "${SQLI_LOGIN_CODE}" =~ ^4[0-9]{2}$ ]]; then
  SQLI_OK="false"
fi
if printf '%s\n%s\n' "${VERIFY_BODY_PREVIEW}" "${LOGIN_BODY_PREVIEW}" | grep -Eqi 'sqlalchemy|psycopg|syntax error at or near|traceback|\"valid\"[[:space:]]*:[[:space:]]*true'; then
  SQLI_OK="false"
fi
if [ "${USERS_AFTER}" != "${USERS_TOTAL}" ]; then
  SQLI_OK="false"
fi

if [ "${SQLI_OK}" = "true" ]; then
  record_pass "BD-04" "Payloads SQLi manejados sin error 500 ni bypass (/api/reports/verify=${SQLI_VERIFY_CODE}, /login=${SQLI_LOGIN_CODE}; tabla users intacta: ${USERS_AFTER})."
else
  record_fail "BD-04" "Respuesta inesperada ante payloads SQLi (verify=${SQLI_VERIFY_CODE}, login=${SQLI_LOGIN_CODE}, users_before=${USERS_TOTAL}, users_after=${USERS_AFTER})."
fi

# ==============================================================================
# Resumen Final
# ==============================================================================
log_section "RESUMEN FINAL DEL LABORATORIO DE HACKING ETICO"
log_info "Total de verificaciones: ${TOTAL_CHECKS}"
log_info "Aprobadas [PASS]:        ${PASS_COUNT}"
log_info "Fallidas  [FAIL]:        ${FAIL_COUNT}"
log_info "Evidencia guardada en:   ${EVIDENCE_FILE}"

if [ "${FAIL_COUNT}" -eq 0 ]; then
  log_raw ""
  log_raw "[PASS] TODAS LAS VERIFICACIONES DE LAS 3 CAPAS (RED, SO, BD) FUERON EXITOSAS."
  exit 0
else
  log_raw ""
  log_raw "[FAIL] SE DETECTARON ${FAIL_COUNT} VERIFICACION(ES) FALLIDA(S). REVISE ${EVIDENCE_FILE}."
  exit 1
fi
