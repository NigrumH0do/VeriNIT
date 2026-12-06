#!/usr/bin/env bash
# =============================================================================
# VeriNIT - Respaldo cifrado de PostgreSQL con AES-256-GCM (RNF-22, RNF-23)
# =============================================================================
# Genera un volcado completo de PostgreSQL (--clean --if-exists) cifrado al
# vuelo mediante `app.core.crypto encrypt-stream` sin escribir SQL en claro a
# disco. Verifica que el archivo resultante no contenga SQL ni NITs planos.

set -euo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.env"
BACKUP_DIR="${BACKUP_DIR:-${ROOT_DIR}/backups}"

load_env_safe() {
  local env_file="$1"
  while IFS= read -r line || [[ -n "${line}" ]]; do
    [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
    [[ "${line}" != *=* ]] && continue
    local key="${line%%=*}"
    local val="${line#*=}"
    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]*}"}"
    [[ "${key}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    val="${val%$'\r'}"
    if [[ "${val}" =~ ^\'(.*)\'$ ]]; then
      val="${BASH_REMATCH[1]}"
    elif [[ "${val}" =~ ^\"(.*)\"$ ]]; then
      val="${BASH_REMATCH[1]}"
    fi
    if [[ -z "${!key+x}" ]]; then
      export "${key}=${val}"
    fi
  done < "${env_file}"
}

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "[ERROR] No se encontro ${ENV_FILE}. Ejecuta primero ./scripts/setup.sh" >&2
  exit 1
fi

load_env_safe "${ENV_FILE}"

POSTGRES_DB="${POSTGRES_DB:-verinit}"
POSTGRES_ADMIN_USER="${POSTGRES_ADMIN_USER:-verinit_admin}"

if ! [[ "${POSTGRES_DB}" =~ ^[A-Za-z_][A-Za-z0-9_]{0,62}$ ]]; then
  echo "[ERROR] Nombre de base de datos invalido en POSTGRES_DB." >&2
  exit 1
fi

mkdir -p "${BACKUP_DIR}"
chmod 700 "${BACKUP_DIR}"

TIMESTAMP="$(date -u +%Y%m%d_%H%M%S)"
if [[ -n "${1:-}" ]]; then
  if [[ "$1" = /* ]]; then
    BACKUP_FILE="$1"
  else
    BACKUP_FILE="${PWD}/$1"
  fi
  mkdir -p "$(dirname "${BACKUP_FILE}")"
else
  BACKUP_FILE="${BACKUP_DIR}/verinit_${TIMESTAMP}.sql.enc"
fi

TMP_ENC="${BACKUP_FILE}.tmp.$$"
cleanup() {
  rm -f "${TMP_ENC}"
}
trap cleanup EXIT

cd "${ROOT_DIR}"

echo "[INFO] Generando respaldo cifrado AES-256-GCM de la base '${POSTGRES_DB}'..." >&2

# Flujo directo en memoria (pipe): ningun archivo .sql en texto plano toca el disco
docker compose exec -T db pg_dump \
  -U "${POSTGRES_ADMIN_USER}" \
  -d "${POSTGRES_DB}" \
  --clean \
  --if-exists \
  | docker compose exec -T app python -m app.core.crypto encrypt-stream \
  > "${TMP_ENC}"

if [[ ! -s "${TMP_ENC}" ]]; then
  echo "[ERROR] El respaldo cifrado resulto vacio." >&2
  exit 1
fi

chmod 600 "${TMP_ENC}"

# Verificacion de confidencialidad en reposo (RNF-23): cero SQL plano ni NITs legibles
if LC_ALL=C grep -a -q -iE "(CREATE TABLE|INSERT INTO|COPY public\.|BEGIN PRIVATE KEY)" "${TMP_ENC}"; then
  echo "[ERROR] Verificacion fallida: se detecto contenido SQL o secreto en texto plano." >&2
  rm -f "${TMP_ENC}"
  exit 1
fi

if LC_ALL=C grep -a -q -E '(^|[^0-9])[0-9]{9}-[0-9]([^0-9]|$)' "${TMP_ENC}"; then
  echo "[ERROR] Verificacion fallida: se detecto un posible NIT en texto plano en el respaldo." >&2
  rm -f "${TMP_ENC}"
  exit 1
fi

mv -f "${TMP_ENC}" "${BACKUP_FILE}"
chmod 600 "${BACKUP_FILE}"

FILE_BYTES="$(wc -c < "${BACKUP_FILE}" | tr -d '[:space:]')"
echo "[OK] Respaldo cifrado verificado (${FILE_BYTES} bytes, permisos 600)." >&2
echo "${BACKUP_FILE}"
