#!/usr/bin/env bash
# =============================================================================
# VeriNIT - Restauracion desde respaldo cifrado AES-256-GCM (RNF-22, RNF-23)
# =============================================================================
# Descifra el respaldo en memoria via pipe (`app.core.crypto decrypt-stream`)
# sin dejar archivos .sql planos en disco y lo restaura en PostgreSQL.
#
# Uso:
#   ./scripts/restore.sh [ruta_respaldo.sql.enc] [target_db]
#   TARGET_DB=verinit_restore_test ./scripts/restore.sh backups/verinit_....sql.enc
#   make restore BACKUP_FILE=backups/verinit_....sql.enc

set -euo pipefail
umask 077

INITIAL_PWD="${PWD}"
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
TARGET_DB="${2:-${TARGET_DB:-${POSTGRES_DB}}}"

if ! [[ "${TARGET_DB}" =~ ^[A-Za-z_][A-Za-z0-9_]{0,62}$ ]]; then
  echo "[ERROR] Nombre de base destino invalido en TARGET_DB: '${TARGET_DB}'." >&2
  exit 1
fi

RAW_BACKUP_ARG="${1:-}"
BACKUP_FILE=""

if [[ -n "${RAW_BACKUP_ARG}" ]]; then
  if [[ "${RAW_BACKUP_ARG}" = /* ]]; then
    BACKUP_FILE="${RAW_BACKUP_ARG}"
  elif [[ -f "${INITIAL_PWD}/${RAW_BACKUP_ARG}" ]]; then
    BACKUP_FILE="${INITIAL_PWD}/${RAW_BACKUP_ARG}"
  else
    BACKUP_FILE="${ROOT_DIR}/${RAW_BACKUP_ARG}"
  fi
else
  # Seleccionar el respaldo cifrado mas reciente en backups/
  if [[ -d "${BACKUP_DIR}" ]]; then
    BACKUP_FILE="$(find "${BACKUP_DIR}" -maxdepth 1 -type f -name '*.sql.enc' -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -n 1 | cut -d' ' -f2- || true)"
  fi
fi

if [[ -z "${BACKUP_FILE}" || ! -f "${BACKUP_FILE}" || ! -r "${BACKUP_FILE}" ]]; then
  echo "[ERROR] No se encontro un archivo de respaldo cifrado legible (.sql.enc)." >&2
  echo "        Genera uno primero con: make backup" >&2
  exit 1
fi

cd "${ROOT_DIR}"

# Si la base destino no existe (ej. verinit_restore_test en pruebas RNF-22), crearla limpia
DB_EXISTS="$(docker compose exec -T db psql \
  -U "${POSTGRES_ADMIN_USER}" \
  -d postgres \
  -tAc "SELECT 1 FROM pg_database WHERE datname = '${TARGET_DB}'" | tr -d '[:space:]')"

if [[ "${DB_EXISTS}" != "1" ]]; then
  echo "[INFO] Creando base de datos limpia '${TARGET_DB}'..." >&2
  docker compose exec -T db psql \
    -v ON_ERROR_STOP=1 \
    -U "${POSTGRES_ADMIN_USER}" \
    -d postgres \
    -c "CREATE DATABASE \"${TARGET_DB}\";" >/dev/null
fi

echo "[INFO] Descifrando y restaurando '${BACKUP_FILE}' en base '${TARGET_DB}' (sin archivos .sql temporales)..." >&2

# AES-256-GCM valida autenticidad completa antes de emitir bytes a stdout;
# cualquier alteracion aborta antes de tocar la base de datos.
docker compose exec -T app python -m app.core.crypto decrypt-stream < "${BACKUP_FILE}" \
  | docker compose exec -T db psql \
    -v ON_ERROR_STOP=1 \
    -U "${POSTGRES_ADMIN_USER}" \
    -d "${TARGET_DB}" >/dev/null

# Resumen de verificacion basica post-restauracion (sin exponer datos sensibles)
COUNTS="$(docker compose exec -T db psql \
  -U "${POSTGRES_ADMIN_USER}" \
  -d "${TARGET_DB}" \
  -tAc "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM reports), (SELECT count(*) FROM audit_logs);" \
  | tr -d '[:space:]')"

IFS='|' read -r USERS_COUNT REPORTS_COUNT AUDIT_COUNT <<< "${COUNTS}"
echo "[OK] Restauracion completada en '${TARGET_DB}' (users=${USERS_COUNT:-0}, reports=${REPORTS_COUNT:-0}, audit_logs=${AUDIT_COUNT:-0})."
