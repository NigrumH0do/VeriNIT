#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECRETS_DIR="${ROOT_DIR}/secrets"
ENV_FILE="${ROOT_DIR}/.env"

echo "============================================================"
echo "  VeriNIT - Inicializacion criptografica y de entorno"
echo "============================================================"

if ! command -v openssl >/dev/null 2>&1; then
  echo "[ERROR] OpenSSL es requerido para generar certificados TLS y llaves criptograficas."
  exit 1
fi

mkdir -p "${SECRETS_DIR}" "${ROOT_DIR}/backups" "${ROOT_DIR}/evidence" "${ROOT_DIR}/docs"
chmod 700 "${SECRETS_DIR}" "${ROOT_DIR}/backups"

HOST_UID="$(id -u)"
HOST_GID="$(id -g)"
if [ "${HOST_UID}" -eq 0 ]; then
  APP_UID=10001
  APP_GID=10001
else
  APP_UID="${HOST_UID}"
  APP_GID="${HOST_GID}"
fi

# 1. Certificado TLS autofirmado (RSA 2048, SHA-256, SAN localhost + 127.0.0.1)
if [ ! -f "${SECRETS_DIR}/tls.key" ] || [ ! -f "${SECRETS_DIR}/tls.crt" ]; then
  echo "[1/3] Generando certificado TLS autofirmado (TLS 1.2/1.3)..."
  openssl req -x509 -nodes -newkey rsa:2048 -sha256 -days 365 \
    -keyout "${SECRETS_DIR}/tls.key" \
    -out "${SECRETS_DIR}/tls.crt" \
    -subj "/C=CO/ST=Bogota/L=Bogota/O=VeriNIT Security/OU=AppSec/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    >/dev/null 2>&1
fi
chmod 600 "${SECRETS_DIR}/tls.key"
chmod 644 "${SECRETS_DIR}/tls.crt"

# 2. Par de llaves Ed25519 para firma de informes y tokens (RNF-16)
if [ ! -f "${SECRETS_DIR}/ed25519_private.pem" ] || [ ! -f "${SECRETS_DIR}/ed25519_public.pem" ]; then
  echo "[2/3] Generando par de llaves Ed25519..."
  openssl genpkey -algorithm ED25519 -out "${SECRETS_DIR}/ed25519_private.pem" >/dev/null 2>&1
  openssl pkey -in "${SECRETS_DIR}/ed25519_private.pem" -pubout -out "${SECRETS_DIR}/ed25519_public.pem" >/dev/null 2>&1
fi
chmod 600 "${SECRETS_DIR}/ed25519_private.pem"
chmod 644 "${SECRETS_DIR}/ed25519_public.pem"

if [ "${HOST_UID}" -eq 0 ]; then
  chown -R "${APP_UID}:${APP_GID}" "${SECRETS_DIR}"
fi

# 3. Generacion de .env seguro (con claves separadas para AES-256-GCM y Blind Index)
if [ ! -f "${ENV_FILE}" ] || ! grep -q "ENCRYPTION_KEYS_JSON" "${ENV_FILE}"; then
  echo "[3/3] Generando archivo .env con secretos criptograficos aleatorios..."
  PG_ADMIN_PASS="$(openssl rand -hex 20)"
  PG_APP_PASS="$(openssl rand -hex 20)"
  REDIS_PASS="$(openssl rand -hex 20)"
  SECRET_KEY="$(openssl rand -hex 32)"
  ENC_KEY_V1="$(openssl rand -hex 32)"
  BLIND_IDX_KEY="$(openssl rand -hex 32)"
  OAUTH_SECRET="$(openssl rand -hex 24)"

  cat > "${ENV_FILE}" <<EOF
APP_ENV=production
APP_DEBUG=false
APP_NAME=VeriNIT
PUBLIC_BASE_URL=https://localhost
CORS_ALLOWED_ORIGINS=https://localhost

APP_UID=${APP_UID}
APP_GID=${APP_GID}

MODSEC_RULE_ENGINE=On

POSTGRES_DB=verinit
POSTGRES_ADMIN_USER=verinit_admin
POSTGRES_ADMIN_PASSWORD=${PG_ADMIN_PASS}
APP_DB_USER=verinit_app
APP_DB_PASSWORD=${PG_APP_PASS}

REDIS_PASSWORD=${REDIS_PASS}

SECRET_KEY=${SECRET_KEY}
ACTIVE_ENCRYPTION_KEY_ID=v1
ENCRYPTION_KEYS_JSON={"v1":"${ENC_KEY_V1}"}
BLIND_INDEX_KEY=${BLIND_IDX_KEY}

ED25519_PRIVATE_KEY_PATH=/app/secrets/ed25519_private.pem
ED25519_PUBLIC_KEY_PATH=/app/secrets/ed25519_public.pem

OAUTH_PROVIDER=local_idp
OAUTH_CLIENT_ID=verinit-local-client
OAUTH_CLIENT_SECRET=${OAUTH_SECRET}
OAUTH_REDIRECT_URI=https://localhost/auth/oauth/callback

DEMO_OUTBOX=true
CAPTCHA_TEST_MODE=false
CAPTCHA_TEST_TOKEN=verinit-test-captcha-pass

PASSWORD_MIN_LENGTH=12
ACCESS_TOKEN_TTL_MINUTES=15
PASSWORD_RESET_TTL_MINUTES=15
LOCKOUT_MAX_ATTEMPTS=5
LOCKOUT_IP_MAX_ATTEMPTS=20
LOCKOUT_MINUTES=15
RATE_LIMIT_USER_QUERIES_PER_MIN=10
RATE_LIMIT_IP_PER_MIN=60
RATE_LIMIT_WINDOW_SECONDS=60
MAX_REQUEST_BODY_BYTES=1048576
OUTBOUND_TIMEOUT_SECONDS=10
OUTBOUND_MAX_CONCURRENT=5
OUTBOUND_MAX_RESPONSE_BYTES=5242880
OFAC_MAX_RESPONSE_BYTES=52428800
CAPTCHA_TTL_SECONDS=180
SECURITY_EVENT_ALERT_THRESHOLD=10
SECURITY_EVENT_ALERT_WINDOW_MINUTES=5

SOURCES_MODE=live
SOURCE_CACHE_TTL_SECONDS=3600
SOURCE_MAX_STALE_SECONDS=86400
OFAC_SYNC_INTERVAL_HOURS=12
EOF
fi
chmod 600 "${ENV_FILE}"

echo ""
echo "[OK] Inicializacion completada (permisos 600 en .env y llaves privadas)."
echo "Siguiente paso: make up"
