#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECRETS_DIR="${ROOT_DIR}/secrets"
ENV_FILE="${ROOT_DIR}/.env"

echo "============================================================"
echo "  VeriNIT - Inicializacion criptografica y de entorno"
echo "============================================================"

if ! command -v openssl >/dev/null 2>&1; then
  echo "[ERROR] OpenSSL es requerido para generar certificados TLS y llaves Ed25519."
  exit 1
fi

mkdir -p "${SECRETS_DIR}"
chmod 700 "${SECRETS_DIR}"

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
  chmod 600 "${SECRETS_DIR}/tls.key"
  chmod 644 "${SECRETS_DIR}/tls.crt"
else
  echo "[1/3] Certificados TLS existentes detectados en secrets/ (se conservan)."
  chmod 600 "${SECRETS_DIR}/tls.key"
  chmod 644 "${SECRETS_DIR}/tls.crt"
fi

# 2. Par de llaves Ed25519 para firma digital de informes (RNF-10)
if [ ! -f "${SECRETS_DIR}/ed25519_private.pem" ] || [ ! -f "${SECRETS_DIR}/ed25519_public.pem" ]; then
  echo "[2/3] Generando par de llaves Ed25519 para firma de informes..."
  openssl genpkey -algorithm ED25519 -out "${SECRETS_DIR}/ed25519_private.pem" >/dev/null 2>&1
  openssl pkey -in "${SECRETS_DIR}/ed25519_private.pem" -pubout -out "${SECRETS_DIR}/ed25519_public.pem" >/dev/null 2>&1
  chmod 600 "${SECRETS_DIR}/ed25519_private.pem"
  chmod 644 "${SECRETS_DIR}/ed25519_public.pem"
else
  echo "[2/3] Llaves Ed25519 existentes detectadas en secrets/ (se conservan)."
  chmod 600 "${SECRETS_DIR}/ed25519_private.pem"
  chmod 644 "${SECRETS_DIR}/ed25519_public.pem"
fi

if [ "${HOST_UID}" -eq 0 ]; then
  chown -R "${APP_UID}:${APP_GID}" "${SECRETS_DIR}"
fi

# 3. Generacion de archivo .env seguro (si no existe)
if [ ! -f "${ENV_FILE}" ]; then
  echo "[3/3] Generando archivo .env con secretos aleatorios..."
  PG_ADMIN_PASS="$(openssl rand -hex 20)"
  PG_APP_PASS="$(openssl rand -hex 20)"
  SECRET_KEY="$(openssl rand -hex 32)"
  TOTP_ENC_KEY="$(openssl rand -hex 32)"
  OAUTH_SECRET="$(openssl rand -hex 24)"

  cat > "${ENV_FILE}" <<EOF
APP_ENV=production
APP_NAME=VeriNIT
PUBLIC_BASE_URL=https://localhost:8443
HTTP_PORT=8080
HTTPS_PORT=8443

APP_UID=${APP_UID}
APP_GID=${APP_GID}

POSTGRES_DB=verinit
POSTGRES_ADMIN_USER=verinit_admin
POSTGRES_ADMIN_PASSWORD=${PG_ADMIN_PASS}
APP_DB_USER=verinit_app
APP_DB_PASSWORD=${PG_APP_PASS}

SECRET_KEY=${SECRET_KEY}
TOTP_ENCRYPTION_KEY=${TOTP_ENC_KEY}

TLS_CERT_PATH=/app/secrets/tls.crt
TLS_KEY_PATH=/app/secrets/tls.key
ED25519_PRIVATE_KEY_PATH=/app/secrets/ed25519_private.pem
ED25519_PUBLIC_KEY_PATH=/app/secrets/ed25519_public.pem

OAUTH_PROVIDER=local_idp
OAUTH_CLIENT_ID=verinit-local-client
OAUTH_CLIENT_SECRET=${OAUTH_SECRET}
OAUTH_REDIRECT_URI=https://localhost:8443/auth/oauth/callback

DEMO_OUTBOX=true

RATE_LIMIT_LOGIN_MAX=5
RATE_LIMIT_QUERY_MAX=10
RATE_LIMIT_WINDOW_SECONDS=60
MAX_REQUEST_BODY_BYTES=524288
PASSWORD_RESET_TTL_MINUTES=15
CAPTCHA_TTL_SECONDS=180
LOCKOUT_MAX_ATTEMPTS=5
LOCKOUT_MINUTES=15
EOF
  chmod 600 "${ENV_FILE}"
else
  echo "[3/3] Archivo .env existente detectado (se conserva sin sobrescribir)."
  chmod 600 "${ENV_FILE}"
fi

echo ""
echo "[OK] Configuracion completada."
echo "     - TLS cert:        secrets/tls.crt"
echo "     - TLS key (600):   secrets/tls.key"
echo "     - Ed25519 (600):   secrets/ed25519_private.pem"
echo "     - Ed25519 pub:     secrets/ed25519_public.pem"
echo "     - Entorno (600):   .env (APP_UID=${APP_UID}, APP_GID=${APP_GID})"
echo ""
echo "Siguiente paso: docker compose up -d --build"
