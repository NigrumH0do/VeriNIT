# Guía de Laboratorio de Hacking Ético y Auditoría de Seguridad — VeriNIT

> [!CAUTION]
> **AVISO ÉTICO Y LEGAL — ALCANCE ESTRICTAMENTE CONTROLADO**
>
> Esta guía y sus scripts asociados están diseñados **EXCLUSIVAMENTE para ejecutarse sobre el entorno Docker local de VeriNIT** (`127.0.0.1` / `localhost`, contenedores `verinit-app` y `verinit-db`) con fines académicos, formativos y de verificación defensiva.
>
> **Queda estrictamente prohibido** ejecutar escaneos de puertos, pruebas de inyección o auditorías técnicas contra servidores, redes o aplicaciones de terceros sin autorización previa y expresa por escrito (en Colombia, el acceso abusivo y la obstaculización ilegítima están tipificados en la Ley 1273 de 2009). Todas las pruebas descritas en este laboratorio son **100 % no destructivas** y verifican controles reales implementados en la plataforma.

---

## 1. Objetivo y Alcance del Laboratorio

El propósito de este laboratorio reproducible es validar empíricamente, desde la perspectiva de un auditor de seguridad (caja blanca y caja gris), los mecanismos de defensa en profundidad de **VeriNIT** en las **tres capas obligatorias de evaluación**:

1. **Capa 1 — Red y Transporte:** aislamiento de servicios internos, redirección forzada HTTP → HTTPS, endurecimiento TLS 1.2/1.3 (rechazo de TLS 1.0/1.1) y cabeceras HTTP de seguridad (HSTS, CSP estricta sin CDNs, `X-Frame-Options`, `X-Content-Type-Options`, cookies endurecidas).
2. **Capa 2 — Sistema Operativo y Contenedor:** principio de mínimo privilegio en contenedores Linux (usuario no-root `verinit`), protección de material criptográfico en disco (`chmod 600`), eliminación de capacidades del kernel (`cap_drop: ALL`, `no-new-privileges`) y sistema de archivos de solo lectura (`read_only: true`).
3. **Capa 3 — Base de Datos (PostgreSQL 16):** segregación y mínimo privilegio del rol de aplicación (`verinit_app`), inmutabilidad de la bitácora forense (`audit_logs` vía permisos y triggers), resistencia a inyección SQL (SQLi) y almacenamiento criptográfico seguro en reposo (Argon2id y AES-256-GCM).

### Prerrequisitos del Entorno Local

Antes de iniciar las pruebas, asegúrese de haber inicializado los secretos y levantado ambos contenedores desde la raíz del proyecto:

```bash
./scripts/setup.sh
docker compose up -d --build
docker compose ps
```

Herramientas utilizadas en el host: `docker`, `curl`, `openssl`, `python3` y (opcionalmente) `nmap`.

---

## 2. Capa 1: Red y Transporte (TLS / Puertos / Aislamiento)

### 2.1 Escaneo de puertos locales y verificación de aislamiento de PostgreSQL

La base de datos PostgreSQL (`verinit-db`, puerto `5432`) debe residir **exclusivamente** en la red interna de Docker (`verinit_internal` con `internal: true`) y nunca quedar expuesta en la interfaz del host.

**Comando (con `nmap`):**

```bash
nmap -Pn -sT -p 5432,8080,8443 127.0.0.1
```

**Alternativa sin `nmap` (socket TCP con Python 3 + inspección Docker):**

```bash
python3 -c '
import socket
for port in (5432, 8080, 8443):
    s = socket.socket()
    s.settimeout(2)
    rc = s.connect_ex(("127.0.0.1", port))
    print(f"127.0.0.1:{port} ->", "OPEN" if rc == 0 else "CLOSED")
    s.close()
'
docker port verinit-db
```

**Salida esperada:**

```text
PORT     STATE  SERVICE
5432/tcp closed postgresql
8080/tcp open   http-proxy
8443/tcp open   https-alt
```

Y `docker port verinit-db` debe devolver una salida **completamente vacía**, confirmando que el puerto `5432` no tiene mapeo hacia el host.

---

### 2.2 Verificación de redirección HTTP (8080) → HTTPS (8443)

Todo tráfico en texto plano hacia el puerto `8080` debe ser redirigido de forma permanente (`301`) al servicio HTTPS en `8443`.

**Comando:**

```bash
curl -I http://localhost:8080/
```

**Salida esperada:**

```http
HTTP/1.1 301 Moved Permanently
location: https://localhost:8443/
...
```

---

### 2.3 Auditoría TLS con `openssl s_client` (TLS 1.2/1.3 vs TLS 1.0/1.1)

VeriNIT habilita exclusivamente **TLS 1.2 y TLS 1.3** y deshabilita protocolos obsoletos vulnerables (`TLS 1.0` y `TLS 1.1`).

**1. Confirmar aceptación de TLS 1.2 / TLS 1.3:**

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost </dev/null 2>&1 | grep -E "Protocol|Cipher|New, TLS"
openssl s_client -connect 127.0.0.1:8443 -servername localhost -tls1_2 </dev/null 2>&1 | grep -E "Protocol|Cipher|New, TLS"
```

**Salida esperada:**

```text
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol  : TLSv1.3
Cipher    : TLS_AES_256_GCM_SHA384
```

**2. Confirmar rechazo explícito de TLS 1.0 (`-tls1`) y TLS 1.1 (`-tls1_1`):**

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost -tls1 </dev/null
echo "Exit code TLS 1.0: $?"

openssl s_client -connect 127.0.0.1:8443 -servername localhost -tls1_1 </dev/null
echo "Exit code TLS 1.1: $?"
```

> [!NOTE]
> En sistemas con **OpenSSL 3** (como Ubuntu 24.04), la política predeterminada del cliente ya bloquea TLS 1.0/1.1 (`no protocols available`) devolviendo código de salida distinto de `0`. Para forzar al cliente a enviar el `ClientHello` legado y comprobar que **el servidor VeriNIT rechaza explícitamente el handshake**, ejecute:
>
> ```bash
> openssl s_client -connect 127.0.0.1:8443 -servername localhost -tls1 -cipher 'ALL:@SECLEVEL=0' </dev/null
> openssl s_client -connect 127.0.0.1:8443 -servername localhost -tls1_1 -cipher 'ALL:@SECLEVEL=0' </dev/null
> ```

**Salida esperada (rechazo en ambos protocolos):**

```text
... error:...:tlsv1 alert protocol version ... (o "no protocols available")
Cipher is (NONE)
Exit code TLS 1.0: 1
Exit code TLS 1.1: 1
```

---

### 2.4 Inspección de cabeceras de seguridad y atributos de cookies

Se inspeccionan las respuestas HTTPS para validar la política CSP 100 % offline (cero CDNs), HSTS, protección anti-clickjacking y atributos seguros en cookies.

**Comando:**

```bash
curl -k -sS -D - -o /dev/null https://localhost:8443/login
```

**Salida esperada (cabeceras críticas presentes):**

```http
HTTP/1.1 200 OK
strict-transport-security: max-age=31536000; includeSubDomains
content-security-policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
x-frame-options: DENY
x-content-type-options: nosniff
referrer-policy: strict-origin-when-cross-origin
set-cookie: verinit_csrf=...; HttpOnly; Path=/; SameSite=lax; Secure
```

*(Tras iniciar sesión, la cookie `verinit_session` incluye igualmente `HttpOnly; Secure; SameSite=Lax`, evitando su lectura por JavaScript y su transmisión por HTTP sin cifrar).*

---

## 3. Capa 2: Sistema Operativo y Contenedor

### 3.1 Verificación de ejecución como usuario no-root

El contenedor de aplicación `verinit-app` debe ejecutar el proceso web con el usuario sin privilegios `verinit` (nunca `root` / `uid=0`).

**Comando:**

```bash
docker compose exec app id
```

**Salida esperada:**

```text
uid=1000(verinit) gid=1000(verinit) groups=1000(verinit)
```

*(El UID/GID numérico coincide con `APP_UID`/`APP_GID` configurado por `./scripts/setup.sh`, siempre distinto de `0`).*

---

### 3.2 Verificación de permisos `600` sobre llaves privadas y `.env`

Las llaves privadas TLS y Ed25519, así como el archivo `.env` con credenciales y secretos de cifrado, solo deben ser legibles y modificables por su propietario (`600` / `-rw-------`).

**Comando:**

```bash
ls -la .env secrets/tls.key secrets/ed25519_private.pem
stat -c '%a %n' .env secrets/tls.key secrets/ed25519_private.pem
```

**Salida esperada:**

```text
600 .env
600 secrets/tls.key
600 secrets/ed25519_private.pem
```

---

### 3.3 Inspección de capacidades Linux (`CapEff`) y sistema de archivos de solo lectura (`read_only: true`)

VeriNIT aplica `cap_drop: ALL`, `no-new-privileges:true` y `read_only: true` en `docker-compose.yml`, restringiendo escritura únicamente a un montaje temporal `/tmp` en `tmpfs` (`noexec,nosuid`).

**Comandos:**

```bash
# 1. Verificar capacidades efectivas del proceso PID 1 y bandera NoNewPrivs
docker compose exec app python3 -c "
for line in open('/proc/1/status'):
    if line.startswith(('CapEff:', 'CapPrm:', 'NoNewPrivs:')):
        print(line.strip())
"

# 2. Intentar escribir en el filesystem raiz de la aplicacion (debe fallar)
docker compose exec app touch /app/test_ro
```

**Salida esperada:**

```text
NoNewPrivs:	1
CapPrm:	0000000000000000
CapEff:	0000000000000000
```

Y para el intento de escritura en `/app/test_ro`:

```text
touch: cannot touch '/app/test_ro': Read-only file system
```

---

## 4. Capa 3: Base de Datos (PostgreSQL 16)

### 4.1 Auditoría de privilegios del rol `verinit_app`

La aplicación **no** se conecta como `postgres` ni como `verinit_admin`; utiliza exclusivamente el rol `verinit_app`, creado con `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT` y sin permiso `CREATE` sobre el esquema `public`.

**Comando:**

```bash
docker compose exec db sh -c 'PGPASSWORD="$APP_DB_PASSWORD" psql -U verinit_app -d "$POSTGRES_DB" -c "\du verinit_app" -c "SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolinherit FROM pg_roles WHERE rolname = '\''verinit_app'\'';"'
```

**Salida esperada:**

```text
   rolname   | rolsuper | rolcreatedb | rolcreaterole | rolinherit
-------------+----------+-------------+---------------+------------
 verinit_app | f        | f           | f             | f
(1 row)
```

---

### 4.2 Prueba de inmutabilidad en `audit_logs` (Permisos + Triggers)

La tabla `audit_logs` almacena eventos de seguridad encadenados con SHA-256 (`prev_hash` → `entry_hash`). Su integridad frente a manipulación interna se protege en **dos niveles**:
1. Permisos SQL: `verinit_app` solo posee `SELECT, INSERT` sobre `audit_logs` (sin `UPDATE`, `DELETE` ni `TRUNCATE`).
2. Triggers de base de datos: `trg_audit_logs_immutable_row` (`BEFORE UPDATE OR DELETE`) y `trg_audit_logs_immutable_truncate` (`BEFORE TRUNCATE`) invocan `prevent_audit_log_mutation()`, bloqueando cualquier mutación incluso para usuarios privilegiados.

**Comandos (100 % no destructivos, envueltos en `BEGIN; ... ROLLBACK;`):**

```bash
# Intento de UPDATE como verinit_app
docker compose exec db sh -c 'PGPASSWORD="$APP_DB_PASSWORD" psql -v ON_ERROR_STOP=1 -U verinit_app -d "$POSTGRES_DB" -c "BEGIN; UPDATE audit_logs SET outcome = '\''FAILURE'\'' WHERE id = (SELECT id FROM audit_logs LIMIT 1); ROLLBACK;"'

# Intento de DELETE como verinit_app
docker compose exec db sh -c 'PGPASSWORD="$APP_DB_PASSWORD" psql -v ON_ERROR_STOP=1 -U verinit_app -d "$POSTGRES_DB" -c "BEGIN; DELETE FROM audit_logs WHERE id = (SELECT id FROM audit_logs LIMIT 1); ROLLBACK;"'

# Verificar triggers activos de inmutabilidad
docker compose exec db sh -c 'PGPASSWORD="$APP_DB_PASSWORD" psql -U verinit_app -d "$POSTGRES_DB" -c "SELECT tgname, tgenabled FROM pg_trigger WHERE tgrelid = '\''audit_logs'\''::regclass AND NOT tgisinternal ORDER BY tgname;"'
```

**Salida esperada:**

```text
ERROR:  permission denied for table audit_logs
```

Y para los triggers registrados:

```text
              tgname              | tgenabled
----------------------------------+-----------
 trg_audit_logs_immutable_row     | O
 trg_audit_logs_immutable_truncate| O
(2 rows)
```

---

### 4.3 Pruebas de Inyección SQL (SQLi) en consulta de NIT y endpoints

VeriNIT neutraliza la inyección SQL mediante **doble barrera**:
- Validación estricta de entrada en capa de aplicación (Pydantic v2 con `extra="forbid"` + validación estricta de formato NIT colombiano y dígito verificador DIAN módulo 11).
- Consultas parametrizadas con **SQLAlchemy 2.0 ORM** (nunca interpolación de cadenas SQL).

**Comandos reproducibles (payloads `' OR '1'='1` y `900100201-8; DROP TABLE users;--`):**

```bash
# 1. Payload SQLi contra verificacion publica de informes
curl -k -i -X POST https://127.0.0.1:8443/api/reports/verify \
  -H "Content-Type: application/json" \
  -d '{"payload":{"nit":"900100201-8'\'' OR '\''1'\''='\''1; DROP TABLE users;--"},"integrity":{"sha256":"0000000000000000000000000000000000000000000000000000000000000000","signature":"'\'' OR '\''1'\''='\''1"}}'

# 2. Payload SQLi contra el formulario de autenticacion (/login)
curl -k -i -X POST https://127.0.0.1:8443/login \
  --data-urlencode "email=sqli' OR '1'='1--@verinit.invalid" \
  --data-urlencode "password=' OR '1'='1"
```

*(Adicionalmente, con sesión iniciada en el dashboard web, ingresar `' OR '1'='1` o `900100201-8; DROP TABLE users;--` en el campo de consulta NIT es rechazado inmediatamente por el validador de NIT DIAN módulo 11 antes de tocar PostgreSQL, y el intento queda registrado en `audit_logs`).*

**Salida esperada:**
- Respuestas HTTP controladas (`400`, `403`, `422` o `200` con `"valid": false` en `/api/reports/verify`), **nunca** `500 Internal Server Error`.
- Ninguna fuga de trazas de SQLAlchemy/PostgreSQL en el cuerpo de respuesta.
- La tabla `users` permanece completamente intacta.

---

### 4.4 Verificación criptográfica en reposo (Argon2id + AES-256-GCM)

Las credenciales de usuario jamás se almacenan en texto plano ni con hashes débiles (MD5/SHA-1/SHA-256 sin sal). VeriNIT utiliza:
- **Argon2id** (`m=65536` [64 MiB], `t=3`, `p=4`, sal aleatoria de 16 bytes) para `users.password_hash`.
- **AES-256-GCM** (cifrado autenticado con nonce aleatorio de 12 bytes y etiqueta de 16 bytes, codificado en Base64 URL-safe) para `users.totp_secret_encrypted`.

**Comando:**

```bash
docker compose exec db sh -c 'PGPASSWORD="$APP_DB_PASSWORD" psql -U verinit_app -d "$POSTGRES_DB" -c "SELECT email, role, left(password_hash, 34) AS hash_prefix, totp_enabled, CASE WHEN totp_secret_encrypted IS NULL THEN '\''(sin 2FA)'\'' ELSE left(totp_secret_encrypted, 18) || '\''...'\'' END AS totp_cipher FROM users ORDER BY email;"'
```

**Salida esperada:**

```text
          email          | role  |            hash_prefix             | totp_enabled |     totp_cipher
-------------------------+-------+------------------------------------+--------------+---------------------
 admin@verinit.local     | admin | $argon2id$v=19$m=65536,t=3,p=4$... | f            | (sin 2FA)
 analista1@verinit.local | user  | $argon2id$v=19$m=65536,t=3,p=4$... | f            | (sin 2FA)
 analista2@verinit.local | user  | $argon2id$v=19$m=65536,t=3,p=4$... | f            | (sin 2FA)
```

*(Una vez que un usuario activa 2FA TOTP en `/profile`, `totp_secret_encrypted` muestra un ciphertext Base64 URL-safe de longitud ≥ 52 caracteres, nunca una semilla Base32 en claro).*

---

## 5. Recolección Automatizada de Evidencias

Para ejecutar las **11 verificaciones de las 3 capas** de manera automática, no destructiva y generar evidencia auditable en un solo comando:

```bash
./lab/run_lab_checks.sh
```

### Matriz de Verificaciones Automatizadas (`lab/run_lab_checks.sh`)

| ID | Capa | Control Verificado | Criterio de Éxito (`[PASS]`) |
| :--- | :--- | :--- | :--- |
| `RED-01` | Red | Aislamiento de PostgreSQL (`5432`) | Puerto `5432` cerrado en `127.0.0.1` (`python3` + `nmap`) y `docker port verinit-db` vacío |
| `RED-02` | Red | Redirección HTTP → HTTPS | `http://127.0.0.1:8080/` responde `301` hacia `https://...:8443/` |
| `RED-03` | Red | Endurecimiento TLS 1.2/1.3 | Acepta TLS 1.2/1.3 y rechaza explícitamente `-tls1` y `-tls1_1` |
| `RED-04` | Red | Cabeceras HTTP de seguridad | Presencia de `HSTS`, `CSP` (`default-src 'self'`), `X-Frame-Options: DENY` y `X-Content-Type-Options: nosniff` |
| `SO-01` | SO | Usuario no-root en contenedor | `verinit-app` ejecuta con `uid != 0` |
| `SO-02` | SO | Permisos de llaves privadas y `.env` | `secrets/tls.key`, `secrets/ed25519_private.pem` y `.env` tienen modo exacto `600` |
| `SO-03` | SO | Capacidades y rootfs inmutable | `CapEff=0000000000000000` (`cap_drop: ALL`) y escritura en `/app/test_ro` bloqueada (`read_only: true`) |
| `BD-01` | BD | Mínimo privilegio en PostgreSQL | Rol `verinit_app` con `rolsuper=f`, `rolcreatedb=f`, `rolcreaterole=f` |
| `BD-02` | BD | Inmutabilidad de `audit_logs` | `UPDATE` y `DELETE` como `verinit_app` fallan y triggers de inmutabilidad activos |
| `BD-03` | BD | Criptografía de credenciales | 100 % de `users.password_hash` inicia con `$argon2id$` y 0 secretos TOTP en texto plano |
| `BD-04` | BD | Resistencia a SQLi | Payloads SQLi en `/api/reports/verify` y `/login` sin HTTP `500`, sin bypass y tabla `users` intacta |

### Archivos de Evidencia para Entrega / Sustentación

1. **Evidencia del laboratorio de 3 capas:** `lab/evidence_latest.txt` (generado automáticamente por `./lab/run_lab_checks.sh`, sanitizado sin exponer contraseñas ni llaves privadas).
2. **Reporte de pruebas automatizadas de seguridad (`CP-SEG-01` a `CP-SEG-12`):** `reports/security_report.md` (generado por `./scripts/run_security_tests.sh`).
