# VeriNIT — Plataforma Segura de Verificación de Antecedentes Empresariales (NIT Colombia)

**VeriNIT** es una aplicación web monolítica endurecida en **Python 3.12 + FastAPI + Jinja2 (SSR) + PostgreSQL 16**, diseñada bajo principios de **Seguridad por Diseño (Security by Design)**, cumplimiento **OWASP Top 10** y **operación 100 % offline** (cero CDNs externos).

Permite consultar el perfil de riesgo empresarial por **NIT colombiano** (validado matemáticamente con algoritmo **DIAN módulo 11** sobre 5 fuentes oficiales simuladas: RUES, Rama Judicial, Procuraduría, Contraloría y Listas Restrictivas OFAC/ONU), emitir informes firmados digitalmente con **Ed25519 + SHA-256** y mantener una bitácora forense inmutable encadenada con **SHA-256** en PostgreSQL.

---

## 1. Arquitectura y Controles de Seguridad

La plataforma se despliega en **únicamente 2 servicios Docker Compose** (`app` y `db`) con segmentación estricta de red, privilegios mínimos a nivel de sistema operativo y base de datos, y criptografía moderna de extremo a extremo.

```mermaid
flowchart LR
    Client["Navegador / Cliente"] -->|"HTTP :8080 (301 Redirect)"| App["verinit-app (FastAPI + Jinja2 SSR)"]
    Client -->|"HTTPS :8443 (TLS 1.2 / 1.3)"| App

    subgraph PublicNet["Red Docker: verinit_public"]
        App
    end

    subgraph InternalNet["Red Docker: verinit_internal (internal: true)"]
        DB[("verinit-db (PostgreSQL 16)")]
    end

    App -->|"SQLAlchemy 2.0 ORM - rol verinit_app (:5432)"| DB
    Secrets["secrets/ (chmod 600, :ro)"] -.->|"TLS + Ed25519"| App
```

### Resumen de Endurecimiento por Capas

| Capa | Controles Implementados |
| :--- | :--- |
| **Red y Transporte** | Puerto `8080` redirige permanentemente (`301`) a HTTPS `8443`. **TLS 1.2 / 1.3 únicamente** (TLS 1.0 y TLS 1.1 deshabilitados). PostgreSQL (`5432`) **no expuesto al host**; aislado en red Docker `verinit_internal` (`internal: true`). |
| **Cabeceras y Web** | **CSP estricta 100 % offline** (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`), `HSTS`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, autoescape Jinja2 y límite de cuerpo HTTP `512 KB` (`413`). |
| **Sistema Operativo / Contenedor** | `verinit-app` corre como usuario no-root (`verinit`), `cap_drop: ALL`, `no-new-privileges:true`, filesystem raíz inmutable (`read_only: true`) con `/tmp` en `tmpfs` (`noexec,nosuid`). Permisos estrictos `600` sobre `secrets/tls.key`, `secrets/ed25519_private.pem` y `.env`. |
| **Aplicación y Criptografía** | Contraseñas con **Argon2id** (`m=65536, t=3, p=4`), secretos 2FA **TOTP (RFC 6238)** cifrados con **AES-256-GCM**, firma de informes con **Ed25519 + SHA-256**, sesiones opacas con cookies `HttpOnly; Secure; SameSite=Lax`, **OAuth 2.0 + PKCE (`S256`) + `state`**, CAPTCHA SVG local, Rate Limiting (`429`) y bloqueo por intentos fallidos. |
| **Base de Datos (PostgreSQL 16)** | Rol dedicado de mínimo privilegio `verinit_app` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`), **solo `SELECT, INSERT`** sobre `audit_logs` + triggers `trg_audit_logs_immutable_row` (`BEFORE UPDATE OR DELETE`) y `trg_audit_logs_immutable_truncate` (`BEFORE TRUNCATE`) que abortan cualquier alteración o borrado. |

---

## 2. Instalación y Arranque en 3 Pasos

### Prerrequisitos
- Docker y Docker Compose v2 (`docker compose`)
- OpenSSL, `curl` y `python3` (para inicialización y laboratorio de verificación)

### Arranque rápido

```bash
# Paso 1: Generar certificados TLS, llaves Ed25519 y archivo .env seguro (permisos 600)
./scripts/setup.sh

# Paso 2: Construir e iniciar los 2 servicios (verinit-app y verinit-db)
docker compose up -d --build

# Paso 3: Abrir en el navegador
#   https://localhost:8443
```

> **Nota sobre el certificado TLS local:** Al tratarse de un certificado autofirmado para `localhost` / `127.0.0.1`, el navegador mostrará una advertencia inicial; acéptela para continuar sobre HTTPS (TLS 1.2/1.3). Si accede a `http://localhost:8080`, será redirigido automáticamente (`301`) a `https://localhost:8443/`.

### Comandos útiles de operación

```bash
# Verificar estado de contenedores
docker compose ps

# Ver logs de la aplicación
docker compose logs -f app

# Detener entorno (conservando datos en volumen pgdata)
docker compose down

# Reiniciar desde cero (elimina volumen de BD y vuelve a ejecutar db/init.sql + seed)
docker compose down -v && docker compose up -d --build
```

---

## 3. Usuarios Demo

Al iniciar por primera vez, VeriNIT siembra de forma idempotente 3 usuarios con contraseñas hasheadas con **Argon2id** y 2 informes iniciales firmados con **Ed25519**:

| Correo electrónico | Contraseña | Rol | Datos iniciales y propósito en demostración |
| :--- | :--- | :---: | :--- |
| `admin@verinit.local` | `AdminVeriNIT#2026` | `admin` | Acceso completo al sistema y al panel de auditoría inmutable SHA-256 en `/admin/audit`. |
| `analista1@verinit.local` | `Analista1#VeriNIT26` | `user` | Posee 1 informe inicial firmado (NIT `900100201-8` 🟢). Útil para consultas, 2FA, verificación Ed25519 y prueba RBAC (`403` en `/admin/audit`). |
| `analista2@verinit.local` | `Analista2#VeriNIT26` | `user` | Posee 1 informe inicial firmado (NIT `900300401-2` 🔴). Ideal para demostrar bloqueo **IDOR** intentando acceder a su informe desde `analista1` (y viceversa). |

> **Bandeja Demo (`/demo/outbox`):** Con `DEMO_OUTBOX=true` (valor por defecto), los enlaces de recuperación de contraseña de un solo uso (TTL 15 min) se inspeccionan directamente en `https://localhost:8443/demo/outbox` sin depender de un servidor SMTP externo.

---

## 4. Tabla de NITs de Prueba (Catálogo Semilla — Algoritmo DIAN Módulo 11)

Las 15 empresas ficticias sembradas poseen NITs matemáticamente válidos según el algoritmo de dígito de verificación DIAN módulo 11 y están distribuidas en 3 niveles de riesgo:

### 🟢 Riesgo Bajo (`0 – 29 pts`)

| NIT | Razón Social | Sector | Ciudad | Puntaje |
| :--- | :--- | :--- | :--- | :---: |
| `900100201-8` | Andes Cloud Solutions S.A.S. | Tecnología | Bogotá | **8 pts** |
| `900100202-5` | Cafetales del Quindío S.A. | Agroindustria | Armenia | **12 pts** |
| `900100203-2` | Biomédica del Pacífico S.A.S. | Salud | Cali | **15 pts** |
| `900100204-1` | Energía Solar del Caribe S.A. E.S.P. | Energía | Barranquilla | **20 pts** |
| `900100205-7` | Logística Metropolitana Ltda. | Logística | Medellín | **24 pts** |

### 🟡 Riesgo Medio (`30 – 64 pts`)

| NIT | Razón Social | Sector | Ciudad | Puntaje |
| :--- | :--- | :--- | :--- | :---: |
| `900200301-5` | Constructora Valles del Norte S.A. | Construcción | Bucaramanga | **38 pts** |
| `900200302-2` | Textiles e Insumos Antioquia S.A.S. | Manufactura | Medellín | **45 pts** |
| `900200303-1` | Transportes Interandinos S.A.S. | Transporte | Bogotá | **52 pts** |
| `900200304-7` | Inversiones Portuarias del Magdalena S.A. | Comercio Exterior | Santa Marta | **58 pts** |
| `900200305-4` | Suministros Hospitalarios Orión Ltda. | Distribución Médica | Cali | **61 pts** |

### 🔴 Riesgo Alto (`65 – 100 pts`)

| NIT | Razón Social | Sector | Ciudad | Puntaje |
| :--- | :--- | :--- | :--- | :---: |
| `900300401-2` | Consorcio Vial Horizonte S.A.S. | Infraestructura | Bogotá | **88 pts** |
| `900300402-1` | Minera y Dragados del Darién S.A. | Minería | Quibdó | **92 pts** |
| `900300403-7` | Comercializadora Global Fénix Ltda. | Importaciones | Cartagena | **79 pts** |
| `900300404-4` | Grupo Financiero Pacífico Sur S.A.S. | Servicios Financieros | Cali | **95 pts** |
| `900300405-1` | Ingeniería y Contratación Estatal Alfa S.A. | Obras Públicas | Medellín | **74 pts** |

### Casos Adicionales de Prueba
- **NIT válido fuera del catálogo (evaluación determinista):** `900999888-5` — Genera automáticamente una evaluación reproducible sobre las 5 fuentes oficiales.
- **NIT inválido (prueba `RNF-01`):** `900100201-9` (dígito verificador erróneo), `' OR '1'='1` o `900100201-8; DROP TABLE users;--` (rechazados por validación estricta).

---

## 5. Matriz de Cumplimiento de Seguridad (`RNF-01` a `RNF-10` + BD PostgreSQL)

| RNF / Capa | Control de Seguridad Implementado | Caso de Prueba | Función en `tests/security/test_security_suite.py` |
| :--- | :--- | :---: | :--- |
| **RNF-01** | Validación estricta de entradas (NIT DIAN módulo 11, Pydantic `extra="forbid"`), bloqueo de SQLi/XSS y autoescape HTML en Jinja2 | `CP-SEG-01` | `test_cp_seg_01_sqli_xss_and_nit_validation` |
| **RNF-02** | Bitácora de auditoría inmutable con encadenamiento criptográfico SHA-256 (`prev_hash` → `entry_hash`) y verificación de integridad en `/admin/audit` | `CP-SEG-02` | `test_cp_seg_02_audit_log_sha256_chain` |
| **RNF-03** | Cifrado de transporte HTTPS/TLS 1.2–1.3 (rechazo TLS 1.0/1.1), redirección HTTP `8080` → HTTPS `8443` (`301`), cabeceras HSTS/XFO/nosniff y cookies `HttpOnly; Secure; SameSite=Lax` | `CP-SEG-03` | `test_cp_seg_03_tls_redirect_headers_and_cookies` |
| **RNF-04** | Autenticación delegada OAuth 2.0 Authorization Code + PKCE (`S256`) + protección anti-CSRF con `state` y enlace de cookie (`local_idp` / Google / GitHub) | `CP-SEG-04` | `test_cp_seg_04_oauth2_pkce_and_state_protection` |
| **RNF-05** | Mitigación DoS: Rate Limiting por ventana deslizante (`429 Too Many Requests` + `Retry-After` en login >5/min y consulta NIT >10/min) y límite de cuerpo HTTP `512 KB` (`413`) | `CP-SEG-05` | `test_cp_seg_05_dos_rate_limiting_and_body_size` |
| **RNF-06** | Recuperación segura de contraseña: token aleatorio hasheado con SHA-256 en BD, un solo uso, expiración `15 min`, anti-enumeración e invalidación de sesiones activas | `CP-SEG-06` | `test_cp_seg_06_password_reset_token_lifecycle` |
| **RNF-07** | Doble factor **2FA TOTP (RFC 6238)** en `/profile`: QR SVG local, secreto cifrado con **AES-256-GCM** en BD, bloqueo de sesión `pending_2fa` y códigos de respaldo | `CP-SEG-07` | `test_cp_seg_07_totp_2fa_aes_gcm_and_pending_session` |
| **RNF-08** | **CAPTCHA SVG local** (sin CDNs, un solo uso, TTL 180 s) obligatorio en registro, consulta de NIT y login adaptativo tras 2 intentos fallidos | `CP-SEG-08` | `test_cp_seg_08_captcha_enforcement_and_single_use` |
| **RNF-09** *(A01)* | Control de acceso OWASP A01: bloqueo de **IDOR/BOLA** entre analistas sobre informes y control **RBAC** (`403` en `/admin/audit` para usuarios `user`) | `CP-SEG-09` | `test_cp_seg_09_idor_and_rbac_enforcement` |
| **RNF-09** *(A02/A05)* | OWASP A02/A05: contraseñas hasheadas con **Argon2id**, **CSP estricta** sin CDNs ni scripts inline y validación **CSRF** obligatoria en formularios POST | `CP-SEG-10` | `test_cp_seg_10_argon2id_csp_and_csrf_protection` |
| **RNF-10** | Integridad y no repudio de informes mediante canonicalización JSON + **SHA-256** + firma digital **Ed25519**, verificable públicamente en `/verify` y `/api/reports/verify` | `CP-SEG-11` | `test_cp_seg_11_ed25519_report_signature_and_tamper_detection` |
| **BD (Sección 4)** | Seguridad real en **PostgreSQL 16**: rol `verinit_app` sin privilegios elevados (`NOSUPERUSER NOCREATEDB NOCREATEROLE`) y bloqueo real de `UPDATE`/`DELETE`/`TRUNCATE` sobre `audit_logs` | `CP-SEG-12` | `test_cp_seg_12_postgres_least_privilege_and_audit_immutability` |

---

## 6. Pruebas Automatizadas de Seguridad y Laboratorio de Hacking Ético

### 6.1 Ejecutar Suite Automatizada (`CP-SEG-01` a `CP-SEG-12`)

```bash
./scripts/run_security_tests.sh
```

- Ejecuta `pytest -v tests/security/` dentro del contenedor `verinit-app` contra el servidor HTTPS vivo y la instancia real de PostgreSQL 16.
- Genera el reporte consolidado con tabla de cumplimiento y salida completa en **`reports/security_report.md`**.
- Retorna código de salida `0` únicamente si las 12 pruebas aprueban.

### 6.2 Ejecutar Laboratorio Automatizado de Hacking Ético (3 Capas: Red, SO, BD)

```bash
./lab/run_lab_checks.sh
```

- Ejecuta **11 verificaciones 100 % no destructivas** estrictamente sobre `127.0.0.1` y los contenedores locales de VeriNIT:
  - **Capa 1 (Red):** puerto `5432` cerrado en host (`python3` + `nmap`), redirección `301` en `:8080`, aceptación TLS 1.2/1.3 y rechazo TLS 1.0/1.1 en `:8443`, cabeceras HSTS/CSP/XFO/nosniff.
  - **Capa 2 (SO/Contenedor):** ejecución no-root (`uid != 0`), permisos `600` en llaves privadas y `.env`, `CapEff = 0000000000000000` (`cap_drop: ALL`) y rootfs inmutable (`read_only: true`).
  - **Capa 3 (Base de Datos):** rol `verinit_app` con `rolsuper=f, rolcreatedb=f, rolcreaterole=f`, rechazo de `UPDATE`/`DELETE` en `audit_logs` + triggers activos, 100 % hashes `$argon2id$` y pruebas SQLi controladas sin HTTP `500`.
- Guarda la evidencia completa y sanitizada en **`lab/evidence_latest.txt`**.
- Consulte la guía paso a paso completa con comandos manuales y salidas esperadas en **[`lab/GUIA_HACKING_ETICO.md`](lab/GUIA_HACKING_ETICO.md)**.

---

## 7. Configuración Opcional de OAuth 2.0 Real (Google / GitHub) vs `local_idp`

Por defecto, VeriNIT opera **100 % offline** usando su proveedor de identidad OAuth 2.0 integrado (**`local_idp`**) con endpoints reales `/idp/authorize`, `/idp/token` y `/idp/userinfo`, implementando Authorization Code + **PKCE (`S256`)** + `state` anti-CSRF y cookie de enlace `verinit_oauth_bind`.

Si desea conectar un proveedor externo real (**Google** o **GitHub**), edite `.env` y reinicie la aplicación (`docker compose up -d`):

### Modo por defecto (100 % offline — `local_idp`)

```env
OAUTH_PROVIDER=local_idp
OAUTH_CLIENT_ID=verinit-local-client
OAUTH_CLIENT_SECRET=<generado_por_setup.sh>
OAUTH_REDIRECT_URI=https://localhost:8443/auth/oauth/callback
```

### Modo Google OAuth 2.0 (Opcional)

1. En Google Cloud Console → *APIs & Services → Credentials → OAuth 2.0 Client ID (Web application)*, registre el URI de redirección autorizado:
   `https://localhost:8443/auth/oauth/callback`
2. Configure en `.env`:

```env
OAUTH_PROVIDER=google
OAUTH_CLIENT_ID=<tu-client-id>.apps.googleusercontent.com
OAUTH_CLIENT_SECRET=<tu-client-secret>
OAUTH_REDIRECT_URI=https://localhost:8443/auth/oauth/callback
```

### Modo GitHub OAuth 2.0 (Opcional)

1. En GitHub → *Settings → Developer settings → OAuth Apps → New OAuth App*, configure *Authorization callback URL*:
   `https://localhost:8443/auth/oauth/callback`
2. Configure en `.env`:

```env
OAUTH_PROVIDER=github
OAUTH_CLIENT_ID=<tu-github-client-id>
OAUTH_CLIENT_SECRET=<tu-github-client-secret>
OAUTH_REDIRECT_URI=https://localhost:8443/auth/oauth/callback
```

---

## 8. Guion de Exposición en Clase (5 Minutos)

Guion cronometrado minuto a minuto para sustentar todos los requerimientos técnicos y defensivos en vivo sin contratiempos:

### ⏱️ Minuto 0:00 – 1:00 | Arquitectura, HTTPS/TLS y CSP sin CDNs
1. Mostrar `docker compose ps`: explicar el monolito endurecido de **2 servicios** (`verinit-app` no-root, `cap_drop: ALL`, `read_only: true` y `verinit-db` aislado en red `verinit_internal` sin puerto `5432` expuesto).
2. Navegar a `http://localhost:8080` y mostrar la **redirección `301` automática** a `https://localhost:8443` (TLS 1.2/1.3).
3. Abrir DevTools → *Network* en `/login`: destacar **cero recursos de CDNs externos** y la cabecera `Content-Security-Policy` estricta (`default-src 'self'; frame-ancestors 'none'`) + `HSTS` + `X-Frame-Options: DENY`.

### ⏱️ Minuto 1:00 – 2:00 | Consulta de NIT, Firma Digital Ed25519 y Detección de Manipulación (`/verify`)
1. Iniciar sesión como `analista1@verinit.local` (`Analista1#VeriNIT26`).
2. En el panel (`/dashboard`), ingresar primero un NIT inválido (`900100201-9` o `' OR '1'='1`) para mostrar el rechazo inmediato por validación **DIAN módulo 11**.
3. Consultar un NIT válido de riesgo alto (`900300401-2` — *Consorcio Vial Horizonte S.A.S.*, 88 pts 🔴) resolviendo el **CAPTCHA SVG local**.
4. Abrir el informe generado, descargar el **JSON firmado (Ed25519 + SHA-256)** e ir a `/verify`:
   - Pegar/cargar el JSON intacto → **Verificación VÁLIDA**.
   - Alterar un solo dígito del `risk_score` (p. ej. `88` → `10`) y volver a verificar → **Verificación INVÁLIDA** (detección inmediata de alteración en SHA-256 y firma Ed25519).

### ⏱️ Minuto 2:00 – 3:00 | Autenticación Avanzada: 2FA TOTP, OAuth 2.0 + PKCE y Recuperación en `/demo/outbox`
1. Ir a **Perfil y 2FA** (`/profile`): activar 2FA TOTP mostrando el **código QR SVG generado offline** y explicar que la semilla se guarda cifrada con **AES-256-GCM** en PostgreSQL junto con códigos de respaldo hasheados.
2. Cerrar sesión e iniciar con **OAuth 2.0 + PKCE (`S256`)** usando el botón *Continuar con SSO (local_idp)*: señalar en la URL los parámetros `code_challenge`, `code_challenge_method=S256` y `state` anti-CSRF.
3. Ir a `/forgot-password`, solicitar restablecimiento para un usuario y abrir **`/demo/outbox`** para evidenciar el enlace de un solo uso con TTL de 15 minutos y respuesta genérica anti-enumeración.

### ⏱️ Minuto 3:00 – 4:00 | Controles OWASP en Vivo: IDOR, RBAC, CAPTCHA y Rate Limit (`429`)
1. **IDOR (OWASP A01):** Con la sesión de `analista1`, intentar abrir la URL `/reports/<uuid-del-informe-de-analista2>` → acceso **bloqueado (`403`)** y evento `ACCESS_DENIED` registrado en auditoría.
2. **RBAC (OWASP A01):** Con `analista1` (rol `user`), intentar abrir `/admin/audit` → **HTTP `403 Forbidden`**.
3. **CAPTCHA adaptativo y Rate Limiting (OWASP A07 / DoS):** En `/login` (o mediante `curl -k`), superar 2 intentos fallidos (aparece CAPTCHA SVG obligatorio) y superar 5 solicitudes en 1 minuto → respuesta **HTTP `429 Too Many Requests`** con cabecera `Retry-After`.

### ⏱️ Minuto 4:00 – 5:00 | Auditoría SHA-256, Seguridad en PostgreSQL y Evidencia Automatizada
1. Iniciar sesión como `admin@verinit.local` (`AdminVeriNIT#2026`) y abrir **`/admin/audit`**: mostrar los eventos capturados durante la demo (`ACCESS_DENIED`, consultas NIT, OAuth, etc.) y ejecutar la verificación de la **cadena criptográfica SHA-256** (`VALID`).
2. En terminal, ejecutar los dos scripts automatizados de cierre:
   ```bash
   ./lab/run_lab_checks.sh         # 11/11 PASS en Red, SO y PostgreSQL (verinit_app + inmutabilidad audit_logs)
   ./scripts/run_security_tests.sh # 12/12 PASS (CP-SEG-01..CP-SEG-12) -> reports/security_report.md
   ```
3. Concluir mostrando el veredicto **12/12 PASS** en `reports/security_report.md` y **11/11 PASS** en `lab/evidence_latest.txt`.