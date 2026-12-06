# Informe del Laboratorio de Evaluación de Seguridad y Hacking Ético (Fase 5) — VeriNIT

> **Proyecto:** VeriNIT — Plataforma OSINT de Informes de Riesgo Empresarial por NIT (Colombia)  
> **Fecha de ejecución:** `2026-12-06`  
> **Perímetro estricto:** **exclusivamente** el entorno local Docker Compose en `127.0.0.1` y los cuatro contenedores locales (`verinit-nginx`, `verinit-app`, `verinit-db`, `verinit-redis`). Cero pruebas contra sistemas o APIs de terceros.  
> **Documentos complementarios:** [`docs/auditoria.md`](./auditoria.md) · [`docs/rnf_report.md`](./rnf_report.md) · [`docs/rnf.md`](./rnf.md) · [`evidence/`](../evidence/)

---

## 1. Metodología y Alcance del Laboratorio

De acuerdo con [`PLAN.md`](../PLAN.md) (§4b y §5 — Fase 5), el laboratorio de seguridad combinó tres fuentes complementarias de verificación sobre el despliegue completo de 4 contenedores:

1. **Batería automatizada de auditoría local (`make audit` → [`scripts/audit.sh`](../scripts/audit.sh)):** ejecución de herramientas estándar de evaluación (`nmap`, `testssl.sh`/OpenSSL, `OWASP ZAP 2.17.1`, `sqlmap`, `gitleaks`, `pip-audit`, `Trivy`, pruebas de concurrencia y validación de cifrado en volcados/respaldos) contra `127.0.0.1` y las redes Docker locales, guardando la salida íntegra en [`evidence/`](../evidence/).
2. **Suite automatizada de verificación de RNF (`make verify` → [`docs/rnf_report.md`](./rnf_report.md)):** 89 pruebas (`12` unitarias + `77` casos de seguridad marcados `@pytest.mark.rnf`) ejecutadas sobre PostgreSQL 16, Redis 7 y el borde Nginx WAF reales.
3. **Auditoría independiente de seguridad ([`docs/auditoria.md`](./auditoria.md)):** evaluación en una sesión externa de caja blanca y caja gris enfocada en tres RNF críticos (`RNF-04`, `RNF-09` y `RNF-13`), cuyos hallazgos reales se incorporaron a este laboratorio para su remediación y re-verificación.

---

## 2. Evaluación por Capas de Arquitectura

### 2.1 Capa 1 — Red, Segmentación y Canal Seguro (`RNF-06`, `RNF-18`)

| Verificación | Herramienta / Método | Resultado Observado | Evidencia |
|---|---|---|---|
| **Exposición de puertos en el host (`127.0.0.1`)** | `nmap -sT -Pn -p 80,443,5432,6379,8000,8080,8443 127.0.0.1` y `docker compose ps` | **Únicamente** `80/tcp` (`http`) y `443/tcp` (`https`) figuran `open` (mapeados a `verinit-nginx`). Puertos internos `5432`, `6379`, `8000`, `8080` y `8443` están `closed` en el host. | [`evidence/rnf18_nmap.txt`](../evidence/rnf18_nmap.txt) |
| **Aislamiento entre redes `edge` y `data` (`internal: true`)** | `docker compose exec -T` con `nc -z -w 2` | `nginx -> db:5432`: **PASS** (bloqueado). `nginx -> redis:6379`: **PASS** (bloqueado). `db -> 1.1.1.1:443`: **PASS** (sin salida a internet). `redis -> 1.1.1.1:443`: **PASS** (sin salida a internet). | [`evidence/rnf18_nmap.txt`](../evidence/rnf18_nmap.txt) |
| **Redirección HTTP → HTTPS y HSTS** | `curl -sSI http://127.0.0.1/health` y `testssl.sh` | Puerto 80 devuelve `HTTP/1.1 301 Moved Permanently` hacia `https://...`; HTTPS incluye `Strict-Transport-Security: max-age=31536000; includeSubDomains` (365 días, superior al mínimo de 180 días). | [`evidence/rnf06_testssl.txt`](../evidence/rnf06_testssl.txt) |
| **Versiones TLS y suites de cifrado** | `openssl s_client` y `testssl.sh 127.0.0.1:443` | `SSLv2`, `SSLv3`, `TLS 1.0` y `TLS 1.1` **rechazados**; solo `TLS 1.2` (`ECDHE-RSA-AES128-GCM-SHA256`) y `TLS 1.3` (`TLS_AES_256_GCM_SHA384`) ofrecidos. Cifrados débiles `RC4`, `DES`, `3DES`, `NULL` y `EXPORT` **rechazados**. | [`evidence/rnf06_testssl.txt`](../evidence/rnf06_testssl.txt) |
| **Ocultación de versiones y límite de carga** | `testssl.sh` + `test_rnf_18_network.py` | Cabeceras `Server` y `X-Powered-By` suprimidas (`server_tokens off`, `more_clear_headers`). Solicitud con cuerpo `> 1 MB` rechazada con HTTP `413`. | [`evidence/rnf06_testssl.txt`](../evidence/rnf06_testssl.txt) |

---

### 2.2 Capa 2 — Aplicación Web y WAF (`RNF-01`, `RNF-04`, `RNF-08`, `RNF-09`, `RNF-11`, `RNF-12`, `RNF-13`, `RNF-15`, `RNF-19`)

| Verificación | Herramienta / Método | Resultado Observado | Evidencia |
|---|---|---|---|
| **Análisis dinámico DAST (OWASP ZAP Baseline)** | `ghcr.io/zaproxy/zaproxy:stable` (`ZAP 2.17.1`) contra `https://verinit-nginx:8443/login` | **High: `0` · Medium: `0` · Low: `0` · Informational: `4` · False Positives: `0`** sobre 25 endpoints descubiertos (tras las remediaciones `LAB-02`). | [`evidence/rnf12_zap.html`](../evidence/rnf12_zap.html) |
| **Validación de entrada e inyección SQL (`RNF-01`)** | `sqlmap` contra `https://127.0.0.1/api/reports?nit=900100201-8` + `test_rnf_01_input.py` | `sqlmap` confirmó que el parámetro `nit` **no es inyectable** (75 solicitudes interceptadas con `403` por el WAF); la suite `RNF-01` confirmó respuesta `422` y cero `500` frente a 21 vectores maliciosos directos en FastAPI. *(Nota: el escaneo regex de `audit.sh` señaló 6 falsos positivos correspondientes al parámetro `text=` de `fpdf2` en `app/scoring/engine.py`, no a consultas SQL).* | [`evidence/rnf01_sqlmap.txt`](../evidence/rnf01_sqlmap.txt) |
| **WAF ModSecurity v3.0.17 + OWASP CRS 4.25.2 LTS (`RNF-19`)** | `test_rnf_19_waf.py` + inspección de `modsec_audit.log` | `MODSEC_RULE_ENGINE=On`, `BLOCKING_PARANOIA=1`, `ANOMALY_INBOUND=5`. Vectores SQLi, XSS y traversal de rutas reciben **`403`** en formato JSON con CSP y quedan registrados con reglas CRS (`930100`, `930110`, `930120`, `942100`, `949110`). El tráfico legítimo con NIT válido pasa (`200`). Al enviar los mismos vectores directamente a FastAPI (saltando el WAF), `RNF-01` los rechaza con `422` (defensa en profundidad). | [`evidence/rnf19_waf.log`](../evidence/rnf19_waf.log) |
| **Bloqueo por intentos fallidos (`RNF-04`)** | `test_rnf_04_lockout.py` + verificación en vivo post-`AUD-01/02` | Bloqueo temporal de cuenta al 5.º intento fallido (6.º rechazado incluso con credenciales válidas, desbloqueo tras 15 min), bloqueo de IP al 20.º fallo distribuido, y registro en `audit_logs` y `security_events`. | [`evidence/rnf04_bruteforce.txt`](../evidence/rnf04_bruteforce.txt) |
| **Resistencia a ráfagas y disponibilidad (`RNF-08`)** | Lote concurrente de 100 solicitudes HTTPS contra `/health` + `test_rnf_08_dos.py` | **`100 / 100` HTTP `200 OK`** en `723.7 ms` (latencia min `84.4 ms`, promedio `157.7 ms`, p95 `198.6 ms`, máx `230.4 ms`). Límites activos de `10 req/min` por usuario y `60 req/min` por IP (`429` + `Retry-After`), timeout `10 s` y semáforo global de `5` concurrentes. | [`evidence/rnf08_load.txt`](../evidence/rnf08_load.txt) |
| **Control de salida anti-SSRF y CSRF (`RNF-09`, `RNF-13`)** | `test_rnf_09_ssrf.py`, `test_rnf_13_xss_csrf.py` y verificación post-`AUD-05/06/07/09` | 13/13 pruebas SSRF en verde (incluyendo análisis AST único cliente HTTP en `gateway.py`, `trust_env=False`, revalidación en redirecciones/reintentos, bucket GovCloud OFAC y limpieza cross-host) y validación `X-CSRF-Token` en rutas mutantes `/api/*` autenticadas por cookie. | [`docs/rnf_report.md`](./rnf_report.md) |

---

### 2.3 Capa 3 — Base de Datos PostgreSQL 16 y Redis 7 (`RNF-05`, `RNF-07`, `RNF-16`, `RNF-22`, `RNF-23`)

| Verificación | Método | Resultado Observado | Evidencia |
|---|---|---|---|
| **Aislamiento de red de BD y Redis** | `nmap` + `docker compose exec` | Ni PostgreSQL (`5432`) ni Redis (`6379`) publican puertos al host ni son accesibles desde `verinit-nginx`; residen exclusivamente en la red `data` (`internal: true`). | [`evidence/rnf18_nmap.txt`](../evidence/rnf18_nmap.txt) |
| **Principio de mínimo privilegio (`verinit_app`)** | [`db/init.sql`](../db/init.sql) + `test_rnf_07_audit.py` | Rol `verinit_app` creado con `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`; `REVOKE CREATE ON SCHEMA public FROM PUBLIC`. Sobre `audit_logs` solo posee `SELECT` e `INSERT`. | [`tests/security/test_rnf_07_audit.py`](../tests/security/test_rnf_07_audit.py) |
| **Inmutabilidad y cadena SHA-256 de `audit_logs`** | `test_rnf_07_audit.py` + `test_rnf_16_integrity.py` | Intentos de `UPDATE` y `DELETE` con `verinit_app` fallan con `insufficient_privilege` (privilegios + triggers `trg_audit_logs_immutable_row` y `trg_audit_logs_immutable_truncate`). `verify_audit_chain()` confirma cadena íntegra. | [`docs/rnf_report.md`](./rnf_report.md) |
| **Cifrado en reposo AES-256-GCM y respaldos (`RNF-22`, `RNF-23`)** | `pg_dump`, `make backup` + `grep` en `audit.sh` + `psql` | Las columnas `users.totp_secret_encrypted`, `reports.nit_encrypted`, `reports.company_name_encrypted`, `reports.payload_encrypted` y `audit_logs.nit_encrypted` muestran únicamente tokens opacos `v1\|<nonce>\|<ct_tag>`. El respaldo `.sql.enc` presenta **`0` coincidencias** de SQL plano, NITs o secretos TOTP. *(Observación forense: las 146 coincidencias en `pg_dump` tras ejecutar `sqlmap` corresponden en su totalidad —`146/146`— al campo `path` de alertas `WAF_BLOCKED` en `security_events` originadas por la query string de `sqlmap`, con **0 coincidencias** en `users`, `reports` ni `audit_logs`; ver §4).* | [`evidence/rnf23_dump_grep.txt`](../evidence/rnf23_dump_grep.txt) |
| **Hashing de contraseñas y endurecimiento de Redis** | `test_rnf_05_secrets.py` + [`docker-compose.yml`](../docker-compose.yml) | 100 % de las contraseñas en `users` usan `$argon2id$`. Redis exige contraseña (`--requirepass`), corre sin root (`999:999`, `cap_drop: ALL`) y deshabilita comandos destructivos (`FLUSHALL` y `CONFIG` renombrados a `""`). | [`evidence/rnf05_gitleaks.txt`](../evidence/rnf05_gitleaks.txt) |

---

### 2.4 Capa 4 — Sistema Operativo, Contenedores y Cadena de Suministro (`RNF-05`, `RNF-12`, `RNF-14`)

| Verificación | Herramienta / Método | Resultado Observado | Evidencia |
|---|---|---|---|
| **Ejecución sin privilegios root y capacidades Linux** | `docker inspect` + `id` en contenedores | `verinit-app`: `uid=1001(verinit)`, `ReadonlyRootfs=true`, `/tmp` `noexec,nosuid`, `CapDrop=[ALL]`, `no-new-privileges:true`. `verinit-nginx`: `uid=1001`, `CapDrop=[ALL]`, `no-new-privileges:true`. `verinit-redis`: `uid=999`, `CapDrop=[ALL]`, `no-new-privileges:true`. | [`evidence/rnf14_trivy.txt`](../evidence/rnf14_trivy.txt) |
| **Auditoría de secretos en repositorio (`RNF-05`)** | `gitleaks` (contenedor oficial) + `git grep` + `.gitignore` | `.env` no rastreado en Git; `secrets/`, `*.pem`, `*.key` ignorados; **0 secretos o llaves privadas** en el historial y árbol de trabajo; permisos `600` sobre `.env` y llaves privadas locales. | [`evidence/rnf05_gitleaks.txt`](../evidence/rnf05_gitleaks.txt) |
| **Vulnerabilidades en dependencias Python (`RNF-14`)** | `pip-audit` sobre `verinit-app` | **`No known vulnerabilities found`** (tras remediar `LAB-01` desde 28 CVEs iniciales). Las 21 dependencias en [`requirements.txt`](../requirements.txt) están fijadas con `==`. | [`evidence/rnf14_pipaudit.txt`](../evidence/rnf14_pipaudit.txt) |
| **Escaneo de imágenes Docker (`RNF-14`)** | `aquasec/trivy:latest image --severity HIGH,CRITICAL` | **CRITICAL: `0`** tanto en `verinit-app` como en `verinit-nginx`. Todos los paquetes de `requirements.txt` reportan `0` vulnerabilidades. Las alertas `HIGH` residuales corresponden exclusivamente a librerías base Debian 13 sin parche upstream y a paquetes del contenedor base Alpine (mitigados y justificados por escrito en §4). | [`evidence/rnf14_trivy.txt`](../evidence/rnf14_trivy.txt) |

---

## 3. Hallazgos Reales Antes y Después (Laboratorio + Auditoría Independiente)

Esta sección documenta los **6 hallazgos reales** descubiertos durante la Fase 5 (escaneos de cadena de suministro, OWASP ZAP y auditoría independiente [`docs/auditoria.md`](./auditoria.md)), junto con la remediación exacta aplicada en el código/infraestructura y el resultado verificado en la re-prueba.

### Tabla Resumen Antes / Después

| ID | Origen | Severidad | RNF Afectados | Estado Antes | Remediación Aplicada | Estado Después |
|---|---|---|---|---|---|---|
| **LAB-01** | `pip-audit` + `Trivy` | **HIGH** | `RNF-14` | 28 vulnerabilidades conocidas en 6 paquetes Python + paquetes Debian desactualizados | Fijación de versiones sin CVEs en [`requirements.txt`](../requirements.txt) + `pip==26.3` y `apt-get upgrade` en [`Dockerfile`](../Dockerfile) | ✅ Remediado (`pip-audit`: `No known vulnerabilities found`; `CRITICAL: 0` en Trivy) |
| **LAB-02** | OWASP ZAP + `AUD-10` | **MEDIUM** | `RNF-12`, `RNF-13`, `RNF-19` | Respuestas `403` del WAF sin CSP/`Cache-Control` y con `text/html`; cabeceras duplicadas; falso positivo CRS en `/idp/authorize` | `/waf_blocked.json` con JSON + CSP + `no-store`, `proxy_hide_header` en [`nginx/default.conf.template`](../nginx/default.conf.template) y regla `9001004` en [`nginx/crs-setup-custom.conf`](../nginx/crs-setup-custom.conf) | ✅ Remediado (ZAP 2.17.1 `High/Med/Low: 0`; `403` WAF con `application/json` y CSP) |
| **LAB-03** | Auditoría (`AUD-01`) | **HIGH** | `RNF-04`, `RNF-08`, `RNF-15` | Falsificación de IP pública vía cabecera `X-Forwarded-For` evadiendo bloqueo por IP y rate limit | Sobrescritura `X-Real-IP`/`X-Forwarded-For $remote_addr` en Nginx y eliminación de `--forwarded-allow-ips=*` en [`Dockerfile`](../Dockerfile) | ✅ Remediado (la app solo confía en `$remote_addr` inyectado por Nginx) |
| **LAB-04** | Auditoría (`AUD-02`) | **HIGH** | `RNF-04` | `oauth_callback` no comprobaba bloqueo temporal de cuenta ni de IP antes de emitir token `pending_2fa` | Validación `is_ip_locked(ip)` e `is_account_locked(clean_email)` con HTTP `429` + `Retry-After` en [`app/api/auth_routes.py`](../app/api/auth_routes.py) | ✅ Remediado (OAuth respeta bloqueos activos de cuenta e IP) |
| **LAB-05** | Auditoría (`AUD-05`, `AUD-06`, `AUD-07`) | **HIGH / MED** | `RNF-09` | `httpx.AsyncClient` heredaba `HTTPS_PROXY` (`trust_env=True`), no revalidaba DNS en reintentos y propagaba `Authorization`/`POST` en redirecciones cross-host | `trust_env=False`, revalidación DNS por reintento y depuración de cabeceras sensibles + conversión `POST`→`GET` cross-host en [`app/sources/gateway.py`](../app/sources/gateway.py) | ✅ Remediado (mitigación directa en gateway; fijado de socket documentado como mejora residual) |
| **LAB-06** | Auditoría (`AUD-09`) | **HIGH** | `RNF-13` | Endpoints mutantes `POST /api/*` autenticados por cookie `verinit_session` no validaban `X-CSRF-Token` | Exigencia obligatoria de `X-CSRF-Token` en `require_auth` ([`app/auth/dependencies.py`](../app/auth/dependencies.py)) para métodos mutantes vía cookie, manteniendo compatibilidad con `Authorization: Bearer` | ✅ Remediado (`403` + auditoría `CSRF_API_COOKIE_MISSING` sin token) |

---

### Detalle de Cada Hallazgo

#### `LAB-01` · Vulnerabilidades conocidas en dependencias Python y paquetes base del SO (**HIGH** · `RNF-14`)
- **Antes (evidencia inicial):** La primera ejecución de `pip-audit` y `Trivy` sobre la imagen `verinit-app` detectó **28 vulnerabilidades conocidas en 6 paquetes Python** (`cryptography 44.0.2`, `python-multipart 0.0.20`, `starlette 0.46.2`, `fpdf2 2.8.2`, `pytest 8.3.5` y `pip 25.0.1`), además de paquetes base Debian sin actualizar en la imagen `python:3.12-slim`.
- **Causa raíz:** Versiones iniciales fijadas antes de la publicación de parches de seguridad en bibliotecas criptográficas, parser multipart, ASGI y generación PDF.
- **Corrección aplicada:**
  1. Actualización y fijación exacta en [`requirements.txt`](../requirements.txt): `cryptography==51.0.1`, `fastapi==0.165.2`, `starlette==1.10.0`, `python-multipart==0.0.34`, `fpdf2==2.9.0`, `pytest==9.2.0` (y dependencias asociadas actualizadas).
  2. Actualización en [`Dockerfile`](../Dockerfile): ejecución de `apt-get update && apt-get upgrade -y --no-install-recommends` y `pip install --upgrade pip==26.3`, reconstruyendo la imagen desde cero.
- **Después (re-prueba):** `pip-audit` dentro de `verinit-app` reporta **`No known vulnerabilities found`** ([`evidence/rnf14_pipaudit.txt`](../evidence/rnf14_pipaudit.txt)). En `Trivy` ([`evidence/rnf14_trivy.txt`](../evidence/rnf14_trivy.txt)), todos los paquetes de `requirements.txt` muestran `0` hallazgos y `CRITICAL: 0`.

#### `LAB-02` · Cabeceras en respuestas `403` del WAF, duplicación y falso positivo CRS (**MEDIUM** · `RNF-12`, `RNF-13`, `RNF-19`)
- **Antes (evidencia inicial):** La corrida inicial de OWASP ZAP Baseline (`PASS: 57`, `FAIL: 0`) junto con `AUD-10` ([`docs/auditoria.md`](./auditoria.md)) reveló tres defectos en el borde Nginx/ModSecurity:
  1. Las respuestas `403` generadas por el WAF (`/waf_blocked.html`) omitían `Content-Security-Policy` y `Cache-Control: no-store`, y devolvían `Content-Type: text/html` pese a emitir un cuerpo JSON.
  2. Las respuestas reenviadas desde FastAPI duplicaban cabeceras de seguridad definidas simultáneamente en Nginx y en `SecurityHeadersMiddleware`.
  3. El flujo OAuth local `/idp/authorize` disparaba falsos positivos de las reglas CRS `931130` (`attack-rfi`) y `934190` (`attack-ssrf`) sobre el parámetro `redirect_uri` (que contiene `https://localhost/auth/oauth/callback`).
- **Corrección aplicada:**
  1. En [`nginx/default.conf.template`](../nginx/default.conf.template) (líneas 55–60 y 79–100): se movió la emisión canónica de cabeceras de seguridad (incluyendo `Content-Security-Policy`) al borde con `always`, se añadió `proxy_hide_header` sobre cabeceras de seguridad del backend para eliminar duplicaciones, y se renombró el handler interno a `location = /waf_blocked.json` con `default_type application/json;` y `Cache-Control: no-store`.
  2. En [`nginx/crs-setup-custom.conf`](../nginx/crs-setup-custom.conf) (líneas 37–43): se incorporó la regla quirúrgica `id:9001004` restringida exclusivamente a `/idp/authorize` y al argumento `ARGS:redirect_uri` (el cual FastAPI valida por igualdad estricta contra `OAUTH_REDIRECT_URI`).
- **Después (re-prueba):** La re-ejecución de **OWASP ZAP 2.17.1** ([`evidence/rnf12_zap.html`](../evidence/rnf12_zap.html)) finalizó con **0 alertas High, 0 Medium y 0 Low** (4 Informational, 0 False Positives). El log del WAF ([`evidence/rnf19_waf.log`](../evidence/rnf19_waf.log)) confirma que las respuestas `403` incluyen `"Content-Type": "application/json"`, `"Cache-Control": "no-store"` y `"Content-Security-Policy"` completa, y `test_rnf_19_waf.py` pasa `2/2`.

#### `LAB-03` (`AUD-01`) · Falsificación de IP cliente mediante `X-Forwarded-For` (**HIGH** · `RNF-04`, `RNF-08`, `RNF-15`)
- **Antes (evidencia inicial):** En [`docs/auditoria.md`](./auditoria.md), al enviar una solicitud de login fallida contra `https://127.0.0.1/api/auth/login` con cabecera `X-Forwarded-For: 93.184.216.34`, la interacción entre `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for` en Nginx y `--proxy-headers --forwarded-allow-ips=*` en Uvicorn provocó que `get_client_ip()` confiara en la IP falsificada (`audit_logs` `id=549` registró `ip_address='93.184.216.34'` y Redis creó `lockout:ip_fails:93.184.216.34 = 1`). Esto permitía evadir bloqueos por IP (`RNF-04`), límites de tasa (`RNF-08`) y correlación SIEM (`RNF-15`).
- **Corrección aplicada:**
  1. En [`nginx/default.conf.template`](../nginx/default.conf.template) (líneas 69–71): sustitución de `$proxy_add_x_forwarded_for` por sobrescritura estricta `proxy_set_header X-Real-IP $remote_addr;` y `proxy_set_header X-Forwarded-For $remote_addr;`, descartando cualquier cabecera de origen enviada por el cliente.
  2. En [`Dockerfile`](../Dockerfile) (línea 41): eliminación de `--proxy-headers --forwarded-allow-ips=*` del comando `uvicorn`, garantizando que `request.client.host` sea siempre la IP del contenedor Nginx en la red `edge` y que `get_client_ip()` lea únicamente `X-Real-IP` confiado desde proxy interno.
- **Después (re-prueba):** Re-desplegado el contenedor y verificada la suite `make verify` (`RNF-04`, `RNF-08`, `RNF-15` en ✅); las cabeceras `X-Forwarded-For` arbitrarias enviadas por clientes externos son sobrescritas en el borde Nginx antes de alcanzar `verinit-app`.

#### `LAB-04` (`AUD-02`) · Omisión de verificación de bloqueo en el callback OAuth (**HIGH** · `RNF-04`)
- **Antes (evidencia inicial):** La auditoría independiente identificó que `GET /auth/oauth/callback` (`oauth_callback`) emitía un token temporal `pending_2fa` sin comprobar si la IP o la cuenta de correo del usuario se encontraban bajo un bloqueo activo por intentos fallidos (`RNF-04`).
- **Corrección aplicada:** En [`app/api/auth_routes.py`](../app/api/auth_routes.py) (líneas 1647–1661), dentro de `oauth_callback()`, se añadió la verificación explícita de `is_ip_locked(ip)` e `is_account_locked(clean_email)` antes de cargar/crear la sesión, respondiendo `HTTP 429` con cabecera `Retry-After` y mensaje genérico cuando existe un bloqueo activo.
- **Después (re-prueba):** Confirmada la aplicación del bloqueo temporal también sobre la ruta de autenticación federada, sin regresiones en `make verify` (`89/89` pruebas en verde).

#### `LAB-05` (`AUD-05`, `AUD-06`, `AUD-07`) · Endurecimiento del gateway de salida anti-SSRF (**HIGH / MEDIUM** · `RNF-09`)
- **Antes (evidencia inicial):** La auditoría sobre [`app/sources/gateway.py`](../app/sources/gateway.py) demostró tres brechas en la capa de transporte saliente:
  1. `httpx.AsyncClient` usaba `trust_env=True` por defecto, permitiendo enrutar tráfico HTTPS a través de `HTTPS_PROXY=http://127.0.0.1:1` sin pasar por `validate_outbound_url()` (`AUD-06`).
  2. En reintentos tras fallos transitorios (`retries > 0`), no se volvía a invocar `validate_outbound_url()` (`http_attempts=2`, `dns_validation_calls=1`), ampliando la ventana de *DNS Rebinding* (`AUD-05`).
  3. En redirecciones entre dos hosts de una misma allowlist multihost (ej. `api.github.com` → `github.com`), se propagaban `Authorization`, `Cookie` y el cuerpo `POST` (`AUD-07`).
- **Corrección aplicada:** En [`app/sources/gateway.py`](../app/sources/gateway.py):
  1. Se estableció explícitamente `trust_env=False` en `httpx.AsyncClient(...)` (línea 660).
  2. Se añadió revalidación DNS obligatoria (`validate_outbound_url`) en cada iteración `attempt > 0` del bucle de reintentos (líneas 645–654), registrando `SSRF_BLOCKED` si la resolución cambia a una IP prohibida.
  3. Al detectar un salto de redirección *cross-host* (`prev_host != next_host`, líneas 707–720), se eliminan las cabeceras `Authorization`, `Cookie` y `Proxy-Authorization`, y se degrada cualquier `POST` a `GET` descartando `data` y `json`.
- **Después (re-prueba):** Todas las pruebas de `tests/security/test_rnf_09_ssrf.py` (`13/13`) y de integración de fuentes pasan en verde, eliminando el desvío por variables de proxy, la omisión de revalidación en reintentos y la fuga de credenciales entre hosts.

#### `LAB-06` (`AUD-09`) · Validación CSRF obligatoria en rutas mutantes `/api/*` por cookie (**HIGH** · `RNF-13`)
- **Antes (evidencia inicial):** Aunque los formularios HTML (`/login`, `/consulta`, `/logout`) validaban el token sincronizado y respondían `403`, las rutas mutantes `POST /api/*` protegidas por `require_auth`/`require_admin` aceptaban la cookie `verinit_session` sin verificar `X-CSRF-Token`. En la prueba en vivo contra `https://127.0.0.1`, `POST /api/auth/logout` autenticado solo por cookie y sin cabecera CSRF respondió `200 OK` en lugar de `403`.
- **Corrección aplicada:** En [`app/auth/dependencies.py`](../app/auth/dependencies.py) (`require_auth`, líneas 211–233), se distingue si la autenticación provino de `Authorization: Bearer` o de la cookie `verinit_session`: cuando la sesión se autentica mediante cookie en cualquier método mutante (`POST`, `PUT`, `PATCH`, `DELETE`), se exige obligatoriamente la cabecera `X-CSRF-Token` coincidente en tiempo constante con `claims["csrf"]`; ante ausencia o discrepancia se registra `ACCESS_DENIED (reason="CSRF_API_COOKIE_MISSING")` en `audit_logs` y se responde `HTTP 403 Forbidden`, sin romper clientes API que utilizan `Authorization: Bearer`.
- **Después (re-prueba):** Todas las rutas mutantes `/api/*` (incluyendo `/api/admin/*`) quedan protegidas contra CSRF cuando se invocan con cookie de sesión; la suite completa `make verify` (`test_rnf_13_xss_csrf.py` y las 89 pruebas) aprueba sin regresiones.

---

## 4. Riesgos Residuales Conocidos y Excepciones Documentadas

Con transparencia técnica y siguiendo las buenas prácticas de gestión de riesgos, se documentan los hallazgos de prioridad media/baja, las decisiones deliberadas del entorno académico y las excepciones de escaneo base que permanecen como trabajo futuro para un eventual paso a producción:

| Referencia | Severidad | Descripción del Riesgo Residual / Excepción | Mitigación Vigente / Recomendación para Producción |
|---|---|---|---|
| **`AUD-03`** ([`docs/auditoria.md`](./auditoria.md)) | **MEDIUM** | El CAPTCHA SVG 100 % offline ([`app/auth/captcha.py`](../app/auth/captcha.py)) incrusta los 6 caracteres en nodos `<text>` legibles en XML. | Se conserva SVG puro para respetar la operación sin servicios externos y sin dependencias nativas adicionales; mitigado por rate limiting (`RNF-08`) y bloqueo de cuenta/IP (`RNF-04`). En producción: rasterizar PNG/WebP distorsionado o integrar Cloudflare Turnstile / hCaptcha. |
| **`AUD-04`** ([`docs/auditoria.md`](./auditoria.md)) | **MEDIUM** | Redis 7 comparte una sola instancia (`128 MB`, `allkeys-lru`) entre estado de seguridad (`lockout:*`, `revoked:*`) y cachés (`source_cache:*`, `captcha:*`), y existe una breve ventana de concurrencia durante el cómputo Argon2id. | Aceptado en la arquitectura académica acotada a 4 contenedores (`PLAN.md` §2). En producción: separar un Redis dedicado con `maxmemory-policy noeviction` para estado de seguridad y aplicar reserva atómica Lua previa a Argon2id. |
| **`AUD-05` (residual)** | **LOW–MED** | Aunque ya se revalida DNS en cada redirección y cada reintento (`LAB-05`), `httpcore` realiza su propia resolución al abrir el socket TCP. | En producción: implementar un `AsyncNetworkBackend` personalizado que fije (*pin*) la conexión TCP a la IP validada conservando `Host` y SNI TLS. |
| **`AUD-08`** ([`docs/auditoria.md`](./auditoria.md)) | **LOW** | Los eventos `SSRF_BLOCKED` registran `ip_address="internal-gateway"` en `security_events` sin propagar el contexto HTTP originador. | Queda registrada la fuente, URL bloqueada y motivo en `security_events` y `audit_logs`. Mejora planificada: propagar `client_ip` y `user_id` mediante `contextvars.ContextVar`. |
| **Modo Demo Académico (`DEMO_OUTBOX=true`, `OAUTH_PROVIDER=local_idp`)** | **INFO / Config** | Habilitados por defecto en [`.env.example`](../.env.example) y [`scripts/setup.sh`](../scripts/setup.sh) para permitir demostrar en clase recuperación de contraseña y OAuth 2.0 + PKCE sin servidor SMTP ni cuentas externas. | **Obligatorio en producción real:** fijar `DEMO_OUTBOX=false`, configurar `OAUTH_PROVIDER=google` o `github` con credenciales reales y restringir rutas demo cuando `APP_ENV=production`. |
| **Excepciones `Trivy` en capa OS base (`RNF-14`)** | **Excepción documentada** | [`evidence/rnf14_trivy.txt`](../evidence/rnf14_trivy.txt) reporta `0` vulnerabilidades `CRITICAL` y `0` en dependencias de `requirements.txt`, pero lista: (a) 47 avisos `HIGH` en librerías base de Debian 13 (`util-linux`, `libsqlite3`, `ncurses`, `libsystemd0`, `perl-base`, `libacl1`) sin `Fixed Version` publicada aún por Debian; (b) 1 aviso `HIGH` en `setuptools 70.3.0` (`CVE-2025-47273`) preinstalado por la imagen base `python:3.12-slim` (no usado en runtime por VeriNIT); (c) 9 avisos `HIGH` en Alpine 3.24.4 dentro de la imagen oficial fijada `owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts` (`busybox` httpd — no usado — y QUIC de OpenSSL — HTTP/3/QUIC no habilitado). | **Justificación técnica:** VeriNIT no utiliza SQLite, ni utilidades privilegiadas de montaje (`util-linux`), ni `setuptools` en tiempo de ejecución, ni BusyBox httpd, ni QUIC; además ambos contenedores corren sin root (`uid=1001`), con `cap_drop: [ALL]`, `no-new-privileges:true` y `read_only: true` en `verinit-app`. Revisar periódicamente nuevas etiquetas oficiales de `python:3.12-slim` y `owasp/modsecurity-crs`. |
| **Observación en `rnf23_dump_grep.txt` (`WAF_BLOCKED.path`)** | **LOW** | El `grep` sobre `pg_dump` tras ejecutar `sqlmap` muestra 146 líneas coincidentes con `900100201-8` **exclusivamente** en `security_events.path` (provenientes de la URL del escáner bloqueada por el WAF), mientras `users`, `reports`, `audit_logs` y el respaldo cifrado `.sql.enc` presentan **0 coincidencias**. | Los datos de negocio y los respaldos permanecen 100 % cifrados con AES-256-GCM. Mejora defensiva recomendada: redactar valores de parámetros `nit=` en `ingest_waf_events()` antes de guardar `security_events.path`. |

---

## 5. Índice de Evidencias del Laboratorio (`evidence/`)

| Archivo | RNF | Contenido Principal |
|---|---|---|
| [`evidence/rnf01_sqlmap.txt`](../evidence/rnf01_sqlmap.txt) | `RNF-01` | Suite `test_rnf_01_input.py` (`2/2`) + `sqlmap` sin hallazgos de inyección (`75` bloqueos `403` del WAF). |
| [`evidence/rnf04_bruteforce.txt`](../evidence/rnf04_bruteforce.txt) | `RNF-04` | Suite `test_rnf_04_lockout.py` (`2/2`): bloqueo por cuenta (5 fallos), bloqueo por IP (20 fallos), desbloqueo temporal y auditoría. |
| [`evidence/rnf05_gitleaks.txt`](../evidence/rnf05_gitleaks.txt) | `RNF-05` | Escaneo `gitleaks` + verificación `.gitignore` + `git grep` (0 secretos) + `test_rnf_05_secrets.py` (`3/3`). |
| [`evidence/rnf06_testssl.txt`](../evidence/rnf06_testssl.txt) | `RNF-06` | Redirección `301`, HSTS `31536000`, OpenSSL y `testssl.sh`: TLS 1.2/1.3 AEAD, TLS 1.0/1.1 y cifrados débiles rechazados. |
| [`evidence/rnf08_load.txt`](../evidence/rnf08_load.txt) | `RNF-08` | 100/100 HTTP `200 OK` concurrentes en `/health` (`723.7 ms`, p95 `198.6 ms`) + `test_rnf_08_dos.py` (`4/4`). |
| [`evidence/rnf12_zap.html`](../evidence/rnf12_zap.html) | `RNF-12` | Reporte HTML oficial **OWASP ZAP 2.17.1** sobre `https://verinit-nginx:8443`: `High: 0`, `Medium: 0`, `Low: 0`, `Informational: 4`. |
| [`evidence/rnf14_pipaudit.txt`](../evidence/rnf14_pipaudit.txt) | `RNF-14` | Salida `pip-audit` post-remediación `LAB-01`: `No known vulnerabilities found`. |
| [`evidence/rnf14_trivy.txt`](../evidence/rnf14_trivy.txt) | `RNF-14` | Escaneo `Trivy` (`verinit-app` y `verinit-nginx`, `CRITICAL: 0`), `docker inspect` no-root/`CapDrop`/`ReadonlyRootfs` y `requirements.txt` fijado. |
| [`evidence/rnf18_nmap.txt`](../evidence/rnf18_nmap.txt) | `RNF-18` | Escaneo `nmap` (`80`/`443` abiertos; `5432`/`6379`/`8000` cerrados) y 4 pruebas `nc` de segmentación `edge` vs `data`. |
| [`evidence/rnf19_waf.log`](../evidence/rnf19_waf.log) | `RNF-19` | Configuración `MODSEC_RULE_ENGINE=On`, `test_rnf_19_waf.py` (`2/2`) y trazas JSON de bloqueos `403` con CSP y `application/json`. |
| [`evidence/rnf23_dump_grep.txt`](../evidence/rnf23_dump_grep.txt) | `RNF-23` | Verificación `grep` sobre `pg_dump` y respaldo `.sql.enc` (`0` coincidencias en respaldo cifrado y muestra de columnas `v1\|...` en PostgreSQL). |
