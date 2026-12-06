# Catálogo y Trazabilidad de Requerimientos No Funcionales de Seguridad (RNF-01 a RNF-23) — VeriNIT

> **Proyecto:** VeriNIT — Plataforma OSINT de Informes de Riesgo Empresarial por NIT (Colombia)  
> **Asignatura:** Introducción a la Criptografía y a la Seguridad de la Información  
> **Reporte automatizado objetivo:** [`docs/rnf_report.md`](./rnf_report.md) (generado por `make verify` · **23/23 RNF en ✅** · **17/17 tácticas cubiertas** · **89/89 pruebas en verde**)

---

## 1. Resumen Ejecutivo de Cumplimiento

VeriNIT implementa y verifica de forma objetiva **23 Requerimientos No Funcionales (RNF) de seguridad** definidos en [`PLAN.md`](../PLAN.md) (§4), organizados por prioridad de ingeniería de seguridad y alineados con los **patrones arquitectónicos de seguridad** (§2b), la **taxonomía de tácticas de seguridad** (§2c) y **OWASP Top 10**:

| Dimensión de Evaluación | Cobertura | Estado |
|---|---|---|
| **Total de RNF especificados y verificados** | `23 / 23` (`RNF-01` .. `RNF-23`) | ✅ 100 % |
| **Prioridad 🔴 Núcleo (obligatorios)** | `12 / 12` (`RNF-01, 02, 04, 05, 06, 07, 08, 09, 11, 18, 19, 23`) | ✅ 100 % |
| **Prioridad 🟠 Importantes** | `6 / 6` (`RNF-03, 12, 13, 15, 16, 20`) | ✅ 100 % |
| **Prioridad 🟡 Deseables** | `5 / 5` (`RNF-10, 14, 17, 21, 22`) | ✅ 100 % |
| **Tácticas de seguridad (`PLAN.md` §2c)** | `17 / 17` tácticas con al menos un RNF en ✅ | ✅ 100 % |
| **Pruebas de seguridad (`tests/security/`)** | `77 / 77` casos ejecutados (en 23 archivos `@pytest.mark.rnf`) | ✅ 100 % |
| **Pruebas unitarias (`tests/unit/`)** | `12 / 12` casos (scoring 🟢🟡🔴⚪, validadores, adaptadores, circuit breaker) | ✅ 100 % |
| **Evidencia externa (`evidence/`)** | `11 / 11` artefactos generados por `make audit` sobre entorno Docker local | ✅ 100 % |

> **Regla objetiva de verificación (`PLAN.md` §4b):** Ningún RNF se declara cumplido por afirmación manual. `scripts/generate_rnf_report.py` (`make verify`) valida por AST que cada caso lleve `@pytest.mark.rnf("RNF-XX")`, cruza el JUnit XML de `pytest` ejecutado dentro de `verinit-app` y comprueba la existencia no vacía de cada evidencia requerida en `evidence/`.

---

## 2. Matriz Maestra de Trazabilidad (`RNF-01` a `RNF-23`)

| RNF | Prioridad | Patrón Arquitectónico / Táctica (`PLAN.md` §2b–2c) | Implementación Exacta (archivos y símbolos) | Prueba Automatizada (`tests/security/`) | Evidencia (`evidence/`) | Resultado |
|---|---|---|---|---|---|---|
| **RNF-01** | 🔴 | Defensa en profundidad · OWASP A03 (Inyección) | [`app/core/validators.py`](../app/core/validators.py) (`validate_nit`, `calculate_check_digit`, `validate_strict_email`, `validate_safe_name`, `reject_control_and_nulls`); [`app/core/schemas.py`](../app/core/schemas.py) (`ConfigDict(extra="forbid")`); SQLAlchemy 2.0 ORM parametrizado | [`test_rnf_01_input.py`](../tests/security/test_rnf_01_input.py) (`2/2`) | [`rnf01_sqlmap.txt`](../evidence/rnf01_sqlmap.txt) | ✅ |
| **RNF-02** | 🔴 | **Authentication Enforcer**, **Fail-secure** · *Identify Actors*, *Authenticate Actor* | [`app/auth/totp.py`](../app/auth/totp.py) (`verify_totp_code`, `generate_totp_secret`, `generate_backup_codes`); [`app/auth/dependencies.py`](../app/auth/dependencies.py) (`require_auth`, `require_auth_html`); [`app/core/validators.py`](../app/core/validators.py) (`validate_password_strength`); [`app/api/auth_routes.py`](../app/api/auth_routes.py) | [`test_rnf_02_auth.py`](../tests/security/test_rnf_02_auth.py) (`4/4`) | Automatizada (`pytest`) | ✅ |
| **RNF-03** | 🟠 | **Authentication Enforcer** · *Authenticate Actor* | [`app/auth/tokens.py`](../app/auth/tokens.py) (`Clock`/`auth_clock`, `create_access_token`, `verify_access_token`, `hash_token`, `create_password_reset_token`, `consume_password_reset_token`); [`app/core/config.py`](../app/core/config.py) (`access_token_ttl_minutes=15`, `password_reset_ttl_minutes=15`) | [`test_rnf_03_tokens.py`](../tests/security/test_rnf_03_tokens.py) (`2/2`) | Automatizada (`pytest`) | ✅ |
| **RNF-04** | 🔴 | **Fail-secure** · *Lock Computer* | [`app/auth/lockout.py`](../app/auth/lockout.py) (`is_account_locked`, `is_ip_locked`, `record_failed_login`, `clear_account_failures`); [`app/api/auth_routes.py`](../app/api/auth_routes.py) (`login_submit`, `api_login`, `oauth_callback`); [`nginx/default.conf.template`](../nginx/default.conf.template) (`X-Real-IP`/`X-Forwarded-For $remote_addr`) | [`test_rnf_04_lockout.py`](../tests/security/test_rnf_04_lockout.py) (`2/2`) | [`rnf04_bruteforce.txt`](../evidence/rnf04_bruteforce.txt) | ✅ |
| **RNF-05** | 🔴 | **Secure Credential Storage** · *Authenticate Actor*, *Encrypt Data* | [`app/core/crypto.py`](../app/core/crypto.py) (`_PASSWORD_HASHER` Argon2id `m=65536, t=3, p=4`, `hash_password`, `verify_password`); [`scripts/setup.sh`](../scripts/setup.sh) (`chmod 600` `.env`, `secrets/`); [`.gitignore`](../.gitignore) | [`test_rnf_05_secrets.py`](../tests/security/test_rnf_05_secrets.py) (`3/3`) | [`rnf05_gitleaks.txt`](../evidence/rnf05_gitleaks.txt) | ✅ |
| **RNF-06** | 🔴 | **Secure Channel** · *Encrypt Data* | [`nginx/default.conf.template`](../nginx/default.conf.template) (redirección `301` 80→443, `ssl_protocols TLSv1.2 TLSv1.3`, cifrados AEAD, `Strict-Transport-Security max-age=31536000`); [`app/sources/gateway.py`](../app/sources/gateway.py) (`verify=True`, HTTPS obligatorio) | [`test_rnf_06_tls.py`](../tests/security/test_rnf_06_tls.py) (`3/3`) | [`rnf06_testssl.txt`](../evidence/rnf06_testssl.txt) | ✅ |
| **RNF-07** | 🔴 | **Audit Logger** · *Identify Actors*, *Maintain Audit Trail* | [`app/audit/service.py`](../app/audit/service.py) (`log_event`, `sanitize_details`, `verify_audit_chain`, `list_audit_logs`); [`db/init.sql`](../db/init.sql) (`verinit_app` solo `SELECT, INSERT` en `audit_logs`, triggers `trg_audit_logs_immutable_row` y `trg_audit_logs_immutable_truncate`) | [`test_rnf_07_audit.py`](../tests/security/test_rnf_07_audit.py) (`3/3`) | Automatizada (`pytest`) | ✅ |
| **RNF-08** | 🔴 | **Reverse Proxy**, **Egress Gateway** · *Detect Service Denial* | [`app/security/rate_limit.py`](../app/security/rate_limit.py) (`check_rate_limit`, script Lua ventana deslizante Redis); [`app/main.py`](../app/main.py) (`RequestGuardMiddleware`); [`app/api/query_routes.py`](../app/api/query_routes.py) (`_enforce_user_query_rate_limit`); [`app/sources/gateway.py`](../app/sources/gateway.py) (`outbound_semaphore`, `CircuitBreaker`) | [`test_rnf_08_dos.py`](../tests/security/test_rnf_08_dos.py) (`4/4`) | [`rnf08_load.txt`](../evidence/rnf08_load.txt) | ✅ |
| **RNF-09** | 🔴 | **Gateway de Salida (Egress)** · *Limit Access* | [`app/sources/gateway.py`](../app/sources/gateway.py) (`ALLOWED_SOURCE_HOSTS` incluyendo bucket GovCloud OFAC, `is_ip_forbidden`, `validate_outbound_url`, `secure_request`, `trust_env=False`, revalidación DNS en redirecciones/reintentos, limpieza de cabeceras cross-host, `parse_safe_xml` con `defusedxml`) | [`test_rnf_09_ssrf.py`](../tests/security/test_rnf_09_ssrf.py) (`13/13`) | Automatizada (`pytest` + escaneo AST) | ✅ |
| **RNF-10** | 🟡 | **Anti-Automation Gate** · *Authenticate Actor* | [`app/auth/captcha.py`](../app/auth/captcha.py) (`CaptchaStore`, `create_challenge`, `verify_and_consume` con `GETDEL` atómico en Redis, modo test); [`app/api/auth_routes.py`](../app/api/auth_routes.py) (`/api/captcha`, `/captcha/{id}.svg`, login/registro) | [`test_rnf_10_captcha.py`](../tests/security/test_rnf_10_captcha.py) (`3/3`) | Automatizada (`pytest`) | ✅ |
| **RNF-11** | 🔴 | **Authentication Enforcer** · *Authorize Actors* (OWASP A01) | [`app/auth/dependencies.py`](../app/auth/dependencies.py) (`PUBLIC_ROUTES`, `AUTH_ENFORCER_DEPS`, `require_auth`, `require_admin`, `require_auth_html`, `require_admin_html`); [`app/api/query_routes.py`](../app/api/query_routes.py) (`_load_authorized_report` anti-IDOR) | [`test_rnf_11_access.py`](../tests/security/test_rnf_11_access.py) (`3/3`) | Automatizada (`pytest` + escáner de rutas) | ✅ |
| **RNF-12** | 🟠 | **Reverse Proxy**, **Hardening** · *Limit Exposure*, *Change Default Settings* | [`app/main.py`](../app/main.py) (`docs_url`/`redoc_url`/`openapi_url=None`, `debug=False`, `SecurityHeadersMiddleware`, `CORSMiddleware`, manejadores genéricos); [`Dockerfile`](../Dockerfile) (`USER ${APP_UID}:${APP_GID}`, sin `--forwarded-allow-ips=*`); [`docker-compose.yml`](../docker-compose.yml) (`read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`) | [`test_rnf_12_config.py`](../tests/security/test_rnf_12_config.py) (`4/4`) | [`rnf12_zap.html`](../evidence/rnf12_zap.html) | ✅ |
| **RNF-13** | 🟠 | **Output Encoding + Synchronizer Token** · OWASP A03 / A05 | [`app/api/deps.py`](../app/api/deps.py) (`Jinja2` `autoescape`, `validate_html_csrf`); [`app/auth/csrf.py`](../app/auth/csrf.py) (`verify_csrf_token`); [`app/auth/dependencies.py`](../app/auth/dependencies.py) (`set_auth_cookie`, validación `X-CSRF-Token` en `/api/*` por cookie); [`app/scoring/engine.py`](../app/scoring/engine.py) (`_sanitize_pdf_text`); [`nginx/default.conf.template`](../nginx/default.conf.template) (CSP en borde y `403`) | [`test_rnf_13_xss_csrf.py`](../tests/security/test_rnf_13_xss_csrf.py) (`3/3`) | Automatizada (`pytest`) | ✅ |
| **RNF-14** | 🟡 | **Supply Chain Hardening** · OWASP A06 | [`requirements.txt`](../requirements.txt) (21 paquetes fijados con `==` sin CVEs); [`nginx/Dockerfile`](../nginx/Dockerfile) (`owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts`); [`Dockerfile`](../Dockerfile) (`apt-get upgrade`, `pip==26.3`) | [`test_rnf_14_supply_chain.py`](../tests/security/test_rnf_14_supply_chain.py) (`3/3`) | [`rnf14_pipaudit.txt`](../evidence/rnf14_pipaudit.txt)<br>[`rnf14_trivy.txt`](../evidence/rnf14_trivy.txt) | ✅ |
| **RNF-15** | 🟠 | **Security Event Monitor** · *Detect Intrusion* | [`app/security/events.py`](../app/security/events.py) (`record_security_event`, `get_flagged_ips`, `ingest_waf_events`, regla >10 eventos/5 min → `CRITICAL`); [`app/api/admin_routes.py`](../app/api/admin_routes.py) (`/admin/security-events`, `/api/admin/security-events`) | [`test_rnf_15_events.py`](../tests/security/test_rnf_15_events.py) (`2/2`) | Automatizada (`pytest`) | ✅ |
| **RNF-16** | 🟠 | **Cryptographic Integrity** · *Verify Message Integrity* | [`app/sources/sync.py`](../app/sources/sync.py) (`sync_ofac_sdn_list`: tamaño, SHA-256, `defusedxml`, reemplazo atómico); [`app/auth/tokens.py`](../app/auth/tokens.py) (firma Ed25519); [`app/core/crypto.py`](../app/core/crypto.py) (`sign_payload`, `verify_signed_report`); [`app/audit/service.py`](../app/audit/service.py) (`compute_audit_entry_hash`, `verify_audit_chain`) | [`test_rnf_16_integrity.py`](../tests/security/test_rnf_16_integrity.py) (`4/4`) | Automatizada (`pytest`) | ✅ |
| **RNF-17** | 🟡 | **Fail-secure** · *Detect Message Delay* | [`app/auth/totp.py`](../app/auth/totp.py) (`verify_totp_code`: ventana ±1 paso, anti-replay Redis `totp:used:*` + `totp_last_timestep`); [`app/sources/orchestrator.py`](../app/sources/orchestrator.py) (`_apply_freshness_rule` >24 h → `desactualizado`); [`app/scoring/engine.py`](../app/scoring/engine.py) (⚪ `UNVERIFIED`, nunca 🟢) | [`test_rnf_17_freshness.py`](../tests/security/test_rnf_17_freshness.py) (`2/2`) | Automatizada (`pytest`) | ✅ |
| **RNF-18** | 🔴 | **Reverse Proxy**, **Network Segmentation** · *Limit Access*, *Limit Exposure*, *Separate Entities* | [`docker-compose.yml`](../docker-compose.yml) (redes `edge` y `data: internal: true`; solo `nginx` publica `80`/`443`); [`nginx/default.conf.template`](../nginx/default.conf.template) (`server_tokens off`, `more_clear_headers`, `client_max_body_size 1m`, timeouts) | [`test_rnf_18_network.py`](../tests/security/test_rnf_18_network.py) (`3/3`) | [`rnf18_nmap.txt`](../evidence/rnf18_nmap.txt) | ✅ |
| **RNF-19** | 🔴 | **WAF** · *Detect Intrusion*, *Detect Service Denial* | [`nginx/Dockerfile`](../nginx/Dockerfile) (`owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts`); [`docker-compose.yml`](../docker-compose.yml) (`MODSEC_RULE_ENGINE=On`, log JSON); [`nginx/crs-setup-custom.conf`](../nginx/crs-setup-custom.conf) (reglas `9001001`–`9001004`); [`nginx/default.conf.template`](../nginx/default.conf.template) (`/waf_blocked.json`) | [`test_rnf_19_waf.py`](../tests/security/test_rnf_19_waf.py) (`2/2`) | [`rnf19_waf.log`](../evidence/rnf19_waf.log) | ✅ |
| **RNF-20** | 🟠 | **Session Revocation List** · *Revoke Access* | [`app/auth/tokens.py`](../app/auth/tokens.py) (`revoke_token`, `revoke_user_tokens`, `is_token_revoked` en Redis `revoked:jti:*` / `revoked:user:*` fail-secure); [`app/api/auth_routes.py`](../app/api/auth_routes.py) (`/api/auth/logout`); [`app/api/admin_routes.py`](../app/api/admin_routes.py) (`/api/admin/users/{user_id}/deactivate`) | [`test_rnf_20_revoke.py`](../tests/security/test_rnf_20_revoke.py) (`2/2`) | Automatizada (`pytest`) | ✅ |
| **RNF-21** | 🟡 | **Security Notification Center** · *Inform Actors* | [`app/security/notifications.py`](../app/security/notifications.py) (`create_user_notification`, `get_unread_notifications`, `mark_notifications_read`, `record_new_ip_login_if_changed`); [`app/api/deps.py`](../app/api/deps.py) (`build_context`); [`app/api/admin_routes.py`](../app/api/admin_routes.py) (`/admin/security-events`) | [`test_rnf_21_notify.py`](../tests/security/test_rnf_21_notify.py) (`2/2`) | Automatizada (`pytest`) | ✅ |
| **RNF-22** | 🟡 | **Encrypted Backup & Recovery** · *Restore* | [`scripts/backup.sh`](../scripts/backup.sh) (`pg_dump \| encrypt-stream`); [`scripts/restore.sh`](../scripts/restore.sh) (`decrypt-stream \| psql`); [`app/core/crypto.py`](../app/core/crypto.py) (`encrypt_bytes`, `decrypt_bytes`, CLI `encrypt-stream`/`decrypt-stream`); [`docs/recuperacion.md`](./recuperacion.md) | [`test_rnf_22_restore.py`](../tests/security/test_rnf_22_restore.py) (`3/3`) | Automatizada (`pytest`) + [`recuperacion.md`](./recuperacion.md) | ✅ |
| **RNF-23** | 🔴 | **Application-Level AEAD Encryption** · *Encrypt Data* | [`app/core/crypto.py`](../app/core/crypto.py) (`FieldCrypto`, `encrypt_field`, `decrypt_field`, `reencrypt_field`, `build_field_aad`, `compute_blind_index`); [`app/services/report_service.py`](../app/services/report_service.py); [`app/audit/service.py`](../app/audit/service.py); [`db/init.sql`](../db/init.sql) | [`test_rnf_23_encryption.py`](../tests/security/test_rnf_23_encryption.py) (`5/5`) | [`rnf23_dump_grep.txt`](../evidence/rnf23_dump_grep.txt) | ✅ |

---

## 3. Cobertura de Patrones Arquitectónicos y Tácticas de Seguridad

### 3.1 Patrones Arquitectónicos de Seguridad (`PLAN.md` §2b)

| Patrón Arquitectónico | Táctica(s) Asociada(s) | Materialización en VeriNIT | RNF Verificados |
|---|---|---|---|
| **Secure Channel** | Encrypt Data | Terminación TLS 1.2/1.3 en `verinit-nginx`, redirección `301` HTTP→HTTPS, HSTS `max-age=31536000; includeSubDomains` y verificación estricta de certificados en el cliente de salida (`verify=True`). | `RNF-06` ✅ |
| **Reverse Proxy** | Limit Access, Limit Exposure | `verinit-nginx` como único punto de entrada (`80`/`443`); `app`, `db` y `redis` no publican puertos; `server_tokens off`, supresión de `Server`/`X-Powered-By`, cuerpo máximo `1 MB` y timeouts estrictos. | `RNF-12` ✅, `RNF-18` ✅ |
| **Network Segmentation** | Limit Access, Separate Entities | Dos redes Docker independientes: `edge` (`nginx`, `app`) y `data` con `internal: true` (`app`, `db`, `redis`). `nginx` no alcanza `db:5432` ni `redis:6379`; `db` y `redis` no tienen ruta a internet. | `RNF-18` ✅ |
| **WAF (Web Application Firewall)** | Detect Intrusion, Detect Service Denial | `owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts` con `MODSEC_RULE_ENGINE=On`, ajuste de falsos positivos (`9001001`–`9001004`), respuestas `403` JSON con CSP e ingesta del log JSON en `security_events`. | `RNF-15` ✅, `RNF-19` ✅ |
| **Gateway de Salida (Egress)** | Limit Access | [`app/sources/gateway.py`](../app/sources/gateway.py) como único módulo autorizado para tráfico HTTP saliente (verificado por análisis AST), con allowlist por fuente, anti-SSRF DNS, `trust_env=False`, semáforo de 5 concurrentes y `defusedxml`. | `RNF-08` ✅, `RNF-09` ✅ |
| **Authentication Enforcer** | Identify / Authenticate / Authorize Actors | Dependencias centralizadas (`AUTH_ENFORCER_DEPS` en [`app/auth/dependencies.py`](../app/auth/dependencies.py)) verificadas por un escáner automático sobre `app.routes` en `RNF-11`. | `RNF-02` ✅, `RNF-03` ✅, `RNF-11` ✅, `RNF-20` ✅ |
| **Audit Logger** | Maintain Audit Trail, Verify Message Integrity | Servicio central [`app/audit/service.py`](../app/audit/service.py) sobre tabla `audit_logs` append-only (permisos mínimos + triggers PostgreSQL), NIT cifrado AES-256-GCM, redacción de secretos y cadena SHA-256 verificable. | `RNF-07` ✅, `RNF-16` ✅, `RNF-23` ✅ |
| **Fail-Secure** | Resist Attacks, Detect Message Delay | Ante fallo de Redis (revocación, bloqueo, rate limit, CAPTCHA) se deniega el acceso; ante fallo o caducidad (>24 h) de una fuente OSINT se emite ⚪ `UNVERIFIED` y nunca un falso 🟢 `LOW`. | `RNF-02` ✅, `RNF-04` ✅, `RNF-17` ✅, `RNF-20` ✅ |

### 3.2 Taxonomía de Tácticas de Seguridad (`PLAN.md` §2c)

Todas las **17 tácticas** de la taxonomía del curso están cubiertas con RNF verificados en verde (`17/17`):

- **Detect Attacks (4/4):** *Detect Intrusion* (`RNF-15, 19`) · *Detect Service Denial* (`RNF-08, 19`) · *Verify Message Integrity* (`RNF-16`) · *Detect Message Delay* (`RNF-17`).
- **Resist Attacks (8/8):** *Identify Actors* (`RNF-02, 07`) · *Authenticate Actor* (`RNF-02, 03, 05, 10`) · *Authorize Actors* (`RNF-11`) · *Limit Access* (`RNF-09, 18`) · *Limit Exposure* (`RNF-12, 18`) · *Encrypt Data* (`RNF-05, 06, 23`) · *Separate Entities* (`RNF-18`) · *Change Default Settings* (`RNF-12`).
- **React to Attacks (3/3):** *Revoke Access* (`RNF-20`) · *Lock Computer* (`RNF-04`) · *Inform Actors* (`RNF-21`).
- **Recover from Attacks (2/2):** *Maintain Audit Trail* (`RNF-07`) · *Restore* (`RNF-22`).
- **Complemento OWASP Top 10:** `RNF-01` (A03 Inyección / validación de entrada), `RNF-13` (A03/A05 XSS, CSRF y cookies seguras) y `RNF-14` (A06 Componentes vulnerables y cadena de suministro).

---

## 4. Fichas Técnicas Detalladas (`RNF-01` a `RNF-23`)

### Bloque A — Entrada y Aplicación

#### `RNF-01` · Validación de entrada 🔴
- **Clasificación:** Prioridad 🔴 Núcleo · OWASP A03 (Injection) · Defensa en profundidad.
- **Enunciado y criterio de aceptación:** Toda entrada externa se valida en el borde; el NIT solo se acepta con formato ASCII `NNNNNN..NNNNNNNNNN-D` y dígito de verificación DIAN módulo 11 correcto; todas las consultas a PostgreSQL son parametrizadas. Payloads SQLi, XSS, cadenas >1000 caracteres, bytes nulos y Unicode anómalo devuelven `422` y nunca `500`; `sqlmap` no encuentra inyección en ningún endpoint.
- **Implementación exacta:**
  - [`app/core/validators.py`](../app/core/validators.py): `NIT_REGEX`, `DIAN_WEIGHTS`, `calculate_check_digit()`, `validate_nit()`, `validate_strict_email()`, `validate_safe_name()`, `reject_control_and_nulls()`.
  - [`app/core/schemas.py`](../app/core/schemas.py): esquemas Pydantic v2 (`RegisterRequest`, `LoginRequest`, `NitQueryRequest`, `ResetPasswordRequest`, `ReportVerifyRequest`) con `ConfigDict(extra="forbid")` y `AfterValidator`.
  - [`app/main.py`](../app/main.py): manejador `handle_validation_error` devuelve `422` sanitizado sin `Traceback`.
  - Acceso a datos exclusivamente mediante SQLAlchemy 2.0 ORM y parámetros vinculados (`:param`).
- **Pruebas automatizadas:** [`tests/security/test_rnf_01_input.py`](../tests/security/test_rnf_01_input.py) — `test_rnf01_malicious_and_invalid_nits_return_422_never_500`, `test_rnf01_malicious_inputs_on_auth_endpoints_return_422_never_500`.
- **Evidencia:** [`evidence/rnf01_sqlmap.txt`](../evidence/rnf01_sqlmap.txt) (2/2 pytest + análisis estático + `sqlmap` contra `https://127.0.0.1/api/reports?nit=900100201-8` con resultado *not injectable* y 75 bloqueos `403` del WAF).
- **Resultado:** ✅ Aprobado (`2` pasadas / `0` falladas).

#### `RNF-11` · Autorización y control de acceso 🔴
- **Clasificación:** Prioridad 🔴 Núcleo · Patrón **Authentication Enforcer** · Táctica *Authorize Actors* · OWASP A01 (Broken Access Control).
- **Enunciado y criterio de aceptación:** Un usuario solo accede a sus propios informes e historial; toda ruta no pública pasa obligatoriamente por el Authentication Enforcer; las rutas administrativas exigen rol `admin`. Un intento IDOR del usuario A sobre recursos del usuario B devuelve `403`; un escáner automático sobre `app.routes` falla si alguna ruta no pública carece de dependencia de autenticación.
- **Implementación exacta:**
  - [`app/auth/dependencies.py`](../app/auth/dependencies.py): `PUBLIC_ROUTES`, `AUTH_ENFORCER_DEPS` (`require_auth`, `require_admin`, `require_auth_html`, `require_admin_html`), `_log_admin_access_denied()`.
  - [`app/api/query_routes.py`](../app/api/query_routes.py): `_load_authorized_report()` verifica `report.owner_id == auth.user.id` (o rol `admin`), audita `ACCESS_DENIED (IDOR_ATTEMPT)` y responde `403`.
  - [`app/services/report_service.py`](../app/services/report_service.py): `list_user_reports()` filtra estrictamente por `Report.owner_id == user.id`.
- **Pruebas automatizadas:** [`tests/security/test_rnf_11_access.py`](../tests/security/test_rnf_11_access.py) — `test_rnf11_idor_prevents_analista1_accessing_analista2_report_json_download_and_pdf`, `test_rnf11_standard_user_blocked_from_admin_endpoints_with_403`, `test_rnf11_automatic_route_scanner_enforces_authentication_on_all_non_public_routes`.
- **Evidencia:** Verificación automatizada (`pytest`) con recorrido exhaustivo de `app.routes`.
- **Resultado:** ✅ Aprobado (`3` pasadas / `0` falladas).

#### `RNF-13` · XSS, CSRF y cookies seguras 🟠
- **Clasificación:** Prioridad 🟠 Importante · OWASP A03 / A05 · *Output Encoding* y *Synchronizer Token*.
- **Enunciado y criterio de aceptación:** Los datos de fuentes externas se escapan en HTML y PDF; todo `POST` autenticado por sesión/cookie exige token CSRF y devuelve `403` si falta; la cookie de sesión incluye `HttpOnly`, `Secure` y `SameSite=Lax`; existe cabecera CSP sin `unsafe-inline` en `script-src`.
- **Implementación exacta:**
  - [`app/api/deps.py`](../app/api/deps.py): `jinja2.Environment(autoescape=select_autoescape(["html", "xml"]))` (cero filtros `|safe` en plantillas) y `validate_html_csrf()`.
  - [`app/auth/csrf.py`](../app/auth/csrf.py): `generate_csrf_token()`, `verify_csrf_token()` (comparación en tiempo constante `hmac.compare_digest`), `set_preauth_csrf_cookie()`.
  - [`app/auth/dependencies.py`](../app/auth/dependencies.py): `set_auth_cookie()` (`httponly=True`, `secure=True`, `samesite="lax"`) y validación `X-CSRF-Token` en `require_auth()` para métodos mutantes (`POST`/`PUT`/`PATCH`/`DELETE`) autenticados por cookie sin `Authorization: Bearer` (remediación `AUD-09`).
  - [`app/scoring/engine.py`](../app/scoring/engine.py): `_sanitize_pdf_text()` aplica `html.escape()` y depura caracteres de control al generar PDF con `fpdf2`.
  - [`app/main.py`](../app/main.py) y [`nginx/default.conf.template`](../nginx/default.conf.template): `Content-Security-Policy: default-src 'self'; script-src 'self'; ...; frame-ancestors 'none'` aplicada en aplicación y en el borde (incluidas respuestas `403` del WAF, remediación `AUD-10`).
- **Pruebas automatizadas:** [`tests/security/test_rnf_13_xss_csrf.py`](../tests/security/test_rnf_13_xss_csrf.py) — `test_rnf13_xss_alert_is_escaped_in_html_and_sanitized_in_pdf`, `test_rnf13_html_post_without_csrf_token_returns_403`, `test_rnf13_session_cookie_flags_and_strict_csp`.
- **Evidencia:** Verificación automatizada (`pytest`) + validación DAST en [`evidence/rnf12_zap.html`](../evidence/rnf12_zap.html).
- **Resultado:** ✅ Aprobado (`3` pasadas / `0` falladas).

---

### Bloque B — Autenticación, Sesión y Cifrado en Reposo

#### `RNF-02` · Autenticación fuerte con 2FA 🔴
- **Clasificación:** Prioridad 🔴 Núcleo · Patrones **Authentication Enforcer** y **Fail-secure** · Tácticas *Identify Actors*, *Authenticate Actor*.
- **Enunciado y criterio de aceptación:** Todo acceso a informes exige contraseña robusta (mínimo `password_min_length = 12` caracteres con complejidad) y segundo factor TOTP (RFC 6238). Login sin código, con código incorrecto o reutilizado en la misma ventana es rechazado; acceso a `/api/reports` sin sesión completa (`mfa=True`) devuelve `401`.
- **Implementación exacta:**
  - [`app/core/config.py`](../app/core/config.py): `password_min_length = 12`.
  - [`app/core/validators.py`](../app/core/validators.py): `validate_password_strength()`.
  - [`app/auth/totp.py`](../app/auth/totp.py): `generate_totp_secret()`, `build_provisioning_uri()`, `generate_qr_data_uri()`, `verify_totp_code()` (anti-replay en Redis `totp:used:{uid}:{timestep}` + `totp_last_timestep`), `generate_backup_codes()`, `consume_backup_code()`.
  - [`app/auth/dependencies.py`](../app/auth/dependencies.py): `require_auth()` y `require_auth_html()` exigen `claims["mfa"] is True`; `require_mfa_pending()` solo habilita la pantalla/endpoint de verificación 2FA.
  - [`app/api/auth_routes.py`](../app/api/auth_routes.py): flujos `/login`, `/api/auth/login`, `/2fa`, `/api/auth/2fa/verify` y `/auth/oauth/callback` (que también exige 2FA).
- **Pruebas automatizadas:** [`tests/security/test_rnf_02_auth.py`](../tests/security/test_rnf_02_auth.py) — `test_rnf02_short_password_below_min_length_is_rejected`, `test_rnf02_access_without_session_returns_401`, `test_rnf02_login_without_totp_cannot_access_reports`, `test_rnf02_wrong_totp_rejected_valid_totp_accepted_and_replay_blocked`.
- **Evidencia:** Verificación automatizada (`pytest`).
- **Resultado:** ✅ Aprobado (`4` pasadas / `0` falladas).

#### `RNF-03` · Tokens con expiración 🟠
- **Clasificación:** Prioridad 🟠 Importante · Patrón **Authentication Enforcer** · Táctica *Authenticate Actor*.
- **Enunciado y criterio de aceptación:** Los tokens de acceso vencen tras `access_token_ttl_minutes = 15` minutos (devolviendo `401`); los tokens de restablecimiento de contraseña se almacenan únicamente hasheados con SHA-256, son de un solo uso y vencen tras `password_reset_ttl_minutes = 15` minutos.
- **Implementación exacta:**
  - [`app/auth/tokens.py`](../app/auth/tokens.py): `Clock` / `auth_clock`, `create_access_token()`, `verify_access_token()`, `hash_token()`, `create_password_reset_token()`, `consume_password_reset_token()` (marca `used_at` e invoca `revoke_user_tokens()`).
  - [`app/core/models.py`](../app/core/models.py) y [`db/init.sql`](../db/init.sql): tabla `password_reset_tokens` con columna `token_hash CHAR(64) UNIQUE`.
- **Pruebas automatizadas:** [`tests/security/test_rnf_03_tokens.py`](../tests/security/test_rnf_03_tokens.py) — `test_rnf03_access_token_expires_after_configured_ttl`, `test_rnf03_password_reset_token_hashed_single_use_and_expiring` (con reloj inyectable `auth_clock`).
- **Evidencia:** Verificación automatizada (`pytest`).
- **Resultado:** ✅ Aprobado (`2` pasadas / `0` falladas).

#### `RNF-04` · Bloqueo por intentos fallidos 🔴
- **Clasificación:** Prioridad 🔴 Núcleo · Patrón **Fail-secure** · Táctica *Lock Computer*.
- **Enunciado y criterio de aceptación:** Tras `lockout_max_attempts = 5` intentos fallidos, la cuenta se bloquea temporalmente por `lockout_minutes = 15` minutos (el 6.º intento falla incluso con contraseña y TOTP correctos, y se levanta automáticamente al vencer el plazo). Tras `lockout_ip_max_attempts = 20` intentos fallidos desde una misma IP contra distintos usuarios, se bloquea la IP. Cada bloqueo se audita en `audit_logs` y `security_events`.
- **Implementación exacta:**
  - [`app/auth/lockout.py`](../app/auth/lockout.py): `is_account_locked()`, `is_ip_locked()`, `record_failed_login()`, `clear_account_failures()` (en Redis `lockout:*` con verificación *fail-secure* y registro en `audit_logs`, `security_events` y `user_notifications`).
  - [`app/api/auth_routes.py`](../app/api/auth_routes.py): verificación de bloqueo en `login_submit()`, `api_login()` y `oauth_callback()` (remediación `AUD-02`).
  - [`nginx/default.conf.template`](../nginx/default.conf.template) (`proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $remote_addr;`) y [`Dockerfile`](../Dockerfile) (sin `--forwarded-allow-ips=*`, remediación `AUD-01`).
- **Pruebas automatizadas:** [`tests/security/test_rnf_04_lockout.py`](../tests/security/test_rnf_04_lockout.py) — `test_rnf04_account_lockout_after_max_attempts_unlocks_after_timeout_and_audits`, `test_rnf04_ip_lockout_after_20_failures_across_distinct_users_and_audited`.
- **Evidencia:** [`evidence/rnf04_bruteforce.txt`](../evidence/rnf04_bruteforce.txt).
- **Resultado:** ✅ Aprobado (`2` pasadas / `0` falladas).

#### `RNF-05` · Almacenamiento seguro de credenciales y secretos 🔴
- **Clasificación:** Prioridad 🔴 Núcleo · Tácticas *Authenticate Actor*, *Encrypt Data*.
- **Enunciado y criterio de aceptación:** Todas las contraseñas se almacenan únicamente con hash resistente a GPU (**Argon2id**), sin texto plano ni hashes rápidos; ningún secreto o llave privada está en el repositorio ni en el código; `.env` y `secrets/` están en `.gitignore`; `gitleaks` reporta cero fugas.
- **Implementación exacta:**
  - [`app/core/crypto.py`](../app/core/crypto.py): `_PASSWORD_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16, type=Argon2Type.ID)`, `hash_password()`, `verify_password()`, `needs_rehash()`.
  - [`scripts/setup.sh`](../scripts/setup.sh): generación aleatoria con `openssl rand` y permisos `chmod 600` sobre `.env`, `secrets/tls.key` y `secrets/ed25519_private.pem`.
  - [`.gitignore`](../.gitignore) y [`.env.example`](../.env.example).
- **Pruebas automatizadas:** [`tests/security/test_rnf_05_secrets.py`](../tests/security/test_rnf_05_secrets.py) — `test_rnf05_all_user_password_hashes_use_argon2id`, `test_rnf05_env_is_gitignored`, `test_rnf05_no_hardcoded_secrets_in_app_code`.
- **Evidencia:** [`evidence/rnf05_gitleaks.txt`](../evidence/rnf05_gitleaks.txt) (`gitleaks` + `git grep` + verificación `.gitignore` con 0 secretos expuestos).
- **Resultado:** ✅ Aprobado (`3` pasadas / `0` falladas).

#### `RNF-10` · Captcha 🟡
- **Clasificación:** Prioridad 🟡 Deseable · Táctica *Authenticate Actor*.
- **Enunciado y criterio de aceptación:** El registro y el inicio de sesión públicos exigen CAPTCHA válido de un solo uso (con TTL de `captcha_ttl_seconds = 180` s); se rechaza cualquier intento sin CAPTCHA, con respuesta incorrecta o reutilizada; soporta modo test controlado (`captcha_test_mode=True` con `captcha_test_token`) exclusivamente para pruebas automatizadas.
- **Implementación exacta:**
  - [`app/auth/captcha.py`](../app/auth/captcha.py): `CaptchaStore` (`create_challenge()`, `get_svg()`, `verify_and_consume()` con `GETDEL` atómico en Redis y comparación `hmac.compare_digest`), `_render_svg()`.
  - [`app/api/auth_routes.py`](../app/api/auth_routes.py): `create_captcha_challenge()` (`/api/captcha`), `get_captcha_svg()` (`/captcha/{captcha_id}.svg`) y validación obligatoria en registro y login.
- **Pruebas automatizadas:** [`tests/security/test_rnf_10_captcha.py`](../tests/security/test_rnf_10_captcha.py) — `test_rnf10_register_and_login_without_captcha_are_rejected`, `test_rnf10_invalid_or_reused_captcha_is_rejected`, `test_rnf10_captcha_provider_test_mode_accepts_valid_token_and_rejects_wrong`.
- **Evidencia:** Verificación automatizada (`pytest`).
- **Resultado:** ✅ Aprobado (`3` pasadas / `0` falladas).

#### `RNF-20` · Revocación de acceso 🟠
- **Clasificación:** Prioridad 🟠 Importante · Patrón **Fail-secure** · Táctica *Revoke Access*.
- **Enunciado y criterio de aceptación:** Tras `logout` o tras la desactivación administrativa de un usuario, cualquier token previamente emitido (aún dentro de su TTL de 15 min) es rechazado con `401` en menos de 5 segundos mediante lista de revocación en Redis.
- **Implementación exacta:**
  - [`app/auth/tokens.py`](../app/auth/tokens.py): `revoke_token()` (`revoked:jti:{jti}`), `revoke_user_tokens()` (`revoked:user:{user_id}`), `is_token_revoked()` (comportamiento *fail-secure* ante fallo de Redis).
  - [`app/api/auth_routes.py`](../app/api/auth_routes.py): `logout_html()` (`/logout`), `api_logout()` (`/api/auth/logout`).
  - [`app/api/admin_routes.py`](../app/api/admin_routes.py): `api_admin_deactivate_user()` (`/api/admin/users/{user_id}/deactivate`) marca `is_active=False` y revoca todos los tokens del usuario.
- **Pruebas automatizadas:** [`tests/security/test_rnf_20_revoke.py`](../tests/security/test_rnf_20_revoke.py) — `test_rnf20_logout_revokes_valid_token_immediately_via_redis`, `test_rnf20_admin_deactivation_revokes_user_tokens_immediately_via_redis`.
- **Evidencia:** Verificación automatizada (`pytest`).
- **Resultado:** ✅ Aprobado (`2` pasadas / `0` falladas).

#### `RNF-21` · Informar al actor 🟡
- **Clasificación:** Prioridad 🟡 Deseable · Táctica *Inform Actors*.
- **Enunciado y criterio de aceptación:** Tras un bloqueo de cuenta (`ACCOUNT_LOCKED`) o un inicio de sesión desde una IP nueva (`NEW_IP_LOGIN`), el usuario ve el aviso en su siguiente acceso a `/dashboard`; el administrador visualiza eventos críticos e IPs marcadas en `/admin/security-events` y `/api/admin/security-events`.
- **Implementación exacta:**
  - [`app/security/notifications.py`](../app/security/notifications.py): `create_user_notification()`, `get_unread_notifications()`, `mark_notifications_read()`, `record_new_ip_login_if_changed()`.
  - [`app/api/deps.py`](../app/api/deps.py): `build_context()` inyecta `unread_notifications` en las vistas autenticadas (`app/templates/base.html`, `dashboard.html`).
  - [`app/api/page_routes.py`](../app/api/page_routes.py): `/notifications/read`, `/api/notifications/read`.
  - [`app/api/admin_routes.py`](../app/api/admin_routes.py): `admin_security_events_page()`, `api_admin_security_events()`.
- **Pruebas automatizadas:** [`tests/security/test_rnf_21_notify.py`](../tests/security/test_rnf_21_notify.py) — `test_rnf21_user_receives_visible_notifications_on_lockout_and_new_ip_login`, `test_rnf21_admin_sees_critical_events_in_api_and_html_panel`.
- **Evidencia:** Verificación automatizada (`pytest`).
- **Resultado:** ✅ Aprobado (`2` pasadas / `0` falladas).

#### `RNF-23` · Cifrado de datos en reposo 🔴
- **Clasificación:** Prioridad 🔴 Núcleo · Táctica *Encrypt Data*.
- **Enunciado y criterio de aceptación:** Secretos TOTP (`users.totp_secret_encrypted`), NITs consultados (`reports.nit_encrypted`, `query_jobs.nit_encrypted`, `audit_logs.nit_encrypted`), razón social e informes completos (`reports.company_name_encrypted`, `reports.payload_encrypted`) y respaldos de BD se cifran con **AES-256-GCM** (`cryptography`), nonce único de 12 bytes y AAD `table|column|row_id` en formato `key_id|nonce|ciphertext+tag`. Búsqueda por NIT mediante *blind index* `HMAC-SHA256` con clave estrictamente separada (`BLIND_INDEX_KEY`). Soporta rotación de claves (`v1` → `v2`) y rechaza cualquier alteración de bytes o intercambio entre filas/columnas.
- **Implementación exacta:**
  - [`app/core/crypto.py`](../app/core/crypto.py): `FieldCrypto`, `build_field_aad()`, `encrypt_field()`, `decrypt_field()`, `reencrypt_field()`, `get_token_key_id()`, `encrypt_bytes()`, `decrypt_bytes()`, `compute_blind_index()` (con validación de separación de claves).
  - [`app/services/report_service.py`](../app/services/report_service.py): `create_report()`, `decrypt_report()`, `list_user_reports()` (filtrado por `nit_blind_index`).
  - [`app/audit/service.py`](../app/audit/service.py): cifrado de `nit_encrypted` con AAD `audit_logs|nit_encrypted|<event_id>` y limpieza `_scrub_plaintext_nit()`.
  - [`db/init.sql`](../db/init.sql): columnas cifradas y `nit_blind_index CHAR(64)` indexadas.
- **Pruebas automatizadas:** [`tests/security/test_rnf_23_encryption.py`](../tests/security/test_rnf_23_encryption.py) — `test_rnf23_sensitive_db_columns_are_encrypted_with_aes_gcm_format`, `test_rnf23_1000_encryptions_produce_1000_unique_nonces_and_ciphertexts`, `test_rnf23_tampering_ciphertext_or_swapping_aad_fails_decryption`, `test_rnf23_key_rotation_v1_to_v2_and_reencrypt_field`, `test_rnf23_blind_index_uses_separate_key_and_enables_report_search`.
- **Evidencia:** [`evidence/rnf23_dump_grep.txt`](../evidence/rnf23_dump_grep.txt) (0 texto plano en `users`, `reports`, `audit_logs` y 0 coincidencias en respaldo `.sql.enc`).
- **Resultado:** ✅ Aprobado (`5` pasadas / `0` falladas).

---

### Bloque C — Red, Borde y Abuso

#### `RNF-06` · Canal seguro (cifrado en tránsito) 🔴
- **Clasificación:** Prioridad 🔴 Núcleo · Patrón **Secure Channel** · Táctica *Encrypt Data*.
- **Enunciado y criterio de aceptación:** Todo tráfico externo viaja cifrado por TLS 1.2 o TLS 1.3; `http://` responde `301` hacia `https://`; HSTS con `max-age >= 15552000`; sin protocolos obsoletos (SSLv2/v3, TLS 1.0/1.1) ni cifrados débiles (RC4, DES, 3DES, NULL, EXPORT, CBC). El cliente HTTP saliente verifica certificados TLS (`verify=True`).
- **Implementación exacta:**
  - [`nginx/default.conf.template`](../nginx/default.conf.template): `return 301 https://$host$request_uri;`, `ssl_protocols TLSv1.2 TLSv1.3;`, `ssl_ciphers ECDHE-...GCM/CHACHA20`, `ssl_session_tickets off;`, `Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`.
  - [`scripts/setup.sh`](../scripts/setup.sh): certificado X.509 RSA 2048 / SHA-256 con SAN `localhost`, `127.0.0.1`.
  - [`app/sources/gateway.py`](../app/sources/gateway.py): solo esquema `https`, puerto `443` y `verify=True`.
- **Pruebas automatizadas:** [`tests/security/test_rnf_06_tls.py`](../tests/security/test_rnf_06_tls.py) — `test_rnf06_http_redirects_301_to_https`, `test_rnf06_https_hsts_header_min_max_age`, `test_rnf06_tls_negotiates_only_modern_versions_and_strong_ciphers`.
- **Evidencia:** [`evidence/rnf06_testssl.txt`](../evidence/rnf06_testssl.txt) (OpenSSL + `testssl.sh`: TLS 1.0/1.1 rechazados, TLS 1.2/1.3 aceptados, HSTS `31536000`, 0 cifrados débiles).
- **Resultado:** ✅ Aprobado (`3` pasadas / `0` falladas).

#### `RNF-08` · Resistencia a abuso y denegación de servicio 🔴
- **Clasificación:** Prioridad 🔴 Núcleo · Patrones **Reverse Proxy** y **Egress Gateway** · Táctica *Detect Service Denial*.
- **Enunciado y criterio de aceptación:** Más de `rate_limit_user_queries_per_min = 10` consultas/min por usuario o más de `rate_limit_ip_per_min = 60` peticiones/min por IP devuelven `429 Too Many Requests` con cabecera `Retry-After`; timeout saliente `outbound_timeout_seconds = 10` s por fuente; máximo `outbound_max_concurrent = 5` consultas concurrentes externas; `/health` responde `200 OK` al 100 % bajo una ráfaga de 100 solicitudes concurrentes.
- **Implementación exacta:**
  - [`app/security/rate_limit.py`](../app/security/rate_limit.py): `check_rate_limit()` con script Lua atómico de ventana deslizante sobre Redis Sorted Sets (`rl:*`, *fail-secure*).
  - [`app/main.py`](../app/main.py): `RequestGuardMiddleware` (límite IP 60/min excluyendo `/health` y `/static`, cuerpo máximo `1 MB` → `413`, timeout global `30 s` → `504`).
  - [`app/api/query_routes.py`](../app/api/query_routes.py): `_enforce_user_query_rate_limit()` (10 consultas/min por usuario + registro `RATE_LIMIT_EXCEEDED`).
  - [`app/sources/gateway.py`](../app/sources/gateway.py): `outbound_semaphore = asyncio.Semaphore(5)`, `CircuitBreaker(failure_threshold=3, recovery_timeout_seconds=60.0)`.
- **Pruebas automatizadas:** [`tests/security/test_rnf_08_dos.py`](../tests/security/test_rnf_08_dos.py) — `test_rnf08_user_query_rate_limit_returns_429_and_retry_after`, `test_rnf08_ip_rate_limit_returns_429_and_retry_after`, `test_rnf08_outbound_timeout_and_concurrency_semaphore_limits`, `test_rnf08_100_concurrent_health_requests_all_return_200`.
- **Evidencia:** [`evidence/rnf08_load.txt`](../evidence/rnf08_load.txt) (`100/100` HTTP `200 OK` en `723.7 ms`, latencia p95 `198.6 ms` + 4/4 pytest).
- **Resultado:** ✅ Aprobado (`4` pasadas / `0` falladas).

#### `RNF-09` · Anti-SSRF y gateway de salida 🔴
- **Clasificación:** Prioridad 🔴 Núcleo · Patrón **Gateway de Salida (Egress)** · Táctica *Limit Access* · OWASP A10 (SSRF).
- **Enunciado y criterio de aceptación:** Toda petición saliente pasa exclusivamente por el gateway seguro; URLs o redirecciones hacia `127.0.0.1`, `169.254.169.254`, `10.0.0.0/8`, `192.168.0.0/16`, `localhost`, IPs literales o dominios fuera de allowlist son bloqueadas y registradas en `security_events` y `audit_logs`; DNS que resuelve a IP privada/metadatos es bloqueado; análisis estático confirma cero `requests` y que solo `app/sources/gateway.py` importa `httpx`.
- **Implementación exacta:**
  - [`app/sources/gateway.py`](../app/sources/gateway.py): `ALLOWED_SOURCE_HOSTS`, `is_ip_forbidden()` (IPv4/IPv6 privadas, loopback, link-local, metadatos, CGNAT, 6to4, Teredo, mapeadas), `validate_outbound_url()`, `secure_request()` con `trust_env=False` (remediación `AUD-06`), revalidación DNS en redirecciones y en reintentos (`AUD-05`), limpieza de `Authorization`/`Cookie`/`Proxy-Authorization` y conversión `POST`→`GET` en redirecciones cross-host (`AUD-07`), límite de tamaño de respuesta en streaming, verificación `Content-Type` y `parse_safe_xml()` con `defusedxml`.
- **Pruebas automatizadas:** [`tests/security/test_rnf_09_ssrf.py`](../tests/security/test_rnf_09_ssrf.py) — `test_rnf09_validate_outbound_url_blocks_forbidden_destinations` (parametrizada en 9 destinos prohibidos), `test_rnf09_blocks_dns_resolving_to_private_ip_and_logs_event`, `test_rnf09_blocks_redirect_to_metadata_endpoint`, `test_rnf09_allows_ofac_govcloud_redirect_and_strips_sensitive_headers`, `test_rnf09_static_scan_only_gateway_uses_httpx_and_zero_requests`.
- **Evidencia:** Verificación automatizada (`pytest` + análisis AST sobre todo `app/`).
- **Resultado:** ✅ Aprobado (`13` pasadas / `0` falladas).

#### `RNF-18` · Reverse proxy y segmentación de red 🔴
- **Clasificación:** Prioridad 🔴 Núcleo · Patrones **Reverse Proxy** y **Network Segmentation** · Tácticas *Limit Access*, *Limit Exposure*, *Separate Entities*.
- **Enunciado y criterio de aceptación:** Desde el host solo responden los puertos `80` y `443`; `app`, `db` y `redis` no publican puertos; `nginx` pertenece únicamente a `edge` y no alcanza `db:5432` ni `redis:6379`; `db` y `redis` pertenecen únicamente a `data` (`internal: true`) sin salida a internet; cabeceras sin versión (`server_tokens off`); tamaño máximo de cuerpo `1 MB` (`413`).
- **Implementación exacta:**
  - [`docker-compose.yml`](../docker-compose.yml): redes `edge` (bridge) y `data` (`driver: bridge`, `internal: true`); `nginx` en `edge` publicando `80:8080` y `443:8443`; `app` en `edge` + `data` sin `ports`; `db` y `redis` exclusivamente en `data` sin `ports`.
  - [`nginx/default.conf.template`](../nginx/default.conf.template): `server_tokens off`, `more_clear_headers 'Server' 'X-Powered-By'`, `client_max_body_size 1m`, timeouts (`client_body_timeout 10s`, `client_header_timeout 10s`, `proxy_read_timeout 45s`).
- **Pruebas automatizadas:** [`tests/security/test_rnf_18_network.py`](../tests/security/test_rnf_18_network.py) — `test_rnf18_docker_compose_network_segmentation_and_no_exposed_internal_ports`, `test_rnf18_nginx_config_hides_version_and_enforces_1mb_body_limit`, `test_rnf18_live_nginx_hides_server_version_and_rejects_body_over_1mb`.
- **Evidencia:** [`evidence/rnf18_nmap.txt`](../evidence/rnf18_nmap.txt) (`nmap` confirma solo 80/443 abiertos; 5432, 6379, 8000, 8080, 8443 cerrados; pruebas `nc` confirman 4/4 aislamientos de red).
- **Resultado:** ✅ Aprobado (`3` pasadas / `0` falladas).

#### `RNF-19` · WAF (ModSecurity + OWASP CRS) 🔴
- **Clasificación:** Prioridad 🔴 Núcleo · Patrón **WAF** · Tácticas *Detect Intrusion*, *Detect Service Denial*.
- **Enunciado y criterio de aceptación:** En modo bloqueo (`MODSEC_RULE_ENGINE=On`), payloads típicos de SQLi, XSS y path traversal enviados por HTTPS reciben `403` y quedan registrados en el log JSON de ModSecurity, mientras el tráfico legítimo con NIT válido pasa (`200`). Defensa en profundidad: los mismos payloads enviados directamente a FastAPI saltándose el WAF también son rechazados por `RNF-01`.
- **Implementación exacta:**
  - [`nginx/Dockerfile`](../nginx/Dockerfile): imagen fijada `owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts` (ModSecurity v3.0.17 + OWASP CRS 4.25.2 LTS).
  - [`docker-compose.yml`](../docker-compose.yml): `MODSEC_RULE_ENGINE=On`, `BLOCKING_PARANOIA=1`, `ANOMALY_INBOUND=5`, `MODSEC_AUDIT_LOG_FORMAT=JSON`, volumen compartido `waf_logs` (`ro` en `verinit-app`).
  - [`nginx/crs-setup-custom.conf`](../nginx/crs-setup-custom.conf): exclusiones mínimas de falsos positivos acotadas por `REQUEST_FILENAME` (`9001001` JSON firmado `/verify`, `9001002` cookies opacas `verinit_*`, `9001003` símbolos especiales en contraseñas, `9001004` `redirect_uri` exacto en `/idp/authorize` excluyendo `931130`/`934190` sin afectar SQLi en otros parámetros).
  - [`nginx/default.conf.template`](../nginx/default.conf.template): `error_page 403 /waf_blocked.json` emitiendo `application/json`, `Cache-Control: no-store` y cabeceras de seguridad completas (incluyendo CSP).
- **Pruebas automatizadas:** [`tests/security/test_rnf_19_waf.py`](../tests/security/test_rnf_19_waf.py) — `test_rnf19_waf_blocks_sqli_xss_path_traversal_logs_audit_and_allows_valid_nit` (incluye flujo OAuth `/idp/authorize` y bloqueo SQLi en `state`), `test_rnf19_defense_in_depth_app_rejects_same_payloads_bypassing_waf`.
- **Evidencia:** [`evidence/rnf19_waf.log`](../evidence/rnf19_waf.log) (variables ModSecurity, 2/2 pytest y trazas JSON reales con reglas CRS `930100`, `930110`, `930120`, `942100`, `949110`).
- **Resultado:** ✅ Aprobado (`2` pasadas / `0` falladas).

---

### Bloque D — Detección, Integridad y Frescura

#### `RNF-15` · Detección de intrusión 🟠
- **Clasificación:** Prioridad 🟠 Importante · Táctica *Detect Intrusion* · OWASP A09.
- **Enunciado y criterio de aceptación:** Se persisten en `security_events` los bloqueos SSRF (`SSRF_BLOCKED`), bloqueos de cuenta/IP (`ACCOUNT_LOCKED`, `IP_LOCKED`), ráfagas de rate limit (`RATE_LIMIT_EXCEEDED`) y rechazos `403` del WAF (`WAF_BLOCKED`). Una regla de correlación eleva a severidad `CRITICAL` (`alert_triggered=True`) y marca la IP cuando supera `security_event_alert_threshold = 10` eventos en `security_event_alert_window_minutes = 5` minutos.
- **Implementación exacta:**
  - [`app/security/events.py`](../app/security/events.py): `record_security_event()`, `list_security_events()`, `get_flagged_ips()`, `ingest_waf_events()`, `_extract_waf_entry()`.
  - [`app/api/admin_routes.py`](../app/api/admin_routes.py): `admin_security_events_page()`, `admin_sync_waf_html()`, `api_admin_security_events()`.
  - [`db/init.sql`](../db/init.sql): tabla `security_events` con índice `(ip_address, created_at DESC)`.
- **Pruebas automatizadas:** [`tests/security/test_rnf_15_events.py`](../tests/security/test_rnf_15_events.py) — `test_rnf15_ssrf_lockout_and_429_burst_recorded_in_security_events`, `test_rnf15_alert_rule_flags_ip_exceeding_threshold_in_window`.
- **Evidencia:** Verificación automatizada (`pytest`).
- **Resultado:** ✅ Aprobado (`2` pasadas / `0` falladas).

#### `RNF-16` · Integridad de mensajes y datos 🟠
- **Clasificación:** Prioridad 🟠 Importante · Táctica *Verify Message Integrity*.
- **Enunciado y criterio de aceptación:** La sincronización de listas sancionatorias (OFAC SDN) rechaza checksum SHA-256 inválido, XXE/DTD, raíz XML incorrecta o tamaño anómalo sin sobrescribir la última lista válida; los tokens firmados alterados devuelven `401`; cada registro de `audit_logs` encadena el hash SHA-256 del anterior y la alteración de un campo se detecta; los informes firmados con Ed25519 + SHA-256 detectan cualquier manipulación.
- **Implementación exacta:**
  - [`app/sources/sync.py`](../app/sources/sync.py): `sync_ofac_sdn_list()` (límite dedicado `OFAC_MAX_RESPONSE_BYTES` `64 B..50 MB`, timeout ≥ `30 s`, SHA-256 en tiempo constante, `parse_safe_xml` con `defusedxml` fuera del event loop, nodo `<sdnList>`, mínimo de registros, reemplazo atómico serializado con `pg_advisory_xact_lock` + índice único e invalidación automática de caché Redis).
  - [`app/auth/tokens.py`](../app/auth/tokens.py): firma y verificación Ed25519 en `create_access_token()` y `verify_access_token()`.
  - [`app/core/crypto.py`](../app/core/crypto.py): `canonicalize_payload()`, `compute_sha256()`, `sign_payload()`, `verify_signed_report()`.
  - [`app/audit/service.py`](../app/audit/service.py): `compute_audit_entry_hash()`, `verify_audit_chain()` (serialización con `pg_advisory_xact_lock(90210)`).
- **Pruebas automatizadas:** [`tests/security/test_rnf_16_integrity.py`](../tests/security/test_rnf_16_integrity.py) — `test_rnf16_ofac_sync_rejects_bad_checksum_xxe_format_and_size`, `test_rnf16_tampered_access_token_rejected_with_401`, `test_rnf16_audit_chain_integrity_and_tamper_detection`, `test_rnf16_signed_report_ed25519_detects_tampering`.
- **Evidencia:** Verificación automatizada (`pytest`).
- **Resultado:** ✅ Aprobado (`4` pasadas / `0` falladas).

#### `RNF-17` · Detección de retraso y reutilización 🟡
- **Clasificación:** Prioridad 🟡 Deseable · Patrón **Fail-secure** · Táctica *Detect Message Delay*.
- **Enunciado y criterio de aceptación:** TOTP aceptado exclusivamente en ventana de ±1 paso (`[-30s, 0s, +30s]`), rechazado fuera de ventana (±90s) y bloqueado ante reutilización (*replay*) en el mismo paso; todo dato OSINT con antigüedad superior a `source_max_stale_seconds = 86400` s (24 h) se degrada automáticamente a estado `desactualizado` (⚪ `UNVERIFIED`) y nunca se presenta como 🟢 `LOW`.
- **Implementación exacta:**
  - [`app/auth/totp.py`](../app/auth/totp.py): `verify_totp_code()` (bucle estricto `(-30, 0, 30)`, `last_timestep` y marca `SET NX EX 120` en Redis).
  - [`app/sources/orchestrator.py`](../app/sources/orchestrator.py): `_apply_freshness_rule()` compara `now - consultado_en` contra `max_stale_segundos`.
  - [`app/sources/adapters/ofac_sdn.py`](../app/sources/adapters/ofac_sdn.py): `OfacSdnAdapter.fetch()` evalúa frescura respecto a la última corrida exitosa `SourceSyncRun`.
  - [`app/scoring/engine.py`](../app/scoring/engine.py): `evaluate_scoring()` asigna ⚪ `UNVERIFIED` cuando existe al menos una fuente `no_disponible` o `desactualizado`.
- **Pruebas automatizadas:** [`tests/security/test_rnf_17_freshness.py`](../tests/security/test_rnf_17_freshness.py) — `test_rnf17_totp_window_plus_minus_one_step_and_replay_rejection`, `test_rnf17_stale_source_data_marked_desactualizado_and_unverified_never_low`.
- **Evidencia:** Verificación automatizada (`pytest` con reloj inyectable).
- **Resultado:** ✅ Aprobado (`2` pasadas / `0` falladas).

---

### Bloque E — Configuración, Auditoría, Cadena de Suministro y Recuperación

#### `RNF-07` · Auditoría inmutable 🔴
- **Clasificación:** Prioridad 🔴 Núcleo · Patrón **Audit Logger** · Tácticas *Identify Actors*, *Maintain Audit Trail*.
- **Enunciado y criterio de aceptación:** Cada consulta y evento relevante registra actor, NIT (cifrado + *blind index*), IP, timestamp UTC y resultado; el rol de BD `verinit_app` no posee privilegios `UPDATE` ni `DELETE` sobre `audit_logs` (y los triggers bloquean mutaciones/truncado); nunca se guardan contraseñas, tokens ni secretos en los logs.
- **Implementación exacta:**
  - [`app/audit/service.py`](../app/audit/service.py): `log_event()`, `sanitize_details()` (redacción recursiva de claves `password`, `token`, `secret`, `authorization`, `cookie`, `totp`, `backup_code`, `key` y NIT plano), `verify_audit_chain()`, `list_audit_logs()`.
  - [`db/init.sql`](../db/init.sql): `REVOKE ALL ON TABLE audit_logs FROM PUBLIC, verinit_app; GRANT SELECT, INSERT ON TABLE audit_logs TO verinit_app;`, función `prevent_audit_log_mutation()` y triggers `trg_audit_logs_immutable_row` (`BEFORE UPDATE OR DELETE`) y `trg_audit_logs_immutable_truncate` (`BEFORE TRUNCATE`).
- **Pruebas automatizadas:** [`tests/security/test_rnf_07_audit.py`](../tests/security/test_rnf_07_audit.py) — `test_rnf07_query_logs_user_encrypted_nit_ip_timestamp_and_outcome`, `test_rnf07_audit_logs_is_append_only_for_verinit_app_role`, `test_rnf07_no_passwords_or_tokens_in_audit_log_details`.
- **Evidencia:** Verificación automatizada (`pytest` contra PostgreSQL 16 real con el rol `verinit_app`).
- **Resultado:** ✅ Aprobado (`3` pasadas / `0` falladas).

#### `RNF-12` · Configuración segura por defecto 🟠
- **Clasificación:** Prioridad 🟠 Importante · Patrón **Reverse Proxy** · Tácticas *Limit Exposure*, *Change Default Settings* · OWASP A05.
- **Enunciado y criterio de aceptación:** Sin credenciales por defecto débiles; `/docs`, `/redoc` y `/openapi.json` deshabilitados (`404`) fuera de desarrollo; `debug` apagado; errores genéricos sin *stack trace*; CORS restringido a orígenes explícitos (sin `*`); cabeceras de seguridad (`X-Content-Type-Options`, `X-Frame-Options`, `CSP`, `Referrer-Policy`, `Permissions-Policy`); contenedores ejecutando como usuario no-root.
- **Implementación exacta:**
  - [`app/main.py`](../app/main.py): `FastAPI(debug=False, docs_url=None, redoc_url=None, openapi_url=None)`, `CORSMiddleware` con `parsed_cors_origins()`, `SecurityHeadersMiddleware`, manejadores de error genéricos (`_render_error_response()`).
  - [`Dockerfile`](../Dockerfile) y [`nginx/Dockerfile`](../nginx/Dockerfile): `USER ${APP_UID}:${APP_GID}` (no-root).
  - [`docker-compose.yml`](../docker-compose.yml): `read_only: true`, `tmpfs` con `noexec,nosuid`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, comandos peligrosos de Redis (`FLUSHALL`, `CONFIG`) deshabilitados.
- **Pruebas automatizadas:** [`tests/security/test_rnf_12_config.py`](../tests/security/test_rnf_12_config.py) — `test_rnf12_openapi_docs_disabled_outside_development`, `test_rnf12_generic_errors_without_traceback_and_security_headers`, `test_rnf12_cors_blocks_disallowed_origin_and_allows_configured_origin`, `test_rnf12_process_runs_as_non_root_user`.
- **Evidencia:** [`evidence/rnf12_zap.html`](../evidence/rnf12_zap.html) (OWASP ZAP 2.17.1 sobre `https://verinit-nginx:8443`: `High: 0`, `Medium: 0`, `Low: 0`, `Informational: 4`, `False Positives: 0`).
- **Resultado:** ✅ Aprobado (`4` pasadas / `0` falladas).

#### `RNF-14` · Dependencias e imágenes sin vulnerabilidades altas 🟡
- **Clasificación:** Prioridad 🟡 Deseable · OWASP A06 (Vulnerable and Outdated Components).
- **Enunciado y criterio de aceptación:** Todas las dependencias Python e imágenes base están fijadas con versiones explícitas (prohibido `:latest`); `pip-audit` y `Trivy` sin hallazgos altos o críticos sin remediación o excepción justificada por escrito.
- **Implementación exacta:**
  - [`requirements.txt`](../requirements.txt): 21 dependencias fijadas con `==` actualizadas tras remediación `LAB-01` (`fastapi==0.165.2`, `starlette==1.10.0`, `cryptography==51.0.1`, `python-multipart==0.0.34`, `fpdf2==2.9.0`, `pytest==9.2.0`, `httpx==0.29.0`, `pip-audit==2.10.1`, etc.).
  - [`Dockerfile`](../Dockerfile): `python:3.12-slim` + `apt-get upgrade -y` + `pip==26.3`.
  - [`nginx/Dockerfile`](../nginx/Dockerfile): `owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts`.
  - [`docker-compose.yml`](../docker-compose.yml): `postgres:16-alpine`, `redis:7-alpine`.
- **Pruebas automatizadas:** [`tests/security/test_rnf_14_supply_chain.py`](../tests/security/test_rnf_14_supply_chain.py) — `test_rnf14_requirements_all_pinned_exact_versions`, `test_rnf14_nginx_dockerfile_uses_pinned_image_tag`, `test_rnf14_pip_audit_evidence_has_no_unacknowledged_critical_or_high`.
- **Evidencia:** [`evidence/rnf14_pipaudit.txt`](../evidence/rnf14_pipaudit.txt) (`No known vulnerabilities found`) y [`evidence/rnf14_trivy.txt`](../evidence/rnf14_trivy.txt) (`CRITICAL: 0`; excepciones justificadas de capa OS base documentadas en [`docs/laboratorio.md`](./laboratorio.md)).
- **Resultado:** ✅ Aprobado (`3` pasadas / `0` falladas).

#### `RNF-22` · Respaldo y restauración 🟡
- **Clasificación:** Prioridad 🟡 Deseable · Táctica *Restore*.
- **Enunciado y criterio de aceptación:** `make backup` genera un volcado de PostgreSQL cifrado con AES-256-GCM sin escribir SQL en claro a disco; `make restore` lo descifra en memoria (verificando la etiqueta GCM antes de emitir SQL) y lo restaura en una base limpia validando consistencia de usuarios, informes y cadena de auditoría; el procedimiento operativo (RPO, RTO y rotación de claves) está documentado en [`docs/recuperacion.md`](./recuperacion.md).
- **Implementación exacta:**
  - [`scripts/backup.sh`](../scripts/backup.sh): `pg_dump --clean --if-exists | python -m app.core.crypto encrypt-stream`, permisos `600` y verificación automática de ausencia de SQL/NITs planos.
  - [`scripts/restore.sh`](../scripts/restore.sh): `python -m app.core.crypto decrypt-stream | psql`, soporte para base limpia (`TARGET_DB`) y conteo post-restauración.
  - [`app/core/crypto.py`](../app/core/crypto.py): `encrypt_bytes()`, `decrypt_bytes()`, CLI `encrypt-file`/`decrypt-file`/`encrypt-stream`/`decrypt-stream`.
  - [`Makefile`](../Makefile): objetivos `make backup` y `make restore`.
  - [`docs/recuperacion.md`](./recuperacion.md): plan completo de recuperación (RPO ≤ 24 h, RTO ≤ 15 min) y rotación de claves `v1` → `v2`.
- **Pruebas automatizadas:** [`tests/security/test_rnf_22_restore.py`](../tests/security/test_rnf_22_restore.py) — `test_rnf22_backup_restore_scripts_and_runbook_exist`, `test_rnf22_encrypted_sql_dump_roundtrip_and_tamper_rejection`, `test_rnf22_crypto_cli_file_encrypt_decrypt_roundtrip_and_db_consistency`.
- **Evidencia:** Verificación automatizada (`pytest`) + [`docs/recuperacion.md`](./recuperacion.md).
- **Resultado:** ✅ Aprobado (`3` pasadas / `0` falladas).
