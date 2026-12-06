# Estrategia y Catálogo de Pruebas de Seguridad y Unitarias — VeriNIT

> **Proyecto:** VeriNIT — Plataforma OSINT de Informes de Riesgo Empresarial por NIT (Colombia)  
> **Marco de pruebas:** `pytest 9.2.0` + `pytest-asyncio 1.5.0` ejecutados dentro de `verinit-app` contra **PostgreSQL 16** y **Redis 7** reales y el borde **Nginx + ModSecurity WAF**  
> **Cobertura verificada:** **90 / 90 pruebas en verde** (`13` unitarias en `tests/unit/` + `77` casos de seguridad distribuidos en `23` archivos `tests/security/test_rnf_01..23`) · Reporte objetivo: [`docs/rnf_report.md`](./rnf_report.md)

---

## 1. Estrategia de Pruebas de Seguridad

El enfoque de aseguramiento de VeriNIT se construyó sobre cinco principios de ingeniería definidos en [`PLAN.md`](../PLAN.md) (§4b y §7) para garantizar que la seguridad sea **verificable, repetible y resistente a regresiones**:

### 1.1 Desarrollo Guiado por Pruebas de Seguridad (Security TDD)
1. Antes de considerar terminado cualquier RNF, se diseña e implementa la prueba automatizada en `tests/security/test_rnf_XX_*.py` directamente a partir de los criterios de aceptación objetivos de `PLAN.md` §4 y leyendo los umbrales dinámicamente desde [`app/core/config.py`](../app/core/config.py) (`get_settings()`).
2. La prueba debe fallar inicialmente si el control no existe o está incompleto.
3. Se implementa el control defensivo hasta obtener ejecución en verde, bajo la regla estricta de **nunca debilitar una aserción ni rebajar un criterio de aceptación** para forzar un aprobado.

### 1.2 Aislamiento sobre Servicios Reales (PostgreSQL 16, Redis 7 y Nginx WAF)
A diferencia de suites que simulan la base de datos con SQLite en memoria (lo cual oculta privilegios de roles, triggers y locks), la suite de VeriNIT corre directamente contra la infraestructura real definida en [`docker-compose.yml`](../docker-compose.yml):

- **PostgreSQL 16 real con rol `verinit_app`:** permite comprobar de verdad que `UPDATE`/`DELETE` sobre `audit_logs` fallan por falta de privilegios y por triggers (`RNF-07`), que el cifrado AES-256-GCM persiste bytes ilegibles en columnas reales (`RNF-23`), y que `pg_advisory_xact_lock` serializa la cadena SHA-256 (`RNF-16`).
- **Redis 7 real:** valida scripts Lua de ventana deslizante (`RNF-08`), bloqueos `lockout:*` (`RNF-04`), consumo atómico `GETDEL` de CAPTCHA (`RNF-10`), anti-replay TOTP `SET NX` (`RNF-02`/`RNF-17`) y revocación inmediata `revoked:*` (`RNF-20`).
- **Borde Nginx + ModSecurity real (`EDGE_HTTP_URL=http://nginx:8080`, `EDGE_HTTPS_URL=https://nginx:8443`):** las pruebas de red, TLS y WAF (`RNF-06`, `RNF-18`, `RNF-19`) se ejecutan contra el reverse proxy en vivo a través de la red Docker `edge`.
- **Aislamiento entre casos ([`tests/conftest.py`](../tests/conftest.py)):**
  - `ensure_seed_data` (`scope="session", autouse=True`): garantiza el sembrado idempotente de usuarios demo, registros OFAC iniciales e informes semilla.
  - `reset_security_controls` (`autouse=True`): antes y después de cada caso reinicia `auth_clock`, contadores `rl:*` y `lockout:*`, retos `captcha:*`, `circuit_breaker`, llaves efímeras `totp:used:*` y `totp_last_timestep` de usuarios demo.
  - `create_temp_user_in_db()`: crea usuarios temporales con `uuid4` único, contraseña hasheada con Argon2id y secreto TOTP cifrado con AES-256-GCM, evitando mutar destructivamente los usuarios demo compartidos.
  - `client` y `make_fresh_client()`: proporcionan clientes `httpx.AsyncClient` sobre `httpx.ASGITransport(app=app)` con almacenes de cookies aislados.

### 1.3 Reloj Inyectable Determinista (`auth_clock`)
En [`app/auth/tokens.py`](../app/auth/tokens.py), la instancia global `auth_clock = Clock()` (protegida por `threading.Lock`) centraliza el tiempo UTC para expiración de tokens (`RNF-03`), expiración de bloqueos de cuenta e IP (`RNF-04`), ventana TOTP ±1 paso (`RNF-17`) y notificaciones post-bloqueo (`RNF-21`). Mediante `auth_clock.set_offset(seconds)` y `auth_clock.advance(seconds)` se verifican ventanas de 15 minutos o 24 horas en milisegundos, de forma 100 % determinista y sin `time.sleep()`.

### 1.4 Marca Obligatoria `@pytest.mark.rnf` y Reporte Objetivo (`make verify`)
- En [`pytest.ini`](../pytest.ini) se registra la marca `rnf(id)`. Cada función de prueba de seguridad debe declarar `@pytest.mark.rnf("RNF-XX")`. Según `PLAN.md` §4b: **«sin marca, no cuenta»**.
- Al ejecutar `make verify`, [`scripts/generate_rnf_report.py`](../scripts/generate_rnf_report.py):
  1. Corre `pytest -v tests/unit/ tests/security/ --junitxml=/tmp/rnf_junit.xml` dentro de `verinit-app`.
  2. Parsea por **AST** todos los archivos `tests/security/test_rnf_*.py` para mapear cada función con su marca `@pytest.mark.rnf`.
  3. Cruza el JUnit XML contra las marcas y verifica la existencia (y tamaño > 0 bytes) de los archivos obligatorios en `evidence/` generados por `make audit` ([`scripts/audit.sh`](../scripts/audit.sh)).
  4. Asigna el estado objetivo en [`docs/rnf_report.md`](./rnf_report.md):
     - **✅**: `passed > 0`, `failed == 0` y todas las evidencias requeridas presentes.
     - **⏳**: todas las pruebas pasan, pero falta al menos un archivo en `evidence/`.
     - **❌**: alguna prueba falla/errorea o no se ejecutó ninguna prueba marcada.
  5. Evalúa automáticamente la **matriz de cobertura de las 17 tácticas** de `PLAN.md` §2c.

### 1.5 Complemento con Auditoría Externa y Pruebas DAST
Las pruebas automatizadas in-process se complementan con:
- **`make audit` ([`scripts/audit.sh`](../scripts/audit.sh)):** ejecuta `nmap`, `testssl.sh`/OpenSSL, `sqlmap`, `OWASP ZAP 2.17.1`, `gitleaks`, `pip-audit`, `Trivy`, pruebas de concurrencia y `grep` sobre `pg_dump`/respaldo cifrado, exclusivamente contra `127.0.0.1` y los contenedores locales.
- **Auditoría independiente de seguridad ([`docs/auditoria.md`](./auditoria.md)):** contraste caja blanca/gris contra el despliegue real que detectó brechas de integración de borde (`AUD-01`, `AUD-02`, `AUD-05/06/07`, `AUD-09`, `AUD-10`), posteriormente remediadas y documentadas en [`docs/laboratorio.md`](./laboratorio.md).

---

## 2. Resumen Cuantitativo de la Suite (90 Pruebas Totales)

| Bloque | Archivos | Funciones `def test_` | Casos Ejecutados (`pytest`) | Estado |
|---|---:|---:|---:|---|
| **Pruebas Unitarias** (`tests/unit/`) | 1 | 13 | **13** | ✅ `13/13` |
| **Pruebas de Seguridad** (`tests/security/`) | 23 | 69 *(1 parametrizada × 9 URLs en RNF-09)* | **77** | ✅ `77/77` |
| **Total Suite VeriNIT** | **24** | **82** | **90** | ✅ **`90/90`** |

---

## 3. Catálogo de Pruebas Unitarias (`tests/unit/test_scoring_and_sources.py` — 13 Pruebas)

Archivo: [`tests/unit/test_scoring_and_sources.py`](../tests/unit/test_scoring_and_sources.py)

| # | Función de Prueba | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|---|
| U-01 | `test_nit_modulo11_valid_and_invalid` | Validar el algoritmo DIAN módulo 11 y rechazo de NITs malformados. | Validador importado (`app/core/validators.py`). | NITs válidos (`900100201-8`, `900300401-2`, `900200304-7`), DV erróneo (`900100201-9`), SQLi, nulo `\x00`, longitud anómala. | `calculate_check_digit("900100201") == 8`; NITs válidos normalizados; todos los inválidos retornan `False`. |
| U-02 | `test_password_email_and_name_validators` | Validar política de contraseñas (≥12 caracteres + complejidad), correos y nombres seguros. | `password_min_length >= 12` en `config.py`. | Clave válida (`Segura#VeriNIT26`), clave corta (`Corta#1a`), sin mayúsculas, sin símbolos; correo válido/inválido; nombre con `<script>`. | Entradas válidas normalizadas; todas las inseguras lanzan `ValueError`. |
| U-03 | `test_scoring_low_green_when_all_sources_clean` | Confirmar semáforo 🟢 `LOW` cuando todas las fuentes están consultadas y limpias. | Motor `evaluate_scoring()`. | 5 fuentes (`rues`, `secop2`, `contraloria`, `secop1`, `ofac_sdn`) en estado `sin_hallazgos`. | `risk_level == "LOW"`, `semaforo == "🟢"`, `risk_score == 0`, `incomplete_verification is False`, `disclaimer == LEGAL_DISCLAIMER` (Ley 1581). |
| U-04 | `test_scoring_medium_yellow_and_homonym_warning` | Verificar semáforo 🟡 `MEDIUM`, advertencia de posible homónimo y explicabilidad de alerta. | Motor `evaluate_scoring()`. | Alerta `OFAC-HOMONIMO-01` (`MEDIUM`, 35 pts, `coincidencia_tipo="homonimo_nombre"`) + `rues` limpia. | `risk_level == "MEDIUM"`, `semaforo == "🟡"`, `risk_score == 35`, `homonym_warning is True`, resumen menciona homónimo y alerta conserva fuente, regla, fecha y URL HTTPS. |
| U-05 | `test_scoring_high_red_by_exact_high_alert_and_score_cap` | Verificar elevación a 🔴 `HIGH` ante alerta `HIGH` exacta por NIT y tope de puntaje en `100`. | Motor `evaluate_scoring()`. | Caso 1: alerta `CONTRALORIA-01` (`HIGH`, 50 pts, `exacta_nit`). Caso 2: `CONTRALORIA-01` (50) + `OFAC-NIT-01` (85). | Caso 1: `risk_level == "HIGH"`, `semaforo == "🔴"`, `risk_score == 50`. Caso 2: `risk_score == 100` (acotado). |
| U-06 | `test_scoring_unverified_white_never_false_green` | Garantizar política *fail-secure*: nunca emitir falso 🟢 ante fuentes caídas, desactualizadas o vacías. | Motor `evaluate_scoring()`. | Caso A: 1 fuente `no_disponible`; Caso B: 1 fuente `desactualizado`; Caso C: 0 fuentes; Caso D: `HIGH` + fuente caída. | Casos A/B/C → `UNVERIFIED` ⚪ (`!= LOW`, `incomplete_verification=True`). Caso D → conserva `HIGH` marcando `incomplete_verification=True`. |
| U-07 | `test_pdf_generation_and_sanitization` | Comprobar generación de PDF válido con `fpdf2` y neutralización de payloads XSS. | `generate_report_pdf()` y `_sanitize_pdf_text()`. | Alerta con `<script>alert('xss')</script>` e `<img src=x onerror=alert(1)>` + bloque `integrity` Ed25519. | PDF inicia con `%PDF-`, cierra con `%%EOF`, `_sanitize_pdf_text` escapa `&lt;script&gt;` y el binario no contiene `b"<script>"`. |
| U-08 | `test_orchestrator_green_yellow_red_and_failed_source` | Probar pipeline paralelo `query_all_sources` + `evaluate_scoring` en los 4 estados del semáforo. | `build_simulated_adapters()` + adaptador con `RuntimeError`. | NITs demo `900100201-8` (🟢), `900200301-5` (🟡), `900300401-2` (🔴) y escenario con `contraloria` lanzando excepción. | Clasificación exacta `LOW`, `MEDIUM`, `HIGH`; en fallo de red, el informe sale igual con `contraloria="no_disponible"` y semáforo ⚪ `UNVERIFIED`. |
| U-09 | `test_orchestrator_passes_resolved_company_name_to_phase2_and_detects_stale` | Confirmar orquestación en 2 fases (razón social de RUES → Fase 2) y detección de dato vencido. | Adaptador Fase 2 con timestamp de hace 5 h y `max_stale_segundos=3600`. | Consulta sobre `900100201-8` con RUES simulado + adaptador capturador. | Fase 2 recibe `"Andes Cloud Solutions S.A.S."`; la fuente antigua pasa a `desactualizado` y el informe a ⚪ `UNVERIFIED`. |
| U-10 | `test_real_adapters_parsing_and_error_degradation` | Verificar normalización de los 4 adaptadores Socrata reales (`Rues`, `Secop2`, `Contraloria`, `Secop1`), reglas RUES de intervención/cancelación/vigencia y degradación ante error. | `monkeypatch` sobre `secure_get_json` de cada adaptador. | Respuestas JSON simuladas (atraso RUES >2 años, toma de posesión/intervención, reorganización+cancelada+vigencia vencida, clínica con traslado de domicilio + matrícula activa, proveedor SECOP II inactivo, fallo 503 en Contraloría, multa SECOP I de 85M COP). | Disparan `RUES-01`, `RUES-03` (`HIGH`, 🔴), `RUES-04`/`RUES-05`/`RUES-06`, cero falsos positivos con matrícula activa, `SECOP2-01`, degradación `no_disponible` sin excepción y `SECOP1-02` (`HIGH`) respectivamente. |
| U-11 | `test_ofac_name_normalization_and_homonym_matching` | Verificar normalización de tildes/sufijos societarios y detección de homónimos OFAC. | Funciones de `app/sources/adapters/ofac_sdn.py`. | `"Inversiónes Portuárias del Magdalena S.A.S."` comparado contra variante `LTDA` y contra otra compañía. | Normaliza a mayúsculas ASCII sin sufijo legal; retorna `True` para homónimo y `False` para razón social distinta. |
| U-12 | `test_circuit_breaker_lifecycle` | Verificar estados cerrado → abierto → semi-abierto → cerrado del `CircuitBreaker`. | `CircuitBreaker(failure_threshold=3, recovery_timeout_seconds=60.0)` con reloj simulado. | 3 fallos consecutivos en `rues`, avance `+30s`, avance `+31s` y `record_success`. | Se abre tras el 3.er fallo, permanece abierto a los 30 s, permite intento *half-open* tras 60 s y cierra al tener éxito. |
| U-13 | `test_nit_10digit_variants_and_new_sanctions_adapters` | Verificar cruce de NIT 9/10 dígitos (con DV) en Contraloría/SECOP I y reglas/privacidad de `Secop2Multas`, `Sic` y `ProcuraduriaSiri`. | `monkeypatch` sobre `secure_get_json` de cada adaptador. | Registros en 10 dígitos (`8600345941`, `8000999501`), multas SECOP II (borrador/rechazado/publicado), sanciones SIC (`NOMBRE - SIGLA`) y cruce RUES → SIRI con cédula rellenada con espacios. | Disparan `CONTRALORIA-01`, `SECOP1-01`, `SECOP2-MULTA-02` (descartando borradores/rechazados), `SIC-02`, `PROCURADURIA-01` enmascarando cédula (`****4386`) y limpiando campos `_` internos. |

---

## 4. Catálogo Completo de Pruebas de Seguridad (`tests/security/test_rnf_01..23` — 77 Casos)

### `RNF-01` · Validación de entrada ([`test_rnf_01_input.py`](../tests/security/test_rnf_01_input.py) — 2 casos)

| Función (`@pytest.mark.rnf("RNF-01")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf01_malicious_and_invalid_nits_return_422_never_500` | Verificar rechazo estricto de NITs maliciosos o con DV erróneo sin errores internos. | Usuario temporal autenticado con Bearer token (2FA completo). | 13 payloads en `POST /api/reports/query`: SQLi (`' OR '1'='1`, `DROP TABLE`, `UNION SELECT`), XSS (`<script>`, `<img onerror>`), cadena de 1502 chars, byte nulo `\x00`, Unicode *fullwidth*/RTL/zero-width, DV erróneo (`900100201-9`), letras. | Todas las 13 peticiones retornan HTTP `422` y nunca `500`. |
| `test_rnf01_malicious_inputs_on_auth_endpoints_return_422_never_500` | Verificar validación estricta en endpoints públicos de registro y login. | Cliente ASGI limpio + CAPTCHA válido por intento. | `POST /api/auth/register` (5 payloads: XSS en nombre, 1200 chars, `\x00`, SQLi y RTL en email) y `POST /api/auth/login` (3 payloads: SQLi, >1200 chars, `\x00` en clave). | Todos los casos responden HTTP `422` y nunca `500`. |

### `RNF-02` · Autenticación fuerte con 2FA ([`test_rnf_02_auth.py`](../tests/security/test_rnf_02_auth.py) — 4 casos)

| Función (`@pytest.mark.rnf("RNF-02")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf02_short_password_below_min_length_is_rejected` | Verificar rechazo de contraseñas menores a `password_min_length` (12 chars). | CAPTCHA válido obtenido vía `/api/captcha`. | `POST /api/auth/register` con contraseña de 11 caracteres. | Respuesta HTTP `400` o `422` (registro rechazado). |
| `test_rnf02_access_without_session_returns_401` | Verificar que recursos protegidos rechacen peticiones sin sesión. | Cliente anónimo sin token ni cookies. | `GET /api/reports`. | Respuesta HTTP `401 Unauthorized`. |
| `test_rnf02_login_without_totp_cannot_access_reports` | Verificar que completar solo el primer factor (contraseña) no autoriza acceso a informes. | Usuario temporal con TOTP activo. | `POST /api/auth/login` sin `totp_code` → `GET /api/reports` usando el token pendiente (`mfa=False`). | Respuesta HTTP `401 Unauthorized`. |
| `test_rnf02_wrong_totp_rejected_valid_totp_accepted_and_replay_blocked` | Comprobar rechazo de TOTP incorrecto, aceptación de TOTP válido y bloqueo de reutilización (*replay*) en la misma ventana. | Usuario temporal con semilla TOTP conocida. | (1) Código TOTP erróneo; (2) Código TOTP válido → `GET /api/reports`; (3) Reenvío inmediato del mismo código válido vía `verify_totp_code()` y `/api/auth/login`. | (1) Rechazado (`400`/`401`); (2) `200 OK`; (3) `verify_totp_code() == False` y endpoint rechaza (`400`/`401`). |

### `RNF-03` · Tokens con expiración ([`test_rnf_03_tokens.py`](../tests/security/test_rnf_03_tokens.py) — 2 casos)

| Función (`@pytest.mark.rnf("RNF-03")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf03_access_token_expires_after_configured_ttl` | Verificar expiración determinista del token de acceso tras 15 minutos usando `auth_clock`. | Usuario temporal autenticado (`GET /api/reports == 200`). | `auth_clock.set_offset(access_token_ttl_minutes * 60 + 5)` seguido de `GET /api/reports`. | Respuesta HTTP `401 Unauthorized`. |
| `test_rnf03_password_reset_token_hashed_single_use_and_expiring` | Verificar almacenamiento solo como SHA-256 en BD, consumo único y vencimiento tras 15 minutos. | Usuario temporal en PostgreSQL. | `create_password_reset_token()`, inspección SQL de `password_reset_tokens`, 1.er `POST /api/auth/reset-password`, 2.º reenvío del mismo token, y 2.º token tras `auth_clock.advance(910)`. | En BD solo existe `token_hash` de 64 hex (sin texto plano); 1.er uso `200`; reutilización y token vencido rechazados (`400`/`401`/`404`/`422`). |

### `RNF-04` · Bloqueo por intentos fallidos ([`test_rnf_04_lockout.py`](../tests/security/test_rnf_04_lockout.py) — 2 casos)

| Función (`@pytest.mark.rnf("RNF-04")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf04_account_lockout_after_max_attempts_unlocks_after_timeout_and_audits` | Verificar bloqueo tras 5 fallos (6.º rechazado aun con clave correcta), auditoría `ACCOUNT_LOCKED` y desbloqueo automático a los 15 min. | Usuario temporal + IP simulada `198.51.100.41`. | 5 `POST /api/auth/login` con clave errónea; 6.º intento con clave + TOTP reales; consulta `audit_logs`; `auth_clock.advance(910)` + login real. | 6.º intento bloqueado (`!= 200`, `423`/`429`/`403`); existe `AuditLog(action="ACCOUNT_LOCKED")`; tras 15 min el login vuelve a ser exitoso. |
| `test_rnf04_ip_lockout_after_20_failures_across_distinct_users_and_audited` | Verificar bloqueo por IP tras 20 fallos contra usuarios distintos (*password spraying*) y auditoría `IP_LOCKED`. | Usuario legítimo temporal + IP `198.51.100.42`. | 20 intentos fallidos contra correos distintos desde esa IP; intento 21 con usuario legítimo y credenciales válidas. | Intento 21 rechazado (`423`/`429`/`403`); existe `AuditLog(action="IP_LOCKED", ip_address="198.51.100.42")`. |

### `RNF-05` · Almacenamiento seguro de credenciales y secretos ([`test_rnf_05_secrets.py`](../tests/security/test_rnf_05_secrets.py) — 3 casos)

| Función (`@pytest.mark.rnf("RNF-05")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf05_all_user_password_hashes_use_argon2id` | Comprobar que todos los usuarios en PostgreSQL usan `$argon2id$` sin texto plano ni MD5/SHA1/SHA256. | Usuarios sembrados en `users`. | Consulta SQL `SELECT email, password_hash FROM users` + prueba `hash_password`/`verify_password`. | 100 % de filas inician con `$argon2id$`, cero contraseñas en claro y verificación positiva/negativa exacta. |
| `test_rnf05_env_is_gitignored` | Confirmar exclusión de `.env` y llaves privadas en `.gitignore`. | Archivo `.gitignore` montado en `/app/.gitignore`. | Lectura y parseo de reglas no comentadas de `.gitignore`. | `.env` y patrón de secretos (`secrets/` / `*.pem` / `*.key`) presentes. |
| `test_rnf05_no_hardcoded_secrets_in_app_code` | Verificar ausencia de secretos reales o llaves privadas PEM hardcodeadas en `app/`. | Árbol `app/**/*.py` y secretos activos en runtime. | Escaneo regex (PEM, AWS `AKIA`, GitHub `ghp_`, Google `AIza`) y búsqueda de valores reales de `SECRET_KEY`, `BLIND_INDEX_KEY` y `ENCRYPTION_KEYS_JSON`. | Cero coincidencias en todos los archivos Python de `app/`. |

### `RNF-06` · Canal seguro (cifrado en tránsito) ([`test_rnf_06_tls.py`](../tests/security/test_rnf_06_tls.py) — 3 casos)

| Función (`@pytest.mark.rnf("RNF-06")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf06_http_redirects_301_to_https` | Verificar redirección permanente HTTP→HTTPS en el borde Nginx. | `verinit-nginx` activo en `http://nginx:8080`. | `GET http://nginx:8080/health` sin seguir redirecciones. | HTTP `301` con cabecera `Location: https://...`. |
| `test_rnf06_https_hsts_header_min_max_age` | Confirmar presencia de HSTS con `max-age >= 15552000`. | `verinit-nginx` activo en `https://nginx:8443`. | `GET https://nginx:8443/health`. | HTTP `200` y `Strict-Transport-Security` con `max-age >= 15552000` (`31536000`). |
| `test_rnf06_tls_negotiates_only_modern_versions_and_strong_ciphers` | Comprobar aceptación exclusiva de TLS 1.2/1.3 AEAD y rechazo de TLS 1.0/1.1. | Socket TCP hacia `nginx:8443`. | Handshake estándar + handshakes forzados a `TLSVersion.TLSv1` y `TLSv1_1`. | Conexión normal negocia TLSv1.2 o TLSv1.3 con cifrado `GCM`/`CHACHA20` (sin `RC4`/`DES`/`3DES`/`NULL`/`EXPORT`/`CBC`); TLS 1.0 y 1.1 son rechazados. |

### `RNF-07` · Auditoría inmutable ([`test_rnf_07_audit.py`](../tests/security/test_rnf_07_audit.py) — 3 casos)

| Función (`@pytest.mark.rnf("RNF-07")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf07_query_logs_user_encrypted_nit_ip_timestamp_and_outcome` | Confirmar registro completo de consulta OSINT con NIT cifrado y *blind index*. | Usuario temporal autenticado; adaptadores simulados. | `POST /api/consulta` con `nit="900100201-8"` e IP `198.51.100.71`. | Fila `AuditLog(action="REPORT_QUERY")` con `actor_email`, `ip_address`, timestamp, `outcome="SUCCESS"`, `nit_blind_index` válido y `nit_encrypted` ilegible que descifra al NIT exacto. |
| `test_rnf07_audit_logs_is_append_only_for_verinit_app_role` | Verificar inmutabilidad real de `audit_logs` bajo el rol PostgreSQL `verinit_app`. | Evento insertado vía `log_event()`. | `UPDATE audit_logs SET outcome='FAILURE'` y `DELETE FROM audit_logs` sobre ese registro. | Ambas sentencias fallan con `DBAPIError`/`ProgrammingError` (rechazo por privilegios y triggers). |
| `test_rnf07_no_passwords_or_tokens_in_audit_log_details` | Confirmar redacción automática de contraseñas, tokens y secretos TOTP en `audit_logs.details`. | Usuario temporal autenticado. | Llamada explícita a `log_event()` con `details={"password": ..., "access_token": ..., "totp_secret": ...}` + inspección de últimos 20 registros del usuario. | Valores sensibles sustituidos por `[REDACTED]`; ningún secreto aparece en claro en BD. |

### `RNF-08` · Resistencia a abuso y denegación de servicio ([`test_rnf_08_dos.py`](../tests/security/test_rnf_08_dos.py) — 4 casos)

| Función (`@pytest.mark.rnf("RNF-08")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf08_user_query_rate_limit_returns_429_and_retry_after` | Verificar límite de 10 consultas/min por usuario en `/api/consulta`. | Usuario temporal autenticado; adaptadores simulados. | 10 consultas válidas + 11.ª consulta en el mismo minuto. | Primeras 10 responden `201`; la 11.ª responde `429` con cabecera `Retry-After >= 1`. |
| `test_rnf08_ip_rate_limit_returns_429_and_retry_after` | Verificar límite general de 60 peticiones/min por IP. | IP aislada `198.51.100.82`. | 60 `GET /api/captcha` + solicitud 61. | Primeras 60 responden `200`; la 61.ª responde `429` con `Retry-After >= 1`. |
| `test_rnf08_outbound_timeout_and_concurrency_semaphore_limits` | Validar configuración del gateway: timeout `10 s` y semáforo global de `5` concurrentes. | Configuración activa en `config.py` y `gateway.py`. | Inspección de `outbound_timeout_seconds`, `outbound_max_concurrent` y `outbound_semaphore._value`. | `timeout == 10`, `max_concurrent == 5` y `outbound_semaphore._value == 5`. |
| `test_rnf08_100_concurrent_health_requests_all_return_200` | Verificar estabilidad bajo ráfaga concurrente en `/health`. | Aplicación activa vía cliente ASGI. | `asyncio.gather` con 100 `GET /health` simultáneos. | 100/100 respuestas con HTTP `200 OK`. |

### `RNF-09` · Anti-SSRF y gateway de salida ([`test_rnf_09_ssrf.py`](../tests/security/test_rnf_09_ssrf.py) — 13 casos)

| Función (`@pytest.mark.rnf("RNF-09")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf09_validate_outbound_url_blocks_forbidden_destinations` *(× 9 parámetros)* | Bloquear destinos internos, loopback, metadatos cloud, esquemas no HTTPS y dominios fuera de allowlist. | Allowlist de `rues` (`www.datos.gov.co`). | 9 URLs parametrizadas: `https://127.0.0.1/`, `http://127.0.0.1:8000/health`, `http/https://169.254.169.254/latest/meta-data/`, `https://10.0.0.1/internal`, `https://192.168.1.10/admin`, `https://localhost/api/reports`, `http://db:5432/`, `https://evil.example.com/payload.json`. | Las 9 ejecuciones lanzan `SSRFBlockedError`. |
| `test_rnf09_blocks_dns_resolving_to_private_ip_and_logs_event` | Bloquear dominios autorizados cuyo DNS resuelva a IP privada/metadatos y auditar el incidente. | `dns_resolver` inyectado devolviendo `127.0.0.1`, `169.254.169.254`, `10.0.0.5`, `172.16.0.10`. | `secure_request("GET", "https://www.datos.gov.co/resource/c82u-588k.json", source_name="rues")`. | Lanza `SSRFBlockedError` en los 4 casos y persiste `SSRF_BLOCKED` en `security_events` y `audit_logs`. |
| `test_rnf09_blocks_redirect_to_metadata_endpoint` | Confirmar revalidación anti-SSRF en cada salto de redirección HTTP. | `httpx.MockTransport` devolviendo `302` hacia `http://169.254.169.254/latest/meta-data/...`. | `secure_request` hacia `www.datos.gov.co` (DNS público `93.184.216.34`). | Lanza `SSRFBlockedError` y registra evento `SSRF_BLOCKED` mencionando `169.254.169.254`. |
| `test_rnf09_allows_ofac_govcloud_redirect_and_strips_sensitive_headers` | Permitir redirección `302` de OFAC hacia su bucket GovCloud oficial limpiando cabeceras sensibles y manteniendo aislamiento por fuente. | `MockTransport` redirigiendo `sanctionslistservice.ofac.treas.gov` → `wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com`. | `secure_request` con `Authorization`/`Cookie` para `ofac_sdn` + validación negativa en `rues` y bucket S3 ajeno. | HTTP `200`, sin `Authorization`/`Cookie` en el salto cross-host y `SSRFBlockedError` para destinos no autorizados. |
| `test_rnf09_static_scan_only_gateway_uses_httpx_and_zero_requests` | Garantizar por análisis AST que el gateway es el único punto de salida HTTP en todo `app/`. | Código fuente completo en `app/**/*.py`. | Parseo AST de todas las sentencias `import` / `from ... import`. | Cero usos de `requests`, `aiohttp`, `urllib3`, `http.client`, `urllib.request`; **únicamente** `app/sources/gateway.py` importa `httpx`. |

### `RNF-10` · Captcha ([`test_rnf_10_captcha.py`](../tests/security/test_rnf_10_captcha.py) — 3 casos)

| Función (`@pytest.mark.rnf("RNF-10")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf10_register_and_login_without_captcha_are_rejected` | Verificar obligatoriedad de CAPTCHA en registro y login públicos. | Usuario temporal para la prueba de login. | `POST /api/auth/register` y `POST /api/auth/login` omitiendo campos CAPTCHA. | Ambos endpoints rechazan con HTTP `400`. |
| `test_rnf10_invalid_or_reused_captcha_is_rejected` | Comprobar rechazo ante respuesta errónea y consumo atómico de un solo uso (`GETDEL` en Redis). | Retos generados vía `GET /api/captcha`. | Registro con respuesta incorrecta; luego registro exitoso con respuesta válida seguido de segundo registro reutilizando el mismo `captcha_id`. | Respuesta errónea → `400`; primer uso → `201`; reutilización → `400`. |
| `test_rnf10_captcha_provider_test_mode_accepts_valid_token_and_rejects_wrong` | Validar modo test controlado para automatización (`captcha_test_mode=True`). | `monkeypatch` habilitando `settings.captcha_test_mode = True`. | Registro con `captcha_token == settings.captcha_test_token` y otro con token inválido. | Token válido → `201`; token inválido → `400`. |

### `RNF-11` · Autorización y control de acceso ([`test_rnf_11_access.py`](../tests/security/test_rnf_11_access.py) — 3 casos)

| Función (`@pytest.mark.rnf("RNF-11")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf11_idor_prevents_analista1_accessing_analista2_report_json_download_and_pdf` | Verificar bloqueo anti-IDOR/BOLA sobre los informes de otro usuario en vistas HTML y API. | Informe sembrado de `analista2`; sesión autenticada de `analista1`. | `GET` a las 6 rutas (`/api/reports/{id}`, `/download`, `/pdf` y `/reports/{id}`, `/download`, `/pdf`) con el ID de `analista2`. | Las 6 rutas retornan HTTP `403 Forbidden`. |
| `test_rnf11_standard_user_blocked_from_admin_endpoints_with_403` | Comprobar separación de roles RBAC entre `user` y `admin`. | Usuario temporal con `role="user"` autenticado. | 7 peticiones a rutas `/api/admin/*` y `/admin/*` (`audit`, `audit/verify`, `security-events`, `deactivate`, `sources/sync`). | Las 7 rutas retornan HTTP `403 Forbidden`. |
| `test_rnf11_automatic_route_scanner_enforces_authentication_on_all_non_public_routes` | Escanear todas las rutas registradas en `app.routes` para evitar endpoints desprotegidos olvidados. | Aplicación FastAPI cargada con todos sus routers. | Inspección recursiva de `route.dependant` frente a `PUBLIC_ROUTES` y `AUTH_ENFORCER_DEPS`. | Cero rutas no públicas sin `AUTH_ENFORCER_DEPS` y cero rutas `/admin/*` o `/api/admin/*` sin `require_admin`/`require_admin_html`. |

### `RNF-12` · Configuración segura por defecto ([`test_rnf_12_config.py`](../tests/security/test_rnf_12_config.py) — 4 casos)

| Función (`@pytest.mark.rnf("RNF-12")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf12_openapi_docs_disabled_outside_development` | Verificar desactivación de documentación OpenAPI y modo debug fuera de desarrollo. | `APP_ENV=production` en el contenedor. | `GET /docs`, `/redoc` y `/openapi.json`; verificación de `app.debug` y `settings.app_debug`. | `app_debug is False`, `app.debug is False` y las 3 rutas responden `404`. |
| `test_rnf12_generic_errors_without_traceback_and_security_headers` | Confirmar ausencia de *stack traces* y presencia de cabeceras defensivas en respuestas normales y de error. | Cliente ASGI activo. | `GET /health`, `/login`, `/ruta-inexistente-rnf12`, `/api/ruta-inexistente-rnf12`. | Sin `"Traceback"` ni `File "/`; cabeceras `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` y `Referrer-Policy` presentes. |
| `test_rnf12_cors_blocks_disallowed_origin_and_allows_configured_origin` | Validar política CORS restrictiva sin comodín `*`. | `CORS_ALLOWED_ORIGINS=https://localhost`. | `OPTIONS /health` con `Origin: https://untrusted-origin.example.com` y `GET /health` con origen permitido. | Origen malicioso bloqueado (sin reflejo ni `*`); origen autorizado reflejado exactamente. |
| `test_rnf12_process_runs_as_non_root_user` | Verificar principio de mínimo privilegio a nivel de proceso SO. | Ejecución dentro de `verinit-app`. | `os.geteuid()` y `os.getuid()`. | Ambos distintos de `0` (`uid=1001`). |

### `RNF-13` · XSS, CSRF y cookies seguras ([`test_rnf_13_xss_csrf.py`](../tests/security/test_rnf_13_xss_csrf.py) — 3 casos)

| Función (`@pytest.mark.rnf("RNF-13")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf13_xss_alert_is_escaped_in_html_and_sanitized_in_pdf` | Confirmar escape de XSS proveniente de una fuente OSINT externa tanto en HTML como en PDF. | Informe creado con adaptador simulado inyectando `<script>alert(1)</script>`. | `GET /reports/{id}` (HTML) y `GET /api/reports/{id}/pdf` (PDF). | HTML contiene `&lt;script&gt;alert(1)&lt;/script&gt;` y nunca `<script>` sin escapar; PDF válido sin bytes `b"<script>alert(1)</script>"`. |
| `test_rnf13_html_post_without_csrf_token_returns_403` | Validar bloqueo CSRF en formularios HTML pre-autenticados y autenticados. | Usuario temporal creado y autenticado. | `POST /login`, `POST /consulta` y `POST /logout` sin campo `csrf_token`. | Los 3 `POST` responden HTTP `403 Forbidden`. |
| `test_rnf13_session_cookie_flags_and_strict_csp` | Verificar banderas seguras en cookie `verinit_session` y CSP estricta sin `unsafe-inline` en `script-src`. | Usuario temporal realizando login completo. | `GET /api/captcha` (revisión CSP) + `POST /api/auth/login` (revisión `Set-Cookie`). | CSP contiene `script-src 'self'` sin `unsafe-inline`; cookie `verinit_session` incluye `HttpOnly`, `Secure` y `SameSite=lax`. |

### `RNF-14` · Dependencias e imágenes sin vulnerabilidades altas ([`test_rnf_14_supply_chain.py`](../tests/security/test_rnf_14_supply_chain.py) — 3 casos)

| Función (`@pytest.mark.rnf("RNF-14")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf14_requirements_all_pinned_exact_versions` | Asegurar reproducibilidad y control de cadena de suministro en `requirements.txt`. | Archivo `requirements.txt` en raíz del repo. | Validación regex de cada línea no vacía contra `pkg==ver`. | 100 % de dependencias fijadas con `==`. |
| `test_rnf14_nginx_dockerfile_uses_pinned_image_tag` | Impedir uso de `:latest` y confirmar imagen oficial fijada del WAF. | Archivo `nginx/Dockerfile`. | Análisis de directivas `FROM`. | Tag específico `owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts` (sin `:latest`). |
| `test_rnf14_pip_audit_evidence_has_no_unacknowledged_critical_or_high` | Validar que `evidence/rnf14_pipaudit.txt` no contenga CVEs altos/críticos sin excepción documentada. | Archivo `evidence/rnf14_pipaudit.txt` montado en `/app/evidence`. | Lectura de salida de `pip-audit`. | Contiene `"No known vulnerabilities found"`. |

### `RNF-15` · Detección de intrusión ([`test_rnf_15_events.py`](../tests/security/test_rnf_15_events.py) — 2 casos)

| Función (`@pytest.mark.rnf("RNF-15")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf15_ssrf_lockout_and_429_burst_recorded_in_security_events` | Verificar registro automático de los 3 vectores principales en `security_events`. | BD PostgreSQL limpia para IPs de prueba. | (1) `secure_request` a `169.254.169.254`; (2) 5 logins fallidos en usuario temporal; (3) 61 `GET /api/captcha` desde `198.51.100.152`. | Se persisten filas `SSRF_BLOCKED`, `ACCOUNT_LOCKED` y `RATE_LIMIT_EXCEEDED` en `security_events`. |
| `test_rnf15_alert_rule_flags_ip_exceeding_threshold_in_window` | Comprobar regla SIEM: >10 eventos de una IP en 5 min disparan alerta `CRITICAL`. | IP limpia `203.0.113.155`. | 10 llamadas a `record_security_event(event_type="WAF_BLOCKED")` + evento número 11. | Primeros 10 con `alert_triggered=False`; evento 11 con `alert_triggered=True`, `severity="CRITICAL"` e IP presente en `get_flagged_ips()`. |

### `RNF-16` · Integridad de mensajes y datos ([`test_rnf_16_integrity.py`](../tests/security/test_rnf_16_integrity.py) — 4 casos)

| Función (`@pytest.mark.rnf("RNF-16")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf16_ofac_sync_rejects_bad_checksum_xxe_format_and_size` | Verificar rechazo seguro de listas corruptas o maliciosas preservando la última lista OFAC válida. | Tabla `sanctions_entries` poblada con datos válidos. | 5 llamadas a `sync_ofac_sdn_list()`: SHA-256 erróneo, XML con `<!ENTITY xxe ...>`, raíz `<otherRoot>`, tamaño ínfimo y tamaño excedido. | Las 5 corridas registran `status="REJECTED"` y los registros válidos previos permanecen intactos. |
| `test_rnf16_tampered_access_token_rejected_with_401` | Verificar integridad Ed25519 de tokens de sesión. | Token válido emitido por `create_access_token()`. | Mutación de 1 carácter en firma y mutación de 1 carácter en payload → `verify_access_token()` y `GET /api/reports`. | Lanza `TokenError` y endpoint responde `401`. |
| `test_rnf16_audit_chain_integrity_and_tamper_detection` | Verificar cadena criptográfica SHA-256 de `audit_logs` y detección de manipulación. | Evento registrado en `audit_logs`. | `verify_audit_chain(db)` + recálculo alterando `outcome` + verificación sobre copia en memoria con 1 registro alterado. | Cadena real válida (`valid=True`); copia alterada detecta `valid=False` y señala `broken_at_id == entry.id`. |
| `test_rnf16_signed_report_ed25519_detects_tampering` | Verificar integridad y autenticidad de sobres de informes firmados con Ed25519 + SHA-256. | Informe firmado mediante `sign_payload()`. | Sobre íntegro, sobre con `risk_score` modificado y sobre con 1 byte alterado en firma. | Íntegro → `valid=True`; payload alterado → `sha256_valid=False, signature_valid=False`; firma alterada → `signature_valid=False`. |

### `RNF-17` · Detección de retraso y reutilización ([`test_rnf_17_freshness.py`](../tests/security/test_rnf_17_freshness.py) — 2 casos)

| Función (`@pytest.mark.rnf("RNF-17")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf17_totp_window_plus_minus_one_step_and_replay_rejection` | Confirmar ventana TOTP estricta ±1 paso (±30 s) y bloqueo de *replay*. | Semilla aleatoria TOTP + `auth_clock.now()`. | Códigos en offsets `-30s, 0s, +30s`, fuera de ventana (`-90s, +90s`) y reenvío del código actual para el mismo `user_id`. | `±30s` y `0s` aceptados; `±90s` y reutilización rechazados (`False, None`). |
| `test_rnf17_stale_source_data_marked_desactualizado_and_unverified_never_low` | Verificar caducidad OSINT >24 h (nunca falso verde) en orquestador y adaptador real `OfacSdnAdapter`. | Reloj simulado + `source_max_stale_seconds = 86400`. | Fuente con `consultado_en` vencido por `+120s` + evaluación futura de `OfacSdnAdapter` (`+25 h`). | Fuente marcada `desactualizado`, semáforo ⚪ `UNVERIFIED` (nunca `LOW`) y `OfacSdnAdapter` devuelve `estado="desactualizado"`. |

### `RNF-18` · Reverse proxy y segmentación de red ([`test_rnf_18_network.py`](../tests/security/test_rnf_18_network.py) — 3 casos)

| Función (`@pytest.mark.rnf("RNF-18")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf18_docker_compose_network_segmentation_and_no_exposed_internal_ports` | Auditar topología declarativa en `docker-compose.yml`. | Archivo `docker-compose.yml` montado en `/app`. | Parseo de secciones `services` y `networks`. | Solo `nginx` expone `80`/`443`; `app`/`db`/`redis` sin `ports`; `data` tiene `internal: true`; `nginx` solo en `edge`; `db`/`redis` solo en `data`. |
| `test_rnf18_nginx_config_hides_version_and_enforces_1mb_body_limit` | Validar directivas de ocultación y límite de cuerpo en `nginx/default.conf.template`. | Plantilla Nginx montada. | Búsqueda regex de `server_tokens off;` y `client_max_body_size 1m;`. | Ambas directivas presentes. |
| `test_rnf18_live_nginx_hides_server_version_and_rejects_body_over_1mb` | Comprobar en vivo contra `https://nginx:8443` ausencia de versión y rechazo `413` >1 MB. | `verinit-nginx` activo. | `GET /health` y `POST /api/reports/verify` con cuerpo de `1 MB + 8 KB`. | Sin `nginx/` ni `uvicorn` ni `X-Powered-By`; cuerpo excedido retorna HTTP `413`. |

### `RNF-19` · WAF ModSecurity + OWASP CRS ([`test_rnf_19_waf.py`](../tests/security/test_rnf_19_waf.py) — 2 casos)

| Función (`@pytest.mark.rnf("RNF-19")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf19_waf_blocks_sqli_xss_path_traversal_logs_audit_and_allows_valid_nit` | Verificar bloqueo `403` en el WAF, registro en `modsec_audit.log` y paso de tráfico legítimo. | `verinit-nginx` con `MODSEC_RULE_ENGINE=On` y volumen `waf_logs`. | `GET https://nginx:8443/login` con payloads SQLi (`' UNION SELECT 1,2,3--`), XSS (`<script>alert(1)</script>`), path traversal (`../../etc/passwd`); luego `GET /verify?nit=900100201-8`. | Los 3 ataques reciben `403` y generan entradas en `modsec_audit.log`; la consulta válida retorna `200`. |
| `test_rnf19_defense_in_depth_app_rejects_same_payloads_bypassing_waf` | Demostrar defensa en profundidad saltándose el WAF directamente contra FastAPI. | Usuario temporal autenticado sobre `ASGITransport` (sin Nginx). | `POST /api/consulta` enviando exactamente los mismos 3 payloads en `nit`. | FastAPI (`RNF-01`) rechaza los 3 payloads con `422`. |

### `RNF-20` · Revocación de acceso ([`test_rnf_20_revoke.py`](../tests/security/test_rnf_20_revoke.py) — 2 casos)

| Función (`@pytest.mark.rnf("RNF-20")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf20_logout_revokes_valid_token_immediately_via_redis` | Verificar revocación inmediata (<5 s) por `jti` en Redis tras `logout`. | Usuario temporal autenticado (`GET /api/reports == 200`). | `POST /api/auth/logout` seguido inmediatamente de `GET /api/reports` con el mismo token. | Rechazo `401` en `< 5 s` y existencia de llave `revoked:jti:{jti}` en Redis. |
| `test_rnf20_admin_deactivation_revokes_user_tokens_immediately_via_redis` | Verificar revocación inmediata (<5 s) de todas las sesiones al desactivar un usuario. | Sesiones independientes para usuario objetivo y `admin@verinit.local`. | `POST /api/admin/users/{id}/deactivate` por admin → `GET /api/reports` del usuario objetivo. | `is_active=False`, rechazo `401` en `< 5 s` y existencia de llave `revoked:user:{id}` en Redis. |

### `RNF-21` · Informar al actor ([`test_rnf_21_notify.py`](../tests/security/test_rnf_21_notify.py) — 2 casos)

| Función (`@pytest.mark.rnf("RNF-21")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf21_user_receives_visible_notifications_on_lockout_and_new_ip_login` | Verificar generación y visualización en `/dashboard` de avisos por bloqueo y acceso desde nueva IP. | Usuario temporal; 3 IPs distintas (`first_ip`, `attack_ip`, `new_ip`). | Login inicial desde `first_ip`; 5 fallos desde `attack_ip` (bloqueo); `auth_clock.advance(lockout+60)`; login desde `new_ip` → `GET /dashboard`. | Persisten `ACCOUNT_LOCKED` y `NEW_IP_LOGIN` en `user_notifications` y el aviso es visible en el HTML de `/dashboard`. |
| `test_rnf21_admin_sees_critical_events_in_api_and_html_panel` | Verificar visibilidad de eventos críticos e IPs marcadas para el administrador. | 11 eventos `SSRF_BLOCKED` generados desde `203.0.113.219`; sesión `admin`. | `GET /api/admin/security-events?sync_waf=false` y `GET /admin/security-events`. | API lista el evento `CRITICAL` (`alert_triggered=True`) y la IP en `flagged_ips`; panel HTML muestra IP y etiqueta `CRITICAL`. |

### `RNF-22` · Respaldo y restauración ([`test_rnf_22_restore.py`](../tests/security/test_rnf_22_restore.py) — 3 casos)

| Función (`@pytest.mark.rnf("RNF-22")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf22_backup_restore_scripts_and_runbook_exist` | Confirmar presencia y contenido mínimo de scripts de respaldo/restauración y runbook. | Directorios `scripts/` y `docs/` montados. | Lectura de `scripts/backup.sh`, `scripts/restore.sh` y `docs/recuperacion.md`. | Incluyen `pg_dump` + `encrypt-stream`, `decrypt-stream` + `psql`, `make backup`/`make restore`, `RPO` y `RTO`. |
| `test_rnf22_encrypted_sql_dump_roundtrip_and_tamper_rejection` | Validar cifrado AES-256-GCM de volcados SQL, restauración exacta y rechazo ante manipulación o AAD erróneo. | `encrypt_bytes`/`decrypt_bytes` con `DEFAULT_BACKUP_AAD`. | Volcado SQL con `CREATE TABLE`, NIT y TOTP → cifrar, descifrar, alterar último bit y probar con AAD incorrecto. | Blob cifrado oculta SQL/NIT/TOTP; descifrado restaura byte a byte; alteración y AAD erróneo lanzan `ValueError`. |
| `test_rnf22_crypto_cli_file_encrypt_decrypt_roundtrip_and_db_consistency` | Validar CLI `app.core.crypto` (`chmod 600`) y consistencia verificable de usuarios y auditoría en la BD viva. | Directorio temporal `tmp_path` + sesión PostgreSQL. | `crypto_cli_main(["encrypt-file", ...])` y `["decrypt-file", ...]`, más conteo de `users`/`audit_logs` y `verify_audit_chain()`. | Archivo `.sql.enc` creado con modo `0600` y sin SQL plano; restauración exacta; `verify_audit_chain()["valid"] is True`. |

### `RNF-23` · Cifrado de datos en reposo ([`test_rnf_23_encryption.py`](../tests/security/test_rnf_23_encryption.py) — 5 casos)

| Función (`@pytest.mark.rnf("RNF-23")`) | Objetivo | Precondición | Entrada | Resultado Esperado |
|---|---|---|---|---|
| `test_rnf23_sensitive_db_columns_are_encrypted_with_aes_gcm_format` | Confirmar formato `key_id\|nonce\|ct_tag` y ausencia de texto plano en `users`, `reports` y `audit_logs`. | Usuarios, informes y evento `RNF23_ENCRYPTION_PROBE` en PostgreSQL. | Consultas SQL directas sobre `totp_secret_encrypted`, `nit_encrypted`, `payload_encrypted` y `nit_blind_index`. | 100 % cumplen regex `key_id\|nonce\|ct`, cero NITs/TOTP/JSON en plano y descifrado con AAD correcto recupera el valor original. |
| `test_rnf23_1000_encryptions_produce_1000_unique_nonces_and_ciphertexts` | Comprobar unicidad criptográfica de nonces (96 bits) para evitar colisiones en AES-GCM. | `encrypt_field()` con clave activa. | 1000 cifrados sucesivos del mismo NIT `"900100201-8"` para la misma fila. | 1000 nonces distintos y 1000 ciphertexts distintos (`len == 1000`). |
| `test_rnf23_tampering_ciphertext_or_swapping_aad_fails_decryption` | Verificar autenticación GCM y vinculación de contexto por AAD (`table\|column\|row_id`). | Token cifrado para `users\|totp_secret_encrypted\|row_id`. | (1) Alterar 1 carácter del ciphertext; (2) descifrar con otro `row_id`; (3) otra columna; (4) otra tabla. | Los 4 intentos lanzan `ValueError` por fallo de etiqueta GCM. |
| `test_rnf23_key_rotation_v1_to_v2_and_reencrypt_field` | Validar rotación de claves sin pérdida de acceso (`v1` → `v2`) y re-cifrado con nonce nuevo. | Claves aleatorias de 32 bytes `v1` y `v2`. | Cifrar con `v1`, leer con llavero `{"v1", "v2"}`, migrar con `reencrypt_field(..., target_key_id="v2")` y leer solo con `{"v2"}`. | Lectura transparente durante coexistencia, token migrado inicia con `v2\|` y nuevo nonce, y sigue descifrándose tras retirar `v1`. |
| `test_rnf23_blind_index_uses_separate_key_and_enables_report_search` | Verificar separación criptográfica de `BLIND_INDEX_KEY` y búsqueda indexada sin descifrar. | Configuración activa y tabla `reports`. | Comparación `BLIND_INDEX_KEY != enc_key`, normalización de espacios y consulta `WHERE nit_blind_index == bidx`. | Clave estrictamente distinta, *blind index* de 64 hex sin texto plano y localización directa del informe en PostgreSQL. |

---

## 5. Ejecución Reproducible

```bash
# 1. Levantar los 4 contenedores (nginx WAF, app, db, redis)
make up

# 2. Ejecutar todas las pruebas (89 pruebas: 12 unitarias + 77 de seguridad)
make test

# 3. Generar evidencia de auditoría local en evidence/ (solo 127.0.0.1 y Docker local)
make audit

# 4. Ejecutar verificación objetiva y regenerar docs/rnf_report.md (23/23 RNF ✅)
make verify

# 5. Ejecutar un RNF específico dentro de verinit-app (ejemplo: RNF-09)
docker compose exec -T app pytest -v tests/security/test_rnf_09_ssrf.py -o cache_dir=/tmp/pytest_cache
```
