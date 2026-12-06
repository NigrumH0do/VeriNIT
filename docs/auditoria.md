# Informe de Auditoría Independiente de Seguridad (AppSec) — VeriNIT

**Fecha de evaluación:** 2026-12-06  
**Rol:** Auditor independiente de seguridad de aplicaciones (revisión externa según `PLAN.md` §4b punto 6 y §8)  
**Objeto auditado:** Repositorio VeriNIT (`NigrumH0do/VeriNIT`) y despliegue local Docker Compose (`verinit-nginx`, `verinit-app`, `verinit-db`, `verinit-redis`)  
**Alcance de escritura:** Solo lectura del repositorio; informe único en `docs/auditoria.md` (sin alteraciones de código, pruebas ni configuración).

> [!NOTE]
> **Trazabilidad post-remediación:** Este documento conserva intacta la instantánea original de la auditoría independiente. Los hallazgos `AUD-01`, `AUD-02` (chequeo de lockout en OAuth), `AUD-05`, `AUD-06`, `AUD-07`, `AUD-09` y `AUD-10` fueron remediados y re-probados posteriormente; ver el registro de cierre en [`docs/laboratorio.md`](./laboratorio.md) y el reporte actualizado [`docs/rnf_report.md`](./rnf_report.md).

---

## 1. Alcance y metodología

Esta auditoría independiente se ejecutó sin participación previa en el diseño ni en la construcción del sistema, utilizando únicamente `PLAN.md` y el estado vigente del repositorio y del entorno local Docker. Aunque el reporte automatizado (`docs/rnf_report.md`) reporta **23/23 RNF en estado ✅**, el objetivo de esta revisión fue contrastar dichos controles frente a condiciones realistas de despliegue que las pruebas unitarias o in-process suelen pasar por alto.

### Metodología aplicada

1. **Análisis estático y revisión de caja blanca:** Inspección integral de arquitectura, configuración de contenedores (`docker-compose.yml`, `Dockerfile`, `nginx/`), middlewares ASGI (`app/main.py`), dependencias de autenticación/autorización (`app/auth/`), rutas HTTP/REST (`app/api/`), cliente de salida (`app/sources/gateway.py`), esquemas (`app/core/`), plantillas Jinja2 y exportación PDF (`app/scoring/engine.py`).
2. **Verificación de caja gris (no destructiva) contra el entorno local:** Pruebas controladas de diagnóstico contra `https://127.0.0.1` (pasando por `verinit-nginx` con TLS + ModSecurity CRS) y verificaciones de solo lectura en `verinit-app` y `verinit-redis` mediante `docker compose exec -T`, sin alterar cuentas activas, contraseñas ni registros existentes.
3. **Evaluación de brechas entre pruebas automatizadas y producción:** Contraste directo con `tests/security/test_rnf_04_lockout.py`, `test_rnf_09_ssrf.py` y `test_rnf_13_xss_csrf.py` para explicar por qué ciertos comportamientos inseguros no fueron detectados por `make verify`.

---

## 2. Selección de los 3 RNF auditados y pruebas de verificación ejecutadas

Se seleccionaron **3 RNF de alto impacto arquitectónico** pertenecientes a dominios distintos de defensa en profundidad:

| RNF | Prioridad (`PLAN.md`) | Dominio | Motivo de selección |
|---|---|---|---|
| **RNF-04** | 🔴 Núcleo | Bloqueo por intentos fallidos (`Lock Computer`) | Cruza cuatro capas (`Nginx` → `Uvicorn` → `FastAPI` → `Redis`/`PostgreSQL`). La prueba automatizada corre in-process sin pasar por Nginx ni Uvicorn real, dejando un punto ciego crítico en la atribución de IP y la gestión de estado en Redis. |
| **RNF-09** | 🔴 Núcleo | Anti-SSRF y gateway de salida (`Limit Access`) | Frontera de salida única desde `verinit-app` (contenedor con conectividad simultánea a internet y a la red interna `data`). Las pruebas automatizadas usan `httpx.MockTransport`, lo que impide observar el comportamiento real del cliente HTTP/DNS en tiempo de conexión. |
| **RNF-13** | 🟠 Importante | XSS, CSRF y cookies seguras (OWASP A03/A05) | La autenticación acepta indistintamente `Authorization: Bearer` y la cookie `verinit_session` en rutas `/api/*`, creando una superficie relevante para asimetrías entre la protección CSRF de vistas HTML y la de endpoints REST. |

### Resumen de verificaciones ejecutadas y resultados reales observados

#### A. Verificaciones sobre RNF-04 (Bloqueo por intentos fallidos)
1. **Cadena de confianza de cabeceras proxy (`Nginx` → `Uvicorn` → `get_client_ip`)**:
   - *Prueba:* Envío de una solicitud de inicio de sesión fallida a `POST https://127.0.0.1/api/auth/login` con cabecera `X-Forwarded-For` conteniendo una dirección IP enrutable pública (`93.184.216.34`) frente a una cuenta de prueba inexistente (`audit-xff-public@example.test`), inspeccionando posteriormente `audit_logs` y las llaves `lockout:*` en Redis.
   - *Respuesta real observada:* HTTP `401 {"detail":"Credenciales invalidas."}`. En PostgreSQL (`audit_logs`, registro `id=549`), la aplicación registró `ip_address='93.184.216.34'` en lugar de la IP real del peer (`172.19.0.1`). En Redis, se creó la llave `lockout:ip_fails:93.184.216.34 = 1`.
   - *Control de contraste:* Con una IP de rango reservado/documentación RFC 5737 (`198.51.100.10`, clasificada como `is_private=True` en Python 3.12), `_is_trusted_proxy()` devolvió `True` y recurrió a `X-Real-IP`, registrando `172.19.0.1` (`audit_logs`, `id=548`). Con cualquier IP pública globalmente enrutable, el control falla.
2. **Resistencia anti-automatización del CAPTCHA en el flujo de login**:
   - *Prueba:* Consulta a `GET https://127.0.0.1/api/captcha` y `GET https://127.0.0.1/captcha/{id}.svg`, seguida de lectura directa del DOM SVG.
   - *Respuesta real observada:* El SVG contiene los 6 caracteres del reto en texto plano dentro de nodos `<text ...>X</text>` ordenados secuencialmente. La respuesta extraída (`Q5MM54`) fue aceptada por `POST /api/auth/login` en el primer intento.
3. **Rutas de recuperación y federación activas en modo `production`**:
   - *Prueba:* Inspección de configuración activa en `verinit-app` y peticiones de solo lectura a `GET https://127.0.0.1/api/demo/outbox` y `GET https://127.0.0.1/auth/oauth/login`.
   - *Respuesta real observada:* Con `APP_ENV=production`, siguen activos `demo_outbox=True` y `oauth_provider=local_idp`. `GET /api/demo/outbox` respondió `HTTP/2 200 {"messages":[],"total":0}` sin autenticación, y `GET /auth/oauth/login` respondió `HTTP/2 302` hacia `/idp/authorize?...` ofreciendo selección sin contraseña de cuentas semilla (`analista1@verinit.local`, `analista2@verinit.local`).
4. **Política de memoria de Redis compartida**:
   - *Prueba:* Consulta `INFO memory` en `verinit-redis`.
   - *Respuesta real observada:* `redis maxmemory = 134217728` (128 MB) con `policy = allkeys-lru` en la misma base lógica (DB 0) donde conviven llaves de seguridad (`lockout:*`, `revoked:*`) y llaves efímeras/no autenticadas (`captcha:*`, `source_cache:*`).

#### B. Verificaciones sobre RNF-09 (Anti-SSRF y gateway de salida)
1. **Validación estática de URLs, IP literales, puertos y rangos especiales**:
   - *Prueba:* Invocación local en `verinit-app` de `validate_outbound_url()` e `is_ip_forbidden()` sobre esquemas `http`, puertos distintos de `443`, IPs literales IPv4/IPv6 (`127.0.0.1`, `[::ffff:127.0.0.1]`), rangos CGNAT (`100.64.0.1`), `0.0.0.0`, `169.254.169.254`, 6to4 (`2002:7f00:0001::1`) y Teredo, además de revisión con `rg` sobre `app/` para confirmar ausencia de otros clientes HTTP.
   - *Respuesta real observada:* **Resistió correctamente.** Todas las URLs y rangos prohibidos lanzaron `SSRFBlockedError` o devolvieron `is_ip_forbidden() == True`, y `app/sources/gateway.py` es el único archivo que importa `httpx` en `app/`.
2. **Resolución DNS independiente en tiempo de conexión (TOCTOU / DNS Rebinding) y reintentos**:
   - *Prueba:* Diagnóstico local en `verinit-app` instrumentando `socket.getaddrinfo` para observar cuántas resoluciones ocurren durante `secure_request()` cuando la primera consulta devuelve una IP pública (`93.184.216.34`) y la segunda cambia a `127.0.0.1`, así como el conteo de validaciones DNS en reintentos ante HTTP `503`.
   - *Respuesta real observada:* Se registraron **dos** llamadas separadas a `getaddrinfo`: `[(1, 'www.datos.gov.co', 443), (2, b'www.datos.gov.co', 443)]`. La segunda conexión no fue bloqueada por `SSRFBlockedError`, sino que intentó conectar con el destino resuelto por `httpx` (resultando en `GatewayResponseError: ConnectError` por puerto cerrado local). En la prueba de reintento (`retries=1`), se ejecutaron `http_attempts=2` pero `dns_validation_calls=1`.
3. **Herencia de variables de entorno de proxy (`trust_env=True`)**:
   - *Prueba:* Instanciación de `httpx.AsyncClient(follow_redirects=False, verify=True)` dentro de `verinit-app` con variable `HTTPS_PROXY=http://127.0.0.1:1`.
   - *Respuesta real observada:* `client._trust_env == True` y `mounts` enlazó `pattern: https://` a `proxy_url: URL(scheme=b'http', host=b'127.0.0.1', port=1, target=b'/')`, causando que `secure_request()` intentara conectar al proxy loopback sin lanzar `SSRFBlockedError`.
4. **Propagación de cabeceras sensibles y cuerpo POST en redirecciones dentro de una allowlist multihost**:
   - *Prueba:* Simulación controlada con `httpx.MockTransport` de un `POST` a `https://api.github.com/user` (fuente `oauth_github`, cuya allowlist incluye `github.com` y `api.github.com`) con cabecera `Authorization` y cuerpo `data`, recibiendo `307` hacia `https://github.com/login/oauth/access_token`.
   - *Respuesta real observada:* El salto 1 (`https://github.com/login/oauth/access_token`) conservó `method='POST'`, `has_auth_header=True` y `body_len=26`.

#### C. Verificaciones sobre RNF-13 (XSS, CSRF y cookies seguras)
1. **Validación de escape XSS, plantillas, PDF, cookies y CSP de aplicación**:
   - *Prueba:* Revisión de `app/api/deps.py`, todas las plantillas en `app/templates/`, `app/static/js/app.js`, `app/scoring/engine.py`, e inspección de cabeceras en `GET https://127.0.0.1/login` y `POST https://127.0.0.1/api/auth/login`.
   - *Respuesta real observada:* **Resistió correctamente en la capa de aplicación.** Jinja2 mantiene `autoescape=select_autoescape(["html", "xml"])`, no existe uso de `|safe` en plantillas, `report.html` restringe enlaces externos a esquemas `https://`/`http://`, `app.js` usa exclusivamente `textContent` sin manejadores inline, `generate_report_pdf()` aplica `html.escape()` y elimina caracteres de control, la CSP aplicativa es estricta (`script-src 'self'`, sin `unsafe-inline`), y las cookies `verinit_session`, `verinit_csrf` y `verinit_oauth_bind` incluyen `HttpOnly; Path=/; SameSite=lax; Secure`.
2. **Contraste de protección CSRF entre rutas HTML y rutas `/api/*` autenticadas por cookie**:
   - *Prueba:* Tras autenticar una sesión válida de `analista1@verinit.local` (obteniendo únicamente la cookie `verinit_session`, sin cabecera `Authorization`), se enviaron dos solicitudes `POST` sin token CSRF y con `Content-Type: application/x-www-form-urlencoded`: primero a `POST https://127.0.0.1/logout` (vista HTML) y luego a `POST https://127.0.0.1/api/auth/logout` (endpoint API).
   - *Respuesta real observada:* `POST /logout` devolvió **`403 Forbidden`** (control activo), mientras que `POST /api/auth/logout` con la misma cookie `verinit_session` y sin ningún token CSRF devolvió **`200 OK {"status":"logged_out"}`**. La inspección de rutas confirmó que ninguna de las 8 rutas `POST /api/*` protegidas por `require_auth`/`require_admin` verifica `X-CSRF-Token`.
3. **Cabeceras de seguridad en respuestas generadas directamente por el borde Nginx/WAF**:
   - *Prueba:* Inspección de cabeceras de una respuesta `403` emitida por el WAF en `https://127.0.0.1`.
   - *Respuesta real observada:* La respuesta `HTTP/2 403` incluyó `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` y `Permissions-Policy`, pero **omitió `Content-Security-Policy` y `Cache-Control: no-store`**, y devolvió `content-type: text/html` para un cuerpo JSON (`{"detail":"Solicitud bloqueada por el firewall de aplicaciones web (WAF)."}`).

---

## 3. Hallazgos detallados

| ID | RNF | Severidad | Título breve | Ubicación principal |
|---|---|---|---|---|
| **AUD-01** | RNF-04 (e impacto en RNF-08, RNF-15, RNF-21) | **HIGH** | Falsificación de IP de cliente por interacción entre `uvicorn --forwarded-allow-ips=*`, `$proxy_add_x_forwarded_for` y `get_client_ip()` | `Dockerfile:41`, `nginx/default.conf.template:69`, `app/auth/dependencies.py:73-114` |
| **AUD-02** | RNF-04 (e impacto en RNF-02, RNF-12) | **HIGH** | `DEMO_OUTBOX=true` público y flujo OAuth `local_idp` activos en `APP_ENV=production` permiten evadir o limpiar bloqueos de cuenta | `app/core/config.py:42`, `app/auth/dependencies.py:36,45`, `app/api/auth_routes.py:1245,1286,1564-1695` |
| **AUD-03** | RNF-04 (e impacto en RNF-10) | **MEDIUM** | Reto CAPTCHA SVG incrusta el código en nodos `<text>` legibles en plano, debilitando la barrera anti-automatización del login | `app/auth/captcha.py:59-69` |
| **AUD-04** | RNF-04 (e impacto en RNF-20) | **MEDIUM** | Política Redis `allkeys-lru` compartida con cachés no autenticadas y ventana de concurrencia (TOCTOU) en bloqueo por cuenta | `docker-compose.yml:126-129`, `app/api/auth_routes.py:395-433`, `app/auth/lockout.py:93-116` |
| **AUD-05** | RNF-09 | **HIGH** | Vulnerabilidad TOCTOU de DNS Rebinding: el gateway descarta las IPs validadas antes de conectar con `httpx` y no revalida DNS en reintentos | `app/sources/gateway.py:277-307,619-626,642-683` |
| **AUD-06** | RNF-09 | **MEDIUM** | `httpx.AsyncClient` mantiene `trust_env=True` por defecto, permitiendo desvío de tráfico saliente mediante variables de entorno de proxy | `app/sources/gateway.py:644-650` |
| **AUD-07** | RNF-09 | **MEDIUM** | Propagación de cabecera `Authorization` y cuerpo `POST` en redirecciones entre hosts distintos de una misma allowlist | `app/sources/gateway.py:51-56,632-700`, `app/auth/oauth.py:291,320` |
| **AUD-08** | RNF-09 (e impacto en RNF-15) | **LOW** | Eventos `SSRF_BLOCKED` registran IP fija `"internal-gateway"` sin correlación con el cliente o usuario originador | `app/sources/gateway.py:419,465` |
| **AUD-09** | RNF-13 | **HIGH** | Ausencia de validación de token CSRF en todas las rutas `POST /api/*` autenticadas mediante cookie `verinit_session` | `app/auth/dependencies.py:117-129`, `app/api/admin_routes.py:270,402,460`, `app/api/auth_routes.py:1066,1455,1477`, `app/api/query_routes.py:436,447`, `app/api/page_routes.py:263` |
| **AUD-10** | RNF-13 (e impacto en RNF-12, RNF-19) | **LOW** | Ausencia de `Content-Security-Policy` y `Content-Type: text/html` erróneo en respuestas `403` generadas en el borde Nginx/WAF | `nginx/default.conf.template:55-59,86-91` |

---

### `AUD-01` · Falsificación de dirección IP en bloqueo por IP, rate limiting y auditoría (`HIGH`)
- **RNF asociado:** `RNF-04` (impacto colateral directo en `RNF-08`, `RNF-15` y `RNF-21`).
- **Archivo y líneas exactas:**
  - `Dockerfile:41` (`--proxy-headers --forwarded-allow-ips=*`)
  - `nginx/default.conf.template:68-69` (`proxy_set_header X-Real-IP $remote_addr;` y `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`)
  - `app/auth/dependencies.py:73-114` (`_is_trusted_proxy()` y `get_client_ip()`)
- **Análisis técnico:**
  1. Nginx reenvía la cabecera `X-Forwarded-For` enviada por el cliente concatenando `$remote_addr` al final (`<ip_cliente_declarada>, 172.19.0.1`).
  2. Uvicorn corre con `--proxy-headers --forwarded-allow-ips=*`. En `uvicorn.middleware.proxy_headers._TrustedHosts`, `always_trust=True` provoca que `get_trusted_client_address()` tome siempre el **primer** elemento (el más a la izquierda, controlado por el cliente) y sobrescriba `scope["client"]` con ese valor antes de que la petición llegue a FastAPI.
  3. En `get_client_ip()`, la función comprueba `if _is_trusted_proxy(peer_ip):` para decidir si leer `X-Real-IP`. Cuando la IP inyectada por el cliente es una dirección pública enrutable (ej. `93.184.216.34`), `_is_trusted_proxy()` devuelve `False`, omite `X-Real-IP` y confía directamente en la IP falsificada.
- **Evidencia reproducible:**
  - Una petición a `POST https://127.0.0.1/api/auth/login` con cabecera `X-Forwarded-For: 93.184.216.34` generó en PostgreSQL el registro `audit_logs` `id=549` con `ip_address='93.184.216.34'` y en Redis la llave `lockout:ip_fails:93.184.216.34 = 1`.
  - Consecuencia directa: un actor puede rotar IPs públicas en `X-Forwarded-For` para evadir indefinidamente el bloqueo tras 20 intentos por IP (`RNF-04`), el límite de 60 req/min por IP (`RNF-08`) y la regla SIEM de >10 eventos/5 min (`RNF-15`), o provocar bloqueos `IP_LOCKED` (DoS dirigido) contra direcciones IP legítimas de terceros.
  - Por qué pasó `make verify`: `tests/security/test_rnf_04_lockout.py` utiliza transporte ASGI directo sin pasar por Nginx ni por `ProxyHeadersMiddleware` de Uvicorn.
- **Remediación recomendada:**
  1. En `nginx/default.conf.template:69`, si Nginx es el único proxy de borde frente a clientes externos, sustituir `$proxy_add_x_forwarded_for` por `$remote_addr` (`proxy_set_header X-Forwarded-For $remote_addr;`) para descartar cualquier cadena `X-Forwarded-For` entrante no confiable.
  2. En `Dockerfile:41`, reemplazar `--forwarded-allow-ips=*` por la subred privada exacta del reverse proxy (o deshabilitar `--proxy-headers` si `get_client_ip()` ya gestiona la confianza del peer inmediato).
  3. En `app/auth/dependencies.py:107-112`, si en el futuro existen múltiples saltos de proxy confiables, leer `X-Forwarded-For` **de derecha a izquierda** tomando la primera IP no perteneciente a proxies confiables, y nunca confiar en `--forwarded-allow-ips=*`.

---

### `AUD-02` · Exposición de `DEMO_OUTBOX` público y flujo OAuth `local_idp` sin chequeo de bloqueo en `APP_ENV=production` (`HIGH`)
- **RNF asociado:** `RNF-04` (impacto colateral en `RNF-02` y `RNF-12`).
- **Archivo y líneas exactas:**
  - `app/core/config.py:42` (`demo_outbox: bool = True`) y `.env.example:40,46` (`OAUTH_PROVIDER=local_idp`, `DEMO_OUTBOX=true`)
  - `app/auth/dependencies.py:36,45` (`/demo/outbox` y `/api/demo/outbox` en `PUBLIC_ROUTES`)
  - `app/api/auth_routes.py:258-270` (`_issue_password_reset_if_exists`), `1245, 1286` (`clear_account_failures(user.email)`), `1564-1695` (`oauth_callback`), `1745-1790` (`idp_authorize_submit`)
  - `app/auth/oauth.py:22-38` (`LOCAL_IDP_ACCOUNTS`)
- **Análisis técnico:**
  1. Aunque el contenedor ejecuta con `APP_ENV=production`, `demo_outbox=True` y `oauth_provider=local_idp` permanecen habilitados sin restricción por entorno.
  2. Las rutas `GET /demo/outbox` y `GET /api/demo/outbox` no requieren autenticación ni autorización y listan los enlaces `reset_url` con tokens crudos de restablecimiento emitidos por `POST /api/auth/forgot-password` (que además carece de CAPTCHA y límite por cuenta). Completar el restablecimiento en `/api/auth/reset-password` modifica la contraseña y ejecuta `clear_account_failures(user.email)`, levantando inmediatamente cualquier bloqueo activo de cuenta (`RNF-04`).
  3. Por su parte, `GET /auth/oauth/callback` no invoca `is_account_locked()` ni `is_ip_locked()` antes de emitir un token `mfa_verified=False`, y el IdP local (`local_idp`) autoriza sin credencial de primer factor a las cuentas `analista1@verinit.local` y `analista2@verinit.local`.
- **Evidencia reproducible:**
  - Inspección de runtime en `verinit-app`: `app_env=production`, `demo_outbox=True`, `oauth_provider=local_idp`.
  - `GET https://127.0.0.1/api/demo/outbox` respondió `HTTP/2 200 {"messages":[],"total":0}` sin sesión.
  - `GET https://127.0.0.1/auth/oauth/login` respondió `HTTP/2 302` hacia `/idp/authorize?...`, donde `app/templates/idp_authorize.html:56-71` presenta la selección directa de cuentas de `LOCAL_IDP_ACCOUNTS`.
- **Remediación recomendada:**
  1. Bloquear por defecto `demo_outbox` y `oauth_provider="local_idp"` cuando `APP_ENV == "production"` (fallar al arrancar o deshabilitar ambos flujos salvo que `APP_ENV in {"development", "demo"}` de forma explícita y documentada).
  2. Si se mantiene una bandeja de demostración en entorno académico no productivo, restringir `/demo/outbox` y `/api/demo/outbox` únicamente a `require_admin` / `require_admin_html`, exigir CAPTCHA en `/forgot-password` y no limpiar bloqueos de seguridad sin verificación adecuada.
  3. Invocar `is_ip_locked(ip)` e `is_account_locked(user.email)` en `oauth_callback` (`app/api/auth_routes.py:1647`) antes de emitir tokens `pending_2fa`.

---

### `AUD-03` · Reto CAPTCHA SVG expone los caracteres en texto plano en el marcado XML (`MEDIUM`)
- **RNF asociado:** `RNF-04` (barrera anti-automatización en `/login` y `/api/auth/login`) y `RNF-10`.
- **Archivo y líneas exactas:** `app/auth/captcha.py:59-69` (`_render_svg`).
- **Análisis técnico:**
  - Aunque `_render_svg()` añade líneas curvas, puntos y rotaciones visuales, cada carácter del código se emite secuencialmente dentro de elementos `<text ...>{ch}</text>` en texto claro dentro del documento SVG servido por `GET /captcha/{captcha_id}.svg`.
  - Cualquier cliente automatizado puede extraer la respuesta exacta mediante un parseo trivial del XML sin necesidad de OCR ni visión por computador, eliminando la fricción prevista contra intentos automatizados de inicio de sesión o registro masivo.
- **Evidencia reproducible:**
  - En la verificación contra `https://127.0.0.1/api/captcha` y `/captcha/BZ7kZhC0Lif0XtwkutXy6BSBh5GAYNlD.svg`, la lectura directa de los nodos `<text>` devolvió el código exacto `Q5MM54`, aceptado como válido en `POST /api/auth/login`.
- **Remediación recomendada:**
  - Renderizar el reto como imagen rasterizada (PNG/WebP con distorsión de glifos en servidor mediante `Pillow` o librería dedicada) o convertir los glifos a trazados vectoriales `<path>` aleatorizados (sin nodos `<text>` ni orden trivial), o integrar un proveedor CAPTCHA verificado en producción (ej. Cloudflare Turnstile / hCaptcha) manteniendo el modo test solo para pruebas.

---

### `AUD-04` · Riesgo de desalojo LRU en Redis (`allkeys-lru`) y ventana de concurrencia TOCTOU en bloqueo de cuenta (`MEDIUM`)
- **RNF asociado:** `RNF-04` (impacto colateral en `RNF-20`).
- **Archivo y líneas exactas:**
  - `docker-compose.yml:126-129` (`--maxmemory 128mb --maxmemory-policy allkeys-lru`)
  - `app/auth/captcha.py:84-85` (llaves `captcha:*` con SVG completo almacenado en Redis vía `GET /api/captcha`, público)
  - `app/api/auth_routes.py:395-433, 534-572` y `app/auth/lockout.py:93-116`
- **Análisis técnico:**
  1. **Desalojo de estado de seguridad en Redis:** Las llaves de bloqueo (`lockout:acct_locked:*`, `lockout:ip_locked:*`) y de revocación de tokens (`revoked:jti:*`, `revoked:user:*`) comparten la misma instancia y cuota de memoria (`128 MB`, política `allkeys-lru`) con cachés OSINT (`source_cache:*`) y retos CAPTCHA (`captcha:*`). Bajo presión de memoria, Redis puede desalojar llaves `lockout:*` o `revoked:*` antes de su expiración real, levantando bloqueos anticipadamente o rehabilitando tokens revocados.
  2. **Ventana TOCTOU de concurrencia:** Tanto `login_submit` como `api_login` verifican `is_account_locked()` antes de ejecutar `verify_password()` (Argon2id con `memory_cost=65536`, `time_cost=3`, ~50–150 ms por verificación) y solo incrementan el contador `record_failed_login()` al finalizar el hash. Un lote simultáneo de solicitudes concurrentes puede pasar el chequeo inicial antes de que el 5.º intento persista la llave de bloqueo.
- **Evidencia reproducible:**
  - `INFO memory` en `verinit-redis` confirmó `maxmemory = 134217728` y `maxmemory_policy = allkeys-lru`.
  - Inspección de `app/api/auth_routes.py:395-433` y `app/auth/lockout.py:101-118`: operaciones `GET` (bloqueo), verificación Argon2id y posteriormente `INCR` + `SET` no atómicas.
- **Remediación recomendada:**
  1. Separar Redis en dos instancias (o al menos no almacenar el SVG completo en Redis sino generarlo al vuelo a partir del código) y usar `maxmemory-policy noeviction` para el almacén de estado de seguridad (`lockout:*`, `revoked:*`, `totp:used:*`), reservando `allkeys-lru` exclusivamente para cachés efímeras (`source_cache:*`).
  2. Implementar un semáforo/contador optimista o script Lua atómico de reserva de intento en Redis antes de ejecutar Argon2id (decrementando solo ante éxito) o limitar a 1–2 verificaciones concurrentes por cuenta para cerrar la ventana de ráfaga paralela.

---

### `AUD-05` · Ventana TOCTOU de DNS Rebinding y ausencia de revalidación DNS en reintentos del gateway (`HIGH`)
- **RNF asociado:** `RNF-09`.
- **Archivo y líneas exactas:**
  - `app/sources/gateway.py:277-307` (`validate_outbound_url` devuelve `(normalized_url, resolved_ips)`)
  - `app/sources/gateway.py:619-626, 658-683` (`validated_url, _resolved_ips = validate_outbound_url(...)` descarta `_resolved_ips` antes de `client.stream(current_method, current_url)`)
  - `app/sources/gateway.py:642-760` (bucle `for attempt in range(retries + 1)` no re-ejecuta `validate_outbound_url` en los reintentos)
- **Análisis técnico:**
  - `validate_outbound_url()` valida correctamente la allowlist de dominio y comprueba todas las IPs devueltas por `socket.getaddrinfo()`, pero `secure_request()` descarta deliberadamente el resultado `_resolved_ips` y pasa la URL con nombre de host a `httpx.AsyncClient.stream()`.
  - Como resultado, `httpcore`/`httpx` realiza una **segunda resolución DNS independiente** al abrir el socket TCP. Si el registro DNS de un dominio autorizado tiene TTL corto y cambia entre la validación y la conexión (o durante un reintento tras un fallo transitorio, donde ni siquiera se vuelve a llamar a `validate_outbound_url()`), la conexión saliente puede establecerse hacia una IP privada, loopback o de metadatos (`127.0.0.1`, `169.254.169.254`, `172.19.x.x`) sin disparar `SSRFBlockedError`.
- **Evidencia reproducible:**
  - Diagnóstico local instrumentando `socket.getaddrinfo` en `verinit-app` (1.ª llamada → `93.184.216.34`, 2.ª llamada → `127.0.0.1`):
    - Llamadas observadas: `[(1, 'www.datos.gov.co', 443), (2, b'www.datos.gov.co', 443)]`.
    - Resultado: `GatewayResponseError: Fallo de comunicacion con 'rues' tras 1 intento(s): ConnectError` (se intentó abrir conexión hacia `127.0.0.1:443` en lugar de bloquear con `SSRFBlockedError`).
  - Diagnóstico de reintento (`retries=1` ante HTTP `503`): `http_attempts=2`, `dns_validation_calls=1`.
  - Por qué pasó `make verify`: `tests/security/test_rnf_09_ssrf.py` emplea `httpx.MockTransport` y un `dns_resolver` fijo, evitando la capa de sockets real.
- **Remediación recomendada:**
  - Implementar un `AsyncNetworkBackend` personalizado en `httpcore` (inyectado en `httpx.AsyncHTTPTransport`) que fije (*pin*) la conexión TCP directamente a una de las IPs previamente validadas por `validate_outbound_url()`, preservando la cabecera `Host` y el parámetro `server_hostname` (SNI) para la verificación estricta del certificado TLS (`verify=True`).
  - Ejecutar la validación DNS (y el fijado de IP) en cada intento del bucle de reintentos y en cada salto de redirección.

---

### `AUD-06` · `httpx.AsyncClient` hereda configuración de proxy desde variables de entorno (`trust_env=True`) (`MEDIUM`)
- **RNF asociado:** `RNF-09`.
- **Archivo y líneas exactas:** `app/sources/gateway.py:644-650`.
- **Análisis técnico:**
  - `httpx.AsyncClient` es instanciado sin `trust_env=False`. Por defecto en `httpx`, `trust_env=True` lee `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY` y archivos `.netrc`.
  - Si alguna variable de proxy está presente o es inyectada en el entorno de ejecución, `httpx` enruta las peticiones HTTPS salientes a través del proxy definido **sin someter la dirección del proxy a `validate_outbound_url()` ni `is_ip_forbidden()`**, anulando el control de destino saliente.
- **Evidencia reproducible:**
  - Con `HTTPS_PROXY=http://127.0.0.1:1` dentro de `verinit-app`, `httpx.AsyncClient(follow_redirects=False, verify=True)` reportó `trust_env: True` y montó `pattern: https:// -> proxy_url: URL(scheme=b'http', host=b'127.0.0.1', port=1, target=b'/')`; `secure_request()` intentó conectarse a `127.0.0.1:1` (produciendo `ConnectError`) en lugar de bloquear o ignorar el proxy.
- **Remediación recomendada:**
  - Pasar explícitamente `trust_env=False` en `httpx.AsyncClient(...)` (`app/sources/gateway.py:644`) para garantizar que el gateway nunca obedezca proxies de entorno ni credenciales `.netrc` no auditadas.

---

### `AUD-07` · Propagación de cabecera `Authorization` y cuerpo `POST` en redirecciones entre hosts de una misma allowlist (`MEDIUM`)
- **RNF asociado:** `RNF-09` (confidencialidad de credenciales en tráfico saliente).
- **Archivo y líneas exactas:** `app/sources/gateway.py:51-56, 632-700`, `app/auth/oauth.py:272-334`.
- **Análisis técnico:**
  - Fuentes como `oauth_google` (3 hosts) y `oauth_github` (2 hosts: `github.com` y `api.github.com`) autorizan múltiples hosts bajo el mismo `source_name`.
  - En `secure_request()`, `req_headers` (que incluye `Authorization: Bearer <token>` en `app/auth/oauth.py:291, 320`) se asigna a nivel de instancia en `httpx.AsyncClient(..., headers=req_headers)`. Al seguir manualmente una redirección `301`/`302`/`307`/`308` hacia otro host de la misma allowlist, ni `Authorization` ni `Cookie` se eliminan; adicionalmente, ante un `307`/`308` sobre un `POST` (como el intercambio OAuth con `client_secret` y `code_verifier`), el cuerpo sensible se reenvía al nuevo host.
- **Evidencia reproducible:**
  - En simulación controlada en `verinit-app`, un `POST` con cabecera `Authorization` y cuerpo `data` a `https://api.github.com/user` redirigido con `307` hacia `https://github.com/login/oauth/access_token` conservó en el salto 1 `method='POST'`, `has_auth_header=True` y `body_len=26`.
- **Remediación recomendada:**
  - Pasar las cabeceras por solicitud (no globales en `AsyncClient`) y eliminar `Authorization`, `Proxy-Authorization` y `Cookie` siempre que cambie el origen `(esquema, host, puerto)` durante una redirección.
  - Deshabilitar redirecciones (`max_redirects=0`) para llamadas `POST` sensibles de intercambio OAuth (`secure_post_json` en `app/auth/oauth.py`).

---

### `AUD-08` · Eventos `SSRF_BLOCKED` desvinculados de la IP/actor originador (`LOW`)
- **RNF asociado:** `RNF-09` y `RNF-15`.
- **Archivo y líneas exactas:** `app/sources/gateway.py:419, 465` (`_persist_ssrf_blocked_event`).
- **Análisis técnico:**
  - Cuando el gateway bloquea una URL prohibida, registra `ip_address="internal-gateway"` y `user_id=None` tanto en `security_events` como en `audit_logs`, sin aceptar ni propagar el contexto de la petición HTTP que disparó la consulta. Esto impide atribuir incidentes SSRF a la IP/actor responsable en el panel SIEM (`get_flagged_ips()`).
- **Evidencia reproducible:**
  - Consulta de solo lectura sobre `security_events` en PostgreSQL: registros `id=216, 217, 218` con `event_type='SSRF_BLOCKED'`, `ip_address='internal-gateway'`, `path='gateway/rues'`.
- **Remediación recomendada:**
  - Propagar un `contextvars.ContextVar` (inicializado en un middleware/dependencia por petición con `client_ip` y `user_id`) para que `_persist_ssrf_blocked_event` conserve la IP y actor reales cuando la salida se origina en una petición de usuario, usando `"internal-scheduler"` solo para tareas programadas.

---

### `AUD-09` · Rutas `POST /api/*` autenticadas por cookie `verinit_session` omiten validación de token CSRF (`HIGH`)
- **RNF asociado:** `RNF-13` (criterio de aceptación: *"un POST sin token CSRF devuelve 403"*).
- **Archivo y líneas exactas:**
  - `app/auth/dependencies.py:117-129` (`extract_token_from_request` acepta la cookie `verinit_session` como fallback automático en `require_auth` y `require_admin`)
  - `app/api/admin_routes.py:270` (`POST /api/admin/audit/verify`), `402` (`POST /api/admin/users/{user_id}/deactivate`), `460` (`POST /api/admin/sources/sync`)
  - `app/api/auth_routes.py:1066` (`POST /api/auth/logout`), `1455` (`POST /api/auth/2fa/enroll/start`), `1477` (`POST /api/auth/2fa/enroll/confirm`)
  - `app/api/query_routes.py:436` (`POST /api/consulta`), `447` (`POST /api/reports/query`)
  - `app/api/page_routes.py:263` (`POST /api/notifications/read`)
  - `app/static/js/app.js:458` (el cliente envía `X-CSRF-Token` a `/api/consulta`, pero el servidor jamás lo valida)
- **Análisis técnico:**
  - Mientras los formularios HTML validan correctamente el token sincronizado mediante `validate_html_csrf()`, todos los endpoints `POST /api/*` protegidos aceptan la cookie de sesión `verinit_session` sin exigir cabecera `X-CSRF-Token`.
  - Particularmente crítico resulta el conjunto de 5 endpoints **sin cuerpo JSON requerido** (`POST /api/admin/users/{user_id}/deactivate`, `POST /api/admin/sources/sync`, `POST /api/admin/audit/verify`, `POST /api/auth/2fa/enroll/start`, `POST /api/auth/logout`, `POST /api/notifications/read`), que aceptan peticiones simples `application/x-www-form-urlencoded` (sin preflight CORS).
  - Aunque `SameSite=Lax` mitiga peticiones `POST` cross-site en navegadores modernos, no constituye defensa en profundidad frente a subdominios comprometidos del mismo sitio (*same-site*), clientes legados o entornos donde el criterio exige validación explícita de token CSRF en todo `POST` autenticado por cookie.
- **Evidencia reproducible:**
  - Verificación en vivo contra `https://127.0.0.1` usando exclusivamente la cookie `verinit_session` (sin cabecera `Authorization` ni `X-CSRF-Token`, con `Content-Type: application/x-www-form-urlencoded`):
    - `POST /logout` (HTML) → **`403 Forbidden`** (control correcto).
    - `POST /api/auth/logout` (API, misma cookie) → **`200 OK {"status":"logged_out"}`** (sesión revocada sin validación CSRF).
  - Por qué pasó `make verify`: `tests/security/test_rnf_13_xss_csrf.py:88-110` solo probó los formularios HTML (`/login`, `/consulta`, `/logout`), no los endpoints `/api/*` autenticados por cookie.
- **Remediación recomendada:**
  1. En `require_auth` y `require_admin` (o mediante una dependencia común para métodos mutadores `POST`/`PUT`/`PATCH`/`DELETE`), distinguir si la autenticación provino de `Authorization: Bearer` o de la cookie `verinit_session`: **cuando la sesión provenga de la cookie y el método no sea seguro (`GET`/`HEAD`/`OPTIONS`), exigir obligatoriamente `X-CSRF-Token` coincidente con `claims["csrf"]`** (retornando `403` si falta o no coincide).
  2. Como alternativa aún más estricta para endpoints administrativos (`/api/admin/*`), aceptar exclusivamente `Authorization: Bearer` (o exigir doble verificación cookie + `X-CSRF-Token`).
  3. Añadir pruebas automatizadas en `tests/security/test_rnf_13_xss_csrf.py` que verifiquen `403` ante `POST /api/*` autenticados solo por cookie sin `X-CSRF-Token`.

---

### `AUD-10` · Respuestas de error generadas por el borde Nginx/WAF omiten `Content-Security-Policy` y emiten `Content-Type: text/html` para payload JSON (`LOW`)
- **RNF asociado:** `RNF-13` (y `RNF-12` / `RNF-19`).
- **Archivo y líneas exactas:** `nginx/default.conf.template:55-59, 86-91`.
- **Análisis técnico:**
  - Nginx define en el bloque `server` las cabeceras `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` y `Permissions-Policy` con `always`, pero delega `Content-Security-Policy` y `Cache-Control: no-store` únicamente al middleware de FastAPI (`app/main.py:47-54`). En consecuencia, toda respuesta emitida directamente por Nginx (bloqueos `403` del WAF, `413` por cuerpo >1 MB, `502`/`504`) carece de CSP.
  - Adicionalmente, `location = /waf_blocked.html` usa `default_type application/json;`, pero como el URI interno termina en `.html`, Nginx aplica su tabla MIME y emite `Content-Type: text/html` para un cuerpo JSON.
  - Como mejora adicional de endurecimiento de cookies (`INFO`), las cookies `verinit_session`, `verinit_csrf` y `verinit_oauth_bind` cumplen `HttpOnly`, `Secure`, `SameSite=Lax` y `Path=/`, por lo que podrían adoptar el prefijo `__Host-` para prevenir ataques de fijación de cookies desde subdominios.
- **Evidencia reproducible:**
  - Una petición bloqueada por el WAF en `https://127.0.0.1` devolvió `HTTP/2 403`, `content-type: text/html`, sin `content-security-policy` ni `cache-control`, con cuerpo `{"detail":"Solicitud bloqueada por el firewall de aplicaciones web (WAF)."}`.
- **Remediación recomendada:**
  - En `nginx/default.conf.template`, renombrar el location interno a `location = /waf_blocked` (sin extensión `.html`) para que `default_type application/json;` surta efecto real, y añadir `add_header Content-Security-Policy "default-src 'none'; frame-ancestors 'none'" always;` y `add_header Cache-Control "no-store" always;` en respuestas de error del borde (respetando la CSP de aplicación en `location /`).

---

## 4. Veredicto independiente

La base técnica de VeriNIT es sólida en diseño arquitectónico: la segmentación de redes Docker (`edge`/`data`), el cifrado autenticado en reposo, el autoescape de plantillas Jinja2, la sanitización de PDF, la allowlist centralizada en `gateway.py` y el escáner automático del Authentication Enforcer demuestran disciplina de ingeniería de seguridad.

Sin embargo, la auditoría independiente demostró que **el 100% en verde de `make verify` oculta brechas reales en la integración de borde y en supuestos de ejecución real** en los tres RNF evaluados:

| RNF auditado | Madurez observada | Controles que resistieron | Brecha principal detectada |
|---|---|---|---|
| **RNF-04** (Bloqueo por intentos fallidos) | **Parcial / Requiere corrección prioritaria** | Bloqueo de cuenta (5 intentos), desbloqueo temporal (15 min), auditoría `ACCOUNT_LOCKED`/`IP_LOCKED`, fail-secure ante caída de Redis. | **Falla crítica de integración de borde (`AUD-01`)**: `uvicorn --forwarded-allow-ips=*` + `$proxy_add_x_forwarded_for` + `get_client_ip()` permite falsificar IPs públicas y evadir el bloqueo por IP; además `DEMO_OUTBOX=true`, `local_idp` en producción (`AUD-02`), CAPTCHA SVG en texto plano (`AUD-03`) y Redis `allkeys-lru` (`AUD-04`) debilitan la resiliencia real. |
| **RNF-09** (Anti-SSRF y gateway de salida) | **Media-Alta / Brechas en capa de transporte** | Allowlist estricta por fuente, solo HTTPS/443, bloqueo de IPs privadas/loopback/metadatos/CGNAT/IPv6 mapeadas, `defusedxml`, punto único de salida sin `requests`/`httpx` fuera del gateway. | **DNS Rebinding TOCTOU (`AUD-05`)**: `_resolved_ips` se descarta antes de conectar con `httpx` y no se revalida en reintentos; además `trust_env=True` (`AUD-06`) hereda proxies del entorno y las redirecciones multihost conservan `Authorization`/`POST` (`AUD-07`). |
| **RNF-13** (XSS, CSRF y cookies seguras) | **Media / Asimetría HTML vs. API** | Escape XSS en HTML y PDF, ausencia de `|safe`, validación de esquema `http(s)://` en enlaces, CSP estricta sin `unsafe-inline` en la app, cookies con `HttpOnly`+`Secure`+`SameSite=Lax`, CSRF sólido en formularios HTML. | **Bypass de validación CSRF en `/api/*` (`AUD-09`)**: los endpoints `POST /api/*` aceptan la cookie `verinit_session` sin exigir `X-CSRF-Token` (incluyendo rutas administrativas sin cuerpo JSON); además las respuestas de error del borde Nginx omiten CSP y envían `text/html` (`AUD-10`). |

### Prioridad recomendada de remediación (para Fase 5 — Laboratorio)
1. **Inmediato (Alta):** Corregir `AUD-01` (cadena `X-Forwarded-For` en Nginx/Uvicorn/FastAPI), `AUD-09` (exigir `X-CSRF-Token` cuando `require_auth`/`require_admin` autentican vía cookie), `AUD-02` (desactivar `DEMO_OUTBOX` y `local_idp` en `APP_ENV=production` y validar bloqueo en OAuth) y `AUD-05` (fijado de IP validada en transporte HTTP/TLS del gateway + revalidación en reintentos).
2. **Corto plazo (Media):** Corregir `AUD-06` (`trust_env=False`), `AUD-07` (limpieza de cabeceras sensibles y `max_redirects=0` en OAuth POST), `AUD-03` (endurecer renderizado del CAPTCHA) y `AUD-04` (separar política `noeviction` en Redis para estado de seguridad y cerrar ventana TOCTOU de lockout).
3. **Mejora defensiva (Baja):** Corregir `AUD-08` (propagar IP real a eventos `SSRF_BLOCKED`) y `AUD-10` (corregir MIME y añadir CSP en respuestas de error del borde Nginx).
