# PLAN.md — Proyecto Final: Criptografía y Seguridad de la Información

> Instrucciones para el agente. Lee todo este archivo antes de escribir código.
> Trabaja por fases, en orden. No pases a la siguiente fase sin cumplir el checkpoint de la actual.

## 1. Contexto

**Sistema (objeto de estudio):** plataforma de informes de riesgo empresarial por NIT (OSINT).
El usuario autenticado ingresa un NIT colombiano; el sistema consulta fuentes públicas, normaliza los resultados y devuelve un informe con semáforo 🟢🟡🔴. Cada alerta muestra **fuente y fecha**. El informe es informativo, no una calificación legal.

**Lo que evalúa el curso (por esto existe el proyecto):**
1. Proponer un sistema ✅ (este)
2. Proponer un conjunto de RNF de seguridad
3. Diseñar casos de prueba de seguridad que verifiquen cada RNF
4. Implementar los RNF
5. Ejecutar los casos de prueba (manual o automatizado)
6. Laboratorio de hacking ético (SO, red, base de datos)
7. Exposición corta

> **Dos objetivos, en este orden de prioridad cuando haya conflicto:**
> 1. Cumplir los lineamientos (RNF + pruebas + laboratorio + exposición). Es lo que se evalúa.
> 2. Que el producto funcione bien de verdad: informes confiables, rápidos y útiles.
>
> Hay tiempo y presupuesto de agente de sobra, así que NO se recorta el producto por pereza. Pero cada fuente o función nueva amplía la superficie de ataque, así que **nada se da por terminado sin su control de seguridad y su prueba**.

## 2. Stack y arquitectura

**Todo en Python, un solo monolito modular** (un único servicio de aplicación, sin microservicios).

- **App:** FastAPI + plantillas Jinja2 para la interfaz (sin frontend separado, sin Node).
- **Datos:** PostgreSQL (lo necesita el laboratorio de BD) y Redis (caché, rate limiting, bloqueo y revocación de sesiones).
- **Tareas en segundo plano:** dentro del mismo proceso (`asyncio` + APScheduler para la sincronización de listas). Sin RabbitMQ ni Celery.
- **Borde:** Nginx como reverse proxy con TLS y WAF (ModSecurity + OWASP Core Rule Set). Se usa la imagen oficial `owasp/modsecurity-crs` en su variante nginx: **verifica la versión vigente y fíjala**.
- **Docker Compose con 4 contenedores:** `app`, `db`, `redis`, `nginx` (con WAF).
- **Criptografía:** librerías `cryptography` (AES-GCM) y `argon2-cffi`. Prohibido implementar algoritmos a mano.
- **Pruebas:** pytest. No agregues otras tecnologías sin preguntar.

**Patrones de diseño:** monolito modular en capas (api → servicios → repositorios), Adapter por fuente, pipeline recolectar → normalizar → puntuar, cache-aside, circuit breaker.

## 2b. Patrones arquitectónicos de seguridad (del curso de Arquitectura de Software)

Los cuatro primeros vienen de las diapositivas "Architectural Patterns for Security"; los demás los agregué porque este sistema los necesita.

```
Internet ──443──▶ [ nginx: TLS + WAF + reverse proxy ] ──red edge──▶ [ app FastAPI ] ──red data (interna)──▶ [ db ] [ redis ]
   (Secure Channel + WAF + Reverse Proxy)                              (Network Segmentation: db y redis sin salida ni acceso externo)
                                                                        └─▶ Gateway de salida ─▶ fuentes externas (allowlist)
```

| Patrón | Táctica asociada | Cómo se implementa aquí | RNF |
|---|---|---|---|
| **Secure Channel** | Encrypt Data | TLS 1.2+ en Nginx, HTTP→HTTPS, HSTS. Cliente de salida verifica certificados | RNF-06 |
| **Reverse Proxy** | Limit Access | Nginx es la única entrada. `app` no publica puertos. Límite de tamaño de cuerpo, timeouts, `server_tokens off`, cabeceras de seguridad | RNF-18 |
| **Network Segmentation** | Limit Access, Separate Entities | Dos redes Docker: `edge` (nginx, app) y `data` (`internal: true`: app, db, redis). Nginx no puede alcanzar db ni redis; db y redis no tienen salida a internet | RNF-18 |
| **WAF** | Detect Service Denial, Detect Intrusion | ModSecurity + OWASP CRS delante de la app. Empieza en modo `DetectionOnly`, ajusta falsos positivos y pasa a bloqueo | RNF-19 |
| Gateway de salida (egress) | Limit Access | Cliente HTTP seguro como único acceso a internet (allowlist, anti-SSRF) | RNF-09 |
| Authentication Enforcer | Authenticate / Authorize Actors | Dependencia de FastAPI que toda ruta protegida debe usar; rutas sin ella fallan una prueba automática | RNF-02, 11 |
| Audit Logger | Maintain Audit Trail | Servicio único de auditoría, tabla append-only | RNF-07 |
| Fail-secure | Resist Attacks | Ante error o duda se deniega o se marca ⚪, nunca se aprueba | RNF-02, 17 |

## 2c. Tácticas de seguridad y su cobertura (taxonomía del curso)

Todas las tácticas del árbol quedan cubiertas por al menos un RNF.

| Categoría | Táctica | RNF |
|---|---|---|
| **Detect Attacks** | Detect Intrusion | RNF-15, 19 |
| | Detect Service Denial | RNF-08, 19 |
| | Verify Message Integrity | RNF-16 |
| | Detect Message Delay | RNF-17 |
| **Resist Attacks** | Identify Actors | RNF-02, 07 |
| | Authenticate Actor | RNF-02, 03, 05, 10 |
| | Authorize Actors | RNF-11 |
| | Limit Access | RNF-09, 18 |
| | Limit Exposure | RNF-12, 18 |
| | Encrypt Data | RNF-05, 06, 23 |
| | Separate Entities | RNF-18 |
| | Change Default Settings | RNF-12 |
| **React to Attacks** | Revoke Access | RNF-20 |
| | Lock Computer | RNF-04 |
| | Inform Actors | RNF-21 |
| **Recover from Attacks** | Maintain Audit Trail | RNF-07 |
| | Restore | RNF-22 |

Además: RNF-01, 13 y 14 cubren validación de entrada, XSS/CSRF y cadena de suministro (OWASP Top 10).

## 3. Alcance funcional

### Núcleo (obligatorio)
- Registro/login de usuarios, formulario de consulta por NIT, historial propio.
- Interfaz común de fuentes: `fetch(nit) -> ResultadoFuente` (alertas, estado, timestamp). Permite simularlas en pruebas.
- Semáforo con reglas documentadas.

### Calidad del producto (hacer bien, no solo mínimo)
- **Fuentes por niveles:** Nivel 1 = datos abiertos con API (datos.gov.co, listas sancionatorias internacionales). Nivel 2 = fuentes oficiales sin API, solo si no exigen captcha ni violan sus términos. Empieza con 3 a 5 fuentes sólidas; **verifica qué está disponible hoy** antes de elegir y descarta las que exigen captcha.
- **Consulta en paralelo y asíncrona** con timeouts por fuente, reintentos con backoff y circuit breaker. Si una fuente cae, el informe sale igual.
- **Regla clave del semáforo:** 🟢 significa "consultado y sin hallazgos". Una fuente caída o sin respuesta es ⚪ "no verificado", **nunca** 🟢. Un falso verde es peor que no tener informe.
- **Explicabilidad:** cada alerta muestra fuente, fecha de consulta, enlace a la fuente original y la regla que la disparó.
- **Caché en Redis** con TTL por fuente, mostrando la fecha del dato.
- **Resolución de entidad:** validar NIT, mostrar razón social y estado, y avisar cuando haya coincidencias por nombre (homónimos) en lugar de afirmarlas.
- **Exportar informe a PDF** (con aviso legal y fecha de generación).
- **Consultas lentas en segundo plano:** tarea asíncrona dentro de la app, con el estado del informe por polling (sin broker externo).
- **UI clara (Jinja2):** estado de cada fuente (✅ consultada, ⚪ no disponible), semáforo global y detalle desplegable.
- **Tests de integración del scoring** con fuentes simuladas (casos verde, amarillo, rojo, fuente caída).

### Backlog (solo si sobra tiempo, y con su RNF)
Monitoreo de un NIT con alertas por cambio, comparación de dos empresas, API pública con API keys (nada de microservicios).

**Fuera de alcance:** evadir captchas, scraping que viole términos de uso, datos privados o no públicos, ML.

## 3b. Capa de recolección de datos (fuentes)

```
Consulta(NIT) → Orquestador → Adaptadores de fuente → Cliente HTTP seguro → Internet
                     ↓                    ↓
                 Caché Redis      Normalizador → Alertas → Scoring → Informe
```

**Dos modos de obtener datos (elegir por fuente):**
1. **Sincronización periódica (preferido para listas):** un job descarga la lista completa (ej. listas sancionatorias en archivos descargables), la valida y la guarda en PostgreSQL. La consulta por NIT es local: rápida, estable y sin salir a internet en cada petición.
2. **Consulta en vivo (para APIs de datos abiertos):** el adaptador llama a la API con el NIT, con timeout y caché.
3. Scraping HTML solo como último recurso, únicamente si no hay captcha y los términos de uso lo permiten.

**Contrato de cada adaptador:** `fetch(nit) -> ResultadoFuente { estado: ok|sin_hallazgos|no_disponible, alertas[], consultado_en, url_fuente }`. Cada adaptador solo conoce su dominio y su formato; el scoring nunca ve datos crudos.

**Cliente HTTP seguro (único punto de salida a internet):**
- Allowlist de dominios por fuente; cualquier otro destino se bloquea y se registra.
- Resuelve el DNS y rechaza IPs privadas, loopback y de metadatos; revalida en cada redirect.
- Timeout, límite de tamaño de respuesta y verificación de `Content-Type`.
- Parseo seguro de lo recibido (`defusedxml`, sin `eval`, validación con esquemas). La respuesta de una fuente es **entrada no confiable**.

**Resiliencia:** reintentos con backoff, circuit breaker por fuente, caché con TTL por fuente y degradación elegante (fuente caída = ⚪, informe sale igual).

**Verificación obligatoria:** antes de implementar cada fuente, el agente confirma que hoy es accesible (endpoint, formato, límites, términos de uso) y lo deja anotado en `docs/fuentes.md`.

## 4. RNF de seguridad (explícitos y verificables)

**Cómo leer cada RNF:** *Enunciado* (qué debe cumplir) · *Criterio de aceptación* (condición objetiva de aprobado/reprobado) · *Verificación* (prueba o herramienta y dónde queda la evidencia).
Los valores numéricos van en `app/core/config.py` y se pueden ajustar, pero la prueba debe leerlos de ahí.

**Prioridad:** 🔴 núcleo (obligatorio) · 🟠 importante · 🟡 deseable. Si el tiempo aprieta, no se deja caer ningún 🔴.

### Entrada y aplicación

**RNF-01 · Validación de entrada** 🔴 (OWASP A03)
- *Enunciado:* todo dato externo se valida en el borde; el NIT solo se acepta con formato y dígito de verificación válidos; las consultas a BD son parametrizadas.
- *Criterio:* payloads SQLi, XSS, cadenas de más de 1000 caracteres, nulos y unicode en el NIT y demás campos devuelven 422 y nunca 500; `sqlmap` no encuentra inyección en ningún endpoint.
- *Verificación:* `tests/security/test_rnf_01_input.py`; `sqlmap` → `evidence/rnf01_sqlmap.txt`.

**RNF-13 · XSS, CSRF y cookies seguras** 🟠 (OWASP A03, A05)
- *Enunciado:* los datos de fuentes externas se escapan al mostrarlos y al generar el PDF; los formularios llevan token CSRF; las cookies son seguras.
- *Criterio:* una alerta simulada con `<script>` se renderiza escapada; un POST sin token CSRF devuelve 403; la cookie de sesión tiene `HttpOnly`, `Secure` y `SameSite`; hay CSP sin `unsafe-inline` para scripts.
- *Verificación:* `tests/security/test_rnf_13_xss_csrf.py`.

**RNF-11 · Autorización y control de acceso** 🔴 (OWASP A01)
- *Enunciado:* un usuario solo accede a sus propios informes e historial; toda ruta protegida pasa por el Authentication Enforcer.
- *Criterio:* el usuario A pidiendo un recurso del usuario B recibe 403 o 404 (IDOR); un test recorre todas las rutas registradas y falla si una no pública no exige autenticación.
- *Verificación:* `tests/security/test_rnf_11_access.py`.

### Autenticación y sesión

**RNF-02 · Autenticación fuerte con 2FA** 🔴
- *Enunciado:* todo acceso a informes exige contraseña y TOTP. Cada actor tiene identidad única.
- *Criterio:* login sin código, con código incorrecto o con un código ya usado en la misma ventana → rechazado; acceso a un informe sin sesión completa → 401. Contraseñas de mínimo 12 caracteres.
- *Verificación:* `tests/security/test_rnf_02_auth.py`.

**RNF-03 · Tokens con expiración** 🟠
- *Enunciado:* los tokens de sesión expiran; los de cambio de clave son de un solo uso y vencen.
- *Criterio:* token de acceso de 15 minutos: vencido → 401; token de reset de 15 minutos: reutilizado o vencido → rechazado; el token de reset se guarda hasheado.
- *Verificación:* `tests/security/test_rnf_03_tokens.py` (con reloj simulado).

**RNF-04 · Bloqueo por intentos fallidos** 🔴 (Lock Computer)
- *Enunciado:* tras 5 intentos fallidos la cuenta se bloquea temporalmente; también hay límite por IP.
- *Criterio:* en 6 intentos con clave incorrecta, el sexto es rechazado aunque se envíe la clave correcta; el bloqueo se levanta a los 15 minutos (no es permanente); 20 intentos fallidos desde una IP contra distintos usuarios bloquean la IP; cada bloqueo queda en auditoría.
- *Verificación:* `tests/security/test_rnf_04_lockout.py`; script de fuerza bruta → `evidence/rnf04_bruteforce.txt`.

**RNF-05 · Almacenamiento seguro de credenciales y secretos** 🔴
- *Enunciado:* las contraseñas se guardan con hash fuerte; los secretos no están en el código ni en el repositorio.
- *Criterio:* en la BD no hay texto plano ni hashes rápidos (solo argon2id o bcrypt); `gitleaks` o `git grep` sin secretos; `.env` está en `.gitignore`.
- *Verificación:* `tests/security/test_rnf_05_secrets.py`; `gitleaks` → `evidence/rnf05_gitleaks.txt`.

**RNF-23 · Cifrado de datos en reposo** 🔴 (Encrypt Data)
- *Enunciado:* los datos sensibles guardados en la BD y en los respaldos se cifran con cifrado autenticado a nivel de aplicación; las claves viven fuera de la BD y del repositorio y pueden rotarse.
- *Qué se cifra (y qué no):*
  - **Secreto TOTP** de cada usuario (debe poder leerse, así que se cifra, no se hashea).
  - **NIT consultado** en auditoría e historial (revela qué investiga cada usuario) y el **informe guardado** (puede incluir datos de personas naturales, como representantes legales).
  - **Respaldos** de la BD.
  - No se cifra lo público ni lo que se hashea: las contraseñas siguen con argon2id (RNF-05).
- *Algoritmo y diseño:* **AES-256-GCM** (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`), nonce aleatorio de 12 bytes único por cifrado, y datos asociados (AAD) con tabla, columna e id de fila. Formato guardado: `key_id | nonce | ciphertext+tag`. Clave maestra desde variable de entorno o archivo secreto (nunca en BD ni repo); el `key_id` permite rotar. Para buscar por NIT sin descifrar todo, un **blind index**: `HMAC-SHA256(clave_indice, nit)` con una clave distinta de la de cifrado.
- *Criterio:*
  - Leer las columnas sensibles con `psql` directo muestra bytes ilegibles y no el valor original.
  - Cifrar el mismo texto 1000 veces produce 1000 nonces y textos cifrados distintos.
  - Alterar un solo byte del texto cifrado hace fallar el descifrado (autenticación); copiarlo a otra fila (AAD distinta) también falla.
  - Un dato cifrado con la clave `v1` se sigue leyendo después de agregar `v2` y puede re-cifrarse.
  - Ni el volcado de la BD ni el respaldo contienen NITs, secretos TOTP ni informes en texto plano (`grep`).
  - La clave maestra no aparece en la BD, el repo ni los logs.
- *Verificación:* `tests/security/test_rnf_23_encryption.py`; `grep` sobre el volcado → `evidence/rnf23_dump_grep.txt`.

**RNF-10 · Captcha** 🟡
- *Enunciado:* el registro y el login públicos exigen captcha.
- *Criterio:* registro sin token de captcha válido → rechazado (en pruebas se usa el modo de test del proveedor).
- *Verificación:* `tests/security/test_rnf_10_captcha.py`.

**RNF-20 · Revocación de acceso** 🟠 (Revoke Access)
- *Enunciado:* una sesión o un usuario pueden revocarse y el efecto es inmediato.
- *Criterio:* tras logout o tras desactivar al usuario, el token anterior (aún sin vencer) devuelve 401 en menos de 5 segundos; la revocación usa una lista en Redis.
- *Verificación:* `tests/security/test_rnf_20_revoke.py`.

**RNF-21 · Informar al actor** 🟡 (Inform Actors)
- *Enunciado:* el usuario y el administrador reciben aviso de eventos de seguridad relevantes.
- *Criterio:* tras un bloqueo o un login desde una IP nueva, el usuario ve un aviso en la app en su siguiente acceso; el administrador ve los eventos críticos en un panel o log de alertas. (No se exige correo.)
- *Verificación:* `tests/security/test_rnf_21_notify.py`.

### Red, borde y abuso

**RNF-06 · Canal seguro (cifrado en tránsito)** 🔴 (Secure Channel · Encrypt Data)
- *Enunciado:* todo el tráfico externo viaja por TLS.
- *Criterio:* `http://` responde 301 a `https://`; solo TLS 1.2 o 1.3; HSTS con `max-age` de al menos 15552000; sin cifrados débiles.
- *Verificación:* `testssl.sh` → `evidence/rnf06_testssl.txt`; `tests/security/test_rnf_06_tls.py`.

**RNF-18 · Reverse proxy y segmentación de red** 🔴 (Reverse Proxy · Network Segmentation · Limit Access · Separate Entities)
- *Enunciado:* Nginx es la única entrada y las capas de datos están aisladas.
- *Criterio:* desde fuera del host solo responden los puertos 80 y 443; `app`, `db` y `redis` no publican puertos; desde el contenedor `nginx` no se alcanza `db:5432` ni `redis:6379`; los contenedores `db` y `redis` no tienen salida a internet; la respuesta no revela versiones (`server_tokens off`); cuerpo máximo de 1 MB.
- *Verificación:* `nmap` → `evidence/rnf18_nmap.txt`; `tests/security/test_rnf_18_network.py` (usa `docker compose exec` para probar conectividad entre redes).

**RNF-19 · WAF** 🔴 (WAF · Detect Service Denial · Detect Intrusion)
- *Enunciado:* un WAF filtra tráfico malicioso antes de llegar a la app.
- *Criterio:* en modo bloqueo, payloads típicos de SQLi, XSS y path traversal enviados por el puerto 443 reciben 403 y quedan en el log del WAF; el tráfico legítimo (NIT válido) pasa. Defensa en profundidad: esos mismos payloads, enviados directamente a la app saltándose el WAF, **también** son rechazados por RNF-01.
- *Verificación:* `tests/security/test_rnf_19_waf.py`; log del WAF → `evidence/rnf19_waf.log`.

**RNF-08 · Resistencia a abuso y denegación de servicio** 🔴 (Detect Service Denial)
- *Enunciado:* el sistema soporta ráfagas y abuso sin caerse.
- *Criterio:* más de 10 consultas por minuto por usuario o más de 60 por minuto por IP → 429; timeouts de 10 s por fuente; máximo de 5 consultas concurrentes a fuentes externas; durante una carga de 100 solicitudes concurrentes `/health` sigue respondiendo.
- *Verificación:* `tests/security/test_rnf_08_dos.py`; `locust` o `hey` → `evidence/rnf08_load.txt`.

**RNF-09 · Anti-SSRF y gateway de salida** 🔴 (Limit Access)
- *Enunciado:* las peticiones salientes solo van a destinos autorizados.
- *Criterio:* URL o redirect hacia `127.0.0.1`, `169.254.169.254`, `10.0.0.0/8`, `localhost` o un dominio fuera de la allowlist → bloqueado y registrado; DNS que resuelve a IP privada → bloqueado; una búsqueda del código con `grep` no encuentra `requests` ni `httpx` fuera del cliente seguro.
- *Verificación:* `tests/security/test_rnf_09_ssrf.py` (incluye prueba estática del `grep`).

### Detección, integridad y frescura

**RNF-15 · Detección de intrusión** 🟠 (Detect Intrusion)
- *Enunciado:* los patrones de ataque generan eventos de seguridad consultables.
- *Criterio:* se registran como evento (`security_events`) los intentos de SSRF bloqueados, los bloqueos de cuenta, las ráfagas de 429 y los rechazos del WAF; una regla simple marca como alerta a una IP con más de 10 eventos en 5 minutos.
- *Verificación:* `tests/security/test_rnf_15_events.py`.

**RNF-16 · Integridad de mensajes y datos** 🟠 (Verify Message Integrity)
- *Enunciado:* se detecta la manipulación de datos críticos.
- *Criterio:* una lista descargada con checksum distinto del esperado, formato inválido o tamaño anómalo se rechaza y no reemplaza a la última válida; los tokens firmados alterados → 401; cada registro de auditoría encadena el hash del anterior y una prueba detecta si se modifica uno.
- *Verificación:* `tests/security/test_rnf_16_integrity.py`.

**RNF-17 · Detección de retraso y reutilización** 🟡 (Detect Message Delay)
- *Enunciado:* se rechazan mensajes viejos o repetidos y se avisa de datos desactualizados.
- *Criterio:* TOTP aceptado solo en ventana de ±1 paso; token reutilizado (replay) → rechazado; dato de una fuente más antiguo que su TTL máximo se muestra como ⚪ "desactualizado", nunca como 🟢.
- *Verificación:* `tests/security/test_rnf_17_freshness.py` (con reloj simulado).

### Configuración, auditoría y recuperación

**RNF-12 · Configuración segura por defecto** 🟠 (Limit Exposure · Change Default Settings)
- *Enunciado:* nada queda con valores por defecto inseguros.
- *Criterio:* sin credenciales por defecto; `/docs`, `/redoc` y `/openapi.json` deshabilitados fuera de desarrollo; `debug` apagado; errores genéricos sin stack trace; CORS restringido; cabeceras `X-Content-Type-Options`, `X-Frame-Options` o CSP `frame-ancestors`, `Referrer-Policy`; contenedores sin root.
- *Verificación:* `tests/security/test_rnf_12_config.py`; `zap-baseline` sin hallazgos altos → `evidence/rnf12_zap.html`.

**RNF-07 · Auditoría** 🔴 (Maintain Audit Trail)
- *Enunciado:* cada consulta y evento de seguridad queda registrado y no puede alterarse desde la app.
- *Criterio:* cada consulta registra usuario, NIT, IP, timestamp y resultado; el rol de BD de la app no tiene `UPDATE` ni `DELETE` sobre la tabla de auditoría (el intento falla); no se guardan contraseñas ni tokens en los logs.
- *Verificación:* `tests/security/test_rnf_07_audit.py`.

**RNF-14 · Dependencias e imágenes sin vulnerabilidades altas** 🟡 (OWASP A06)
- *Enunciado:* la cadena de suministro está controlada.
- *Criterio:* `pip-audit` y `trivy` sin hallazgos altos o críticos, o con excepción justificada por escrito; versiones fijadas.
- *Verificación:* `evidence/rnf14_pipaudit.txt`, `evidence/rnf14_trivy.txt`.

**RNF-22 · Respaldo y restauración** 🟡 (Restore)
- *Enunciado:* los datos pueden recuperarse tras un incidente.
- *Criterio:* `make backup` genera un volcado de PostgreSQL **cifrado** (RNF-23); `make restore` lo restaura en una BD limpia y un test confirma que usuarios y auditoría coinciden; el procedimiento queda en `docs/recuperacion.md`.
- *Verificación:* `tests/security/test_rnf_22_restore.py`.

## 4b. Cómo se evalúa que todo está bien

Para que la evaluación sea objetiva y no dependa de lo que el agente *diga*:

1. **Cada prueba lleva marca de RNF:** `@pytest.mark.rnf("RNF-04")`. Sin marca, no cuenta.
2. **`make verify`** ejecuta todas las pruebas marcadas y genera `docs/rnf_report.md` con una fila por RNF: ✅ / ❌ / ⏳, pruebas pasadas y falladas, y enlaces a la evidencia.
3. **`make audit`** levanta el entorno y ejecuta las herramientas (`nmap`, `testssl.sh`, `sqlmap`, `zap-baseline`, `trivy`, `pip-audit`, `gitleaks`) **solo contra el entorno local**, guardando la salida en `evidence/`.
4. **Regla de evidencia:** un RNF solo se marca ✅ si hay prueba verde **y** (cuando el RNF lo pide) archivo en `evidence/`. Si falla, queda ❌ con la causa; nunca se debilita la prueba para que pase.
5. **Matriz de cobertura:** el informe también muestra la tabla de tácticas (sección 2c) y marca cualquier táctica sin RNF en verde.
6. **Revisión independiente al final:** en una sesión nueva, el agente actúa como auditor: lee solo este archivo y el repo, intenta romper 3 RNF a su elección y reporta. Los hallazgos entran al laboratorio (Fase 5).

**Definición de terminado (todo el proyecto):** todos los RNF 🔴 en ✅ · RNF 🟠 en ✅ o con excepción justificada · `docs/rnf_report.md` generado · `docs/laboratorio.md` con hallazgos antes/después · cero secretos en el repo.

## 5. Fases y checkpoints

### Fase 0 — Cimientos y borde seguro
- Estructura del repo, `docker-compose.yml` con redes `edge` y `data` (interna), Nginx con TLS autofirmado y WAF en `DetectionOnly`, `.env.example`.
- `Makefile` con `up`, `test`, `verify`, `audit`, `backup`, `restore`. Marca `rnf` registrada en pytest.
- RNF cubiertos de entrada: 06, 18, 19 (en detección).
- ✅ **Checkpoint:** `make up` levanta todo; `/health` responde por HTTPS vía Nginx; `app`, `db` y `redis` no publican puertos.

### Fase 1 — Núcleo funcional
- Modelo de usuarios, validador de NIT, interfaz de fuentes, 2 fuentes reales + 1 simulada, semáforo con estado ⚪.
- ✅ **Checkpoint:** consulta de un NIT de prueba devuelve informe con fuente, fecha y estado por fuente.

### Fase 2 — Identidad, sesión y cifrado (RNF-02, 03, 04, 05, 10, 20, 21, 23)
- Registro, login con TOTP, expiración, bloqueo, hash, revocación, avisos y módulo de cifrado de campos (`app/core/crypto.py`).
- ✅ **Checkpoint:** `make verify` en verde para esos RNF.

### Fase 3 — Aplicación y abuso (RNF-01, 08, 09, 11, 12, 13, 15, 17)
- Validación, rate limiting, anti-SSRF, autorización, configuración segura, XSS/CSRF, eventos de seguridad, frescura.
- ✅ **Checkpoint:** `make verify` en verde; `sqlmap` sin hallazgos contra `/consulta`.

### Fase 4 — Borde, integridad y recuperación (RNF-06, 07, 16, 18, 19, 22)
- WAF pasa a modo bloqueo con falsos positivos ajustados, auditoría append-only con cadena de hashes, verificación de integridad de listas, respaldo y restauración.
- ✅ **Checkpoint:** `make verify` en verde; `testssl.sh` y `nmap` ejecutados.

### Fase 4b — Calidad del producto
- Resto de fuentes, consulta paralela con timeouts y circuit breaker, caché, tareas en segundo plano, PDF, UI pulida, tests del scoring.
- Cada fuente nueva pasa por el gateway de salida y suma su caso a RNF-09 antes de mezclarse.
- ✅ **Checkpoint:** demo completa de punta a punta con un NIT real y con una fuente caída simulada.

### Fase 5 — Laboratorio de hacking ético
Contra **nuestro propio entorno en Docker**, nunca contra terceros:
- **Red:** `nmap` (solo 80/443 públicos); intento de alcanzar `db` y `redis` desde fuera y desde `nginx` (valida segmentación).
- **Aplicación y WAF:** OWASP ZAP baseline, `sqlmap`, fuerza bruta con `hydra` o script; payloads con el WAF activo y saltándolo.
- **Base de datos:** no accesible desde fuera; rol de la app con privilegios mínimos; auditoría no modificable.
- **SO y contenedores:** usuario no root, imagen mínima, `trivy`.
- Para cada hallazgo: evidencia, severidad, corrección aplicada, re-prueba. Incluye los hallazgos de la revisión independiente (sección 4b, punto 6).
- ✅ **Checkpoint:** `docs/laboratorio.md` con hallazgos antes/después.

### Fase 6 — Entregables
- `docs/rnf_report.md` (generado) y `docs/rnf.md` (RNF → patrón/táctica → implementación → prueba → resultado).
- `docs/pruebas.md`, `docs/laboratorio.md`, `docs/recuperacion.md`, `docs/fuentes.md`.
- `docs/consideraciones-legales.md`: Habeas Data (Ley 1581 de 2012), carácter informativo del semáforo, uso solo de fuentes públicas.
- Guion de exposición (5–7 min): sistema, patrones y tácticas aplicados, demo de 2–3 ataques bloqueados (WAF, SSRF, fuerza bruta), resultados del laboratorio.

## 6. Estructura de repo sugerida

```
/
├── PLAN.md
├── docker-compose.yml        # redes edge y data (internal)
├── Makefile                  # up, test, verify, audit, backup, restore
├── .env.example
├── nginx/                    # TLS, reverse proxy, config del WAF (ModSecurity + CRS)
├── app/
│   ├── api/                  # rutas (todas con Authentication Enforcer)
│   ├── auth/                 # 2FA, tokens, bloqueo, revocación
│   ├── sources/              # adaptadores + gateway de salida (anti-SSRF)
│   ├── scoring/              # semáforo
│   ├── audit/                # auditoría append-only con cadena de hashes
│   ├── security/             # security_events, detección, avisos
│   └── core/                 # config (umbrales), validadores, crypto.py (AES-GCM, blind index)
├── tests/
│   ├── unit/
│   └── security/             # un archivo por RNF, con marca @pytest.mark.rnf
├── scripts/                  # audit.sh, backup.sh, restore.sh, generación de rnf_report
├── evidence/                 # salidas de nmap, testssl, zap, sqlmap, trivy...
└── docs/
```

## 7. Reglas para el agente

1. **Un RNF = código + prueba marcada + evidencia (si aplica) + fila en `docs/rnf_report.md`.** No se da por terminado sin todo.
2. Escribe primero la prueba de seguridad (debe fallar), luego implementa hasta que pase.
3. **Nunca debilites una prueba ni un criterio de aceptación para que pase.** Si el criterio es incorrecto, propón el cambio y espera confirmación.
4. Nunca pongas secretos, claves ni tokens en el repo. Usa `.env` y mantén `.env.example` actualizado.
5. Todas las peticiones salientes pasan por el gateway de salida. Prohibido usar `requests`/`httpx` directo en las fuentes.
6. Los errores al cliente son genéricos; el detalle va solo a logs internos, sin contraseñas ni tokens.
7. Las herramientas de ataque (nmap, sqlmap, ZAP, hydra) se apuntan **únicamente** a `localhost` o a la red de Docker del proyecto.
8. Puedes proponer mejoras del backlog, pero no las implementes sin confirmación. Dependencias o imágenes nuevas: pregunta antes.
9. Al terminar cada fase: ejecuta `make verify`, resume qué RNF quedaron en ✅, ❌ o ⏳, y espera confirmación.
10. Si una fuente de datos no está disponible o exige captcha, avisa y propón alternativa; no la evadas.
11. Commits pequeños, con el ID del RNF en el mensaje (ej. `feat(RNF-04): bloqueo tras 5 intentos`).

## 8. Orquestación con subagentes

Este archivo es el prompt maestro. **Si tu herramienta permite lanzar subagentes, úsalos; si no, ejecuta los mismos roles de forma secuencial.** Tú (el agente principal) eres el **orquestador**: planificas, repartes, integras y verificas. Los subagentes no comparten tu contexto, así que cada uno recibe un encargo autocontenido.

**Cuándo paralelizar:** solo después de la Fase 0 (que haces tú, secuencial), cuando ya existen el esqueleto, `config.py`, la interfaz de fuentes y el `Makefile`. Antes de eso no hay contratos estables.

| Subagente | Alcance (directorios que posee) | RNF | Entrega |
|---|---|---|---|
| **fuentes** | `docs/fuentes.md`, `app/sources/adapters/` | — | Verifica qué fuentes están accesibles hoy (endpoint, formato, límites, términos de uso, captcha) y propone 5. Puede correr desde la Fase 0 |
| **infra** | `nginx/`, `docker-compose.yml` | 06, 18, 19 | Redes `edge`/`data`, TLS, WAF, límites del proxy |
| **auth** | `app/auth/` | 02, 03, 04, 05, 10, 20, 21 | Login con TOTP, bloqueo, tokens, revocación |
| **crypto** | `app/core/crypto.py`, `app/audit/` | 23, 16, 07, 22 | AES-GCM, blind index, rotación, cadena de hashes, respaldo cifrado |
| **gateway** | `app/sources/gateway.py`, `app/api/` | 01, 08, 09, 11, 13 | Cliente HTTP seguro, validación, rate limiting, autorización |
| **verificación** | `tests/security/`, `scripts/`, `Makefile` | todos | Pruebas marcadas por RNF, `make verify`, `make audit`, `rnf_report.md` |
| **auditor** (al final) | solo lectura del código; escribe `docs/auditoria.md` | todos | Intenta romper 3 RNF; no corrige, solo reporta |

**Reglas de orquestación**
1. **Un dueño por archivo.** Los archivos compartidos (`docker-compose.yml`, `Makefile`, `config.py`, dependencias) los modifica solo el orquestador; los subagentes piden el cambio en su informe.
2. Cada subagente trabaja en su propia rama o carpeta y no toca directorios ajenos.
3. **Ningún subagente marca un RNF como ✅.** Solo `make verify` lo hace, con las pruebas y la evidencia.
4. El orquestador integra en orden: infra → crypto → auth → gateway → verificación. Tras cada integración ejecuta `make verify` y corrige conflictos antes de seguir.
5. El **auditor** no debe haber participado en la construcción: se lanza con contexto nuevo y solo lee este archivo y el repo.
6. Máximo 3 subagentes en paralelo, para poder revisar con calma lo que devuelven.

**Plantilla de encargo para cada subagente** (el orquestador la rellena):

```
Rol: <nombre>
Contexto: proyecto de plataforma OSINT por NIT; lee PLAN.md secciones 2, 2b, 4 y las de tus RNF.
Objetivo: implementar <RNF-XX..> según sus criterios de aceptación.
Dueño de: <directorios>. No toques nada fuera de ellos.
Contratos que debes respetar: <interfaces, nombres de config, formato de crypto>.
Método: escribe primero las pruebas marcadas @pytest.mark.rnf, luego implementa.
Entrega: resumen corto con archivos cambiados, pruebas que pasan, pruebas que fallan,
         cambios que pides al orquestador, y dudas. Sin marcar RNF como terminados.
```

## 9. Supuestos por confirmar con una persona (el agente no puede resolverlos)

- **Alcance del curso:** los lineamientos hablan de elegir *un prototipo de otro curso* para reforzarlo. Confirmar con el profesor que proponer un sistema nuevo es válido, o vincularlo a un prototipo existente.
- **Fuentes de datos:** están por verificar hoy. Si ninguna fuente real cumple (sin captcha, con términos de uso aceptables), se usan datos abiertos descargables y fuentes simuladas, y se documenta.
- **Imagen del WAF:** verificar versión y compatibilidad con la configuración de TLS.
- **Legal:** Habeas Data y términos de uso de cada fuente.

## 10. Primera tarea

Ejecuta la **Fase 0** tú mismo (sin subagentes) y lanza en paralelo el subagente **fuentes**. Antes de escribir código, responde con:
- El árbol de archivos que vas a crear.
- La imagen y versión exactas del WAF/Nginx que vas a usar, y cómo vas a probar la segmentación de redes.
- Las 5 fuentes candidatas (verificadas como accesibles hoy), su nivel y por qué.
- Cualquier duda o suposición.
