# VeriNIT — Plataforma OSINT Segura de Informes de Riesgo Empresarial por NIT (Colombia)

**VeriNIT** es una plataforma web monolítica modular en **Python 3.12 + FastAPI + Jinja2 (SSR) + PostgreSQL 16 + Redis 7 + Nginx WAF (ModSecurity + OWASP CRS 4.25.2 LTS)** diseñada para el curso **Introducción a la Criptografía y a la Seguridad de la Información**.

El usuario autenticado (con contraseña robusta ≥ 12 caracteres y **2FA TOTP obligatorio**) ingresa un **NIT colombiano** validado matemáticamente con el algoritmo **DIAN módulo 11**. VeriNIT consulta en paralelo **5 fuentes públicas oficiales de Nivel 1** (`RUES`, `Contraloría`, `SECOP I`, `SECOP II` en `datos.gov.co` y `OFAC SDN` sincronizada localmente), normaliza los resultados y genera un informe explicable —con **fuente, fecha, enlace original y regla aplicada**, firmado digitalmente con **Ed25519 + SHA-256** y exportable a **PDF**— clasificado con semáforo **🟢 🟡 🔴 ⚪**.

> **Estado de verificación objetiva (`make verify`):** **23 / 23 RNF en ✅** · **17 / 17 tácticas de seguridad cubiertas** · **89 / 89 pruebas en verde** (`12` unitarias + `77` casos de seguridad `@pytest.mark.rnf`) · **11 / 11 evidencias locales en `evidence/`**. Ver [`docs/rnf_report.md`](docs/rnf_report.md).

---

## 1. Arquitectura del Monolito Modular y Seguridad por Capas

VeriNIT se despliega como un **único monolito modular** sobre **4 contenedores Docker** (`verinit-nginx`, `verinit-app`, `verinit-db`, `verinit-redis`) aislados en **2 redes Docker** (`edge` y `data` con `internal: true`):

```mermaid
flowchart LR
    Client["Cliente / Navegador"] -->|"HTTP :80 (301 -> HTTPS)"| Nginx["verinit-nginx (TLS 1.2/1.3 + ModSecurity OWASP CRS 4.25.2 LTS)"]
    Client -->|"HTTPS :443 (HSTS + CSP)"| Nginx

    subgraph EdgeNet["Red Docker: edge"]
        Nginx -->|"HTTP :8000 (X-Real-IP = remote_addr)"| App["verinit-app (FastAPI + Jinja2 + APScheduler · UID 1001 · read_only)"]
    end

    subgraph DataNet["Red Docker: data (internal: true · sin salida a internet)"]
        DB[("verinit-db (PostgreSQL 16 · rol verinit_app)")]
        Redis[("verinit-redis (Redis 7 · caché, rate limit, lockout, revocación)")]
    end

    App -->|"SQLAlchemy 2.0 + AES-256-GCM + Blind Index"| DB
    App -->|"Lua Rate Limit / Lockout / Revocation / Cache"| Redis
    App -->|"Gateway de Salida Anti-SSRF (allowlist HTTPS + verify=True)"| External["Fuentes Oficiales Nivel 1 (datos.gov.co · ofac.treas.gov)"]
    Secrets["secrets/ y .env (chmod 600, :ro)"] -.->|"TLS + Ed25519 + Claves AES/HMAC"| App
```

### Contenedores y Endurecimiento

| Contenedor | Imagen Base Fijada | Puertos Host | Redes Docker | Controles de Endurecimiento |
|---|---|---|---|---|
| `verinit-nginx` | `owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts` | `80:8080`, `443:8443` | `edge` | No-root (`UID/GID`), `cap_drop: ALL`, `no-new-privileges`, TLS 1.2/1.3 AEAD, HSTS, CSP en borde y en `403`, `MODSEC_RULE_ENGINE=On`, `server_tokens off`, `client_max_body_size 1m`. |
| `verinit-app` | `python:3.12-slim` (actualizada + `pip==26.3`) | Ninguno | `edge`, `data` | No-root (`verinit`), `read_only: true`, `/tmp` `noexec,nosuid`, `cap_drop: ALL`, `no-new-privileges`, `debug=False`, `/docs`/`/redoc`/`/openapi.json` deshabilitados, dependencias 100 % fijadas sin CVEs. |
| `verinit-db` | `postgres:16-alpine` | Ninguno | `data` (`internal`) | Sin exposición externa ni salida a internet; rol de aplicación `verinit_app` sin superusuario y solo `SELECT, INSERT` sobre `audit_logs` + triggers de inmutabilidad; datos sensibles cifrados con AES-256-GCM + AAD. |
| `verinit-redis` | `redis:7-alpine` | Ninguno | `data` (`internal`) | No-root (`999:999`), `cap_drop: ALL`, autenticación obligatoria (`--requirepass`), comandos `FLUSHALL` y `CONFIG` deshabilitados, sin exposición externa ni salida a internet. |

### Patrones Arquitectónicos y Tácticas Aplicadas (`PLAN.md` §2b–2c)

| Patrón Arquitectónico | Tácticas Cubiertas | RNF |
|---|---|---|
| **Secure Channel** | Encrypt Data | `RNF-06` |
| **Reverse Proxy** | Limit Access, Limit Exposure, Change Default Settings | `RNF-12`, `RNF-18` |
| **Network Segmentation** | Limit Access, Separate Entities | `RNF-18` |
| **WAF (ModSecurity + OWASP CRS)** | Detect Intrusion, Detect Service Denial | `RNF-15`, `RNF-19` |
| **Gateway de Salida (Egress)** | Limit Access, Detect Service Denial | `RNF-08`, `RNF-09` |
| **Authentication Enforcer** | Identify Actors, Authenticate Actor, Authorize Actors, Revoke Access | `RNF-02`, `RNF-03`, `RNF-10`, `RNF-11`, `RNF-20` |
| **Audit Logger** | Maintain Audit Trail, Verify Message Integrity | `RNF-07`, `RNF-16` |
| **Fail-Secure + Cifrado en Reposo** | Resist Attacks, Encrypt Data, Lock Computer, Detect Message Delay, Inform Actors, Restore | `RNF-04`, `RNF-05`, `RNF-17`, `RNF-21`, `RNF-22`, `RNF-23` |

---

## 2. Arranque Rápido y Comandos `Makefile`

### Prerrequisitos
- Docker y Docker Compose v2 (`docker compose`)
- `make`, `openssl`, `curl`, `python3`

### Puesta en marcha

```bash
# 1. Generar certificado TLS, par Ed25519 y archivo .env con claves aleatorias (chmod 600)
make setup

# 2. Construir y levantar los 4 contenedores esperando confirmación de https://127.0.0.1/health
make up
```

Una vez iniciado, abre **`https://localhost`** (cualquier solicitud a `http://localhost` redirige automáticamente `301` → `https://localhost`; al ser un certificado autofirmado local para `localhost`/`127.0.0.1`, acepta la advertencia del navegador).

### Referencia completa de comandos `Makefile`

| Comando | Acción |
|---|---|
| `make setup` | Ejecuta [`scripts/setup.sh`](scripts/setup.sh): genera certificados TLS, par Ed25519 y `.env` con claves separadas (`ENCRYPTION_KEYS_JSON` y `BLIND_INDEX_KEY`) en modo `600`. |
| `make up` | Construye e inicia `verinit-nginx`, `verinit-app`, `verinit-db` y `verinit-redis`, verificando salud vía HTTPS. |
| `make down` | Detiene los 4 contenedores conservando el volumen `pgdata`. |
| `make logs` | Muestra los logs en tiempo real de los 4 servicios (`--tail=100`). |
| `make test` | Ejecuta las **89 pruebas** (`tests/unit/` + `tests/security/`) dentro de `verinit-app`. |
| `make verify` | Ejecuta la suite completa con JUnit XML, valida marcas `@pytest.mark.rnf` por AST, comprueba `evidence/` y genera objetivamente [`docs/rnf_report.md`](docs/rnf_report.md). |
| `make audit` | Ejecuta [`scripts/audit.sh`](scripts/audit.sh) contra `127.0.0.1` y los contenedores locales (`nmap`, `testssl.sh`, `sqlmap`, `OWASP ZAP`, `gitleaks`, `pip-audit`, `Trivy`, carga y `grep` sobre volcados) guardando salidas en `evidence/`. |
| `make backup` | Genera un respaldo de PostgreSQL cifrado al vuelo con **AES-256-GCM** en `backups/verinit_YYYYMMDD_HHMMSS.sql.enc` (`chmod 600`, sin SQL plano en disco). |
| `make restore` | Descifra en memoria y restaura el respaldo más reciente (o el indicado en `BACKUP_FILE=...`) verificando la etiqueta GCM antes de escribir en PostgreSQL. |

---

## 3. Usuarios Demo (Contraseñas ≥ 12 Caracteres + Secretos TOTP 2FA)

Al iniciar, [`app/services/seed.py`](app/services/seed.py) siembra de forma idempotente 3 cuentas con contraseñas hasheadas en **Argon2id**, **2FA TOTP obligatorio** (semillas almacenadas cifradas con **AES-256-GCM + AAD** en PostgreSQL) y 2 informes iniciales:

| Correo electrónico | Contraseña | Rol | Nombre | Secreto TOTP (Base32) | Propósito en demostración |
|---|---|---|---|---|---|
| `admin@verinit.local` | `AdminVeriNIT#2026` | `admin` | Laura Mendoza | `JBSWY3DPEHPK3PXP` | Acceso total, auditoría inmutable SHA-256 (`/admin/audit`), eventos SIEM (`/admin/security-events`) y desactivación de usuarios (`RNF-20`). |
| `analista1@verinit.local` | `Analista1#VeriNIT26` | `user` | Carlos Rojas | `NB2W45DFOIZA45DF` | Posee informe inicial de `900100201-8` (🟢). Ideal para consultas OSINT, PDF, verificación Ed25519 y pruebas RBAC/IDOR (`403`). |
| `analista2@verinit.local` | `Analista2#VeriNIT26` | `user` | Sofia Navarro | `MZXW6YTBOI4W45DF` | Posee informe inicial de `900300401-2` (🔴). Permite demostrar bloqueo anti-IDOR desde `analista1` (y viceversa). |

### Generar el código TOTP de 6 dígitos en vivo (para la sustentación)

Puedes registrar cualquiera de los secretos Base32 anteriores en una app autenticadora (Google Authenticator / FreeOTP / Aegis) o generar el código vigente de 6 dígitos desde la terminal con `pyotp` dentro de `verinit-app`:

```bash
# Código TOTP actual para los 3 usuarios demo
docker compose exec -T app python -c '
import pyotp
for user, sec in [
    ("admin@verinit.local", "JBSWY3DPEHPK3PXP"),
    ("analista1@verinit.local", "NB2W45DFOIZA45DF"),
    ("analista2@verinit.local", "MZXW6YTBOI4W45DF"),
]:
    print(f"{user:26s} -> TOTP: {pyotp.TOTP(sec).now()}")
'
```

> **Bandeja Demo (`/demo/outbox`) y SSO Local (`local_idp`):** Con `DEMO_OUTBOX=true` y `OAUTH_PROVIDER=local_idp` (habilitados solo para demostración académica sin SMTP ni credenciales OAuth externas), es posible mostrar recuperación de contraseña (token de 1 uso con TTL 15 min) y OAuth 2.0 + PKCE (`S256`). En producción real ambos deben deshabilitarse (`DEMO_OUTBOX=false`, `OAUTH_PROVIDER=google|github`).

---

## 4. NITs Reales Verificados en Vivo, Catálogo Demo y Semáforo 🟢🟡🔴⚪

### 4.1 NITs reales verificados en vivo (`SOURCES_MODE=live`)

Con `SOURCES_MODE=live` (modo por defecto), VeriNIT consulta en vivo las APIs oficiales de `www.datos.gov.co` (`RUES`, `SECOP II`, `Contraloría`, `SECOP I`) y la tabla local sincronizada de `OFAC SDN` a través del gateway anti-SSRF:

| NIT (DIAN mód. 11) | Entidad Pública / Empresarial Real | Uso Recomendado en Demostración en Vivo |
|---|---|---|
| `899999068-1` | **Ecopetrol S.A.** | Resolución real de entidad empresarial colombiana contra las APIs abiertas de `datos.gov.co` + verificación local OFAC SDN. |
| `800197268-4` | **DIAN — Dirección de Impuestos y Aduanas Nacionales** | Verificación en vivo de entidad estatal colombiana real con consulta paralela, trazabilidad de fuente/fecha y caché Redis. |

### 4.2 Catálogo de 15 NITs de demostración (`SOURCES_MODE=simulated` / pruebas deterministas)

Los 15 NITs de [`app/sources/adapters/simulated.py`](app/sources/adapters/simulated.py) tienen dígito de verificación DIAN módulo 11 válido y cubren los distintos niveles del motor de scoring:

| Semáforo | NIT | Razón Social (Demo) | Escenario / Reglas Demostradas |
|---|---|---|---|
| 🟢 Bajo | `900100201-8` | Andes Cloud Solutions S.A.S. | 5/5 fuentes limpias (`0 pts`, `LOW`). |
| 🟢 Bajo | `900100202-5` | Cafetales del Quindio S.A. | 5/5 fuentes limpias (`0 pts`, `LOW`). |
| 🟢 Bajo | `900100203-2` | Biomedica del Pacifico S.A.S. | 5/5 fuentes limpias (`0 pts`, `LOW`). |
| 🟢 Bajo | `900100204-1` | Energia Solar del Caribe S.A. E.S.P. | 5/5 fuentes limpias (`0 pts`, `LOW`). |
| 🟢 Bajo | `900100205-7` | Logistica Metropolitana Ltda. | 5/5 fuentes limpias (`0 pts`, `LOW`). |
| 🟡 Medio | `900200301-5` | Constructora Valles del Norte S.A. | Multa contractual menor (`SECOP1-01`, `35 pts`). |
| 🟡 Medio | `900200302-2` | Textiles e Insumos Antioquia S.A.S. | Multa `SECOP1-01` + atraso renovación `RUES-02` (`50 pts`). |
| 🟡 Medio | `900200303-1` | Transportes Interandinos S.A.S. | Multa contractual menor (`SECOP1-01`, `35 pts`). |
| 🟡 Medio | `900200304-7` | Inversiones Portuarias del Magdalena S.A. | **Advertencia de posible homónimo** por razón social en OFAC (`OFAC-HOMONIMO-01`, `35 pts`, sin afirmar coincidencia por NIT). |
| 🟡 Medio | `900200305-4` | Suministros Hospitalarios Orion Ltda. | Multa contractual menor (`SECOP1-01`, `35 pts`). |
| 🔴 Alto | `900300401-2` | Consorcio Vial Horizonte S.A.S. | Responsabilidad fiscal `CONTRALORIA-01` (`HIGH`, `70`) + `SECOP1-01` (`20`) = `90 pts`. |
| 🔴 Alto | `900300402-1` | Minera y Dragados del Darien S.A. | Coincidencia exacta por NIT en OFAC (`OFAC-NIT-01`, `85`) + `RUES-01` (`15`) = `100 pts`. |
| 🔴 Alto | `900300403-7` | Comercializadora Global Fenix Ltda. | Responsabilidad fiscal `CONTRALORIA-01` + `SECOP1-01` (`90 pts`). |
| 🔴 Alto | `900300404-4` | Grupo Financiero Pacifico Sur S.A.S. | Coincidencia exacta por NIT en OFAC (`OFAC-NIT-01`, `85`) + `RUES-01` (`15`) = `100 pts`. |
| 🔴 Alto | `900300405-1` | Ingenieria y Contratacion Estatal Alfa S.A. | Responsabilidad fiscal `CONTRALORIA-01` + `SECOP1-01` (`90 pts`). |

### 4.3 Regla de oro del estado ⚪ `UNVERIFIED` (*No Verificado / Desactualizado*)

Conforme a [`PLAN.md`](PLAN.md) (§3 y `RNF-17`) y [`app/scoring/engine.py`](app/scoring/engine.py):
- **🟢 `Riesgo Bajo`** exige que **el 100 % de las fuentes** hayan sido consultadas exitosamente, con datos vigentes (`<= 24 h`) y puntaje `< 30`.
- Si **cualquier fuente** falla por timeout/red (`no_disponible`), tiene su *circuit breaker* abierto o presenta datos con antigüedad superior a `SOURCE_MAX_STALE_SECONDS = 86400 s` (`desactualizado`), el informe **se genera igual con las fuentes restantes**, pero se clasifica como **⚪ `UNVERIFIED` (`No Verificado — Verificación Incompleta`)** cuando no existen hallazgos medios/altos, y **NUNCA como 🟢**. Un falso verde es peor que no emitir informe.

---

## 5. Índice de Entregables y Evidencias

### Documentación (`docs/`)

| Documento | Descripción |
|---|---|
| [`docs/rnf_report.md`](docs/rnf_report.md) | Reporte automatizado objetivo generado por `make verify` (`23/23 ✅`, `17/17` tácticas, `89/89` pruebas). |
| [`docs/rnf.md`](docs/rnf.md) | Tabla maestra y fichas detalladas de los 23 RNF (`RNF-01`..`RNF-23`) con trazabilidad **RNF → Prioridad → Patrón/Táctica → Implementación → Prueba → Evidencia → Resultado**. |
| [`docs/pruebas.md`](docs/pruebas.md) | Estrategia de pruebas de seguridad (TDD, aislamiento real, `auth_clock`, `@pytest.mark.rnf`) y catálogo completo de las 89 pruebas (12 unitarias + 77 de seguridad). |
| [`docs/laboratorio.md`](docs/laboratorio.md) | Informe del Laboratorio de Hacking Ético por 4 capas + 6 hallazgos reales Antes/Después (`LAB-01`..`LAB-06`) y riesgos residuales documentados. |
| [`docs/auditoria.md`](docs/auditoria.md) | Informe de la auditoría independiente de seguridad (`AUD-01`..`AUD-10` sobre `RNF-04`, `RNF-09` y `RNF-13`). |
| [`docs/fuentes.md`](docs/fuentes.md) | Catálogo verificado de las 5 fuentes oficiales Nivel 1, endpoints, reglas de riesgo, caché, resiliencia y términos de uso. |
| [`docs/recuperacion.md`](docs/recuperacion.md) | Plan operativo de respaldo cifrado (`make backup`), restauración (`make restore`), RPO/RTO y rotación de claves AES-256-GCM (`v1` → `v2`). |
| [`docs/consideraciones-legales.md`](docs/consideraciones-legales.md) | Marco normativo colombiano (Ley 1581 de 2012, Decreto 1377 de 2013, Ley 1712 de 2014, Ley 1273 de 2009), carácter informativo del semáforo y alcance ético. |

### Evidencias Automatizadas (`evidence/`)

| Evidencia | RNF | Herramienta / Verificación |
|---|---|---|
| [`evidence/rnf01_sqlmap.txt`](evidence/rnf01_sqlmap.txt) | `RNF-01` | `test_rnf_01_input.py` + `sqlmap` local (sin inyección). |
| [`evidence/rnf04_bruteforce.txt`](evidence/rnf04_bruteforce.txt) | `RNF-04` | `test_rnf_04_lockout.py` (bloqueo cuenta 5 fallos / IP 20 fallos). |
| [`evidence/rnf05_gitleaks.txt`](evidence/rnf05_gitleaks.txt) | `RNF-05` | `gitleaks` + `git grep` + `.gitignore` (0 secretos). |
| [`evidence/rnf06_testssl.txt`](evidence/rnf06_testssl.txt) | `RNF-06` | `testssl.sh` + OpenSSL (TLS 1.2/1.3 AEAD, 301, HSTS). |
| [`evidence/rnf08_load.txt`](evidence/rnf08_load.txt) | `RNF-08` | 100 solicitudes concurrentes `/health` (`100/100 200 OK`) + `test_rnf_08_dos.py`. |
| [`evidence/rnf12_zap.html`](evidence/rnf12_zap.html) | `RNF-12` | **OWASP ZAP 2.17.1** (`High: 0`, `Medium: 0`, `Low: 0`, `Informational: 4`). |
| [`evidence/rnf14_pipaudit.txt`](evidence/rnf14_pipaudit.txt) | `RNF-14` | `pip-audit` (`No known vulnerabilities found`). |
| [`evidence/rnf14_trivy.txt`](evidence/rnf14_trivy.txt) | `RNF-14` | `Trivy` (`CRITICAL: 0`) + inspección de contenedores no-root. |
| [`evidence/rnf18_nmap.txt`](evidence/rnf18_nmap.txt) | `RNF-18` | `nmap` (solo 80/443 abiertos) + 4 pruebas de segmentación de redes. |
| [`evidence/rnf19_waf.log`](evidence/rnf19_waf.log) | `RNF-19` | `test_rnf_19_waf.py` + trazas JSON de ModSecurity OWASP CRS 4.25.2. |
| [`evidence/rnf23_dump_grep.txt`](evidence/rnf23_dump_grep.txt) | `RNF-23` | Verificación de cifrado AES-256-GCM en PostgreSQL y respaldo `.sql.enc`. |

---

## 6. Guion de Exposición Corta (5 – 7 Minutos)

Guion estructurado para sustentar arquitectura, patrones, demostración en vivo de **3 ataques bloqueados** y resultados reales antes/después del laboratorio:

### Minuto 0:00 – 1:15 · El Sistema, Patrones Arquitectónicos y Tácticas de Seguridad
1. **Propósito:** presentar VeriNIT como plataforma OSINT por NIT colombiano con semáforo explicable 🟢🟡🔴⚪, aviso legal Ley 1581 de 2012 y regla *fail-secure* (fuente caída o vencida >24 h = ⚪, nunca falso verde).
2. **Arquitectura (`docker compose ps`):** mostrar los **4 contenedores** y **2 redes** (`edge` y `data` `internal: true`), destacando los patrones **Secure Channel**, **Reverse Proxy**, **Network Segmentation**, **WAF**, **Gateway de Salida**, **Authentication Enforcer** y **Audit Logger** (23/23 RNF y 17/17 tácticas en [`docs/rnf_report.md`](docs/rnf_report.md)).

### Minuto 1:15 – 2:15 · Flujo Funcional Seguro en Vivo
1. Mostrar redirección `301` de `http://localhost` → `https://localhost`.
2. Iniciar sesión como `analista1@verinit.local` (`Analista1#VeriNIT26`) usando CAPTCHA + código TOTP generado con el secreto `NB2W45DFOIZA45DF`.
3. Consultar un NIT real (`899999068-1`, Ecopetrol S.A.) o de demostración (`900200304-7` para advertencia de homónimo OFAC), mostrando fuente + fecha + enlace, firma digital **Ed25519 + SHA-256** en `/verify` y cifrado **AES-256-GCM** en PostgreSQL (`evidence/rnf23_dump_grep.txt`).

### Minuto 2:15 – 4:45 · Demo en Vivo de 3 Ataques Bloqueados (Entorno Local)

1. **Bloqueo 1 — WAF `403` + Defensa en Profundidad (`RNF-19` / `RNF-01`):**
   - Ejecutar la verificación en vivo contra `verinit-nginx` (`test_rnf_19_waf.py`):
     ```bash
     docker compose exec -T app pytest -v tests/security/test_rnf_19_waf.py -o cache_dir=/tmp/pytest_cache
     ```
   - Mostrar dos evidencias clave: (a) el WAF ModSecurity + OWASP CRS bloquea los vectores de inyección y traversal con **`403`** en JSON (con CSP y `Cache-Control: no-store`) y lo registra en `modsec_audit.log`, mientras un NIT válido pasa (`200`); (b) incluso enviando los mismos vectores directo a FastAPI sin pasar por el WAF, la validación DIAN módulo 11 (`RNF-01`) los rechaza con **`422`**.

2. **Bloqueo 2 — SSRF en el Gateway de Salida (`RNF-09` / `RNF-15`):**
   - Ejecutar la prueba anti-SSRF (incluyendo redirecciones hacia direcciones de metadatos, resolución DNS privada y escaneo AST de cliente único):
     ```bash
     docker compose exec -T app pytest -v tests/security/test_rnf_09_ssrf.py -o cache_dir=/tmp/pytest_cache
     ```
   - Señalar que todo intento hacia destinos internos o fuera de la allowlist lanza `SSRFBlockedError` y genera automáticamente un evento `SSRF_BLOCKED` visible en `/admin/security-events` y en la bitácora inmutable `audit_logs`.

3. **Bloqueo 3 — Fuerza Bruta + Bloqueo Temporal y Aviso al Actor (`RNF-04` / `RNF-21`):**
   - Ejecutar la prueba de bloqueo temporal por cuenta e IP:
     ```bash
     docker compose exec -T app pytest -v tests/security/test_rnf_04_lockout.py -o cache_dir=/tmp/pytest_cache
     ```
   - Explicar que tras 5 fallos la cuenta se bloquea por 15 minutos (rechazando el 6.º intento incluso con contraseña válida), tras 20 fallos contra múltiples usuarios se bloquea la IP, ambos eventos se auditan (`ACCOUNT_LOCKED` / `IP_LOCKED`) y el usuario recibe notificación en `/dashboard`. Destacar que tras remediar `AUD-01`, la cabecera `X-Forwarded-For` enviada por un cliente ya no puede falsificar la IP porque Nginx sobrescribe `$remote_addr`.

### Minuto 4:45 – 6:30 · Resultados Reales Antes/Después del Laboratorio y Auditoría Independiente
1. Mostrar [`docs/laboratorio.md`](docs/laboratorio.md) y [`docs/auditoria.md`](docs/auditoria.md):
   - **`LAB-01` (Cadena de suministro):** de **28 CVEs en 6 paquetes Python** detectados por `pip-audit` → **`No known vulnerabilities found`** tras actualizar y fijar `requirements.txt` y `Dockerfile`.
   - **`LAB-02` (Borde WAF / OWASP ZAP):** de `403` sin CSP y con `text/html` + falso positivo CRS → **OWASP ZAP 2.17.1 con `0` alertas High/Medium/Low** y respuestas `403` JSON endurecidas.
   - **`LAB-03..06` (Auditoría independiente):** remediación real de `AUD-01` (falsificación de IP en Nginx/Uvicorn), `AUD-02` (chequeo de bloqueo en OAuth), `AUD-05/06/07` (`trust_env=False`, revalidación DNS en reintentos, limpieza de cabeceras cross-host) y `AUD-09` (validación obligatoria de `X-CSRF-Token` en rutas mutantes `/api/*` por cookie).
2. **Cierre objetivo:** mostrar `docs/rnf_report.md` (**23/23 RNF ✅**, **17/17 tácticas**, **89/89 pruebas verdes**), mencionar con honestidad los riesgos residuales documentados (`AUD-03`, `AUD-04`, `AUD-08`, modo demo solo académico) y el cumplimiento de la **Ley 1581 de 2012** mediante cifrado AES-256-GCM + *blind index*.