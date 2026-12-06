# Catálogo de Fuentes OSINT Verificadas — VeriNIT

> **Fecha de verificación de disponibilidad:** `2026-12-06`  
> **Política de cumplimiento:** únicamente fuentes públicas oficiales de **Nivel 1** (APIs de datos abiertos y listas sancionatorias oficiales descargables), **sin CAPTCHA**, sin evasión de controles y sin scraping prohibido.

---

## 1. Resumen de las 8 Fuentes Oficiales Activas

Todas las consultas salientes hacia internet pasan obligatoriamente por el gateway anti-SSRF (`app/sources/gateway.py`, **RNF-09**), con esquema HTTPS obligatorio, verificación TLS estricta, resolución DNS con rechazo de IPs privadas/loopback/metadatos y allowlist por fuente.

| # | Código | Fuente Oficial | Nivel | Modo de Obtención | Formato | CAPTCHA | Estado Verificado (2026-12-06) |
|---|---|---|---|---|---|---|---|
| 1 | `rues` | RUES — Registro Único Empresarial y Social (`datos.gov.co`) | Nivel 1 | En vivo (API + caché Redis) | JSON (Socrata) | No | HTTP 200 OK |
| 2 | `secop2` | SECOP II — Proveedores Registrados (`datos.gov.co`) | Nivel 1 | En vivo (API + caché Redis) | JSON (Socrata) | No | HTTP 200 OK |
| 3 | `contraloria` | Contraloría General — Responsabilidad Fiscal (`datos.gov.co`) | Nivel 1 | En vivo (API + caché Redis) | JSON (Socrata) | No | HTTP 200 OK |
| 4 | `secop1` | SECOP I — Multas y Sanciones Contractuales (`datos.gov.co`) | Nivel 1 | En vivo (API + caché Redis) | JSON (Socrata) | No | HTTP 200 OK |
| 5 | `secop2_multas` | SECOP II — Multas y Sanciones (`datos.gov.co`) | Nivel 1 | En vivo (API + caché Redis) | JSON (Socrata) | No | HTTP 200 OK |
| 6 | `sic` | SIC — Sanciones Impuestas en Firme (`datos.gov.co`) | Nivel 1 | En vivo (API + caché Redis) | JSON (Socrata) | No | HTTP 200 OK |
| 7 | `procuraduria_siri` | Procuraduría General — Antecedentes SIRI (`datos.gov.co`) | Nivel 1 | En vivo (API + caché Redis) | JSON (Socrata) | No | HTTP 200 OK |
| 8 | `ofac_sdn` | OFAC SDN — US Treasury Consolidated Sanctions List | Nivel 1 | Sincronización periódica local (PostgreSQL) | XML (`SDN.XML`) | No | HTTP 200 OK |

> **Adaptador auxiliar de pruebas (`simulated`):** `app/sources/adapters/simulated.py` implementa `SimulatedAdapter` y el catálogo determinista de los 15 NITs de demostración (`900100201-8`..`900300405-1`) para pruebas unitarias de scoring (🟢, 🟡, 🔴, ⚪, XSS RNF-13) y operación con `SOURCES_MODE=simulated`. No realiza llamadas externas.
>
> **Limitación conocida — Superintendencia de Sociedades (PTEE / SAGRILAFT):** la Superintendencia de Sociedades no publica un conjunto de datos abierto ni API de resoluciones sancionatorias administrativas en `datos.gov.co` (únicamente estados financieros NIIF, Top 10.000 empresas y sujetos obligados); sus multas SAGRILAFT/PTEE se difunden como documentos PDF sueltos en su portal institucional. Las medidas de **intervención, toma de posesión y liquidación judicial** ordenadas por SuperSociedades que se inscriben en el registro mercantil sí son detectadas automáticamente por `RUES-03` y `RUES-04`.

---

## 2. Fichas Técnicas por Fuente

### 2.1 RUES — Registro Único Empresarial y Social (`rues`)
- **URL exacta:** `https://www.datos.gov.co/resource/c82u-588k.json`
- **Dominio en allowlist:** `www.datos.gov.co`
- **Nivel y modo:** Nivel 1 · Consulta en vivo vía API abierta Socrata (Fase 1 de resolución de entidad).
- **Formato:** `application/json`
- **Parámetro de consulta:** `numero_identificacion=<NIT_BASE>` (solo 6–10 dígitos ASCII validados, sin SoQL libre) + `$limit=10`.
- **Campos utilizados:** `codigo_camara`, `camara_comercio`, `matricula`, `razon_social`, `clase_identificacion`, `numero_identificacion`, `cod_ciiu_act_econ_pri`, `estado_matricula`, `fecha_matricula`, `ultimo_ano_renovado`, `fecha_vigencia`, `fecha_actualizacion` (y de forma interna únicamente para el cruce Fase 2 en SIRI, nunca expuestos en el informe: `clase_identificacion_rl`, `num_identificacion_representante_legal`).
- **Reglas de riesgo aplicadas:**
  - `RUES-01` (`MEDIUM`, +30 pts): matrícula mercantil sin renovación por más de 2 años.
  - `RUES-02` (`LOW`, +15 pts): atraso de 1–2 años en la renovación de matrícula mercantil.
  - `RUES-03` (`HIGH`, +80 pts): medida de intervención, toma de posesión o liquidación judicial/forzosa/obligatoria en la razón social oficial (Decreto 4334 de 2008 / Ley 1116 de 2006).
  - `RUES-04` (`MEDIUM`, +45 pts): sociedad en liquidación voluntaria, disolución o proceso concursal de reorganización/reestructuración/concordato.
  - `RUES-05` (`MEDIUM`, +40 pts): matrícula mercantil en estado `CANCELADA` o `INACTIVA` en `estado_matricula`.
  - `RUES-06` (`MEDIUM`, +30 pts): término de vigencia societaria (`fecha_vigencia`) vencido.
- **Límites conocidos:** Socrata aplica cuotas de tasa anónima para clientes sin app token; se mitiga con caché Redis (TTL 3600 s), semáforo global de máximo 5 consultas concurrentes y circuit breaker. El conjunto abierto se actualiza periódicamente por Confecámaras y puede presentar rezago frente al registro en tiempo real.
- **CAPTCHA:** No requiere.
- **Términos de uso:** Portal de Datos Abiertos de Colombia (`datos.gov.co`), datos públicos bajo licencia abierta del Gobierno de Colombia (Ley 1712 de 2014 — Transparencia y Acceso a la Información Pública).

### 2.2 Contraloría General — Responsabilidad Fiscal y Sanciones (`contraloria`)
- **URL exacta:** `https://www.datos.gov.co/resource/jr8e-e8tu.json`
- **Dominio en allowlist:** `www.datos.gov.co`
- **Nivel y modo:** Nivel 1 · Consulta en vivo vía API abierta Socrata (Fase 2 en paralelo).
- **Formato:** `application/json`
- **Parámetro de consulta:** `n_mero_de_identificaci_n=<NIT_BASE>` y `n_mero_de_identificaci_n=<NIT_BASE+DV>` (sin SoQL libre, con deduplicación) + `$limit=10`, cubriendo registros almacenados con 9 o 10 dígitos.
- **Campos utilizados:** `raz_n_social_de_la_entidad`, `identificaci_n`, `n_mero_de_identificaci_n`, `tipo_de_sanci_n_multa`, `tema_clasificaci_n_o_motivo`, `fecha_de_resoluci_n_de_la`, `monto_de_la_multa_o_sanci`, `fecha_de_firmeza_de_la_decisi`, `descripci_n_o_detalle_resumen`.
- **Reglas de riesgo aplicadas:**
  - `CONTRALORIA-01` (`HIGH`, +70 pts primer registro, +15 pts adicionales): existencia de sanción o multa por responsabilidad fiscal coincidente por NIT exacto (`exacta_nit`).
- **Límites conocidos:** Depende de la periodicidad de publicación del conjunto en `datos.gov.co` y de límites de tasa de Socrata. No sustituye el certificado oficial de antecedentes fiscales expedido directamente por la CGR.
- **CAPTCHA:** No requiere.
- **Términos de uso:** Datos Abiertos Colombia (`datos.gov.co`), información pública oficial (Ley 1712 de 2014).

### 2.3 SECOP I — Multas y Sanciones Contractuales (`secop1`)
- **URL exacta:** `https://www.datos.gov.co/resource/4n4q-k399.json`
- **Dominio en allowlist:** `www.datos.gov.co`
- **Nivel y modo:** Nivel 1 · Consulta en vivo vía API abierta Socrata (Fase 2 en paralelo).
- **Formato:** `application/json`
- **Parámetro de consulta:** `documento_contratista=<NIT_BASE>` y `documento_contratista=<NIT_BASE+DV>` (sin SoQL libre, con deduplicación) + `$limit=10`.
- **Campos utilizados:** `nombre_entidad`, `nit_entidad`, `municipio`, `numero_de_resolucion`, `documento_contratista`, `nombre_contratista`, `numero_de_contrato`, `valor_sancion`, `fecha_de_publicacion`, `fecha_de_firmeza`.
- **Reglas de riesgo aplicadas:**
  - `SECOP1-01` (`MEDIUM`, +35 pts): multa o sanción contractual registrada en SECOP I.
  - `SECOP1-02` (`HIGH`, +45 pts): multa o sanción contractual ejecutoriada con cuantía ≥ COP 50.000.000.
- **Límites conocidos:** Cubre contratos reportados en SECOP I por entidades públicas estatales; sujetos a latencia y cuotas de `datos.gov.co`.
- **CAPTCHA:** No requiere.
- **Términos de uso:** Datos Abiertos Colombia / Agencia Nacional de Contratación Pública — Colombia Compra Eficiente (Ley 1712 de 2014).

### 2.4 SECOP II — Proveedores Registrados (`secop2`)
- **URL exacta:** `https://www.datos.gov.co/resource/qmzu-gj57.json`
- **Dominio en allowlist:** `www.datos.gov.co`
- **Nivel y modo:** Nivel 1 · Consulta en vivo vía API abierta Socrata (Fase 1 en paralelo con RUES para resolución secundaria de entidad).
- **Formato:** `application/json`
- **Parámetro de consulta:** `nit=<NIT_BASE>` (con respaldo a `nit=<NIT_BASE+DV>` si no retorna registros) + `$limit=10`.
- **Campos utilizados:** `codigo`, `nombre`, `nit`, `esta_activa`, `fecha_creacion`, `descripcion_categoria_principal`.
- **Reglas de riesgo aplicadas:**
  - `SECOP2-01` (`MEDIUM`, +30 pts): proveedor registrado en SECOP II en estado inactivo (`esta_activa = false/no`).
  - Proveedor activo o sin registro en SECOP II: `sin_hallazgos` (no todas las empresas privadas contratan con el Estado).
- **Límites conocidos:** Solo incluye entidades inscritas como proveedoras en SECOP II; sujeto a cuotas de Socrata.
- **CAPTCHA:** No requiere.
- **Términos de uso:** Datos Abiertos Colombia / Colombia Compra Eficiente (Ley 1712 de 2014).

### 2.5 SECOP II — Multas y Sanciones (`secop2_multas`)
- **URL exacta:** `https://www.datos.gov.co/resource/it5q-hg94.json`
- **Dominio en allowlist:** `www.datos.gov.co`
- **Nivel y modo:** Nivel 1 · Consulta en vivo vía API abierta Socrata (Fase 2, usando la razón social resuelta en Fase 1).
- **Formato:** `application/json`
- **Parámetro de consulta:** `$q=<RAZON_SOCIAL_BASE>` + `estado=Publicado por el administrador de la plataforma` + `$limit=25`, seguido de filtrado estricto en Python por igualdad exacta de razón social normalizada y estado publicado (se descartan borradores, rechazados y pendientes de aprobación).
- **Campos utilizados:** `nombre_proveedor_objeto_de`, `nombre_entidad_creadora`, `tipo_de_sancion`, `numero_de_acto`, `id_contrato`, `valor`, `fecha_evento`, `estado`.
- **Reglas de riesgo aplicadas:**
  - `SECOP2-MULTA-01` (`MEDIUM`, +35 pts primer registro, +15 adicionales, `coincidencia_tipo="homonimo_nombre"`): sanción publicada en SECOP II.
  - `SECOP2-MULTA-02` (`MEDIUM`, +45 pts primer registro, +15 adicionales, `coincidencia_tipo="homonimo_nombre"`): multa publicada ≥ COP 50.000.000 o sanción de caducidad/inhabilidad.
- **Límites conocidos:** El conjunto abierto `it5q-hg94` no incluye columna NIT; por ello se marca como coincidencia por nombre (`homonimo_nombre`) para verificación documental del acto administrativo.
- **CAPTCHA:** No requiere.
- **Términos de uso:** Datos Abiertos Colombia / Colombia Compra Eficiente (Ley 1712 de 2014).

### 2.6 SIC — Sanciones Impuestas en Firme (`sic`)
- **URL exacta:** `https://www.datos.gov.co/resource/73dx-n59j.json`
- **Dominio en allowlist:** `www.datos.gov.co`
- **Nivel y modo:** Nivel 1 · Consulta en vivo vía API abierta Socrata (Fase 2, usando la razón social resuelta en Fase 1).
- **Formato:** `application/json`
- **Parámetro de consulta:** `$q=<RAZON_SOCIAL_BASE>` + `$limit=25`, seguido de verificación exacta por razón social normalizada (soportando formato `RAZON SOCIAL - SIGLA`).
- **Campos utilizados:** `radicado`, `res_sancion`, `fecha_emitida`, `multado`, `valor`, `conducta`, `sector`.
- **Reglas de riesgo aplicadas:**
  - `SIC-01` (`MEDIUM`, +35 pts primer registro, +15 adicionales, `coincidencia_tipo="homonimo_nombre"`): sanción administrativa ejecutoriada (`en firme`) impuesta por la SIC.
  - `SIC-02` (`MEDIUM`, +45 pts primer registro, +15 adicionales, `coincidencia_tipo="homonimo_nombre"`): multa SIC en firme ≥ COP 50.000.000.
- **Límites conocidos:** El dataset abierto de la SIC no publica columna NIT; las coincidencias por razón social normalizada se marcan explícitamente como `homonimo_nombre` con advertencia para confirmar titularidad en la resolución citada.
- **CAPTCHA:** No requiere.
- **Términos de uso:** Datos Abiertos Colombia / Superintendencia de Industria y Comercio (Ley 1712 de 2014).

### 2.7 Procuraduría General — Antecedentes SIRI (`procuraduria_siri`)
- **URL exacta:** `https://www.datos.gov.co/resource/iaeu-rcn6.json`
- **Dominio en allowlist:** `www.datos.gov.co`
- **Nivel y modo:** Nivel 1 · Consulta en vivo vía API abierta Socrata (Fase 2).
- **Formato:** `application/json`
- **Parámetro de consulta:** `$q=<DOC_RL>` + `$limit=15` con verificación exacta de dígitos sobre `numero_identificacion` (removiendo relleno de espacios). Dado que SIRI abierto registra exclusivamente personas naturales (cédulas de ciudadanía y extranjería), se cruza la cédula del **representante legal** reportada en RUES cuando está disponible; el documento personal se enmascara (`****XXXX`) en el informe y nunca se expone en los campos de la entidad ni en la URL almacenada (minimización de datos, Ley 1581 de 2012).
- **Campos utilizados:** `numero_siri`, `tipo_inhabilidad`, `numero_identificacion`, `sanciones`, `providencia`, `autoridad`, `fecha_efectos_juridicos`.
- **Reglas de riesgo aplicadas:**
  - `PROCURADURIA-01` (`MEDIUM`, +50 pts primer registro, +15 adicionales, `coincidencia_tipo="representante_legal"`): antecedente o inhabilidad registrada en SIRI contra el representante legal inscrito en RUES.
- **Límites conocidos:** Solo aplica cuando RUES reporta cédula de ciudadanía/extranjería del representante legal. No sustituye el certificado oficial de antecedentes disciplinarios de la Procuraduría.
- **CAPTCHA:** No requiere.
- **Términos de uso:** Datos Abiertos Colombia / Procuraduría General de la Nación (Ley 1712 de 2014).

### 2.8 OFAC SDN — US Treasury Consolidated Sanctions List (`ofac_sdn`)
- **URL exacta:** `https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML`
- **Dominios en allowlist:** `sanctionslistservice.ofac.treas.gov` y el bucket oficial GovCloud al que redirige (`wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com`).
- **Nivel y modo:** Nivel 1 · **Sincronización periódica local** en PostgreSQL (`sanctions_entries` + `source_sync_runs`) ejecutada dentro del proceso FastAPI mediante `APScheduler` al iniciar en modo `live` y cada `OFAC_SYNC_INTERVAL_HOURS` horas (por defecto `12 h`). La consulta por NIT es 100% local y no sale a internet por cada solicitud del usuario.
- **Formato:** `text/xml` / `application/xml` (parseado exclusivamente con `defusedxml` bloqueando DTD, XXE y *billion laughs*).
- **Campos XML utilizados:** `<sdnList>` → `<sdnEntry>` → `<uid>`, `<sdnType>`, `<lastName>`, `<firstName>`, `<programList>/<program>`, `<idList>/<id>/<idNumber>`, `<remarks>`.
- **Validación de integridad (RNF-16):** antes de reemplazar la tabla `sanctions_entries`, `app/sources/sync.py` verifica tamaño permitido (`64 bytes .. 50 MB`), checksum SHA-256 en tiempo constante (cuando se suministra valor esperado), parseo seguro con `defusedxml`, nodo raíz `<sdnList>` y número mínimo de registros. Ante cualquier fallo se registra `SourceSyncRun(status="REJECTED")` y **se preserva intacta la última lista válida**.
- **Reglas de riesgo y manejo de homónimos:**
  - `OFAC-NIT-01` (`HIGH`, +85 pts, `coincidencia_tipo="exacta_nit"`): coincidencia exacta del NIT en `<idNumber>`.
  - `OFAC-HOMONIMO-01` (`MEDIUM`, +35 pts, `coincidencia_tipo="homonimo_nombre"`): coincidencia únicamente por razón social normalizada. Incluye advertencia explícita de **posible homónimo** para revisión manual y nunca se afirma como coincidencia confirmada por NIT.
- **Límites conocidos:** El archivo `SDN.XML` ronda los ~30 MB; se limita mediante `OFAC_MAX_RESPONSE_BYTES` (`50 MB`, separado del límite de `5 MB` para APIs JSON) con timeout mínimo de `30 s`, parseo fuera del event loop (`asyncio.to_thread`), reemplazo serializado (`pg_advisory_xact_lock`) e invalidación automática de caché Redis tras cada sincronización exitosa.
- **CAPTCHA:** No requiere.
- **Términos de uso:** Obra del Gobierno Federal de los Estados Unidos (U.S. Department of the Treasury — OFAC) de dominio público (*Public Domain*, 17 U.S.C. § 105), publicada expresamente para consulta y descarga automatizada de cumplimiento.

---

## 3. Estrategia de Caché, Resiliencia y Frescura (RNF-08, RNF-17)

1. **Caché Redis (`cache-aside`):**
   - Clave por fuente y NIT: `source_cache:{codigo}:{nit}`.
   - TTL por defecto: `SOURCE_CACHE_TTL_SECONDS = 3600` (1 hora), configurable en `app/core/config.py`.
   - Solo se almacenan en caché respuestas exitosas (`ok` o `sin_hallazgos`); nunca se cachean estados `no_disponible` ni `desactualizado`.
   - El informe siempre muestra la fecha UTC original de consulta (`consultado_en`) y si provino de caché (`desde_cache`).
2. **Concurrencia, Timeouts y Circuit Breaker (RNF-08):**
   - Límite global de concurrencia externa: `OUTBOUND_MAX_CONCURRENT = 5` (`asyncio.Semaphore`).
   - Timeout estricto por petición saliente: `OUTBOUND_TIMEOUT_SECONDS = 10` segundos para APIs JSON interactivas (y mínimo `30` segundos para la descarga en segundo plano de `OFAC SDN.XML`).
   - Reintentos con *exponential backoff* (hasta 2 reintentos ante timeouts o HTTP 5xx/429).
   - **Circuit Breaker por fuente:** 3 fallos consecutivos abren el circuito durante `60` segundos (`CircuitOpenError`), evitando acumulación de esperas y protegiendo la disponibilidad del servicio.
3. **Política Fail-Secure y Frescura ⚪ (RNF-17):**
   - Antigüedad máxima permitida: `SOURCE_MAX_STALE_SECONDS = 86400` (24 horas).
   - Si un dato en caché o la última sincronización exitosa de OFAC SDN supera `max_stale_segundos`, su estado se degrada automáticamente a `desactualizado` (⚪).
   - Si cualquier fuente falla, hace timeout o tiene el circuit breaker abierto, su estado es `no_disponible` (⚪) y el informe se genera igualmente con las demás fuentes.
   - **Regla de oro del semáforo:** un informe con una o más fuentes en `no_disponible` o `desactualizado` **NUNCA** puede clasificarse como 🟢 (`Riesgo Bajo`); si no hay hallazgos medios/altos en las demás fuentes, recibe estado ⚪ `UNVERIFIED` (`No Verificado (Verificacion Incompleta)`).
