# Consideraciones Legales, Éticas y de Protección de Datos — VeriNIT

> **Proyecto:** VeriNIT — Plataforma OSINT de Informes de Riesgo Empresarial por NIT (Colombia)  
> **Asignatura:** Introducción a la Criptografía y a la Seguridad de la Información  
> **Jurisdicción de referencia:** República de Colombia

---

## 1. Marco Normativo Colombiano Aplicable

El diseño arquitectónico y criptográfico de VeriNIT incorpora consideraciones jurídicas y de cumplimiento regulatorio aplicables al tratamiento de información empresarial y de fuentes públicas en Colombia:

| Norma | Objeto y Relación con VeriNIT |
|---|---|
| **Ley Estatutaria 1581 de 2012** *(Habeas Data)* | Dicta disposiciones generales para la protección de datos personales. Aplica porque los informes generados sobre personas jurídicas pueden contener incidentalmente datos de personas naturales (representantes legales, contratistas o personas vinculadas a registros públicos) y porque la plataforma administra cuentas de usuarios analistas. |
| **Decreto 1377 de 2013** *(compilado en el Decreto Único Reglamentario 1074 de 2015, Cap. 25)* | Reglamenta parcialmente la Ley 1581 de 2012 en cuanto a autorización, políticas de tratamiento, medidas de seguridad técnicas y ejercicio de derechos de consulta, rectificación y supresión. |
| **Ley 1712 de 2014** *(Transparencia y Acceso a la Información Pública)* | Fundamenta el consumo legítimo de los conjuntos de datos abiertos publicados oficialmente por el Estado colombiano en `datos.gov.co` (RUES, Contraloría, SECOP I y SECOP II). |
| **Ley 1266 de 2008** *(Habeas Data financiero y crediticio)* | Delimita el alcance: VeriNIT **no** actúa como operador de información financiera o crediticia ni constituye central de riesgo; sus resultados no corresponden a reportes crediticios ni puntajes de crédito. |
| **Ley 1273 de 2009** *(De la protección de la información y de los datos — Código Penal)* | Establece los delitos informáticos en Colombia (acceso abusivo a sistema informático, obstaculización ilegítima, violación de datos personales). Fundamenta la restricción absoluta de ejecutar las pruebas de seguridad exclusivamente sobre el entorno Docker propio y autorizado del proyecto. |

---

## 2. Principios de la Ley 1581 de 2012 y Controles Técnicos en VeriNIT

El artículo 4 de la Ley 1581 de 2012 establece principios rectores que VeriNIT traduce en controles técnicos verificables (*Privacy and Security by Design*):

### 2.1 Principio de Finalidad
- Los datos recolectados y consultados tienen una finalidad explícita, legítima y acotada: **generar informes informativos de apoyo a procesos de debida diligencia preventiva sobre personas jurídicas identificadas por NIT colombiano**, dentro de un contexto académico y demostrativo.
- Los datos de las cuentas de usuario (`users`) se emplean exclusivamente para autenticación fuerte, autorización de acceso al historial propio, notificaciones de seguridad y trazabilidad forense.

### 2.2 Principio de Minimización de Datos
- **En cuentas de usuario:** solo se recopilan correo electrónico, nombre completo, hash de contraseña (`Argon2id`) y semilla 2FA (`TOTP` cifrada). No se solicitan documentos de identidad personales, teléfonos ni datos sensibles del titular de la cuenta.
- **En consultas OSINT:** las consultas hacia APIs oficiales utilizan únicamente el número de NIT validado matemáticamente (`RNF-01`), sin recolectar historiales privados, información tributaria reservada ni bases de datos no públicas.
- **En registros de auditoría (`RNF-07`):** las claves potencialmente sensibles (`password`, `token`, `secret`, `authorization`, `cookie`, `totp`, `key`) se redactan automáticamente como `[REDACTED]` y ningún NIT en claro se persiste en `details` ni en texto plano en la base de datos.

### 2.3 Principio de Veracidad, Calidad y Temporalidad
- **Explicabilidad y trazabilidad de origen:** cada alerta muestra la **fuente oficial exacta**, la **fecha del evento**, la **fecha UTC de consulta**, el **enlace HTTPS a la fuente original** y la **regla de negocio** que la originó (`RUES-01`, `SECOP1-02`, `CONTRALORIA-01`, `OFAC-NIT-01`, etc.).
- **Prevención de atribuciones erróneas por homonimia:** cuando la lista internacional OFAC SDN presenta una coincidencia únicamente por razón social normalizada y no por NIT exacto, el motor de scoring clasifica la alerta como `coincidencia_tipo="homonimo_nombre"` (`OFAC-HOMONIMO-01`) e incorpora una **advertencia destacada de posible homónimo** exigiendo validación manual humana. Nunca se afirma una sanción sin coincidencia verificada.
- **Control de vigencia (`RNF-17`):** todo dato con antigüedad superior a `SOURCE_MAX_STALE_SECONDS` (`24 horas`) se degrada automáticamente a estado `desactualizado` (⚪ `UNVERIFIED`). Una fuente caída o vencida **nunca** produce un semáforo verde 🟢, evitando conclusiones desactualizadas o falsamente favorables.

### 2.4 Principio de Seguridad y Acceso Restringido (`RNF-23`, `RNF-05`, `RNF-06`, `RNF-11`, `RNF-07`)
El artículo 4 (literal g) de la Ley 1581 de 2012 exige medidas técnicas, humanas y administrativas para otorgar seguridad a los registros evitando su adulteración, pérdida, consulta, uso o acceso no autorizado. VeriNIT materializa esta obligación mediante protección en profundidad:

| Riesgo sobre Datos Personales / Consultas | Control Técnico Implementado en VeriNIT | RNF |
|---|---|---|
| Exposición de datos sensibles en disco, BD o volcados | Cifrado autenticado a nivel de aplicación **AES-256-GCM** con nonce único de 12 bytes y **AAD** vinculante (`table\|column\|row_id`) sobre `users.totp_secret_encrypted`, `reports.nit_encrypted`, `reports.company_name_encrypted`, `reports.payload_encrypted`, `query_jobs.nit_encrypted` y `audit_logs.nit_encrypted`. | `RNF-23` |
| Filtración de qué empresas investiga cada usuario | Búsqueda indexada por NIT mediante ***blind index* `HMAC-SHA256`** con clave criptográfica estrictamente separada (`BLIND_INDEX_KEY != ENCRYPTION_KEYS_JSON`), permitiendo localizar informes sin guardar NITs en claro. | `RNF-23` |
| Robo o manipulación de respaldos de base de datos | Respaldos generados por *streaming* en memoria cifrados con **AES-256-GCM** (`make backup`), permisos `600`, sin archivos `.sql` planos en disco y con verificación de etiqueta GCM antes de restaurar (`make restore`). | `RNF-22`, `RNF-23` |
| Compromiso de credenciales de usuarios | Contraseñas ≥ 12 caracteres hasheadas con **Argon2id** (`m=65536, t=3, p=4`), segundo factor **TOTP** obligatorio y secretos aislados fuera del repositorio (`.env` con `chmod 600`). | `RNF-02`, `RNF-05` |
| Interceptación en tránsito | Canal seguro obligatorio **HTTPS (TLS 1.2 / 1.3)** con cifrados AEAD modernos, redirección `301` y **HSTS** (`31536000 s`). | `RNF-06` |
| Acceso indebido de un analista a informes ajenos | Control de acceso estricto **anti-IDOR** (`owner_id == auth.user.id`), separación de roles **RBAC** (`user` vs `admin`) y **Authentication Enforcer** verificado sobre todas las rutas. | `RNF-11` |
| Alteración o borrado de evidencia de accesos | Tabla `audit_logs` inmutable (*append-only*) protegida por privilegios mínimos de PostgreSQL (`verinit_app` sin `UPDATE`/`DELETE`), triggers de bloqueo y cadena criptográfica **SHA-256**. | `RNF-07`, `RNF-16` |
| Cuenta comprometida o acceso anómalo | Revocación inmediata de sesiones en Redis (< 5 s, `RNF-20`) y notificaciones persistentes al usuario ante bloqueos o inicios de sesión desde nuevas IPs (`RNF-21`). | `RNF-20`, `RNF-21` |

### 2.5 Derechos de los Titulares y Responsabilidad Demostrada
En un eventual despliegue productivo real (fuera del entorno académico local), la organización responsable del tratamiento deberá complementar los controles técnicos de VeriNIT con medidas organizacionales exigidas por la Ley 1581 de 2012 y el Decreto 1377 de 2013:
1. Publicar una **Política de Tratamiento de Datos Personales** y un **Aviso de Privacidad** formal identificando al Responsable del Tratamiento y sus canales de atención.
2. Habilitar un procedimiento documentado para atender consultas y reclamos (**derechos ARCO**: Acceso, Rectificación, Actualización y Supresión), junto con políticas explícitas de retención y eliminación periódica de informes históricos.
3. Registrar las bases de datos ante la Superintendencia de Industria y Comercio (RNBD) si la entidad responsable supera los umbrales legales vigentes.

---

## 3. Carácter Estrictamente Informativo del Semáforo (🟢🟡🔴⚪)

Cada informe emitido por VeriNIT —tanto en la vista HTML, en el sobre JSON firmado con Ed25519 como en el documento PDF exportado— incluye de forma obligatoria el aviso legal definido en [`app/scoring/engine.py`](../app/scoring/engine.py) (`LEGAL_DISCLAIMER`):

> *«Este informe es de carácter estrictamente informativo, construido a partir de fuentes públicas oficiales y listas abiertas. No constituye una certificación legal, antecedentes judiciales ni calificación crediticia. Tratamiento sujeto a la Ley 1581 de 2012 (Habeas Data).»*

En consecuencia:
- **No es una certificación oficial:** los resultados no sustituyen certificados expedidos directamente por Confecámaras (RUES), la Contraloría General de la República, la Procuraduría General de la Nación, la Policía Nacional, la DIAN o la OFAC.
- **No es una calificación crediticia ni jurídica vinculante:** el puntaje (`0–100`) y el semáforo (🟢 `Riesgo Bajo`, 🟡 `Riesgo Medio`, 🔴 `Riesgo Alto`, ⚪ `No Verificado`) son indicadores heurísticos de apoyo que requieren interpretación y corroboración documental por un analista humano antes de adoptar decisiones contractuales o comerciales.
- **Limitaciones de rezago de datos abiertos:** los conjuntos de `datos.gov.co` se actualizan según la periodicidad de cada entidad publicadora; por ello cada hallazgo presenta su fecha de evento y fecha de consulta UTC.

---

## 4. Política Ética de Uso Exclusivo de Fuentes Públicas Abiertas (OSINT)

Conforme a [`PLAN.md`](../PLAN.md) (§3 y §3b) y al catálogo verificado en [`docs/fuentes.md`](./fuentes.md), VeriNIT opera bajo reglas estrictas de recolección ética de fuentes abiertas (*OSINT*):

1. **Solo fuentes oficiales de Nivel 1:** la plataforma consume únicamente cinco fuentes públicas oficiales verificadas:
   - `rues`, `contraloria`, `secop1` y `secop2` a través de APIs de Datos Abiertos del Gobierno de Colombia (`www.datos.gov.co`, Ley 1712 de 2014).
   - `ofac_sdn` a través de la publicación oficial del Departamento del Tesoro de los Estados Unidos (`sanctionslistservice.ofac.treas.gov`, obra de dominio público federal, 17 U.S.C. § 105), sincronizada periódicamente y consultada en local para evitar cargas innecesarias sobre el servidor oficial.
2. **Prohibición absoluta de evasión de controles técnicos:** VeriNIT **no** evade CAPTCHAs, **no** emplea técnicas de elusión de bloqueos, **no** realiza *scraping* HTML que contravenga términos de uso ni accede a portales privados o filtraciones de datos. Cualquier fuente oficial que exija CAPTCHA o restrinja consultas automatizadas queda fuera de alcance por diseño.
3. **Uso responsable de cuotas y salida controlada (`RNF-08`, `RNF-09`):** el gateway único ([`app/sources/gateway.py`](../app/sources/gateway.py)) impone una allowlist estricta de dominios, caché Redis (TTL 1 hora), límite global de concurrencia (`5` conexiones simultáneas), timeout de `10 s` y *circuit breaker*, evitando generar carga excesiva sobre las APIs públicas.

---

## 5. Alcance Ético del Laboratorio de Seguridad (Fase 5)

Todas las actividades de evaluación de seguridad, análisis dinámico y auditoría descritas en [`docs/laboratorio.md`](./laboratorio.md) y [`docs/auditoria.md`](./auditoria.md) se ejecutaron bajo los principios del hacking ético responsable y en estricto acatamiento de la Ley 1273 de 2009:

- **Perímetro exclusivo local y autorizado:** todas las herramientas de diagnóstico (`nmap`, `testssl.sh`, `OWASP ZAP`, `sqlmap`, `gitleaks`, `pip-audit`, `Trivy` y pruebas `pytest`) se dirigieron **únicamente** contra `127.0.0.1` y los cuatro contenedores locales de VeriNIT (`verinit-nginx`, `verinit-app`, `verinit-db`, `verinit-redis`) dentro de la máquina virtual aislada del proyecto.
- **Cero pruebas contra terceros:** nunca se ejecutaron escaneos, pruebas de carga ni solicitudes malformadas contra dominios externos (`datos.gov.co`, `ofac.treas.gov`, ni infraestructura de terceros).
- **Pruebas no destructivas y trazables:** toda verificación dejó evidencia verificable en `evidence/` sin comprometer datos reales de personas ni infraestructura ajena, orientándose exclusivamente al diagnóstico, remediación y verificación de los 23 RNF del curso.
