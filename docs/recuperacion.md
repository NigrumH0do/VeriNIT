# Plan de Respaldo, Restauración y Rotación de Claves — VeriNIT

> Cobertura: **RNF-22 (Respaldo y restauración)**, **RNF-23 (Cifrado de datos en reposo)**, **RNF-16 (Integridad de mensajes y datos)** y **RNF-07 (Auditoría inmutable)**.

## 1. Objetivos de recuperación (RPO y RTO)

| Métrica | Objetivo | Estrategia operativa |
|---|---|---|
| **RPO** *(Recovery Point Objective)* | **≤ 24 horas** (programación diaria recomendada; ≤ 1 hora antes de despliegues o migraciones) | Ejecución periódica de `make backup` con almacenamiento fuera del contenedor de BD y custodia separada de claves criptográficas. |
| **RTO** *(Recovery Time Objective)* | **≤ 15 minutos** | Infraestructura declarativa en Docker Compose + restauración directa por *streaming* cifrado (`make restore`) + verificación automatizada de cadena SHA-256. |

### Custodia separada de secretos (Regla de oro RNF-05 / RNF-23)

Los respaldos en `backups/*.sql.enc` están cifrados con **AES-256-GCM** y **NO** contienen las claves maestras. Para poder restaurar tras un desastre total del host, el operador debe resguardar en una bóveda de secretos independiente (fuera de la BD y fuera del repositorio Git):

1. `ENCRYPTION_KEYS_JSON` y `ACTIVE_ENCRYPTION_KEY_ID` (claves simétricas AES-256-GCM).
2. `BLIND_INDEX_KEY` (clave HMAC-SHA256 estrictamente distinta de las claves de cifrado).
3. `secrets/ed25519_private.pem` y `secrets/ed25519_public.pem` (par Ed25519 para validar informes firmados).

> [!CAUTION]
> Nunca guardes el archivo `.env` ni `secrets/ed25519_private.pem` en el mismo volumen que los respaldos ni dentro del control de versiones. La pérdida de `ENCRYPTION_KEYS_JSON` hace criptográficamente irrecuperables los respaldos y los campos cifrados de la base de datos.

---

## 2. Procedimiento de respaldo cifrado (`make backup`)

### Ejecución estándar

```bash
make backup
```

O invocando directamente el script (opcionalmente indicando una ruta de salida):

```bash
./scripts/backup.sh
# o con ruta personalizada:
./scripts/backup.sh backups/verinit_previo_migracion.sql.enc
```

### Cómo funciona internamente

1. Carga las variables de `.env` de forma segura (sin ejecutar código ni imprimir secretos en consola).
2. Ejecuta `pg_dump --clean --if-exists` dentro del contenedor `db` y canaliza la salida en memoria (*pipe*) hacia `docker compose exec -T app python -m app.core.crypto encrypt-stream`.
3. `app/core/crypto.py` cifra el volcado completo con **AES-256-GCM** usando la clave activa (`ACTIVE_ENCRYPTION_KEY_ID`), un **nonce aleatorio único de 12 bytes** (`os.urandom(12)`) y **AAD** (`verinit-pg-backup-v1` + cabecera JSON autenticada).
4. **Ningún archivo `.sql` en texto plano toca el disco** en el host ni en los contenedores.
5. Asigna permisos estrictos `600` al archivo `backups/verinit_YYYYMMDD_HHMMSS.sql.enc` (directorio `backups/` en `700`).
6. Verifica automáticamente que el archivo cifrado no contenga sentencias SQL legibles (`CREATE TABLE`, `INSERT INTO`, `COPY public.`), llaves privadas ni NITs en claro.

---

## 3. Procedimiento de restauración (`make restore`)

### 3.1. Restauración de prueba en base de datos limpia (recomendado antes de producción)

Para validar un respaldo sin afectar la base de datos principal (`verinit`), especifica `TARGET_DB`:

```bash
TARGET_DB=verinit_restore_test ./scripts/restore.sh backups/verinit_YYYYMMDD_HHMMSS.sql.enc
```

Si `verinit_restore_test` no existe, `scripts/restore.sh` la crea automáticamente, descifra el respaldo en memoria (`decrypt-stream`), valida la etiqueta de autenticación GCM antes de emitir un solo byte SQL y carga el esquema, disparadores (*triggers*) y datos.

> [!IMPORTANT]
> Si el archivo `.sql.enc` fue manipulado (aunque sea 1 bit), o si se usa una clave/AAD incorrecta, `AESGCM.decrypt` rechaza el bloque completo con error de autenticación antes de enviar cualquier sentencia a PostgreSQL (*fail-secure*).

### 3.2. Restauración sobre la base de datos principal (recuperación ante incidente)

1. Detener el tráfico entrante (o detener únicamente el contenedor `app` si se requiere mantenimiento exclusivo):
   ```bash
   docker compose stop nginx
   ```
2. Ejecutar la restauración con el respaldo más reciente o uno específico:
   ```bash
   # Respaldo más reciente en backups/:
   make restore

   # O indicando un archivo específico:
   make restore BACKUP_FILE=backups/verinit_YYYYMMDD_HHMMSS.sql.enc
   ```
3. Levantar nuevamente el borde:
   ```bash
   docker compose start nginx
   ```

---

## 4. Rotación de claves AES-256-GCM (`v1` → `v2`)

El diseño de cifrado de campos (`key_id|nonce_b64|ct_tag_b64`) y de respaldos (cabecera JSON con `key_id`) permite rotar claves **sin tiempo de inactividad** y sin perder acceso a datos históricos.

### Paso 1: Generar la nueva clave `v2` (256 bits / 64 hex)

```bash
NEW_KEY_V2="$(openssl rand -hex 32)"
```

Verifica que `NEW_KEY_V2` sea distinta de `v1` y distinta de `BLIND_INDEX_KEY`.

### Paso 2: Incorporar `v2` manteniendo `v1` en el llavero (fase de doble clave)

Actualiza `.env` manteniendo `v1` para descifrar registros antiguos y activando `v2` para todo cifrado nuevo:

```env
ACTIVE_ENCRYPTION_KEY_ID=v2
ENCRYPTION_KEYS_JSON={"v1":"<HEX_CLAVE_V1>","v2":"<HEX_CLAVE_V2>"}
```

Reinicia la aplicación para cargar la nueva configuración:

```bash
docker compose up -d app
```

Desde este momento:
- Los registros cifrados con `v1` se siguen leyendo de forma transparente (`decrypt_field` selecciona la clave según el `key_id` del prefijo).
- Todos los nuevos secretos TOTP, informes y respaldos se cifran automáticamente con `v2`.

### Paso 3: Re-cifrar registros existentes de `v1` a `v2`

Ejecuta un proceso controlado dentro del contenedor `app` usando `reencrypt_field` (genera un nonce único nuevo y conserva intacto el AAD `table|column|row_id`):

```bash
docker compose exec -T app python -c '
from sqlalchemy import select
from app.core.database import SessionLocal
from app.core.models import User, Report, QueryJob
from app.core.crypto import get_token_key_id, reencrypt_field

TARGET = "v2"
with SessionLocal() as db:
    for user in db.execute(select(User)).scalars():
        if get_token_key_id(user.totp_secret_encrypted) != TARGET:
            user.totp_secret_encrypted = reencrypt_field(
                user.totp_secret_encrypted,
                table="users", column="totp_secret_encrypted", row_id=str(user.id),
                target_key_id=TARGET,
            )
        if user.totp_pending_secret_encrypted and get_token_key_id(user.totp_pending_secret_encrypted) != TARGET:
            user.totp_pending_secret_encrypted = reencrypt_field(
                user.totp_pending_secret_encrypted,
                table="users", column="totp_pending_secret_encrypted", row_id=str(user.id),
                target_key_id=TARGET,
            )

    for rep in db.execute(select(Report)).scalars():
        rid = str(rep.id)
        for col in ("nit_encrypted", "company_name_encrypted", "payload_encrypted"):
            val = getattr(rep, col)
            if get_token_key_id(val) != TARGET:
                setattr(rep, col, reencrypt_field(val, table="reports", column=col, row_id=rid, target_key_id=TARGET))
        rep.encryption_key_id = TARGET

    for job in db.execute(select(QueryJob)).scalars():
        if get_token_key_id(job.nit_encrypted) != TARGET:
            job.nit_encrypted = reencrypt_field(
                job.nit_encrypted,
                table="query_jobs", column="nit_encrypted", row_id=str(job.id),
                target_key_id=TARGET,
            )
    db.commit()
print("[OK] Re-cifrado completado hacia", TARGET)
'
```

> [!NOTE]
> La tabla `audit_logs` es inmutable (`append-only`) por diseño (RNF-07). Conserva `v1` en `ENCRYPTION_KEYS_JSON` mientras existan registros históricos en `audit_logs` o respaldos antiguos cifrados con `v1` que deban permanecer legibles para auditoría forense. Los nuevos respaldos generados con `make backup` ya quedarán cifrados bajo `v2`.

### Paso 4: Generar respaldo bajo la nueva clave `v2`

```bash
make backup
```

---

## 5. Verificación post-restauración

Tras cualquier restauración (en BD limpia o principal), ejecuta la siguiente lista de chequeo obligatoria:

### 5.1. Conteo de usuarios, informes y auditoría

```bash
TARGET_DB="${TARGET_DB:-verinit}"
docker compose exec -T db psql -U verinit_admin -d "${TARGET_DB}" -c "
  SELECT 'users' AS tabla, count(*) FROM users
  UNION ALL
  SELECT 'reports', count(*) FROM reports
  UNION ALL
  SELECT 'audit_logs', count(*) FROM audit_logs;
"
```

Compara los conteos con los registrados antes del incidente o al finalizar el respaldo.

### 5.2. Integridad de la cadena criptográfica SHA-256 de auditoría (RNF-07 / RNF-16)

```bash
docker compose exec -T app python -c '
import json
from app.core.database import SessionLocal
from app.audit.service import verify_audit_chain

with SessionLocal() as db:
    result = verify_audit_chain(db)
print(json.dumps(result, indent=2, ensure_ascii=False))
assert result["valid"] is True, "Cadena de auditoria comprometida!"
'
```

Resultado esperado: `"valid": true`, `"broken_at_id": null` y `total_records` coincidente.

### 5.3. Verificación de inmutabilidad y permisos mínimos sobre `audit_logs`

Confirma que los *triggers* (`trg_audit_logs_immutable_row`, `trg_audit_logs_immutable_truncate`) y privilegios del rol `verinit_app` se restauraron correctamente:

```bash
docker compose exec -T db psql -U verinit_admin -d "${TARGET_DB}" -c "
  SELECT tgname FROM pg_trigger
  WHERE tgrelid = 'public.audit_logs'::regclass AND NOT tgisinternal;
"
```

### 5.4. Verificación de salud del servicio y limpieza de BD temporal

1. Confirmar salud del servicio HTTPS vía Nginx:
   ```bash
   curl -skf https://127.0.0.1/health
   ```
2. Si se restauró en una base de prueba (`verinit_restore_test`), eliminarla al terminar la validación:
   ```bash
   docker compose exec -T db psql -U verinit_admin -d postgres -c 'DROP DATABASE IF EXISTS "verinit_restore_test";'
   ```
