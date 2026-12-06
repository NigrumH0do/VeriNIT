# Reporte Automatizado de Verificación de RNF — VeriNIT

> Generado automáticamente por `scripts/generate_rnf_report.py` (`make verify`) el **2026-12-06 16:03:59 UTC**.
> Regla objetiva (`PLAN.md` §4b): un RNF solo se marca **✅** si todas sus pruebas `@pytest.mark.rnf("RNF-XX")` pasan (`passed > 0`, `failed == 0`) **y** existen todos sus archivos requeridos en `evidence/`.

## 1. Resumen Ejecutivo

| Indicador | Valor |
|---|---|
| **Total RNF evaluados** | **23** (`RNF-01` .. `RNF-23`) |
| **Estado global RNF** | **23 ✅** · **0 ⏳** (pruebas OK, falta evidencia) · **0 ❌** |
| **Prioridad 🔴 Núcleo (obligatorios)** | 12/12 ✅ · 0 ⏳ · 0 ❌ |
| **Prioridad 🟠 Importantes** | 6/6 ✅ · 0 ⏳ · 0 ❌ |
| **Prioridad 🟡 Deseables** | 5/5 ✅ · 0 ⏳ · 0 ❌ |
| **Pruebas unitarias (`tests/unit/`)** | 12 pasadas · 0 falladas · 0 omitidas (total 12) |
| **Código de salida `pytest`** | `0` |

## 2. Estado Detallado por RNF (`RNF-01` .. `RNF-23`)

| RNF | Prioridad | Descripción | Estado | Pruebas (Pass / Fail) | Evidencia / Observaciones |
|---|---|---|---|---|---|
| **RNF-01** | 🔴 | Validación de entrada | ✅ | `2` / `0` ([test_rnf_01_input.py](../tests/security/test_rnf_01_input.py)) | ✅ [rnf01_sqlmap.txt](../evidence/rnf01_sqlmap.txt) |
| **RNF-02** | 🔴 | Autenticación fuerte con 2FA | ✅ | `4` / `0` ([test_rnf_02_auth.py](../tests/security/test_rnf_02_auth.py)) | Verificación automatizada (`pytest`) |
| **RNF-03** | 🟠 | Tokens con expiración | ✅ | `2` / `0` ([test_rnf_03_tokens.py](../tests/security/test_rnf_03_tokens.py)) | Verificación automatizada (`pytest`) |
| **RNF-04** | 🔴 | Bloqueo por intentos fallidos | ✅ | `2` / `0` ([test_rnf_04_lockout.py](../tests/security/test_rnf_04_lockout.py)) | ✅ [rnf04_bruteforce.txt](../evidence/rnf04_bruteforce.txt) |
| **RNF-05** | 🔴 | Almacenamiento seguro de credenciales y secretos | ✅ | `3` / `0` ([test_rnf_05_secrets.py](../tests/security/test_rnf_05_secrets.py)) | ✅ [rnf05_gitleaks.txt](../evidence/rnf05_gitleaks.txt) |
| **RNF-06** | 🔴 | Canal seguro (cifrado en tránsito) | ✅ | `3` / `0` ([test_rnf_06_tls.py](../tests/security/test_rnf_06_tls.py)) | ✅ [rnf06_testssl.txt](../evidence/rnf06_testssl.txt) |
| **RNF-07** | 🔴 | Auditoría inmutable | ✅ | `3` / `0` ([test_rnf_07_audit.py](../tests/security/test_rnf_07_audit.py)) | Verificación automatizada (`pytest`) |
| **RNF-08** | 🔴 | Resistencia a abuso y denegación de servicio | ✅ | `4` / `0` ([test_rnf_08_dos.py](../tests/security/test_rnf_08_dos.py)) | ✅ [rnf08_load.txt](../evidence/rnf08_load.txt) |
| **RNF-09** | 🔴 | Anti-SSRF y gateway de salida | ✅ | `13` / `0` ([test_rnf_09_ssrf.py](../tests/security/test_rnf_09_ssrf.py)) | Verificación automatizada (`pytest`) |
| **RNF-10** | 🟡 | Captcha | ✅ | `3` / `0` ([test_rnf_10_captcha.py](../tests/security/test_rnf_10_captcha.py)) | Verificación automatizada (`pytest`) |
| **RNF-11** | 🔴 | Autorización y control de acceso | ✅ | `3` / `0` ([test_rnf_11_access.py](../tests/security/test_rnf_11_access.py)) | Verificación automatizada (`pytest`) |
| **RNF-12** | 🟠 | Configuración segura por defecto | ✅ | `4` / `0` ([test_rnf_12_config.py](../tests/security/test_rnf_12_config.py)) | ✅ [rnf12_zap.html](../evidence/rnf12_zap.html) |
| **RNF-13** | 🟠 | XSS, CSRF y cookies seguras | ✅ | `3` / `0` ([test_rnf_13_xss_csrf.py](../tests/security/test_rnf_13_xss_csrf.py)) | Verificación automatizada (`pytest`) |
| **RNF-14** | 🟡 | Dependencias e imágenes sin vulnerabilidades altas | ✅ | `3` / `0` ([test_rnf_14_supply_chain.py](../tests/security/test_rnf_14_supply_chain.py)) | ✅ [rnf14_pipaudit.txt](../evidence/rnf14_pipaudit.txt)<br>✅ [rnf14_trivy.txt](../evidence/rnf14_trivy.txt) |
| **RNF-15** | 🟠 | Detección de intrusión | ✅ | `2` / `0` ([test_rnf_15_events.py](../tests/security/test_rnf_15_events.py)) | Verificación automatizada (`pytest`) |
| **RNF-16** | 🟠 | Integridad de mensajes y datos | ✅ | `4` / `0` ([test_rnf_16_integrity.py](../tests/security/test_rnf_16_integrity.py)) | Verificación automatizada (`pytest`) |
| **RNF-17** | 🟡 | Detección de retraso y reutilización | ✅ | `2` / `0` ([test_rnf_17_freshness.py](../tests/security/test_rnf_17_freshness.py)) | Verificación automatizada (`pytest`) |
| **RNF-18** | 🔴 | Reverse proxy y segmentación de red | ✅ | `3` / `0` ([test_rnf_18_network.py](../tests/security/test_rnf_18_network.py)) | ✅ [rnf18_nmap.txt](../evidence/rnf18_nmap.txt) |
| **RNF-19** | 🔴 | WAF (ModSecurity + OWASP CRS) | ✅ | `2` / `0` ([test_rnf_19_waf.py](../tests/security/test_rnf_19_waf.py)) | ✅ [rnf19_waf.log](../evidence/rnf19_waf.log) |
| **RNF-20** | 🟠 | Revocación de acceso | ✅ | `2` / `0` ([test_rnf_20_revoke.py](../tests/security/test_rnf_20_revoke.py)) | Verificación automatizada (`pytest`) |
| **RNF-21** | 🟡 | Informar al actor | ✅ | `2` / `0` ([test_rnf_21_notify.py](../tests/security/test_rnf_21_notify.py)) | Verificación automatizada (`pytest`) |
| **RNF-22** | 🟡 | Respaldo y restauración | ✅ | `3` / `0` ([test_rnf_22_restore.py](../tests/security/test_rnf_22_restore.py)) | Verificación automatizada (`pytest`) |
| **RNF-23** | 🔴 | Cifrado de datos en reposo | ✅ | `5` / `0` ([test_rnf_23_encryption.py](../tests/security/test_rnf_23_encryption.py)) | ✅ [rnf23_dump_grep.txt](../evidence/rnf23_dump_grep.txt) |

## 3. Matriz de Cobertura de Tácticas de Seguridad (`PLAN.md` §2c)

| Categoría | Táctica | RNF Asociados | Cobertura |
|---|---|---|---|
| **Detect Attacks** | Detect Intrusion | **RNF-15** (✅), **RNF-19** (✅) | ✅ |
| **Detect Attacks** | Detect Service Denial | **RNF-08** (✅), **RNF-19** (✅) | ✅ |
| **Detect Attacks** | Verify Message Integrity | **RNF-16** (✅) | ✅ |
| **Detect Attacks** | Detect Message Delay | **RNF-17** (✅) | ✅ |
| **Resist Attacks** | Identify Actors | **RNF-02** (✅), **RNF-07** (✅) | ✅ |
| **Resist Attacks** | Authenticate Actor | **RNF-02** (✅), **RNF-03** (✅), **RNF-05** (✅), **RNF-10** (✅) | ✅ |
| **Resist Attacks** | Authorize Actors | **RNF-11** (✅) | ✅ |
| **Resist Attacks** | Limit Access | **RNF-09** (✅), **RNF-18** (✅) | ✅ |
| **Resist Attacks** | Limit Exposure | **RNF-12** (✅), **RNF-18** (✅) | ✅ |
| **Resist Attacks** | Encrypt Data | **RNF-05** (✅), **RNF-06** (✅), **RNF-23** (✅) | ✅ |
| **Resist Attacks** | Separate Entities | **RNF-18** (✅) | ✅ |
| **Resist Attacks** | Change Default Settings | **RNF-12** (✅) | ✅ |
| **React to Attacks** | Revoke Access | **RNF-20** (✅) | ✅ |
| **React to Attacks** | Lock Computer | **RNF-04** (✅) | ✅ |
| **React to Attacks** | Inform Actors | **RNF-21** (✅) | ✅ |
| **Recover from Attacks** | Maintain Audit Trail | **RNF-07** (✅) | ✅ |
| **Recover from Attacks** | Restore | **RNF-22** (✅) | ✅ |

**Tácticas con al menos un RNF en verde:** `17/17`.

Además, **RNF-01** (validación de entrada), **RNF-13** (XSS/CSRF/cookies) y **RNF-14** (cadena de suministro) complementan la cobertura OWASP Top 10.
