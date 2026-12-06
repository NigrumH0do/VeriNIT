#!/usr/bin/env python3
"""Generador objetivo del reporte de verificacion RNF (docs/rnf_report.md).

Invocado por `make verify`:
1. Ejecuta `pytest` dentro de `verinit-app` generando JUnit XML (`/tmp/rnf_junit.xml`).
2. Mapea por AST cada prueba de `tests/security/test_rnf_*.py` a su marca `@pytest.mark.rnf("RNF-XX")`.
3. Verifica la existencia (y contenido no vacio) de archivos requeridos en `evidence/` (PLAN.md Seccion 4).
4. Aplica la regla objetiva de PLAN.md Seccion 4b:
   - ✅ SOLO si passed > 0, failed == 0, errors == 0 y existen todas las evidencias requeridas.
   - ⏳ si todas las pruebas pasan (passed > 0, failed == 0) pero falta alguna evidencia en `evidence/`.
   - ❌ si alguna prueba falla/errorea o no existen pruebas marcadas ejecutadas.
5. Genera `docs/rnf_report.md` con resumen ejecutivo, tabla RNF-01..RNF-23 y matriz de tacticas (Seccion 2c).
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parents[1]
SECURITY_TESTS_DIR = REPO_ROOT / "tests" / "security"
EVIDENCE_DIR = REPO_ROOT / "evidence"
OUTPUT_REPORT_PATH = REPO_ROOT / "docs" / "rnf_report.md"


@dataclass(frozen=True)
class RnfSpec:
    rnf_id: str
    name: str
    priority: str  # 🔴 | 🟠 | 🟡
    test_file: str
    required_evidence: tuple[str, ...] = ()


RNF_SPECS: tuple[RnfSpec, ...] = (
    RnfSpec("RNF-01", "Validación de entrada", "🔴", "tests/security/test_rnf_01_input.py", ("evidence/rnf01_sqlmap.txt",)),
    RnfSpec("RNF-02", "Autenticación fuerte con 2FA", "🔴", "tests/security/test_rnf_02_auth.py"),
    RnfSpec("RNF-03", "Tokens con expiración", "🟠", "tests/security/test_rnf_03_tokens.py"),
    RnfSpec("RNF-04", "Bloqueo por intentos fallidos", "🔴", "tests/security/test_rnf_04_lockout.py", ("evidence/rnf04_bruteforce.txt",)),
    RnfSpec("RNF-05", "Almacenamiento seguro de credenciales y secretos", "🔴", "tests/security/test_rnf_05_secrets.py", ("evidence/rnf05_gitleaks.txt",)),
    RnfSpec("RNF-06", "Canal seguro (cifrado en tránsito)", "🔴", "tests/security/test_rnf_06_tls.py", ("evidence/rnf06_testssl.txt",)),
    RnfSpec("RNF-07", "Auditoría inmutable", "🔴", "tests/security/test_rnf_07_audit.py"),
    RnfSpec("RNF-08", "Resistencia a abuso y denegación de servicio", "🔴", "tests/security/test_rnf_08_dos.py", ("evidence/rnf08_load.txt",)),
    RnfSpec("RNF-09", "Anti-SSRF y gateway de salida", "🔴", "tests/security/test_rnf_09_ssrf.py"),
    RnfSpec("RNF-10", "Captcha", "🟡", "tests/security/test_rnf_10_captcha.py"),
    RnfSpec("RNF-11", "Autorización y control de acceso", "🔴", "tests/security/test_rnf_11_access.py"),
    RnfSpec("RNF-12", "Configuración segura por defecto", "🟠", "tests/security/test_rnf_12_config.py", ("evidence/rnf12_zap.html",)),
    RnfSpec("RNF-13", "XSS, CSRF y cookies seguras", "🟠", "tests/security/test_rnf_13_xss_csrf.py"),
    RnfSpec(
        "RNF-14",
        "Dependencias e imágenes sin vulnerabilidades altas",
        "🟡",
        "tests/security/test_rnf_14_supply_chain.py",
        ("evidence/rnf14_pipaudit.txt", "evidence/rnf14_trivy.txt"),
    ),
    RnfSpec("RNF-15", "Detección de intrusión", "🟠", "tests/security/test_rnf_15_events.py"),
    RnfSpec("RNF-16", "Integridad de mensajes y datos", "🟠", "tests/security/test_rnf_16_integrity.py"),
    RnfSpec("RNF-17", "Detección de retraso y reutilización", "🟡", "tests/security/test_rnf_17_freshness.py"),
    RnfSpec("RNF-18", "Reverse proxy y segmentación de red", "🔴", "tests/security/test_rnf_18_network.py", ("evidence/rnf18_nmap.txt",)),
    RnfSpec("RNF-19", "WAF (ModSecurity + OWASP CRS)", "🔴", "tests/security/test_rnf_19_waf.py", ("evidence/rnf19_waf.log",)),
    RnfSpec("RNF-20", "Revocación de acceso", "🟠", "tests/security/test_rnf_20_revoke.py"),
    RnfSpec("RNF-21", "Informar al actor", "🟡", "tests/security/test_rnf_21_notify.py"),
    RnfSpec("RNF-22", "Respaldo y restauración", "🟡", "tests/security/test_rnf_22_restore.py"),
    RnfSpec("RNF-23", "Cifrado de datos en reposo", "🔴", "tests/security/test_rnf_23_encryption.py", ("evidence/rnf23_dump_grep.txt",)),
)

# Matriz exacta de tacticas de seguridad (PLAN.md Seccion 2c)
TACTICS_MATRIX: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("Detect Attacks", "Detect Intrusion", ("RNF-15", "RNF-19")),
    ("Detect Attacks", "Detect Service Denial", ("RNF-08", "RNF-19")),
    ("Detect Attacks", "Verify Message Integrity", ("RNF-16",)),
    ("Detect Attacks", "Detect Message Delay", ("RNF-17",)),
    ("Resist Attacks", "Identify Actors", ("RNF-02", "RNF-07")),
    ("Resist Attacks", "Authenticate Actor", ("RNF-02", "RNF-03", "RNF-05", "RNF-10")),
    ("Resist Attacks", "Authorize Actors", ("RNF-11",)),
    ("Resist Attacks", "Limit Access", ("RNF-09", "RNF-18")),
    ("Resist Attacks", "Limit Exposure", ("RNF-12", "RNF-18")),
    ("Resist Attacks", "Encrypt Data", ("RNF-05", "RNF-06", "RNF-23")),
    ("Resist Attacks", "Separate Entities", ("RNF-18",)),
    ("Resist Attacks", "Change Default Settings", ("RNF-12",)),
    ("React to Attacks", "Revoke Access", ("RNF-20",)),
    ("React to Attacks", "Lock Computer", ("RNF-04",)),
    ("React to Attacks", "Inform Actors", ("RNF-21",)),
    ("Recover from Attacks", "Maintain Audit Trail", ("RNF-07",)),
    ("Recover from Attacks", "Restore", ("RNF-22",)),
)


@dataclass
class RnfResult:
    spec: RnfSpec
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    failure_causes: list[str] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)
    present_evidence: list[str] = field(default_factory=list)
    status: str = "❌"


def _extract_rnf_marks_from_expr(expr: ast.AST) -> set[str]:
    """Extrae identificadores `RNF-XX` desde un decorador `@pytest.mark.rnf("RNF-XX")`."""
    marks: set[str] = set()
    if isinstance(expr, ast.Call):
        func = expr.func
        is_rnf_mark = (
            isinstance(func, ast.Attribute)
            and func.attr == "rnf"
            and isinstance(func.value, ast.Attribute)
            and func.value.attr == "mark"
        )
        if is_rnf_mark:
            for arg in expr.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    marks.add(arg.value.strip().upper())
            for kw in expr.keywords:
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    marks.add(kw.value.value.strip().upper())
    elif isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        for elt in expr.elts:
            marks.update(_extract_rnf_marks_from_expr(elt))
    return marks


def scan_test_rnf_marks(security_dir: Path) -> dict[tuple[str, str], set[str]]:
    """Mapea `(module_dotted_name, test_func_name)` -> conjunto de marcas `RNF-XX`."""
    mapping: dict[tuple[str, str], set[str]] = {}
    if not security_dir.is_dir():
        return mapping

    repo_root_resolved = REPO_ROOT.resolve()
    for py_file in sorted(security_dir.glob("test_rnf_*.py")):
        rel_no_suffix = py_file.resolve().relative_to(repo_root_resolved).with_suffix("")
        module_name = ".".join(rel_no_suffix.parts)
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

        module_marks: set[str] = set()
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "pytestmark":
                        module_marks.update(_extract_rnf_marks_from_expr(node.value))

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
                func_marks = set(module_marks)
                for dec in node.decorator_list:
                    func_marks.update(_extract_rnf_marks_from_expr(dec))
                if func_marks:
                    mapping[(module_name, node.name)] = func_marks
            elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
                class_marks = set(module_marks)
                for dec in node.decorator_list:
                    class_marks.update(_extract_rnf_marks_from_expr(dec))
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test_"):
                        method_marks = set(class_marks)
                        for dec in item.decorator_list:
                            method_marks.update(_extract_rnf_marks_from_expr(dec))
                        if method_marks:
                            mapping[(f"{module_name}.{node.name}", item.name)] = method_marks
                            mapping[(module_name, item.name)] = method_marks

    return mapping


def run_pytest_in_container() -> tuple[int, str, str]:
    """Ejecuta pytest dentro de `verinit-app` y recupera `/tmp/rnf_junit.xml`."""
    pytest_cmd = [
        "docker",
        "compose",
        "exec",
        "-T",
        "app",
        "pytest",
        "-v",
        "tests/unit/",
        "tests/security/",
        "-o",
        "cache_dir=/tmp/pytest_cache",
        "--junitxml=/tmp/rnf_junit.xml",
    ]
    print("[INFO] Ejecutando suite de pruebas dentro del contenedor verinit-app...", flush=True)
    proc = subprocess.run(
        pytest_cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.stdout:
        print(proc.stdout)
    if proc.stderr:
        print(proc.stderr, file=sys.stderr)

    cat_proc = subprocess.run(
        ["docker", "compose", "exec", "-T", "app", "cat", "/tmp/rnf_junit.xml"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    xml_content = cat_proc.stdout if cat_proc.returncode == 0 else ""
    return proc.returncode, xml_content, proc.stdout + "\n" + proc.stderr


def parse_junit_and_evaluate(
    xml_content: str,
    mark_map: dict[tuple[str, str], set[str]],
) -> tuple[dict[str, RnfResult], dict[str, int]]:
    """Cruza los resultados JUnit XML con el mapa AST de marcas RNF y evidencia local."""
    results: dict[str, RnfResult] = {spec.rnf_id: RnfResult(spec=spec) for spec in RNF_SPECS}
    unit_stats = {"passed": 0, "failed": 0, "skipped": 0, "total": 0}

    if xml_content.strip():
        root = ET.fromstring(xml_content)
        for tc in root.iter("testcase"):
            classname = (tc.attrib.get("classname") or "").strip()
            raw_name = (tc.attrib.get("name") or "").strip()
            base_name = raw_name.split("[", 1)[0]

            failure_el = tc.find("failure")
            error_el = tc.find("error")
            skipped_el = tc.find("skipped")

            if classname.startswith("tests.unit"):
                unit_stats["total"] += 1
                if failure_el is not None or error_el is not None:
                    unit_stats["failed"] += 1
                elif skipped_el is not None:
                    unit_stats["skipped"] += 1
                else:
                    unit_stats["passed"] += 1
                continue

            matched_rnfs = mark_map.get((classname, base_name))
            if not matched_rnfs:
                # Fallback por modulo sin nombre de clase
                parts = classname.split(".")
                if len(parts) > 3:
                    matched_rnfs = mark_map.get((".".join(parts[:3]), base_name))
            if not matched_rnfs:
                # PLAN.md 4b: "Sin marca, no cuenta."
                continue

            for rnf_id in matched_rnfs:
                if rnf_id not in results:
                    continue
                res = results[rnf_id]
                if failure_el is not None or error_el is not None:
                    res.failed += 1
                    node = failure_el if failure_el is not None else error_el
                    msg = (node.attrib.get("message") or "").strip() if node is not None else ""
                    if not msg and node is not None and node.text:
                        msg = node.text.strip().splitlines()[-1]
                    short_msg = " ".join(msg.split())[:140] or "Fallo en asercion"
                    res.failure_causes.append(f"`{raw_name}`: {short_msg}")
                elif skipped_el is not None:
                    res.skipped += 1
                else:
                    res.passed += 1

    # Evaluar evidencia y estado objetivo por RNF (regla PLAN.md Seccion 4b)
    for rnf_id, res in results.items():
        for rel_path in res.spec.required_evidence:
            full_path = REPO_ROOT / rel_path
            if full_path.is_file() and full_path.stat().st_size > 0:
                res.present_evidence.append(rel_path)
            else:
                res.missing_evidence.append(rel_path)

        if res.failed > 0:
            res.status = "❌"
        elif res.passed == 0:
            res.status = "❌"
            if not res.failure_causes:
                res.failure_causes.append("Sin pruebas marcadas ejecutadas con exito.")
        elif res.missing_evidence:
            res.status = "⏳"
        else:
            res.status = "✅"

    return results, unit_stats


def render_markdown_report(
    results: dict[str, RnfResult],
    unit_stats: dict[str, int],
    pytest_rc: int,
) -> str:
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    ordered = [results[spec.rnf_id] for spec in RNF_SPECS]
    total_green = sum(1 for r in ordered if r.status == "✅")
    total_pending = sum(1 for r in ordered if r.status == "⏳")
    total_red = sum(1 for r in ordered if r.status == "❌")

    def _prio_summary(prio: str) -> str:
        subset = [r for r in ordered if r.spec.priority == prio]
        g = sum(1 for r in subset if r.status == "✅")
        p = sum(1 for r in subset if r.status == "⏳")
        f = sum(1 for r in subset if r.status == "❌")
        return f"{g}/{len(subset)} ✅ · {p} ⏳ · {f} ❌"

    lines: list[str] = [
        "# Reporte Automatizado de Verificación de RNF — VeriNIT",
        "",
        f"> Generado automáticamente por `scripts/generate_rnf_report.py` (`make verify`) el **{now_utc}**.",
        "> Regla objetiva (`PLAN.md` §4b): un RNF solo se marca **✅** si todas sus pruebas `@pytest.mark.rnf(\"RNF-XX\")` pasan (`passed > 0`, `failed == 0`) **y** existen todos sus archivos requeridos en `evidence/`.",
        "",
        "## 1. Resumen Ejecutivo",
        "",
        "| Indicador | Valor |",
        "|---|---|",
        f"| **Total RNF evaluados** | **{len(ordered)}** (`RNF-01` .. `RNF-23`) |",
        f"| **Estado global RNF** | **{total_green} ✅** · **{total_pending} ⏳** (pruebas OK, falta evidencia) · **{total_red} ❌** |",
        f"| **Prioridad 🔴 Núcleo (obligatorios)** | {_prio_summary('🔴')} |",
        f"| **Prioridad 🟠 Importantes** | {_prio_summary('🟠')} |",
        f"| **Prioridad 🟡 Deseables** | {_prio_summary('🟡')} |",
        f"| **Pruebas unitarias (`tests/unit/`)** | {unit_stats['passed']} pasadas · {unit_stats['failed']} falladas · {unit_stats['skipped']} omitidas (total {unit_stats['total']}) |",
        f"| **Código de salida `pytest`** | `{pytest_rc}` |",
        "",
        "## 2. Estado Detallado por RNF (`RNF-01` .. `RNF-23`)",
        "",
        "| RNF | Prioridad | Descripción | Estado | Pruebas (Pass / Fail) | Evidencia / Observaciones |",
        "|---|---|---|---|---|---|",
    ]

    for res in ordered:
        spec = res.spec
        test_link = f"[{Path(spec.test_file).name}](../{spec.test_file})"
        ev_parts: list[str] = []
        for ev in res.present_evidence:
            ev_parts.append(f"✅ [{Path(ev).name}](../{ev})")
        for ev in res.missing_evidence:
            ev_parts.append(f"⏳ Falta `{ev}`")
        if not spec.required_evidence:
            ev_parts.append("Verificación automatizada (`pytest`)")

        if res.failure_causes:
            causes_txt = "; ".join(res.failure_causes[:2]).replace("|", "\\|")
            ev_parts.append(f"**Causa:** {causes_txt}")

        ev_cell = "<br>".join(ev_parts)
        lines.append(
            f"| **{spec.rnf_id}** | {spec.priority} | {spec.name} | {res.status} | "
            f"`{res.passed}` / `{res.failed}` ({test_link}) | {ev_cell} |"
        )

    lines.extend(
        [
            "",
            "## 3. Matriz de Cobertura de Tácticas de Seguridad (`PLAN.md` §2c)",
            "",
            "| Categoría | Táctica | RNF Asociados | Cobertura |",
            "|---|---|---|---|",
        ]
    )

    uncovered_tactics = 0
    for category, tactic, rnf_ids in TACTICS_MATRIX:
        rnf_badges = ", ".join(f"**{rid}** ({results[rid].status})" for rid in rnf_ids)
        has_green = any(results[rid].status == "✅" for rid in rnf_ids)
        if has_green:
            cov_label = "✅"
        else:
            cov_label = "⚠️ SIN RNF EN VERDE"
            uncovered_tactics += 1
        lines.append(f"| **{category}** | {tactic} | {rnf_badges} | {cov_label} |")

    lines.extend(
        [
            "",
            f"**Tácticas con al menos un RNF en verde:** `{len(TACTICS_MATRIX) - uncovered_tactics}/{len(TACTICS_MATRIX)}`.",
            "",
            "Además, **RNF-01** (validación de entrada), **RNF-13** (XSS/CSRF/cookies) y **RNF-14** (cadena de suministro) complementan la cobertura OWASP Top 10.",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Ejecuta la suite de pruebas VeriNIT y genera docs/rnf_report.md."
    )
    parser.add_argument(
        "--junit-xml",
        default=None,
        help="Ruta a un archivo JUnit XML local ya generado (omite ejecucion de docker compose).",
    )
    parser.add_argument(
        "--output",
        default=str(OUTPUT_REPORT_PATH),
        help="Ruta de salida del reporte Markdown (por defecto docs/rnf_report.md).",
    )
    args = parser.parse_args(argv)

    mark_map = scan_test_rnf_marks(SECURITY_TESTS_DIR)

    if args.junit_xml:
        junit_path = Path(args.junit_xml)
        xml_content = junit_path.read_text(encoding="utf-8") if junit_path.is_file() else ""
        pytest_rc = 0 if xml_content else 1
    else:
        pytest_rc, xml_content, _raw_log = run_pytest_in_container()

    results, unit_stats = parse_junit_and_evaluate(xml_content, mark_map)
    markdown = render_markdown_report(results, unit_stats, pytest_rc)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(markdown, encoding="utf-8")

    ordered = [results[spec.rnf_id] for spec in RNF_SPECS]
    g = sum(1 for r in ordered if r.status == "✅")
    p = sum(1 for r in ordered if r.status == "⏳")
    f = sum(1 for r in ordered if r.status == "❌")
    print(f"[OK] Reporte generado en {out_path} -> {g} ✅ | {p} ⏳ | {f} ❌")

    return 0 if pytest_rc == 0 else pytest_rc


if __name__ == "__main__":
    raise SystemExit(main())
