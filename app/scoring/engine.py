"""Motor de scoring explicable 🟢🟡🔴⚪ y exportacion segura a PDF (`fpdf2`).

Reglas documentadas del semaforo (PLAN.md Secciones 3 y 4 — RNF-13, RNF-17):
- 🔴 HIGH (`Riesgo Alto`): puntaje acumulado >= 65 o al menos una alerta `HIGH`
  con coincidencia exacta por NIT (`coincidencia_tipo == "exacta_nit"`).
- 🟡 MEDIUM (`Riesgo Medio`): puntaje acumulado >= 30 y < 65 (sin alerta HIGH
  exacta por NIT), incluyendo advertencias por posible homonimo.
- ⚪ UNVERIFIED (`No Verificado (Verificacion Incompleta)`): si una o mas fuentes
  estan en estado `no_disponible` o `desactualizado` (o no se consulto ninguna
  fuente) y no se supero el umbral de riesgo medio/alto. NUNCA se emite un falso 🟢.
- 🟢 LOW (`Riesgo Bajo`): TODAS las fuentes consultadas y vigentes con puntaje < 30.
"""

from __future__ import annotations

from datetime import datetime, timezone
import html
import re
from typing import Any

from fpdf import FPDF
from fpdf.enums import XPos, YPos

from app.sources.base import ResultadoFuente

LEGAL_DISCLAIMER = (
    "Este informe es de caracter estrictamente informativo, construido a partir de "
    "fuentes publicas oficiales y listas abiertas. No constituye una certificacion "
    "legal, antecedentes judiciales ni calificacion crediticia. Tratamiento sujeto "
    "a la Ley 1581 de 2012 (Habeas Data)."
)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_UNICODE_REPLACEMENTS: dict[str, str] = {
    "🟢": "[VERDE]",
    "🟡": "[AMARILLO]",
    "🔴": "[ROJO]",
    "⚪": "[NO VERIFICADO]",
    "✅": "[OK]",
    "⚠️": "[ALERTA]",
    "⚠": "[ALERTA]",
    "—": "-",
    "–": "-",
    "•": "*",
    "“": '"',
    "”": '"',
    "‘": "'",
    "’": "'",
    "…": "...",
    "\u00a0": " ",
}

_ESTADO_LABELS: dict[str, str] = {
    "ok": "Consultada (con hallazgos)",
    "sin_hallazgos": "Consultada (sin hallazgos)",
    "no_disponible": "No disponible",
    "desactualizado": "Desactualizada",
}

_ESTADO_ICONS: dict[str, str] = {
    "ok": "⚠️",
    "sin_hallazgos": "✅",
    "no_disponible": "⚪",
    "desactualizado": "⚪",
}


def _normalize_source_dict(item: ResultadoFuente | dict[str, Any]) -> dict[str, Any]:
    if isinstance(item, ResultadoFuente):
        data = item.to_dict()
    elif isinstance(item, dict):
        data = dict(item)
    else:
        raise TypeError(f"Resultado de fuente no soportado: {type(item).__name__}")

    raw_alerts = data.get("alertas") or []
    alerts: list[dict[str, Any]] = []
    for alert in raw_alerts:
        if hasattr(alert, "to_dict"):
            alerts.append(alert.to_dict())
        elif isinstance(alert, dict):
            alerts.append(dict(alert))

    estado = str(data.get("estado", "no_disponible"))
    if estado not in ("ok", "sin_hallazgos", "no_disponible", "desactualizado"):
        estado = "no_disponible"

    weight = sum(max(0, int(a.get("puntaje", 0))) for a in alerts)
    return {
        "fuente": str(data.get("fuente") or data.get("codigo") or "Fuente OSINT"),
        "codigo": str(data.get("codigo") or "unknown"),
        "estado": estado,
        "estado_label": _ESTADO_LABELS[estado],
        "estado_icono": _ESTADO_ICONS[estado],
        "alertas": alerts,
        "findings_count": len(alerts),
        "weight": weight,
        "consultado_en": str(
            data.get("consultado_en") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ),
        "url_fuente": str(data.get("url_fuente") or ""),
        "ttl_segundos": int(data.get("ttl_segundos", 3600)),
        "max_stale_segundos": int(data.get("max_stale_segundos", 86400)),
        "desde_cache": bool(data.get("desde_cache", False)),
        "entidad": data.get("entidad"),
        "detalle_estado": str(data.get("detalle_estado") or ""),
    }


def evaluate_scoring(
    nit: str,
    entity: dict[str, Any],
    source_results: list[ResultadoFuente | dict[str, Any]],
) -> dict[str, Any]:
    """Evalua resultados normalizados de fuentes y produce el informe con semaforo 🟢🟡🔴⚪."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    normalized_sources = [_normalize_source_dict(item) for item in (source_results or [])]

    all_alerts: list[dict[str, Any]] = []
    for src in normalized_sources:
        for alert in src["alertas"]:
            normalized_alert = {
                "fuente": str(alert.get("fuente") or src["fuente"]),
                "titulo": str(alert.get("titulo") or "Alerta OSINT"),
                "detalle": str(alert.get("detalle") or ""),
                "severidad": str(alert.get("severidad") or "LOW").upper(),
                "puntaje": max(0, int(alert.get("puntaje", 0))),
                "regla_id": str(alert.get("regla_id") or "GEN-01"),
                "fecha_evento": alert.get("fecha_evento"),
                "consultado_en": str(alert.get("consultado_en") or src["consultado_en"]),
                "url_fuente": str(alert.get("url_fuente") or src["url_fuente"]),
                "coincidencia_tipo": str(alert.get("coincidencia_tipo") or "exacta_nit"),
                "referencia": alert.get("referencia"),
            }
            all_alerts.append(normalized_alert)

    non_homonym_score = sum(
        a["puntaje"] for a in all_alerts if a["coincidencia_tipo"] != "homonimo_nombre"
    )
    homonym_score = min(
        50,
        sum(a["puntaje"] for a in all_alerts if a["coincidencia_tipo"] == "homonimo_nombre"),
    )
    raw_score = non_homonym_score + homonym_score
    risk_score = min(100, raw_score)

    unavailable_sources = [
        s for s in normalized_sources if s["estado"] in ("no_disponible", "desactualizado")
    ]
    has_unavailable = (len(normalized_sources) == 0) or (len(unavailable_sources) > 0)

    has_high_exact_nit = any(
        a["severidad"] == "HIGH" and a["coincidencia_tipo"] == "exacta_nit"
        for a in all_alerts
    )

    homonym_warnings = [
        a for a in all_alerts if a["coincidencia_tipo"] == "homonimo_nombre"
    ]
    homonym_warning = len(homonym_warnings) > 0

    # Regla documentada del semaforo (nunca falso verde ante fuentes caidas o desactualizadas)
    if risk_score >= 65 or has_high_exact_nit:
        risk_level = "HIGH"
        risk_label = "Riesgo Alto"
        semaforo = "🔴"
    elif risk_score >= 30:
        risk_level = "MEDIUM"
        risk_label = "Riesgo Medio"
        semaforo = "🟡"
    elif has_unavailable:
        risk_level = "UNVERIFIED"
        risk_label = "No Verificado (Verificacion Incompleta)"
        semaforo = "⚪"
    else:
        risk_level = "LOW"
        risk_label = "Riesgo Bajo"
        semaforo = "🟢"

    verified_count = len(normalized_sources) - len(unavailable_sources)
    total_count = len(normalized_sources)

    summary_parts: list[str] = []
    if risk_level == "HIGH":
        summary_parts.append(
            f"Se detectaron hallazgos de riesgo alto (puntaje {risk_score}/100, "
            f"{len(all_alerts)} alerta(s)) en {verified_count} de {total_count} fuente(s) vigente(s)."
        )
        recommendation = (
            "Escalar a cumplimiento/debida diligencia reforzada (EDD) y validar soportes "
            "oficiales antes de establecer o continuar relacion comercial."
        )
    elif risk_level == "MEDIUM":
        summary_parts.append(
            f"Se detectaron senales de riesgo medio (puntaje {risk_score}/100, "
            f"{len(all_alerts)} alerta(s)) en {verified_count} de {total_count} fuente(s) vigente(s)."
        )
        recommendation = (
            "Revisar el detalle de cada alerta, solicitar aclaraciones documentales a la "
            "contraparte y reevaluar periodicamente."
        )
    elif risk_level == "UNVERIFIED":
        failed_names = ", ".join(s["fuente"] for s in unavailable_sources) or "ninguna fuente"
        summary_parts.append(
            f"Verificacion incompleta: {len(unavailable_sources)} de {total_count} fuente(s) "
            f"no estuvieron disponibles o presentan datos desactualizados ({failed_names}). "
            f"Conforme a la politica fail-secure, el NIT se marca como No Verificado y nunca como verde."
        )
        recommendation = (
            "Reintentar la consulta una vez se restablezcan o sincronicen todas las fuentes "
            "oficiales antes de tomar decisiones basadas en este informe."
        )
    else:
        summary_parts.append(
            f"Todas las fuentes ({verified_count}/{total_count}) fueron consultadas con datos "
            f"vigentes y no presentan alertas relevantes (puntaje {risk_score}/100)."
        )
        recommendation = (
            "Riesgo bajo segun fuentes publicas consultadas. Mantener controles estandar "
            "de conocimiento de contraparte y monitoreo periodico."
        )

    if has_unavailable and risk_level in ("HIGH", "MEDIUM"):
        summary_parts.append(
            f"Nota: verificacion parcialmente incompleta ({len(unavailable_sources)} fuente(s) "
            f"no disponible(s) o desactualizada(s))."
        )

    if homonym_warning:
        summary_parts.append(
            f"Advertencia de homonimo: {len(homonym_warnings)} alerta(s) corresponden a "
            f"coincidencia unicamente por nombre normalizado (no por NIT) y requieren "
            f"verificacion manual."
        )

    ent = entity or {}
    company = {
        "nit": nit,
        "legal_name": ent.get("legal_name") or f"Entidad NIT {nit}",
        "resolved": bool(ent.get("resolved", bool(ent.get("legal_name")))),
        "sector": ent.get("sector") or "No reportado en fuentes publicas",
        "city": ent.get("city") or "Colombia",
        "registration_status": ent.get("registration_status") or "No verificado en RUES",
        "founded_year": ent.get("founded_year"),
        "camara_comercio": ent.get("camara_comercio"),
        "matricula": ent.get("matricula"),
        "ultimo_ano_renovado": ent.get("ultimo_ano_renovado"),
    }

    return {
        "schema_version": "2.0",
        "generated_at": generated_at,
        "nit": nit,
        "company": company,
        "assessment": {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "risk_label": risk_label,
            "semaforo": semaforo,
            "summary": " ".join(summary_parts),
            "recommendation": recommendation,
            "incomplete_verification": has_unavailable,
            "homonym_warning": homonym_warning,
            "homonym_warnings_count": len(homonym_warnings),
            "sources_total": total_count,
            "sources_verified": verified_count,
            "sources_unavailable": len(unavailable_sources),
            "rules_applied": sorted({a["regla_id"] for a in all_alerts if a.get("regla_id")}),
        },
        "sources": normalized_sources,
        "alerts": all_alerts,
        "homonym_warnings": homonym_warnings,
        "disclaimer": LEGAL_DISCLAIMER,
    }


def _sanitize_pdf_text(value: Any, *, max_len: int = 1200) -> str:
    """Sanitiza texto externo para PDF seguro (RNF-13: escapa HTML/control chars y normaliza latin-1)."""
    if value is None:
        return ""
    text = str(value)
    # 1. Neutralizar caracteres de control peligrosos y normalizar saltos
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = _CONTROL_CHARS_RE.sub("", text)
    # 2. Escapar etiquetas HTML/script (<, >, &) para defensa en profundidad (RNF-13)
    text = html.escape(text, quote=False)
    # 3. Reemplazar simbolos Unicode no-latin1 (emojis de semaforo, guiones largos, comillas tipograficas)
    for src, dst in _UNICODE_REPLACEMENTS.items():
        if src in text:
            text = text.replace(src, dst)
    # 4. Compactar espacios y acotar longitud
    text = " ".join(text.split()).strip()
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    # 5. Codificar a latin-1 seguro para fuentes core de fpdf2 sin excepciones
    return text.encode("latin-1", errors="replace").decode("latin-1")


class _VeriNitReportPDF(FPDF):
    def __init__(self, generated_at: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self._generated_at = _sanitize_pdf_text(generated_at, max_len=64)
        self.set_auto_page_break(auto=True, margin=18)
        self.set_margins(left=14, top=14, right=14)

    def header(self) -> None:
        self.set_fill_color(15, 23, 42)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 13)
        self.cell(
            0,
            10,
            text="VeriNIT - Informe OSINT de Riesgo Empresarial por NIT",
            fill=True,
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.set_text_color(71, 85, 105)
        self.set_font("Helvetica", "", 8)
        self.cell(
            0,
            6,
            text=f"Generado UTC: {self._generated_at} | Uso estrictamente informativo",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.ln(2)

    def footer(self) -> None:
        self.set_y(-13)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        self.cell(
            0,
            6,
            text=f"VeriNIT OSINT | Pagina {self.page_no()}/{{nb}} | Ley 1581 de 2012",
            align="C",
        )


def _section_title(pdf: FPDF, title: str) -> None:
    pdf.ln(3)
    pdf.set_x(pdf.l_margin)
    pdf.set_fill_color(226, 232, 240)
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(
        0,
        7,
        text=" " + _sanitize_pdf_text(title, max_len=120),
        fill=True,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.ln(1.5)


def _risk_banner_colors(risk_level: str) -> tuple[tuple[int, int, int], tuple[int, int, int]]:
    level = (risk_level or "UNVERIFIED").upper()
    if level == "HIGH":
        return (254, 226, 226), (153, 27, 27)
    if level == "MEDIUM":
        return (254, 243, 199), (146, 64, 14)
    if level == "LOW":
        return (220, 252, 231), (22, 101, 52)
    return (241, 245, 249), (51, 65, 85)


def generate_report_pdf(payload: dict[str, Any], integrity: dict[str, Any]) -> bytes:
    """Genera el informe PDF con semaforo, fuentes, alertas, firma Ed25519 y aviso legal."""
    data = payload if isinstance(payload, dict) else {}
    integ = integrity if isinstance(integrity, dict) else {}

    company = data.get("company") if isinstance(data.get("company"), dict) else {}
    assessment = data.get("assessment") if isinstance(data.get("assessment"), dict) else {}
    sources = data.get("sources") if isinstance(data.get("sources"), list) else []
    alerts = data.get("alerts") if isinstance(data.get("alerts"), list) else []

    generated_at = str(
        data.get("generated_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    disclaimer = str(data.get("disclaimer") or LEGAL_DISCLAIMER)

    pdf = _VeriNitReportPDF(generated_at=generated_at)
    pdf.alias_nb_pages()
    pdf.add_page()

    # 1. Bloque de Semaforo y Resultado Global
    risk_level = str(assessment.get("risk_level") or "UNVERIFIED").upper()
    risk_label = str(assessment.get("risk_label") or risk_level)
    risk_score = assessment.get("risk_score", 0)
    semaforo = str(assessment.get("semaforo") or "")
    bg_rgb, fg_rgb = _risk_banner_colors(risk_level)

    pdf.set_x(pdf.l_margin)
    pdf.set_fill_color(*bg_rgb)
    pdf.set_text_color(*fg_rgb)
    pdf.set_font("Helvetica", "B", 11)
    banner_text = _sanitize_pdf_text(
        f"SEMAFORO: {semaforo} {risk_label} ({risk_level}) - Puntaje: {risk_score} / 100",
        max_len=160,
    )
    pdf.multi_cell(
        0,
        7.5,
        text=banner_text,
        fill=True,
        border=1,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
        wrapmode="CHAR",
    )

    if assessment.get("incomplete_verification"):
        pdf.ln(1.5)
        pdf.set_x(pdf.l_margin)
        pdf.set_fill_color(241, 245, 249)
        pdf.set_text_color(71, 85, 105)
        pdf.set_font("Helvetica", "B", 9)
        pdf.multi_cell(
            0,
            5.5,
            text=_sanitize_pdf_text(
                "[VERIFICACION INCOMPLETA] Una o mas fuentes no estuvieron disponibles o "
                "presentan datos desactualizados. Este informe no certifica ausencia de hallazgos."
            ),
            fill=True,
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
            wrapmode="CHAR",
        )

    if assessment.get("homonym_warning"):
        pdf.ln(1.5)
        pdf.set_x(pdf.l_margin)
        pdf.set_fill_color(254, 243, 199)
        pdf.set_text_color(146, 64, 14)
        pdf.set_font("Helvetica", "B", 9)
        pdf.multi_cell(
            0,
            5.5,
            text=_sanitize_pdf_text(
                "[ADVERTENCIA DE HOMONIMO] Existen coincidencias unicamente por nombre normalizado "
                "(no por NIT). Verifique manualmente antes de atribuir sanciones."
            ),
            fill=True,
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
            wrapmode="CHAR",
        )

    pdf.set_text_color(30, 41, 59)
    pdf.set_font("Helvetica", "", 9)
    if assessment.get("summary"):
        pdf.ln(2)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(
            0,
            5,
            text=_sanitize_pdf_text(f"Resumen: {assessment['summary']}"),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
            wrapmode="CHAR",
        )
    if assessment.get("recommendation"):
        pdf.ln(1)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(
            0,
            5,
            text=_sanitize_pdf_text(f"Recomendacion: {assessment['recommendation']}"),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
            wrapmode="CHAR",
        )

    # 2. Datos de la Entidad Consultada
    _section_title(pdf, "1. Identificacion de la Entidad")
    entity_rows = [
        ("NIT Validado", company.get("nit") or data.get("nit") or "N/D"),
        ("Razon Social", company.get("legal_name") or "No resuelta"),
        ("Estado Mercantil", company.get("registration_status") or "No verificado"),
        ("Sector / Actividad", company.get("sector") or "No reportado"),
        ("Ciudad / Camara", company.get("city") or company.get("camara_comercio") or "Colombia"),
        ("Matricula / Constitucion", f"{company.get('matricula') or 'N/D'} / {company.get('founded_year') or 'N/D'}"),
    ]
    for label, val in entity_rows:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(51, 65, 85)
        pdf.cell(48, 5.5, text=_sanitize_pdf_text(f"{label}:", max_len=60))
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(15, 23, 42)
        pdf.multi_cell(
            0,
            5.5,
            text=_sanitize_pdf_text(val, max_len=240),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
            wrapmode="CHAR",
        )

    # 3. Tabla de Fuentes Consultadas
    _section_title(pdf, f"2. Estado de Fuentes OSINT ({len(sources)} evaluadas)")
    col_widths = (74, 42, 36, 15, 15)
    headers = ("Fuente", "Estado", "Fecha UTC", "Cache", "Alertas")
    pdf.set_x(pdf.l_margin)
    pdf.set_fill_color(30, 41, 59)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 8)
    for w, h_txt in zip(col_widths, headers, strict=True):
        pdf.cell(w, 6.5, text=h_txt, border=1, fill=True)
    pdf.ln()

    pdf.set_font("Helvetica", "", 8)
    pdf.set_text_color(15, 23, 42)
    if not sources:
        pdf.set_x(pdf.l_margin)
        pdf.cell(
            sum(col_widths),
            6,
            text="No se registraron fuentes en este informe.",
            border=1,
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
    else:
        for src in sources:
            if not isinstance(src, dict):
                continue
            estado = str(src.get("estado") or "no_disponible")
            estado_label = _ESTADO_LABELS.get(estado, estado)
            fuente_txt = _sanitize_pdf_text(src.get("fuente") or src.get("codigo"), max_len=44)
            fecha_txt = _sanitize_pdf_text(src.get("consultado_en") or "N/D", max_len=22)
            cache_txt = "Si" if src.get("desde_cache") else "No"
            alert_cnt = str(len(src.get("alertas") or []))

            pdf.set_x(pdf.l_margin)
            pdf.cell(col_widths[0], 6, text=fuente_txt, border=1)
            pdf.cell(col_widths[1], 6, text=_sanitize_pdf_text(estado_label, max_len=26), border=1)
            pdf.cell(col_widths[2], 6, text=fecha_txt, border=1)
            pdf.cell(col_widths[3], 6, text=cache_txt, border=1, align="C")
            pdf.cell(col_widths[4], 6, text=alert_cnt, border=1, align="C")
            pdf.ln()

    # 4. Detalle de Alertas y Trazabilidad
    _section_title(pdf, f"3. Detalle de Alertas y Reglas Aplicadas ({len(alerts)})")
    if not alerts:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(51, 65, 85)
        no_alert_msg = (
            "No se registraron alertas en las fuentes verificadas."
            if not assessment.get("incomplete_verification")
            else "No se registraron alertas en las fuentes disponibles, pero la verificacion es incompleta."
        )
        pdf.multi_cell(
            0,
            5.5,
            text=_sanitize_pdf_text(no_alert_msg),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
            wrapmode="CHAR",
        )
    else:
        for idx, alert in enumerate(alerts, start=1):
            if not isinstance(alert, dict):
                continue
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(15, 23, 42)
            title_line = _sanitize_pdf_text(
                f"{idx}. [{alert.get('severidad', 'LOW')}] {alert.get('titulo', 'Alerta')} "
                f"(+{alert.get('puntaje', 0)} pts | Regla: {alert.get('regla_id', 'N/D')})",
                max_len=220,
            )
            pdf.multi_cell(
                0,
                5.5,
                text=title_line,
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
                wrapmode="CHAR",
            )
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "", 8.5)
            pdf.set_text_color(51, 65, 85)
            meta_line = _sanitize_pdf_text(
                f"Fuente: {alert.get('fuente', 'N/D')} | Coincidencia: "
                f"{alert.get('coincidencia_tipo', 'exacta_nit')} | Fecha evento: "
                f"{alert.get('fecha_evento') or 'N/D'} | Consultado: "
                f"{alert.get('consultado_en') or 'N/D'} | Ref: {alert.get('referencia') or 'N/D'}",
                max_len=360,
            )
            pdf.multi_cell(
                0,
                4.8,
                text=meta_line,
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
                wrapmode="CHAR",
            )
            if alert.get("detalle"):
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(
                    0,
                    4.8,
                    text=_sanitize_pdf_text(f"Detalle: {alert['detalle']}", max_len=600),
                    new_x=XPos.LMARGIN,
                    new_y=YPos.NEXT,
                    wrapmode="CHAR",
                )
            if alert.get("url_fuente"):
                pdf.set_x(pdf.l_margin)
                pdf.set_font("Courier", "", 7.5)
                pdf.multi_cell(
                    0,
                    4.4,
                    text=_sanitize_pdf_text(f"URL: {alert['url_fuente']}", max_len=300),
                    new_x=XPos.LMARGIN,
                    new_y=YPos.NEXT,
                    wrapmode="CHAR",
                )
            pdf.ln(1.5)

    # 5. Sello Criptografico de Integridad (Ed25519 + SHA-256)
    _section_title(pdf, "4. Sello Criptografico de Integridad (Ed25519 + SHA-256)")
    sha256_val = integ.get("payload_sha256") or integ.get("sha256") or "N/D"
    sig_val = integ.get("signature_b64") or integ.get("signature") or "N/D"
    fp_val = integ.get("public_key_fingerprint") or integ.get("key_fingerprint") or "N/D"
    alg_val = integ.get("algorithm") or "Ed25519 + SHA-256"

    crypto_fields = [
        ("Algoritmo", alg_val),
        ("Huella Clave Publica", fp_val),
        ("SHA-256 Payload", sha256_val),
        ("Firma Ed25519 (B64)", sig_val),
    ]
    for label, val in crypto_fields:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 8)
        pdf.set_text_color(51, 65, 85)
        pdf.cell(38, 4.8, text=_sanitize_pdf_text(f"{label}:", max_len=40))
        pdf.set_font("Courier", "", 7.5)
        pdf.set_text_color(15, 23, 42)
        pdf.multi_cell(
            0,
            4.8,
            text=_sanitize_pdf_text(val, max_len=240),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
            wrapmode="CHAR",
        )

    # 6. Aviso Legal Obligatorio (Habeas Data - Ley 1581 de 2012)
    _section_title(pdf, "5. Aviso Legal y Tratamiento de Datos")
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "I", 8.5)
    pdf.set_text_color(51, 65, 85)
    pdf.multi_cell(
        0,
        4.8,
        text=_sanitize_pdf_text(disclaimer, max_len=1000),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
        wrapmode="CHAR",
    )

    return bytes(pdf.output())
