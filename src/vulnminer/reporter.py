"""Generadores de reportes en consola, JSON y HTML para VulnMiner."""

from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path
from typing import Any


def format_console_report(result: dict[str, Any], generated_files: list[str]) -> str:
    """Genera el resumen y detalle de hallazgos en consola."""
    s = result["summary"]
    lines = [
        "=" * 48,
        "VULNMINER - SECURITY SCAN",
        "=" * 48,
        "",
        f"Proyecto: {result['project_name']}",
        f"Modelo ML: {result['model_info']['model_name']}",
        f"Microservicios identificados: {s['microservices_identified']}",
        f"Archivos analizados: {s['files_analyzed']}",
        f"Hallazgos potenciales: {s['potential_findings']}",
        "",
    ]

    for idx, f in enumerate(result["findings"], start=1):
        lines.extend([
            "-" * 48,
            f"HALLAZGO {idx:03d} ({f['id']})",
            "-" * 48,
            f"Servicio: {f['service']}",
            f"Archivo: {f['file']}",
            f"Linea: {f['line']}",
            "",
            f"OWASP Top 10: {', '.join(f['owasp_top10_2025'])}",
            f"OWASP API: {', '.join(f['owasp_api_2023'])}",
            f"CWE: {f['cwe_id']}",
            "",
            "Problema potencial:",
            f"  {f['description']}",
            "",
            f"Confianza del modelo: {f['model_confidence']:.2f}",
            f"Severidad estimada: {f['estimated_severity']}",
            f"Estado: {f['verification_status']}",
            "",
        ])

    lines.extend([
        "-" * 48,
        "REPORTES GENERADOS",
        "-" * 48,
    ])
    for gf in generated_files:
        lines.append(gf)
    lines.append("=" * 48)
    return "\n".join(lines)


def write_json_report(result: dict[str, Any], out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        **result,
        "root_path": ".",
    }
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return out_path


def _sev_badge(sev: str) -> str:
    cls = {
        "Crítica": "badge-crit",
        "Alta": "badge-high",
        "Media": "badge-med",
        "Baja": "badge-low",
    }.get(sev, "badge-med")
    return f'<span class="badge {cls}">{html.escape(sev)}</span>'


def write_html_report(result: dict[str, Any], out_path: Path) -> Path:
    """Genera un reporte HTML autocontenido con vistas por microservicio, categoría OWASP y detalle de hallazgos."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    s = result["summary"]
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    svc_rows = []
    for svc in result["microservices"]:
        cnt = s["by_service"].get(svc["name"], 0)
        techs = ", ".join(svc["technologies"])
        svc_rows.append(
            f"<tr><td><strong>{html.escape(svc['name'])}</strong></td>"
            f"<td>{html.escape(techs)}</td>"
            f"<td class='num'>{svc['files_analyzed']}</td>"
            f"<td class='num'><strong>{cnt}</strong></td></tr>"
        )

    cat_rows = []
    for cat, cnt in sorted(s["by_category"].items()):
        cat_rows.append(
            f"<tr><td><code>{html.escape(cat)}</code></td><td class='num'><strong>{cnt}</strong></td></tr>"
        )

    non_eval_rows = []
    for ne in result["model_info"]["non_evaluated_categories"]:
        non_eval_rows.append(
            f"<tr><td><code>{html.escape(ne['code'])}</code></td>"
            f"<td>{html.escape(ne['standard'])}</td>"
            f"<td>{html.escape(ne['name_es'])}</td>"
            f"<td>No evaluada — {html.escape(ne['reason'])}</td></tr>"
        )

    finding_cards = []
    for f in result["findings"]:
        signals_html = "".join(f"<li>{html.escape(sig)}</li>" for sig in f["technical_evidence"]["signals"])
        snippet_html = html.escape(f["technical_evidence"]["snippet"])
        owasp_tags = "".join(
            f'<span class="tag tag-owasp">{html.escape(c)}</span>' for c in f["owasp_top10_2025"]
        )
        api_tags = "".join(
            f'<span class="tag tag-api">{html.escape(c)}</span>' for c in f["owasp_api_2023"] if c != "No aplica"
        )
        finding_cards.append(f"""
        <article class="finding-card" data-service="{html.escape(f['service'])}" data-severity="{html.escape(f['estimated_severity'])}">
          <div class="finding-head">
            <div>
              <span class="finding-id">{html.escape(f['id'])}</span>
              <span class="svc-pill">{html.escape(f['service'])}</span>
              <span class="file-loc">{html.escape(f['file'])}:{f['line']}</span>
            </div>
            <div class="finding-badges">
              {_sev_badge(f['estimated_severity'])}
              <span class="badge badge-conf">Confianza ML: {f['model_confidence']:.2f}</span>
              <span class="badge badge-status">{html.escape(f['verification_status'])}</span>
            </div>
          </div>
          <h3>{html.escape(f['description'])}</h3>
          <div class="tags-row">
            {owasp_tags} {api_tags}
            <span class="tag tag-cwe">{html.escape(f['cwe_id'])}</span>
          </div>
          <div class="two-col">
            <div>
              <p class="lbl">Evidencia técnica</p>
              <pre><code>{snippet_html}</code></pre>
              <ul class="signals">{signals_html}</ul>
            </div>
            <div>
              <p class="lbl">Justificación de severidad</p>
              <p>{html.escape(f['severity_justification'])}</p>
              <p class="lbl">Recomendación de remediación</p>
              <p>{html.escape(f['remediation'])}</p>
            </div>
          </div>
        </article>
        """)

    html_doc = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>VulnMiner — Reporte de Seguridad ({html.escape(result['project_name'])})</title>
<style>
  :root {{
    --primary: #1e3a5f; --teal: #0f766e; --bg: #f8fafc; --card: #ffffff;
    --border: #e2e8f0; --text: #1e293b; --muted: #64748b;
  }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 28px; line-height: 1.5; }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  header {{ background: var(--primary); color: #fff; padding: 24px 28px; border-radius: 10px; margin-bottom: 22px; }}
  header h1 {{ margin: 0 0 6px; font-size: 24px; }}
  header p {{ margin: 0; opacity: 0.9; font-size: 14px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 22px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px; }}
  .kpi .val {{ font-size: 28px; font-weight: 800; color: var(--primary); }}
  .kpi .lbl {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
  .grid-2 {{ display: grid; grid-template-columns: 1.4fr 1fr; gap: 18px; margin-bottom: 24px; }}
  .panel {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 18px; }}
  h2 {{ margin: 0 0 12px; font-size: 17px; color: var(--primary); border-bottom: 2px solid var(--border); padding-bottom: 6px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
  th {{ background: #f1f5f9; color: var(--primary); font-weight: 700; }}
  td.num, th.num {{ text-align: right; }}
  .finding-card {{ background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--primary); border-radius: 8px; padding: 18px; margin-bottom: 16px; }}
  .finding-head {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 8px; }}
  .finding-id {{ font-weight: 800; color: var(--primary); margin-right: 8px; }}
  .svc-pill {{ background: #e0f2fe; color: #0369a1; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; margin-right: 8px; }}
  .file-loc {{ font-family: monospace; font-size: 12.5px; color: var(--muted); }}
  .finding-card h3 {{ margin: 6px 0 10px; font-size: 16px; }}
  .badge {{ display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 12px; font-weight: 700; margin-left: 4px; }}
  .badge-crit {{ background: #fee2e2; color: #991b1b; }}
  .badge-high {{ background: #ffedd5; color: #9a3412; }}
  .badge-med {{ background: #fef3c7; color: #92400e; }}
  .badge-low {{ background: #e0f2fe; color: #075985; }}
  .badge-conf {{ background: #f1f5f9; color: #334155; }}
  .badge-status {{ background: #ede9fe; color: #5b21b6; }}
  .tags-row {{ margin-bottom: 12px; }}
  .tag {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 700; margin-right: 6px; font-family: monospace; }}
  .tag-owasp {{ background: #1e3a5f; color: #fff; }}
  .tag-api {{ background: #0f766e; color: #fff; }}
  .tag-cwe {{ background: #e2e8f0; color: #1e293b; }}
  .two-col {{ display: grid; grid-template-columns: 1.2fr 1fr; gap: 18px; }}
  .lbl {{ font-size: 12px; font-weight: 700; text-transform: uppercase; color: var(--muted); margin: 0 0 6px; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; margin: 0 0 10px; }}
  ul.signals {{ margin: 0; padding-left: 18px; font-size: 13px; color: #334155; }}
  .note {{ font-size: 12.5px; color: var(--muted); margin-top: 8px; }}
  footer {{ text-align: center; color: var(--muted); font-size: 12px; margin-top: 28px; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>VulnMiner — Reporte de Análisis de Seguridad en Microservicios</h1>
    <p>Proyecto: <strong>{html.escape(result['project_name'])}</strong> | Modelo ML: <strong>{html.escape(result['model_info']['model_name'])}</strong> | Generado: {now_str}</p>
  </header>

  <section class="kpi-grid">
    <div class="kpi"><div class="val">{s['microservices_identified']}</div><div class="lbl">Microservicios</div></div>
    <div class="kpi"><div class="val">{s['files_analyzed']}</div><div class="lbl">Archivos analizados</div></div>
    <div class="kpi"><div class="val">{s['code_blocks_evaluated']}</div><div class="lbl">Bloques evaluados</div></div>
    <div class="kpi"><div class="val">{s['potential_findings']}</div><div class="lbl">Hallazgos potenciales</div></div>
  </section>

  <section class="grid-2">
    <div class="panel">
      <h2>Resumen por Microservicio</h2>
      <table>
        <thead><tr><th>Microservicio</th><th>Tecnologías</th><th class="num">Archivos</th><th class="num">Hallazgos</th></tr></thead>
        <tbody>{''.join(svc_rows)}</tbody>
      </table>
    </div>
    <div class="panel">
      <h2>Hallazgos por Categoría OWASP</h2>
      <table>
        <thead><tr><th>Categoría OWASP</th><th class="num">Hallazgos</th></tr></thead>
        <tbody>{''.join(cat_rows) or '<tr><td colspan="2">Sin hallazgos</td></tr>'}</tbody>
      </table>
      <p class="note">La confianza del modelo expresa la probabilidad estimada por el clasificador supervisado y es independiente de la severidad de impacto.</p>
    </div>
  </section>

  <section style="margin-bottom:24px;">
    <h2>Detalle de Hallazgos Potenciales</h2>
    {''.join(finding_cards) or '<p>No se detectaron hallazgos potenciales.</p>'}
  </section>

  <section class="panel">
    <h2>Categorías OWASP Declaradas Como No Evaluadas</h2>
    <table>
      <thead><tr><th>Código</th><th>Estándar</th><th>Categoría</th><th>Estado y justificación</th></tr></thead>
      <tbody>{''.join(non_eval_rows)}</tbody>
    </table>
  </section>

  <footer>
    VulnMiner CLI v{html.escape(result['model_info']['version'])} — Metodología SEMMA (OWASP Top 10:2025 &amp; OWASP API Security Top 10:2023)
  </footer>
</div>
</body>
</html>
"""
    out_path.write_text("\n".join(line.rstrip() for line in html_doc.splitlines()) + "\n", encoding="utf-8")
    return out_path
