"""Terminal ANSI, JSON, SARIF 2.1.0, and self-contained interactive HTML reporters."""

from __future__ import annotations

import html
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from . import __version__
from .models import AuditReport, DiffReport, Severity

ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"
SEV_COLOR = {
    Severity.CRITICAL: "\033[91m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[34m",
}


def _json_default(obj: Any) -> Any:
    if isinstance(obj, Severity):
        return obj.value
    if isinstance(obj, bytes):
        return obj.decode("utf-8", errors="replace")
    return str(obj)


def report_to_dict(report: AuditReport) -> dict[str, Any]:
    """Serialize AuditReport to a JSON-compatible dict (omitting raw artifact binary bytes)."""
    data = asdict(report)
    for art in data.get("embedded_artifacts", []):
        art.pop("data", None)
    for rev in data.get("revisions", []):
        rev["trailer"] = {str(k): str(v) for k, v in rev.get("trailer", {}).items()}
    return data


def report_to_json(report: AuditReport, indent: int = 2) -> str:
    return json.dumps(report_to_dict(report), indent=indent, default=_json_default, ensure_ascii=False)


def diff_to_json(diff: DiffReport, indent: int = 2) -> str:
    return json.dumps(asdict(diff), indent=indent, default=_json_default, ensure_ascii=False)


def report_to_sarif(report: AuditReport) -> str:
    """Serialize AuditReport as SARIF 2.1.0 for GitHub Code Scanning and CI pipelines."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    uri_path = Path(report.file_path).as_posix()

    for f in report.findings:
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.remediation or f.message},
                "defaultConfiguration": {"level": f.severity.sarif_level},
                "properties": {
                    "category": f.category,
                    "severity": f.severity.value,
                    **({"cwe": f.cwe} if f.cwe else {}),
                },
            }

        logical_parts: list[dict[str, Any]] = []
        if f.obj_ref is not None:
            logical_parts.append(
                {
                    "name": f"obj {f.obj_ref[0]} {f.obj_ref[1]}",
                    "fullyQualifiedName": f"pdf://{uri_path}#obj-{f.obj_ref[0]}-{f.obj_ref[1]}",
                    "kind": "object",
                }
            )
        if f.page_num is not None:
            logical_parts.append(
                {
                    "name": f"page {f.page_num}",
                    "fullyQualifiedName": f"pdf://{uri_path}#page-{f.page_num}",
                    "kind": "page",
                }
            )

        loc: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": uri_path},
            }
        }
        if logical_parts:
            loc["logicalLocations"] = logical_parts

        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f.message + (f" [Evidence: {f.evidence}]" if f.evidence else "")},
                "locations": [loc],
                "properties": {
                    "severity": f.severity.value,
                    "category": f.category,
                    "revision": f.revision,
                },
            }
        )

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pdf-lens",
                        "version": __version__,
                        "informationUri": "https://github.com/Andyt2666/pdf-lens",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def report_to_terminal(report: AuditReport, use_color: bool = True) -> str:
    """Format a concise, readable terminal forensic report."""
    b = ANSI_BOLD if use_color else ""
    d = ANSI_DIM if use_color else ""
    r = ANSI_RESET if use_color else ""

    lines: list[str] = []
    lines.append(f"{b}pdf-lens v{__version__} Forensic Audit{r}")
    lines.append(f"  File      : {report.file_path} ({report.file_size} bytes)")
    lines.append(f"  SHA-256   : {report.sha256}")
    lines.append(
        f"  Structure : PDF {report.pdf_version or '?'} | Pages: {report.page_count} | "
        f"Objects: {report.object_count} | Revisions: {report.revision_count} | "
        f"Encrypted: {'Yes' if report.is_encrypted else 'No'}"
    )
    lines.append(f"  Risk Score: {b}{report.risk_score}/100 (Grade {report.grade}){r}")

    counts = report.severity_counts()
    lines.append(
        "  Findings  : "
        + ", ".join(f"{k.upper()}={v}" for k, v in counts.items() if v > 0 or k in ("critical", "high", "medium"))
    )

    if report.findings:
        lines.append(f"\n{b}Findings:{r}")
        for f in report.findings:
            col = SEV_COLOR.get(f.severity, "") if use_color else ""
            where_bits: list[str] = []
            if f.obj_ref:
                where_bits.append(f"obj {f.obj_ref[0]} {f.obj_ref[1]}")
            if f.page_num:
                where_bits.append(f"page {f.page_num}")
            if f.revision is not None:
                where_bits.append(f"rev {f.revision}")
            where = f" ({', '.join(where_bits)})" if where_bits else ""
            lines.append(f"  {col}[{f.severity.value.upper():8s}]{r} {f.rule_id} {f.title}{where}")
            lines.append(f"             {f.message}")
            if f.evidence:
                lines.append(f"             {d}evidence: {f.evidence[:120]}{r}")

    if report.redaction_leaks:
        lines.append(f"\n{b}Redaction Leaks & Hidden Text ({len(report.redaction_leaks)}):{r}")
        for lk in report.redaction_leaks[:15]:
            lines.append(
                f"  - Page {lk.page_num} [{lk.reason}]: \"{lk.leaked_text[:80]}\" "
                f"(overlap={lk.overlap_ratio*100:.0f}%)"
            )

    if report.uris:
        lines.append(f"\n{b}Extracted URIs ({len(report.uris)}):{r}")
        for u in report.uris[:20]:
            flag_str = f" [{', '.join(u.risk_flags)}]" if u.risk_flags else ""
            lines.append(f"  - {u.url}{flag_str}")

    if report.embedded_artifacts:
        lines.append(f"\n{b}Embedded Attachments ({len(report.embedded_artifacts)}):{r}")
        for art in report.embedded_artifacts:
            lines.append(
                f"  - {art.filename} ({art.size_bytes} B, {art.magic_type}, sha256={art.sha256[:12]}...)"
            )

    if len(report.revisions) > 1:
        lines.append(f"\n{b}Revision Timeline:{r}")
        for rev in report.revisions:
            lines.append(
                f"  - Rev {rev.index}: xref={rev.xref_type}, byte_end={rev.byte_end}, "
                f"+{len(rev.added_objects)} added, ~{len(rev.modified_objects)} modified, "
                f"-{len(rev.deleted_objects)} deleted"
            )

    return "\n".join(lines)


def diff_to_terminal(diff: DiffReport) -> str:
    lines = [
        f"pdf-lens Cross-PDF Diff",
        f"  Baseline : {diff.baseline_path} (revs={diff.baseline_revisions}, sha256={diff.baseline_sha256[:12]}...)",
        f"  Target   : {diff.target_path} (revs={diff.target_revisions}, sha256={diff.target_sha256[:12]}...)",
        f"  Objects  : +{len(diff.added_objects)} added, ~{len(diff.modified_objects)} modified, -{len(diff.removed_objects)} removed",
    ]
    if diff.metadata_changes:
        lines.append("  Metadata Changes:")
        for k, (bv, tv) in diff.metadata_changes.items():
            lines.append(f"    - {k}: {bv!r} -> {tv!r}")
    if diff.added_uris or diff.removed_uris:
        lines.append(f"  URI Deltas: +{len(diff.added_uris)} added, -{len(diff.removed_uris)} removed")
        for u in diff.added_uris:
            lines.append(f"    + {u}")
        for u in diff.removed_uris:
            lines.append(f"    - {u}")
    if diff.added_findings:
        lines.append(f"  New Findings ({len(diff.added_findings)}):")
        for f in diff.added_findings:
            lines.append(f"    + [{f.severity.value.upper()}] {f.rule_id}: {f.message}")
    if diff.page_text_changes:
        lines.append(f"  Changed Pages ({len(diff.page_text_changes)}):")
        for p, info in diff.page_text_changes.items():
            lines.append(
                f"    - Page {p}: similarity={info['similarity']} "
                f"({info['baseline_chars']} -> {info['target_chars']} chars)"
            )
    return "\n".join(lines)


def report_to_html(report: AuditReport) -> str:
    """Generate a self-contained, zero-CDN interactive HTML forensic report."""
    esc = html.escape
    counts = report.severity_counts()

    finding_rows = []
    for f in report.findings:
        where = ", ".join(
            bit
            for bit in [
                f"obj {f.obj_ref[0]} {f.obj_ref[1]}" if f.obj_ref else "",
                f"page {f.page_num}" if f.page_num else "",
                f"rev {f.revision}" if f.revision is not None else "",
            ]
            if bit
        )
        finding_rows.append(
            f'<tr class="finding-row" data-sev="{esc(f.severity.value)}" data-cat="{esc(f.category)}">'
            f'<td><span class="badge sev-{esc(f.severity.value)}">{esc(f.severity.value.upper())}</span></td>'
            f'<td><code>{esc(f.rule_id)}</code></td>'
            f'<td><strong>{esc(f.title)}</strong><div class="muted">{esc(f.message)}</div>'
            + (f'<div class="evidence">Evidence: <code>{esc(f.evidence[:200])}</code></div>' if f.evidence else "")
            + f'</td><td>{esc(f.category)}</td><td>{esc(where or "-")}</td></tr>'
        )

    rev_rows = []
    for rev in report.revisions:
        rev_rows.append(
            f"<tr><td>Rev {rev.index}</td><td>{esc(rev.xref_type)}</td>"
            f"<td>{rev.byte_end}</td><td>+{len(rev.added_objects)}</td>"
            f"<td>~{len(rev.modified_objects)}</td><td>-{len(rev.deleted_objects)}</td></tr>"
        )

    leak_rows = []
    for lk in report.redaction_leaks:
        leak_rows.append(
            f"<tr><td>Page {lk.page_num}</td><td><code>{esc(lk.reason)}</code></td>"
            f"<td><code>{esc(lk.leaked_text[:120])}</code></td>"
            f"<td>{lk.overlap_ratio*100:.0f}%</td><td>{esc(lk.details)}</td></tr>"
        )

    uri_rows = []
    for u in report.uris:
        uri_rows.append(
            f"<tr><td><code>{esc(u.url)}</code></td>"
            f"<td>{esc(str(u.page_num or '-'))}</td>"
            f"<td>{esc(', '.join(u.risk_flags) or 'none')}</td></tr>"
        )

    att_rows = []
    for art in report.embedded_artifacts:
        att_rows.append(
            f"<tr><td><code>{esc(art.filename)}</code></td><td>{art.size_bytes}</td>"
            f"<td>{esc(art.magic_type)}</td><td><code>{esc(art.sha256[:24])}...</code></td>"
            f"<td>{esc(', '.join(art.suspicious_reasons) or 'clean')}</td></tr>"
        )

    meta_rows = []
    all_meta_keys = sorted(set(report.metadata_info.keys()) | set(report.metadata_xmp.keys()))
    for mk in all_meta_keys:
        meta_rows.append(
            f"<tr><td>{esc(mk)}</td><td>{esc(report.metadata_info.get(mk, '-'))}</td>"
            f"<td>{esc(report.metadata_xmp.get(mk, '-'))}</td></tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pdf-lens Forensic Report — {esc(Path(report.file_path).name)}</title>
<style>
  :root {{
    --bg: #0f172a; --panel: #1e293b; --border: #334155; --text: #f1f5f9;
    --muted: #94a3b8; --accent: #38bdf8; --crit: #ef4444; --high: #f97316;
    --med: #eab308; --low: #06b6d4; --info: #64748b;
  }}
  body.light {{
    --bg: #f8fafc; --panel: #ffffff; --border: #cbd5e1; --text: #0f172a;
    --muted: #475569; --accent: #0284c7;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  header {{ padding: 1.25rem 2rem; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; }}
  main {{ max-width: 1200px; margin: 0 auto; padding: 1.5rem 2rem 3rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1rem; }}
  .kpi-val {{ font-size: 1.6rem; font-weight: 700; color: var(--accent); }}
  .kpi-lbl {{ font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
  .panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem; margin-bottom: 1.5rem; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ text-align: left; padding: 0.6rem 0.75rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }}
  .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 999px; font-size: 0.75rem; font-weight: 700; color: #fff; }}
  .sev-critical {{ background: var(--crit); }}
  .sev-high {{ background: var(--high); }}
  .sev-medium {{ background: var(--med); color: #111; }}
  .sev-low {{ background: var(--low); color: #111; }}
  .sev-info {{ background: var(--info); }}
  .muted {{ color: var(--muted); font-size: 0.85rem; margin-top: 0.2rem; }}
  .evidence {{ margin-top: 0.3rem; font-size: 0.82rem; color: var(--accent); word-break: break-all; }}
  .controls {{ display: flex; gap: 0.5rem; flex-wrap: wrap; margin-bottom: 1rem; }}
  button {{ background: var(--panel); color: var(--text); border: 1px solid var(--border); padding: 0.35rem 0.75rem; border-radius: 6px; cursor: pointer; font-size: 0.85rem; }}
  button.active {{ border-color: var(--accent); color: var(--accent); }}
  code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.85em; }}
</style>
</head>
<body>
<header>
  <div>
    <h1 style="margin:0;font-size:1.25rem;">pdf-lens Forensic Audit Report</h1>
    <div class="muted">{esc(report.file_path)} &middot; SHA-256: <code>{esc(report.sha256[:24])}...</code></div>
  </div>
  <button id="themeBtn" onclick="document.body.classList.toggle('light')">Toggle Theme</button>
</header>
<main>
  <div class="grid">
    <div class="card"><div class="kpi-lbl">Risk Score</div><div class="kpi-val">{report.risk_score}/100 ({esc(report.grade)})</div></div>
    <div class="card"><div class="kpi-lbl">PDF Version</div><div class="kpi-val">{esc(report.pdf_version or '?')}</div></div>
    <div class="card"><div class="kpi-lbl">Pages / Objects</div><div class="kpi-val">{report.page_count} / {report.object_count}</div></div>
    <div class="card"><div class="kpi-lbl">Revisions</div><div class="kpi-val">{report.revision_count}</div></div>
    <div class="card"><div class="kpi-lbl">Critical / High</div><div class="kpi-val">{counts['critical']} / {counts['high']}</div></div>
    <div class="card"><div class="kpi-lbl">Redaction Leaks</div><div class="kpi-val">{len(report.redaction_leaks)}</div></div>
  </div>

  <div class="panel">
    <h2 style="margin-top:0;">Security & Forensic Findings ({len(report.findings)})</h2>
    <div class="controls">
      <button class="active" onclick="filterSev('all', this)">All ({len(report.findings)})</button>
      <button onclick="filterSev('critical', this)">Critical ({counts['critical']})</button>
      <button onclick="filterSev('high', this)">High ({counts['high']})</button>
      <button onclick="filterSev('medium', this)">Medium ({counts['medium']})</button>
      <button onclick="filterSev('low', this)">Low ({counts['low']})</button>
      <button onclick="filterSev('info', this)">Info ({counts['info']})</button>
    </div>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Category</th><th>Location</th></tr></thead>
      <tbody>{''.join(finding_rows) or '<tr><td colspan="5" class="muted">No findings detected.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="panel">
    <h2 style="margin-top:0;">Redaction Leaks & Hidden Text ({len(report.redaction_leaks)})</h2>
    <table>
      <thead><tr><th>Page</th><th>Type</th><th>Leaked Text</th><th>Overlap</th><th>Details</th></tr></thead>
      <tbody>{''.join(leak_rows) or '<tr><td colspan="5" class="muted">No redaction leaks detected.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="panel">
    <h2 style="margin-top:0;">Revision Timeline ({len(report.revisions)})</h2>
    <table>
      <thead><tr><th>Revision</th><th>XRef Type</th><th>Byte End</th><th>Added</th><th>Modified</th><th>Deleted</th></tr></thead>
      <tbody>{''.join(rev_rows)}</tbody>
    </table>
  </div>

  <div class="panel">
    <h2 style="margin-top:0;">Extracted URIs ({len(report.uris)}) &amp; Embedded Files ({len(report.embedded_artifacts)})</h2>
    <table>
      <thead><tr><th>URI</th><th>Page</th><th>Risk Flags</th></tr></thead>
      <tbody>{''.join(uri_rows) or '<tr><td colspan="3" class="muted">No URIs found.</td></tr>'}</tbody>
    </table>
    <br>
    <table>
      <thead><tr><th>Filename</th><th>Size (B)</th><th>Magic Type</th><th>SHA-256</th><th>Flags</th></tr></thead>
      <tbody>{''.join(att_rows) or '<tr><td colspan="5" class="muted">No embedded files found.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="panel">
    <h2 style="margin-top:0;">Metadata Comparison (/Info vs XMP)</h2>
    <table>
      <thead><tr><th>Field</th><th>/Info Dictionary</th><th>XMP Stream</th></tr></thead>
      <tbody>{''.join(meta_rows) or '<tr><td colspan="3" class="muted">No metadata fields found.</td></tr>'}</tbody>
    </table>
  </div>
</main>
<script>
function filterSev(sev, btn) {{
  document.querySelectorAll('.controls button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.finding-row').forEach(row => {{
    row.style.display = (sev === 'all' || row.dataset.sev === sev) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""
