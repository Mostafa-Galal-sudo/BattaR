"""Self-contained HTML rendering for an already-computed :class:`AnalysisResult`.

Rendering only. No analysis is rerun, no target is executed, no external asset,
font, script, stylesheet, image, link, or network fetch is referenced. All
dynamic content is HTML-escaped. CSS + printable findings/evidence are embedded.
"""

from __future__ import annotations

import html
import json
from typing import Any

from battar.core.models import AnalysisResult, Finding


def _esc(value: Any) -> str:
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _safe_json(value: Any) -> str:
    try:
        return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError):
        return repr(value)


def _enum(value: Any) -> str:
    return _esc(getattr(value, "value", value))


def _truncate(value: Any, limit: int = 1200) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit] + "\n…[truncated in HTML report rendering; raw value remains in JSON output]"


def _location(loc: Any) -> str:
    try:
        data = loc.to_dict() if hasattr(loc, "to_dict") else dict(loc)
    except Exception:
        return _esc(loc)
    pieces = []
    for key in ("file_offset", "virtual_address", "raw_address", "section", "segment", "function", "symbol", "file_path"):
        value = data.get(key)
        if value not in (None, "", [], {}):
            pieces.append(f"{key}={value}")
    return _esc("; ".join(pieces) if pieces else "no location")


def _findings_html(findings: list[Finding]) -> str:
    if not findings:
        return '<p class="muted">No findings were produced. This doesn’t prove safety.</p>'
    blocks = []
    for index, finding in enumerate(findings, 1):
        evidence_rows = []
        for evidence in finding.evidence:
            data = evidence.to_dict()
            details = _safe_json({
                k: data.get(k)
                for k in ("value", "raw", "analysis_method", "source", "location")
                if data.get(k) not in (None, "", {}, [])
            })
            evidence_rows.append(
                "<div class=\"evidence\">"
                f"<p><strong>Evidence:</strong> {_esc(data.get('description'))}</p>"
                f"<p><span class=\"tag\">kind={_enum(evidence.kind)}</span> "
                f"<span class=\"tag\">confidence={_enum(evidence.confidence)}</span> "
                f"<span class=\"tag\">source={_esc(evidence.source or 'not stated')}</span></p>"
                + (f"<pre>{_esc(details)}</pre>" if details != "{}" else "")
                + "</div>"
            )
        locations = "".join(f"<li>{_location(loc)}</li>" for loc in finding.locations)
        tags = "".join(f"<span class=\"tag\">{_esc(tag)}</span>" for tag in finding.tags)
        recommendation = (
            f"<p><strong>Recommendation:</strong> {_esc(finding.recommendation)}</p>"
            if finding.recommendation else ""
        )
        conclusion = f"<p><strong>Conclusion:</strong> {_esc(finding.conclusion)}</p>" if finding.conclusion else ""
        blocks.append(
            "<article class=\"finding\">"
            f"<h3>{index}. {_esc(finding.title)}</h3>"
            f"<p class=\"muted\">id={_esc(finding.id)}</p>"
            f"<p><span class=\"badge severity-{_enum(finding.severity)}\">severity={_enum(finding.severity)}</span> "
            f"<span class=\"badge\">category={_enum(finding.category)}</span> "
            f"<span class=\"badge\">confidence={_enum(finding.confidence)}</span> "
            f"<span class=\"badge\">method={_enum(finding.analysis_method)}</span></p>"
            + conclusion
            + recommendation
            + (f"<div>{tags}</div>" if tags else "")
            + (f"<ul>{locations}</ul>" if locations else "")
            + "".join(evidence_rows)
            + "</article>"
        )
    return "".join(blocks)


def _summary_html(summary: dict[str, Any]) -> str:
    if not summary:
        return '<p class="muted">No legacy summary fields were retained.</p>'
    # Print selected known fields; findings above contain evidence-backed views.
    fields = [
        "format", "nx", "pie", "canary", "relro", "stripped", "fortify", "arch",
        "entropy", "gadgets_found", "dangerous_count", "dangerous_top", "interesting_count",
        "packer_findings", "packer_verdict", "has_signature", "has_versioninfo", "overlay_size",
        "machine", "bits", "pie_base", "aslr", "dep", "cfg", "is_dotnet", "entry_point",
    ]
    rows = []
    for key in fields:
        if key in summary:
            value = summary.get(key)
            if isinstance(value, (dict, list)):
                rendered = _safe_json(value)
            else:
                rendered = "" if value is None else str(value)
            rows.append(f"<tr><th>{_esc(key)}</th><td><pre>{_esc(rendered)}</pre></td></tr>")
    if not rows:
        return '<p class="muted">No selected summary fields were present.</p>'
    return '<table class="kv"><tbody>' + "".join(rows) + "</tbody></table>"


def _simple_list(items: list[Any], render) -> str:
    if not items:
        return '<p class="muted">None recorded.</p>'
    return "<ul>" + "".join(f"<li>{render(item)}</li>" for item in items) + "</ul>"


def render_html_report(result: AnalysisResult, *, title: str | None = None) -> str:
    """Render `result` into one standalone HTML document; no files are read/written."""
    binary = result.binary_info
    format_name = result.format.value if hasattr(result.format, "value") else str(result.format)
    title = title or f"BattaR Analysis Report — {binary.path or 'unnamed input'}"
    summary = result.legacy_summary or {}

    info_rows = [
        ("Path", binary.path),
        ("Format", format_name),
        ("Size", f"{binary.size:,} bytes" if isinstance(binary.size, int) else None),
        ("SHA-256", binary.sha256),
        ("Architecture", binary.architecture),
        ("Bits", binary.bits),
        ("Endianness", binary.endianness),
        ("Entry point", f"0x{binary.entry_point:x}" if isinstance(binary.entry_point, int) else binary.entry_point),
        ("File type", binary.file_type),
    ]
    info_html = "".join(
        f"<tr><th>{_esc(label)}</th><td>{_esc(value)}</td></tr>"
        for label, value in info_rows
        if value not in (None, "", [], {})
    )

    risk = result.risk
    if risk:
        risk_html = (
            f"<p class=\"risk risk-{_enum(risk.verdict)}\"><strong>{_enum(risk.verdict).upper()}</strong> "
            f"score={risk.score} engine={_esc(risk.engine)}</p>"
            + _simple_list(list(risk.contributing_findings), lambda item: _esc(item))
            + (f"<p><strong>Explanation</strong></p>{_simple_list(list(risk.explanation), lambda item: _esc(item))}" if risk.explanation else "")
            + (f"<p><strong>Limitations</strong></p>{_simple_list(list(risk.limitations), lambda item: _esc(item))}" if risk.limitations else "")
        )
    else:
        risk_html = '<p class="muted">No risk score was computed.</p>'

    warnings_html = _simple_list([
        f"{item.code}: {item.message}" + (f" (source={item.source})" if item.source else "")
        for item in result.warnings
    ], _esc)
    errors_html = _simple_list([
        f"{item.code}: {item.message}" + (f" (type={item.exception_type})" if item.exception_type else "")
        for item in result.errors
    ], _esc)
    execution_html = _simple_list([
        {
            "requested": item.requested,
            "allowed": item.allowed,
            "performed": item.performed,
            "status": _enum(item.status),
            "reason": item.reason,
            "sandboxed": item.sandboxed,
        }
        for item in result.execution_records
    ], lambda item: f"<pre>{_esc(_safe_json(item))}</pre>")
    coverage_html = _simple_list(list(result.analysis_coverage), _esc)
    findings = _findings_html(list(result.findings))

    style = """
    :root { color-scheme: light; }
    * { box-sizing: border-box; }
    body { margin:0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      color:#172033; background:#f4f6f8; line-height:1.5; }
    header { background:#14213d; color:white; padding:2rem; }
    header h1 { margin:0 0 .5rem; font-size:1.7rem; }
    main { max-width:1100px; margin:0 auto; padding:1.5rem; }
    section { background:white; border:1px solid #dce1e8; border-radius:10px; padding:1.25rem; margin:1rem 0; }
    h2 { font-size:1.25rem; margin-top:0; border-bottom:1px solid #e5e9ef; padding-bottom:.5rem; }
    h3 { margin-bottom:.4rem; }
    table { border-collapse:collapse; width:100%; }
    th,td { border-bottom:1px solid #e5e9ef; text-align:left; vertical-align:top; padding:.45rem; }
    th { width:18rem; }
    .kv th { width:22rem; }
    .muted { color:#5e6878; }
    .badge,.tag { display:inline-block; background:#e9eef6; color:#1f334d; border-radius:999px;
      padding:.1rem .5rem; margin:.12rem; font-size:.82rem; }
    .severity-critical,.severity-high,.risk-high { background:#fbe4e4; color:#8b1616; }
    .severity-medium,.risk-medium { background:#fff2cf; color:#755300; }
    .severity-low,.risk-low { background:#e2f4e6; color:#1f5d2a; }
    .finding { border:1px solid #dfe5ed; border-radius:8px; padding:1rem; margin:.9rem 0; }
    .evidence { background:#f7f9fc; border-left:3px solid #9fb2cb; margin:.65rem 0; padding:.65rem; }
    pre { white-space:pre-wrap; word-break:break-word; overflow-wrap:anywhere; background:#f5f7fa;
      border-radius:5px; padding:.5rem; }
    .risk { padding:.75rem; border-radius:6px; }
    footer { color:#5e6878; font-size:.85rem; padding:1rem 0 2rem; text-align:center; }
    @media print { body { background:white; } section { break-inside:avoid; } header { background:white; color:black; } }
    """

    return "\n".join([
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:; base-uri \'none\'; form-action \'none\'">',
        f"<title>{_esc(title)}</title>",
        f"<style>{style}</style>",
        "</head>",
        "<body>",
        "<header>",
        f"<h1>{_esc(title)}</h1>",
        "<p>Static analysis report. Findings require review; heuristics are not confirmed vulnerabilities; "
        "no target was executed. No claim exploitation succeeded. Printable secrets in findings may appear — share carefully.</p>",
        "</header>",
        "<main>",
        '<section id="binary"><h2>Binary</h2><table><tbody>' + info_html + "</tbody></table></section>",
        '<section id="risk"><h2>Risk summary</h2>' + risk_html + "</section>",
        '<section id="summary"><h2>Summary</h2>' + _summary_html(summary) + "</section>",
        '<section id="findings"><h2>Findings</h2><p class="muted">Count: '
        + _esc(len(result.findings)) + "</p>" + findings + "</section>",
        '<section id="coverage"><h2>Analysis coverage</h2>' + coverage_html + "</section>",
        '<section id="warnings"><h2>Warnings</h2>' + warnings_html + "</section>",
        '<section id="errors"><h2>Errors</h2>' + errors_html + "</section>",
        '<section id="execution"><h2>Execution record</h2>' + execution_html + "</section>",
        "</main>",
        "<footer>Generated by BattaR; self-contained HTML; no external assets. Schema "
        + _esc(result.schema_version) + "</footer>",
        "</body>",
        "</html>",
    ]) + "\n"
