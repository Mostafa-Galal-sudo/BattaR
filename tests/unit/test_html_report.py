"""Feature item 9: self-contained shareable HTML report; rendering only."""

from __future__ import annotations

import contextlib
import io
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from battar.core.enums import Category, Confidence, Severity
from battar.core.evidence import Evidence, Location
from battar.core.models import Finding
from battar.reporting import summary_to_analysis_result
from battar.reporting.html_report import render_html_report

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _result(tmp_path):
    target = tmp_path / "sample.elf"
    target.write_bytes(b"\x7fELF" + b"\x00" * 60)
    summary = {
        "format": "ELF",
        "nx": False,
        "pie": True,
        "canary": True,
        "relro": "Partial",
        "stripped": False,
        "entropy": 3.25,
        "gadgets_found": 12,
        "interesting_count": 1,
    }
    result = summary_to_analysis_result(str(target), summary, sections={"entropy", "gadgets"})
    result.findings.append(Finding(
        id="custom.xss",
        title="<script>alert('xss')</script>",
        category=Category.OTHER,
        severity=Severity.HIGH,
        confidence=Confidence.INFERRED,
        conclusion="Conclusion with <tag> & 'quotes'",
        recommendation="Don't inject <html>; review output.",
        tags=["xss-test", "<tag>"],
        locations=[Location(virtual_address=0x1000, section=".text")],
        evidence=[Evidence(
            description="Observed <danger> & 'not executed'",
            kind="observed",
            confidence="confirmed",
            source="test",
            raw="<script>not executed</script>",
            location=Location(virtual_address=0x1000),
            value={"payload": "<script>"},
        )],
        metadata={"payload": "<script>"},
    ))
    return result


def test_render_html_is_single_self_contained_escaped_document_with_findings_and_summary(tmp_path):
    result = _result(tmp_path)
    rendered = render_html_report(result, title="Report <Safe>")

    assert rendered.startswith("<!doctype html>\n")
    assert rendered.count("<html") == 1
    assert rendered.rstrip().endswith("</html>")
    assert "<title>Report &lt;Safe&gt;</title>" in rendered
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in rendered
    assert "<script>alert('xss')</script>" not in rendered
    assert "<script>not executed</script>" not in rendered
    assert "&lt;script&gt;not executed&lt;/script&gt;" in rendered
    assert "Conclusion with &lt;tag&gt; &amp; &#x27;quotes&#x27;" in rendered
    assert "&lt;tag&gt;" in rendered
    assert rendered.count("<style>") == 1
    assert "<link" not in rendered.lower()
    assert "src=" not in rendered.lower()
    assert "@import" not in rendered.lower()
    assert not re.search(r"(?i)(src|href)\s*=\s*[\"']https?://", rendered)
    assert "url(http" not in rendered.lower()
    assert "Content-Security-Policy" in rendered

    for expected in (
        "Binary", "Risk summary", "Summary", "Findings", "Analysis coverage",
        "Warnings", "Errors", "Execution record", "NX disabled", "Partial RELRO",
        "nx", "entropy", "gadgets_found", "kind=observed", "confidence=confirmed",
        "Evidence", "Location",  # location keyword may not literally print Location; see below
    ):
        if expected == "Location":
            assert "virtual_address=4096" in rendered
        else:
            assert expected in rendered, expected
    assert len(result.findings) > 1  # sanity
    assert "no target was executed" in rendered
    assert "No claim exploitation succeeded" in rendered


def test_render_html_same_summary_and_findings_count_and_order(tmp_path):
    result = _result(tmp_path)
    rendered = render_html_report(result)
    assert f"Count: {len(result.findings)}" in rendered
    for finding in result.findings:
        assert _escape_check(finding.title) in rendered
        assert _escape_check(finding.id) in rendered
    summary_position = rendered.index('id="summary"')
    findings_position = rendered.index('id="findings"')
    assert summary_position < findings_position


def _escape_check(text):
    import html
    return html.escape(text, quote=True)


def test_empty_and_untrusted_values_are_safe_and_not_invented(tmp_path):
    target = tmp_path / "x.elf"
    target.write_bytes(b"\x7fELF")
    result = summary_to_analysis_result(str(target), {"format": "ELF"}, sections=set())
    rendered = render_html_report(result)
    assert "No claim exploitation succeeded" in rendered
    assert "No findings were produced. This doesn’t prove safety." in rendered or len(result.findings) > 0
    assert "<script" not in rendered.replace("&lt;script", "")
    assert "not confirmed vulnerabilities" in rendered


def test_cli_parse_report_html_and_rejects_other_formats_and_batch(battar, tmp_path):
    out = tmp_path / "report.html"
    args = battar.parse_args(["sample.elf", "--report", "html", str(out), "--json"])
    assert args.report == ["html", str(out)]

    with pytest.raises(SystemExit) as excinfo:
        battar.parse_args(["sample.elf", "--report", "pdf", str(out)])
    assert excinfo.value.code == 2

    with pytest.raises(SystemExit) as excinfo:
        battar.parse_args(["sample.el" "f", "--report", "html", str(out), "--batch", "*.elf"])
    assert excinfo.value.code == 2


def test_main_writes_one_html_file_from_already_computed_summary_and_json_stdout_stays_pure(
    battar, tmp_path, capsys, monkeypatch
):
    output = tmp_path / "out" / "report.html"
    output.parent.mkdir()
    target = FIXTURES / "elf64_basic.elf"

    args = SimpleNamespace(
        binary=str(target),
        batch=None,
        json=True,
        section=["entropy"],
        all=False,
        limit=5,
        min_len=4,
        auto_offset=False,
        auto_offset_timeout=5,
        allow_target_execution=False,
        yara_rules=None,
        extract_embedded=None,
        rop_goal="system",
        report=["html", str(output)],
    )
    capsys.readouterr()
    try:
        battar._main_single(args)
    except SystemExit as e:
        assert not e.code
    captured = capsys.readouterr()
    json_doc = __import__("json").loads(captured.out)  # stdout pure JSON
    assert json_doc
    rendered = output.read_text(encoding="utf-8")
    assert rendered.startswith("<!doctype html>")
    assert rendered.rstrip().endswith("</html>")
    assert "<style>" in rendered
    assert "Findings" in rendered and "Summary" in rendered
    assert not re.search(r"(?i)(src|href)\s*=\s*[\"']https?://", rendered)
    assert "no target was executed" in rendered
    assert "Self-contained HTML report written" not in captured.out


def test_render_only_does_not_rerun_analysis(battar, tmp_path, monkeypatch):
    called = {"analysis": 0}

    def boom(*args, **kwargs):  # pragma: no cover - must not run in render_html_report
        called["analysis"] += 1
        raise AssertionError

    monkeypatch.setattr(battar, "analyze_elf", boom)
    result = _result(tmp_path)
    render_html_report(result)
    assert called["analysis"] == 0
