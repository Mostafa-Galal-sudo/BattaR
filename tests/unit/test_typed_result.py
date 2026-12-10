"""Item 1: the typed ``AnalysisResult`` is built from the live summary.

The typed model must be a *view* over the same data the legacy JSON uses. These
tests prove (a) the emitted JSON is produced from the typed result and is
identical to the legacy adapter, and (b) the typed fields are actually
populated rather than left empty.
"""

from __future__ import annotations

import json

import pytest

from battar.core import (
    AnalysisResult,
    BinaryFormat,
    Confidence,
    EvidenceKind,
    ExecutionStatus,
    RiskVerdict,
    Severity,
    to_json,
)
from battar.reporting import (
    build_json_report,
    build_legacy_json,
    build_legacy_json_from_result,
    findings_from_summary,
    summary_to_analysis_result,
)

ELF_WEAK = {
    "format": "ELF",
    "nx": False,
    "pie": False,
    "canary": False,
    "relro": "None",
    "stripped": True,
    "entropy": 7.91,
    "packer_findings": 2,
    "packer_name": "UPX",
    "packer_confidence": 80,
    "packer_band": "HIGH",
    "dangerous_count": 3,
    "dangerous_top": "CRITICAL",
    "interesting_count": 2,
    "gadgets_found": 4,
    "exploit_strategy": "A",
    "capa_count": 1,
}

PE_WEAK = {
    "format": "PE",
    "aslr": False,
    "dep": False,
    "cfg": False,
    "is_dotnet": False,
    "overlay_size": 8192,
    "has_signature": False,
    "tls_callbacks": 2,
    "has_versioninfo": True,
    "entropy": 6.1,
    "dangerous_count": 1,
    "dangerous_top": "MEDIUM",
}


def _ids(findings):
    return [f.id for f in findings]


# ---------------------------------------------------------------------------
# JSON parity: typed result is the single source of the legacy document
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("summary", [ELF_WEAK, PE_WEAK])
def test_legacy_json_from_result_matches_the_adapter(tmp_path, summary):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"\x00" * 16)

    typed = summary_to_analysis_result(str(target), summary)
    assert build_legacy_json_from_result(typed) == build_json_report(str(target), summary)
    assert json.dumps(build_legacy_json_from_result(typed), sort_keys=True) == \
        json.dumps(build_legacy_json(str(target), summary), sort_keys=True)


def test_typed_value_carries_the_legacy_report_verbatim(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"\x00" * 16)
    typed = summary_to_analysis_result(str(target), ELF_WEAK)

    assert typed.legacy_summary == ELF_WEAK
    assert typed.legacy_report == build_legacy_json(str(target), ELF_WEAK)
    assert typed.legacy_report is not ELF_WEAK


def test_typed_result_does_not_mutate_the_summary(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"\x00" * 16)
    summary = dict(ELF_WEAK)
    summary_to_analysis_result(str(target), summary)
    assert summary == ELF_WEAK


# ---------------------------------------------------------------------------
# findings
# ---------------------------------------------------------------------------


def test_elf_findings_are_populated_and_evidence_backed():
    findings = findings_from_summary(ELF_WEAK)
    ids = _ids(findings)

    assert ids == [
        "elf.nx_disabled",
        "elf.pie_disabled",
        "elf.canary_disabled",
        "elf.stripped",
        "elf.relro_none",
        "entropy.high",
        "packer.likely",
        "dangerous.functions",
        "strings.interesting",
        "exploit.strategy",
        "gadgets.found",
        "capa.matches",
    ]
    assert all(f.evidence for f in findings)
    assert all(f.conclusion for f in findings)
    for finding in findings:
        assert finding.evidence[0].description
        assert finding.evidence[0].source == "summary"

    by_id = {f.id: f for f in findings}
    assert by_id["elf.nx_disabled"].severity is Severity.HIGH
    assert by_id["elf.nx_disabled"].evidence[0].kind is EvidenceKind.OBSERVED
    assert by_id["entropy.high"].confidence is Confidence.INFERRED
    assert by_id["entropy.high"].evidence[0].kind is EvidenceKind.INFERRED
    assert by_id["exploit.strategy"].confidence is Confidence.INFERRED
    assert by_id["exploit.strategy"].severity is Severity.HIGH
    assert by_id["capa.matches"].analysis_method.value == "external_tool"


def test_pe_findings_are_populated():
    ids = _ids(findings_from_summary(PE_WEAK))
    assert ids == [
        "pe.aslr_disabled",
        "pe.dep_disabled",
        "pe.cfg_disabled",
        "pe.large_overlay",
        "pe.tls_callbacks",
        "pe.signature_absent",
        "dangerous.functions",
    ]
    by_id = {f.id: f for f in findings_from_summary(PE_WEAK)}
    assert by_id["pe.signature_absent"].severity is Severity.INFO
    assert "presence only" in (by_id["pe.signature_absent"].conclusion or "").lower()
    assert by_id["pe.large_overlay"].confidence is Confidence.INFERRED


def test_hardened_binary_produces_no_protection_findings():
    hardened = {"format": "ELF", "nx": True, "pie": True, "canary": True,
                "relro": "Full", "stripped": False}
    assert findings_from_summary(hardened) == []


def test_unknown_format_yields_no_findings():
    assert findings_from_summary({"format": "UNKNOWN"}) == []


def test_findings_never_claim_a_confirmed_exploit():
    for finding in findings_from_summary(ELF_WEAK):
        if finding.id == "exploit.strategy":
            assert finding.confidence is Confidence.INFERRED
            assert "not a confirmed exploit" in (finding.conclusion or "")


# ---------------------------------------------------------------------------
# result wiring
# ---------------------------------------------------------------------------


def test_result_is_fully_populated(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"A" * 32)

    typed = summary_to_analysis_result(str(target), ELF_WEAK, sections={"build", "entropy"})

    assert isinstance(typed, AnalysisResult)
    assert typed.format is BinaryFormat.ELF
    assert typed.binary_info.path.endswith("sample.bin")
    assert typed.binary_info.size == 32
    assert typed.findings and typed.metadata["finding_count"] == len(typed.findings)
    assert typed.metadata["adapter"] == "m0-summary"
    assert typed.analysis_coverage == ["build", "entropy"]
    assert typed.risk.score == 17  # v1 arithmetic unchanged
    assert typed.risk.verdict is RiskVerdict.HIGH
    assert typed.risk.engine == "v1"
    assert typed.risk.limitations
    assert typed.risk.explanation == []
    assert typed.to_dict()["schema_version"] == "2.0.0"
    assert json.loads(to_json(typed))["findings"]
    assert typed.warnings == []


def test_execution_record_denies_execution(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"\x00")
    typed = summary_to_analysis_result(str(target), ELF_WEAK)
    record = typed.execution_records[0]

    assert record.requested is False
    assert record.allowed is False
    assert record.performed is False
    assert record.sandboxed is False
    assert record.status is ExecutionStatus.NOT_REQUESTED
    assert "static analysis only" in record.reason


def test_unknown_format_adds_a_warning(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"\x00")
    typed = summary_to_analysis_result(str(target), {"format": "UNKNOWN"})

    assert typed.format is BinaryFormat.UNKNOWN
    assert [w.code for w in typed.warnings] == ["UNKNOWN_FORMAT"]
    assert typed.warnings[0].severity is Severity.MEDIUM


def test_missing_size_falls_back_to_disk(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"B" * 7)
    typed = summary_to_analysis_result(str(target), {"format": "ELF", "nx": True,
                                                     "pie": True, "canary": True,
                                                     "relro": "Full", "stripped": False})
    assert typed.binary_info.size == 7


def test_unreadable_path_leaves_size_none():
    typed = summary_to_analysis_result("/nonexistent/battar-sample.bin", {"format": "ELF"})
    assert typed.binary_info.size is None


def test_coverage_is_sorted_and_empty_by_default(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"\x00")
    assert summary_to_analysis_result(str(target), ELF_WEAK).analysis_coverage == []
    assert summary_to_analysis_result(
        str(target), ELF_WEAK, sections={"strings", "build"}
    ).analysis_coverage == ["build", "strings"]
