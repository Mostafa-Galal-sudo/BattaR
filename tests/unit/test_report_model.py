"""M1: typed report model + legacy JSON adapter.

The core model tests need no binary parsing. The adapter-parity tests prove
the reimplemented legacy adapter produces *identical* output to the
unmodified ``battar.py`` ``build_json_report`` + ``compute_risk_verdict``.
"""

from __future__ import annotations

import json

import pytest

from battar.core import (
    SCHEMA_VERSION,
    AnalysisMethod,
    AnalysisResult,
    BinaryFormat,
    BinaryInfo,
    Category,
    Confidence,
    ErrorRecord,
    Evidence,
    EvidenceKind,
    ExecutionRecord,
    ExecutionStatus,
    Finding,
    Location,
    RiskScore,
    RiskVerdict,
    Severity,
    SerializationError,
    ToolIntegrationResult,
    ValidationError,
    WarningRecord,
    to_json,
)
from battar.reporting import (
    LEGACY_JSON_KEYS,
    build_legacy_json,
    build_legacy_json_from_result,
    compute_risk_verdict,
    summary_to_analysis_result,
)

# ---------------------------------------------------------------------------
# enums
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "enum,members",
    [
        (Severity, {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"}),
        (Confidence, {"CONFIRMED", "HIGH", "MEDIUM", "LOW", "INFERRED", "UNKNOWN"}),
        (BinaryFormat, {"ELF", "PE", "UNKNOWN"}),
        (RiskVerdict, {"LOW", "MEDIUM", "HIGH"}),
        (EvidenceKind, {"OBSERVED", "INFERRED", "UNKNOWN"}),
    ],
)
def test_enum_members(enum, members):
    assert {m.name for m in enum} == members


def test_enum_values_are_stable_snake_case():
    assert Severity.CRITICAL.value == "critical"
    assert AnalysisMethod.DYNAMIC_EXECUTION.value == "dynamic_execution"
    assert ExecutionStatus.NOT_REQUESTED.value == "not_requested"
    assert Category.DANGEROUS_API.value == "dangerous_api"
    assert json.dumps([s.value for s in Severity])


@pytest.mark.parametrize("value", ["critical", "CRITICAL", "Critical", Severity.CRITICAL])
def test_enum_from_value_case_insensitive(value):
    assert Severity.from_value(value) is Severity.CRITICAL


@pytest.mark.parametrize("value", ["bogus", "", None, 7, "CRITICALX"])
def test_enum_from_value_invalid_raises(value):
    with pytest.raises(ValidationError):
        Severity.from_value(value)


def test_severity_rank_ordering():
    assert Severity.CRITICAL.rank < Severity.HIGH.rank < Severity.MEDIUM.rank
    assert Severity.MEDIUM.rank < Severity.LOW.rank < Severity.UNKNOWN.rank


@pytest.mark.parametrize(
    "score,verdict",
    [(-5, RiskVerdict.LOW), (0, RiskVerdict.LOW), (2, RiskVerdict.LOW),
     (3, RiskVerdict.MEDIUM), (5, RiskVerdict.MEDIUM), (6, RiskVerdict.HIGH), (99, RiskVerdict.HIGH)],
)
def test_risk_verdict_from_score_matches_v1_bands(score, verdict):
    assert RiskVerdict.from_score(score) is verdict


# ---------------------------------------------------------------------------
# Evidence / Location
# ---------------------------------------------------------------------------


def test_evidence_distinguishes_observed_from_inferred():
    observed = Evidence(description="byte 0x00 at offset 0", kind=EvidenceKind.OBSERVED)
    inferred = Evidence(description="likely packed", kind=EvidenceKind.INFERRED)
    assert observed.kind is EvidenceKind.OBSERVED
    assert inferred.kind is EvidenceKind.INFERRED
    assert observed.kind is not inferred.kind


def test_evidence_string_kind_is_coerced():
    ev = Evidence(description="x", kind="inferred", confidence="low")
    assert ev.kind is EvidenceKind.INFERRED
    assert ev.confidence is Confidence.LOW


def test_evidence_rejects_invalid_kind_and_nonstring_description():
    with pytest.raises((ValidationError, ValueError)):
        Evidence(description="x", kind="nope")
    with pytest.raises((ValidationError, ValueError)):
        Evidence(description=123)  # type: ignore[arg-type]


def test_evidence_to_dict_full():
    ev = Evidence(
        description="d", kind=EvidenceKind.OBSERVED, confidence=Confidence.CONFIRMED,
        source="elf_header", value=0x400000,
        location=Location(file_offset=0, virtual_address=0x400000, section=".text"),
        raw="\x7fELF", analysis_method="static_structure",
    )
    d = ev.to_dict()
    assert d["kind"] == "observed" and d["confidence"] == "confirmed"
    assert d["location"]["file_offset"] == 0 and d["location"]["section"] == ".text"
    json.dumps(d)


def test_location_all_fields_optional():
    assert Location().to_dict() == {}
    assert Location(section=".data").to_dict() == {"section": ".data"}


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------


def test_finding_construction_and_defaults():
    f = Finding(id="f1", title="t")
    assert f.severity is Severity.UNKNOWN
    assert f.confidence is Confidence.UNKNOWN
    assert f.analysis_method is AnalysisMethod.STATIC_STRUCTURE
    assert f.category is Category.OTHER
    assert f.evidence == [] and f.locations == [] and f.tags == []
    assert f.recommendation is None and f.conclusion is None


def test_finding_evidence_is_a_collection():
    a = Evidence(description="a")
    b = Evidence(description="b", kind=EvidenceKind.INFERRED)
    f = Finding(id="f", title="t", evidence=[a, b])
    assert isinstance(f.evidence, list) and f.evidence == [a, b]
    assert len(f.to_dict()["evidence"]) == 2


def test_finding_accepts_single_evidence_as_convenience():
    f = Finding(id="f", title="t", evidence=Evidence(description="x"))
    assert f.evidence == [Evidence(description="x")]


def test_finding_rejects_non_evidence_items():
    with pytest.raises(ValidationError):
        Finding(id="f", title="t", evidence=["not evidence"])  # type: ignore[list-item]


def test_finding_multiple_evidence_and_observed_flag():
    f = Finding(id="f", title="t", evidence=[Evidence(description="x", kind=EvidenceKind.INFERRED)])
    assert not f.has_observed_evidence
    f.add_evidence(Evidence(description="y", kind=EvidenceKind.OBSERVED))
    assert f.has_observed_evidence
    assert len(f.evidence) == 2
    with pytest.raises(ValidationError):
        f.add_evidence("nope")  # type: ignore[arg-type]


def test_finding_requires_id_and_title():
    with pytest.raises(ValidationError):
        Finding(id="", title="t")
    with pytest.raises(ValidationError):
        Finding(id="x", title="")


def test_finding_enum_coercion_and_invalid():
    f = Finding(id="f", title="t", severity="high", confidence="confirmed",
                category="protection", analysis_method="heuristic")
    assert f.severity is Severity.HIGH
    assert f.confidence is Confidence.CONFIRMED
    assert f.category is Category.PROTECTION
    assert f.analysis_method is AnalysisMethod.HEURISTIC
    with pytest.raises(ValidationError):
        Finding(id="f", title="t", severity="nope")
    with pytest.raises(ValidationError):
        Finding(id="f", title="t", confidence="nope")
    with pytest.raises(ValidationError):
        Finding(id="f", title="t", analysis_method="nope")


def test_finding_locations_accept_dicts():
    f = Finding(id="f", title="t", locations=[{"section": ".text", "file_offset": 4}])
    assert f.locations[0].section == ".text" and f.locations[0].file_offset == 4


def test_finding_to_dict_and_json_roundtrip():
    f = Finding(
        id="f", title="t", conclusion="c", recommendation="r", tags=["a", "b"],
        metadata={"k": 1}, locations=[Location(virtual_address=0x1000)],
        evidence=[Evidence(description="e", kind=EvidenceKind.OBSERVED)],
    )
    d = f.to_dict()
    json.dumps(d, allow_nan=False)
    assert json.loads(f.to_json()) == json.loads(json.dumps(d, sort_keys=True))


# ---------------------------------------------------------------------------
# BinaryInfo
# ---------------------------------------------------------------------------


def test_binary_info_defaults_and_coercion():
    b = BinaryInfo()
    assert b.format is BinaryFormat.UNKNOWN
    assert b.bits is None and b.size is None
    b2 = BinaryInfo(format="elf", bits=64, size=10, endianness="little", sha256="x")
    assert b2.format is BinaryFormat.ELF and b2.bits == 64


def test_binary_info_invalid():
    with pytest.raises(ValidationError):
        BinaryInfo(format="nope")
    with pytest.raises(ValidationError):
        BinaryInfo(bits=7)
    with pytest.raises(ValidationError):
        BinaryInfo(size=-1)


def test_binary_info_json_serializable():
    json.dumps(BinaryInfo(format=BinaryFormat.PE, extra={"k": [1, 2]}).to_dict())


# ---------------------------------------------------------------------------
# ToolIntegrationResult / Warning / Error / ExecutionRecord / RiskScore
# ---------------------------------------------------------------------------


def test_tool_integration_result_represents_failure_without_crashing():
    t = ToolIntegrationResult(tool="capa", available=False, success=False, error="not installed")
    d = t.to_dict()
    assert d["available"] is False and d["success"] is False and d["error"] == "not installed"
    json.dumps(d)
    # construction defaults are harmless
    assert ToolIntegrationResult(tool="diec").success is False


def test_warning_and_error_records():
    w = WarningRecord(code="x", message="m", severity="medium")
    assert w.severity is Severity.MEDIUM
    e = ErrorRecord(code="x", message="m", exception_type="ValueError", recoverable=False)
    assert e.recoverable is False
    json.dumps(w.to_dict()); json.dumps(e.to_dict())
    with pytest.raises(ValidationError):
        WarningRecord(code="x", message="m", severity="nope")


def test_execution_record_explicit_and_not_sandboxed_by_default():
    r = ExecutionRecord()
    assert r.requested is False and r.allowed is False and r.performed is False
    assert r.sandboxed is False and r.cleaned_up is False
    assert r.status is ExecutionStatus.NOT_REQUESTED
    d = r.to_dict()
    assert d["sandboxed"] is False and d["status"] == "not_requested"
    assert "secrets" not in json.dumps(d).lower()
    with pytest.raises(ValidationError):
        ExecutionRecord(status="nope")


def test_risk_score():
    s = RiskScore(score=6, verdict="high", contributing_findings=["f1"])
    assert s.verdict is RiskVerdict.HIGH and s.score == 6
    assert s.to_dict()["contributing_findings"] == ["f1"]
    with pytest.raises(ValidationError):
        RiskScore(score=1.5, verdict=RiskVerdict.LOW)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        RiskScore(score=1, verdict="nope")


# ---------------------------------------------------------------------------
# AnalysisResult
# ---------------------------------------------------------------------------


def test_analysis_result_empty_and_partial():
    r = AnalysisResult()
    assert r.schema_version == SCHEMA_VERSION == "2.0.0"
    assert r.format is BinaryFormat.UNKNOWN
    assert r.findings == [] and r.warnings == [] and r.errors == []
    assert r.tool_results == [] and r.execution_records == [] and r.risk is None
    d = r.to_dict()
    json.dumps(d, allow_nan=False)
    assert d["schema_version"] == "2.0.0"


def test_analysis_result_add_methods_and_roundtrip():
    r = AnalysisResult(format="elf")
    r.add_finding(Finding(id="f", title="t", evidence=[Evidence(description="e")]))
    r.add_warning(WarningRecord(code="w", message="m"))
    r.add_error(ErrorRecord(code="e", message="m"))
    r.add_tool_result(ToolIntegrationResult(tool="diec", available=True, success=True))
    r.add_execution_record(ExecutionRecord(status=ExecutionStatus.REFUSED, reason="no authorization"))
    r.risk = RiskScore(score=6, verdict=RiskVerdict.HIGH)
    out = json.loads(r.to_json())
    assert out["format"] == "elf" and len(out["findings"]) == 1
    assert out["execution_records"][0]["status"] == "refused"
    assert out["risk"]["score"] == 6
    with pytest.raises(ValidationError):
        AnalysisResult(findings=["nope"])  # type: ignore[list-item]
    with pytest.raises(ValidationError):
        AnalysisResult(format="nope")


def test_analysis_result_serialization_error_on_non_finite():
    r = AnalysisResult(metadata={"x": float("nan")})
    with pytest.raises(SerializationError):
        r.to_json()
    # NaN in a finding's evidence value too
    r2 = AnalysisResult(findings=[Finding(id="f", title="t",
                                          evidence=[Evidence(description="e", value=float("inf"))])])
    with pytest.raises(SerializationError):
        r2.to_json()


def test_to_json_helper():
    assert json.loads(to_json({"a": 1})) == {"a": 1}
    with pytest.raises(SerializationError):
        to_json({"a": float("nan")})


def test_json_output_has_no_internal_python_reprs():
    r = AnalysisResult(binary_info=BinaryInfo(format=BinaryFormat.ELF, sha256="deadbeef"))
    r.add_finding(Finding(id="f", title="t", evidence=[Evidence(description="e", value=(1, 2))]))
    text = r.to_json()
    assert "object at 0x" not in text
    json.loads(text)


# ---------------------------------------------------------------------------
# legacy adapter
# ---------------------------------------------------------------------------


def _corpus():
    elf = {"format": "ELF", "nx": True, "pie": False, "canary": False, "relro": "Partial",
           "stripped": True, "entropy": 7.9, "packer_findings": 1, "packer_name": "UPX",
           "packer_confidence": 95, "packer_band": "HIGH", "dangerous_count": 3,
           "dangerous_top": "CRITICAL", "interesting_count": 4, "gadgets_found": 11,
           "exploit_strategy": "A", "capa_count": 2}
    pe = {"format": "PE", "aslr": True, "dep": False, "cfg": False, "is_dotnet": True,
          "overlay_size": 8192, "has_signature": False, "tls_callbacks": 2,
          "has_versioninfo": True, "packer_band": "MEDIUM", "packer_findings": 1,
          "entropy": 6.1, "dangerous_count": 1, "dangerous_top": "HIGH",
          "interesting_count": 0, "exploit_strategy": None, "capa_count": 0}
    minimal = {"format": "?"}
    hardened = {"format": "ELF", "nx": True, "pie": True, "canary": True, "relro": "Full",
                "stripped": False}
    return [elf, pe, minimal, hardened]


def test_legacy_json_key_inventory_matches_m0():
    assert set(LEGACY_JSON_KEYS["required"]) == {"file", "format", "protections", "risk"}
    assert set(LEGACY_JSON_KEYS["risk"]) == {"score", "verdict"}
    assert set(LEGACY_JSON_KEYS["ELF_protections"]) == {"nx", "pie", "canary", "relro", "stripped"}
    assert set(LEGACY_JSON_KEYS["PE_protections"]) == {"aslr", "dep", "cfg"}
    assert set(LEGACY_JSON_KEYS["PE_extra"]) == {
        "dotnet", "overlay_size", "has_signature", "tls_callbacks", "has_versioninfo"}
    assert set(LEGACY_JSON_KEYS["optional"]) == {
        "entropy", "packer_findings", "capa_capability_count", "packer_verdict",
        "dangerous_functions", "interesting_strings", "gadgets_found", "exploit"}


def test_compute_risk_verdict_matches_unmodified_battar(battar):
    cases = [
        {"format": "ELF", "nx": False, "pie": False, "canary": False, "relro": "None"},
        {"format": "ELF", "nx": True, "pie": True, "canary": True, "relro": "Full"},
        {"format": "PE", "aslr": False, "dep": False, "cfg": False},
        {"format": "PE", "aslr": True, "dep": True, "cfg": True, "overlay_size": 8192,
         "tls_callbacks": 1, "has_signature": False, "packer_band": "HIGH"},
        {"format": "ELF", "nx": True, "pie": True, "canary": True, "relro": None,
         "entropy": 7.5, "packer_findings": 2, "dangerous_count": 1, "dangerous_top": "CRITICAL",
         "interesting_count": 3, "exploit_strategy": "A"},
        {"format": "?"},
    ]
    for summary in cases:
        assert compute_risk_verdict(summary) == battar.compute_risk_verdict(summary)


def test_build_legacy_json_matches_unmodified_battar(battar, tmp_path):
    target = tmp_path / "x.elf"
    target.write_bytes(b"\x7fELF")
    for summary in _corpus():
        ours = build_legacy_json(str(target), summary)
        theirs = battar.build_json_report(str(target), summary)
        assert ours == theirs, f"mismatch for {summary!r}"
        # and it's JSON-serializable with no NaN
        json.dumps(ours, allow_nan=False)


def test_build_legacy_json_is_pure():
    summary = {"format": "ELF", "nx": True}
    snapshot = dict(summary)
    build_legacy_json("x", summary)
    assert summary == snapshot


def test_unknown_format_empty_protections():
    assert build_legacy_json("x", {"format": "?"})["protections"] == {}


def test_capa_count_key_renamed():
    assert build_legacy_json("x", {"format": "ELF", "capa_count": 3})["capa_capability_count"] == 3


def test_exploit_description_mapping():
    assert build_legacy_json("x", {"format": "ELF", "exploit_strategy": "A"})["exploit"] == {
        "strategy": "A", "description": "ret2system (direct, no leak)"}
    assert build_legacy_json("x", {"format": "ELF", "exploit_strategy": None})["exploit"]["description"] is None


def test_summary_to_analysis_result_typed_and_legacy_preserved(battar, tmp_path):
    target = tmp_path / "sample.exe"
    target.write_bytes(b"MZ")
    summary = _corpus()[1]
    result = summary_to_analysis_result(str(target), summary)
    assert isinstance(result, AnalysisResult)
    assert result.schema_version == "2.0.0"
    assert result.format is BinaryFormat.PE
    assert result.binary_info.format is BinaryFormat.PE
    assert result.legacy_summary == summary
    assert result.legacy_report == battar.build_json_report(str(target), summary)
    assert result.risk.engine == "v1"
    assert result.risk.verdict.value == result.legacy_report["risk"]["verdict"].lower()
    assert result.risk.score == result.legacy_report["risk"]["score"]
    # round-trip
    assert build_legacy_json_from_result(result) == result.legacy_report
    json.dumps(result.to_dict(), allow_nan=False)


def test_summary_to_analysis_result_empty_summary():
    result = summary_to_analysis_result("x", {})
    assert result.format is BinaryFormat.UNKNOWN
    assert result.legacy_report["protections"] == {}
    assert result.legacy_report["risk"]["score"] == 0
