"""M8 risk v2: additive, pure, evidence-aware; v1 remains byte-compatible."""

from __future__ import annotations

import copy
import json

from battar.core import Confidence, Evidence, EvidenceKind, Finding, RiskVerdict, Severity
from battar.reporting.legacy import compute_risk_verdict
from battar.risk_v2 import (
    MAX_SCORE,
    RISK_V2_ENGINE,
    compute_risk_v2,
    compute_risk_verdict_v2,
)


def _elf(**over):
    base = {"format": "ELF", "nx": True, "pie": True, "canary": True, "relro": "Full"}
    base.update(over)
    return base


def test_v1_is_not_replaced_or_retuned(capsys):
    summary = _elf(nx=False, pie=False, canary=False, relro="None")
    snapshot = copy.deepcopy(summary)
    expected_v1 = compute_risk_verdict(summary)
    v2 = compute_risk_v2(summary)

    assert summary == snapshot
    assert compute_risk_verdict(summary) == expected_v1
    assert expected_v1[0] != v2.score or expected_v1[1].lower() != v2.verdict.value
    assert capsys.readouterr().out == ""


def test_v2_schema_and_json_serialization():
    result = compute_risk_v2(_elf(nx=False, entropy=7.9, dangerous_count=1, dangerous_top="HIGH"))
    data = result.to_dict()

    assert result.engine == RISK_V2_ENGINE == "v2"
    assert result.verdict in RiskVerdict
    assert result.contributing_findings
    assert result.explanation
    assert result.limitations
    assert json.loads(json.dumps(data)) == data
    assert compute_risk_verdict_v2(_elf(nx=False))[1] in {"LOW", "MEDIUM", "HIGH"}


def test_v2_weights_protection_failures_deterministically():
    hardened = compute_risk_v2(_elf())
    weak = compute_risk_v2(_elf(nx=False, canary=False, pie=False, relro="Partial"))
    weaker = compute_risk_v2(_elf(nx=False, canary=False, pie=False, relro="None", stripped=True))

    assert hardened.score == 0
    assert weak.score > hardened.score
    assert weaker.score > weak.score
    assert weak == compute_risk_v2(_elf(nx=False, canary=False, pie=False, relro="Partial"))


def test_v2_pe_and_optional_signals():
    summary = {
        "format": "PE",
        "aslr": False,
        "dep": False,
        "cfg": False,
        "overlay_size": 8192,
        "tls_callbacks": 2,
        "has_signature": False,
        "packer_band": "HIGH",
        "capa_count": 3,
        "is_dotnet": True,
    }
    result = compute_risk_v2(summary)
    ids = result.contributing_findings
    assert "pe.aslr_disabled" in ids
    assert "pe.dep_disabled" in ids
    assert "pe.cfg_disabled" in ids
    assert "pe.overlay" in ids
    assert "pe.tls_callbacks" in ids
    assert "signature.absent" in ids
    assert "capa.findings" in ids
    # A single `has_signature=False` never claims signature validity; it only
    # scores absence when packer/protector evidence warrants it.
    assert result.limitations


def test_v2_typed_findings_weighted_by_severity_confidence_and_observed_evidence():
    finding = Finding(
        id="finding-1",
        title="Observed suspicious capability",
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        evidence=[Evidence(description="Imported API", kind=EvidenceKind.OBSERVED)],
    )
    inferred = Finding(
        id="finding-2",
        title="Possible packer",
        severity=Severity.HIGH,
        confidence=Confidence.UNKNOWN,
        evidence=[Evidence(description="Heuristic", kind=EvidenceKind.INFERRED)],
    )
    finding_snapshot = copy.deepcopy(finding)

    observed_result = compute_risk_v2(_elf(), findings=[finding])
    inferred_result = compute_risk_v2(_elf(), findings=[inferred])
    no_evidence = compute_risk_v2(_elf())

    assert finding == finding_snapshot
    assert observed_result.score > inferred_result.score > no_evidence.score
    assert "finding-1" in observed_result.contributing_findings
    assert any("observed evidence" in line for line in observed_result.explanation)


def test_v2_unknown_info_do_not_invent_risk_and_score_caps():
    info = Finding(id="i", title="Informational", severity=Severity.INFO, confidence=Confidence.CONFIRMED)
    unknown = Finding(id="u", title="Unknown", severity=Severity.UNKNOWN, confidence=Confidence.UNKNOWN)
    assert compute_risk_v2({"format": "?"}, findings=[info, unknown]).score == 0

    critical = [
        Finding(id=f"c{i}", title="Critical", severity=Severity.CRITICAL, confidence=Confidence.CONFIRMED)
        for i in range(20)
    ]
    capped = compute_risk_v2(_elf(nx=False, canary=False, pie=False, relro="None"), findings=critical)
    assert capped.score == MAX_SCORE
    assert any("capped" in line for line in capped.limitations)
    assert capped.verdict == RiskVerdict.HIGH
