"""Pinned tests for the v1 risk engine and the legacy ``--json`` schema.

The risk engine is a pure function over the ``summary`` dict, so every branch
is pinned to an exact integer here. This is deliberate: M0 freezes v1 scoring
*exactly* as it is (including its known double-count of ``system``) so that
changing it later is a visible, tested event rather than silent drift.

The JSON tests below are the legacy-schema inventory: they assert both the
required keys and that optional keys appear only when their source section ran.
"""

from __future__ import annotations

import os

import pytest


def _elf(**over):
    base = {"format": "ELF", "nx": True, "pie": True, "canary": True, "relro": "Full"}
    base.update(over)
    return base


def _pe(**over):
    base = {"format": "PE", "aslr": True, "dep": True, "cfg": True}
    base.update(over)
    return base


# ---------------------------------------------------------------------------
# ELF protection arithmetic
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides,score",
    [
        ({"nx": False}, 2),
        ({"pie": False}, 1),
        ({"canary": False}, 2),
        ({"relro": "Partial"}, 1),
        ({"relro": "None"}, 1),
        ({"relro": None}, 0),          # no PT_GNU_RELRO -> no verdict, no penalty
        ({"nx": False, "pie": False, "canary": False, "relro": None}, 5),
        ({"nx": False, "pie": False, "canary": False, "relro": "None"}, 6),
        ({"nx": False, "pie": False, "canary": False, "relro": "Partial"}, 6),
    ],
)
def test_elf_protection_points(battar, overrides, score):
    assert battar.compute_risk_verdict(_elf(**overrides))[0] == score


def test_elf_fully_hardened_scores_zero(battar):
    assert battar.compute_risk_verdict(_elf()) == (0, "LOW")


# ---------------------------------------------------------------------------
# PE protection arithmetic
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides,score",
    [
        ({"aslr": False}, 1),
        ({"dep": False}, 2),
        ({"cfg": False}, 1),
        ({"aslr": False, "dep": False, "cfg": False}, 4),
    ],
)
def test_pe_protection_points(battar, overrides, score):
    assert battar.compute_risk_verdict(_pe(**overrides))[0] == score


def test_pe_fully_hardened_scores_zero(battar):
    assert battar.compute_risk_verdict(_pe()) == (0, "LOW")


def test_unknown_format_gets_no_protection_points(battar):
    assert battar.compute_risk_verdict({"format": "?"}) == (0, "LOW")


# ---------------------------------------------------------------------------
# individual signals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "entropy,points",
    [(0.0, 0), (6.9, 0), (7.19, 0), (7.2, 1), (8.0, 1)],
)
def test_entropy_threshold(battar, entropy, points):
    assert battar.compute_risk_verdict({"format": "?", "entropy": entropy})[0] == points


@pytest.mark.parametrize(
    "band,points",
    [("HIGH", 3), ("MEDIUM", 2), ("LOW", 1), ("NONE", 0), (None, 0)],
)
def test_packer_band_points(battar, band, points):
    assert battar.compute_risk_verdict({"format": "?", "packer_band": band})[0] == points


def test_packer_findings_are_only_a_fallback_when_no_band(battar):
    assert battar.compute_risk_verdict({"format": "?", "packer_findings": 4})[0] == 2
    # An explicit HIGH/MEDIUM/LOW band always wins over the raw finding count.
    assert battar.compute_risk_verdict(
        {"format": "?", "packer_findings": 4, "packer_band": "HIGH"}
    )[0] == 3
    # `NONE` is not a scored band, so the fallback still applies (v1 behaviour).
    assert battar.compute_risk_verdict(
        {"format": "?", "packer_findings": 4, "packer_band": "NONE"}
    )[0] == 2


def test_zero_packer_findings_add_nothing(battar):
    assert battar.compute_risk_verdict({"format": "?", "packer_findings": 0})[0] == 0


@pytest.mark.parametrize("size,points", [(0, 0), (4096, 0), (4097, 1), (10_000_000, 1)])
def test_overlay_threshold(battar, size, points):
    assert battar.compute_risk_verdict({"format": "?", "overlay_size": size})[0] == points


@pytest.mark.parametrize("count,points", [(0, 0), (1, 1), (5, 1)])
def test_tls_callbacks(battar, count, points):
    assert battar.compute_risk_verdict({"format": "?", "tls_callbacks": count})[0] == points


@pytest.mark.parametrize(
    "signature,band,points",
    [
        (False, "HIGH", 4),
        (False, "MEDIUM", 3),
        (False, "LOW", 1),
        (False, None, 0),
        (True, "HIGH", 3),
        (True, None, 0),
    ],
)
def test_unsigned_binary_bonus_only_high_or_medium(battar, signature, band, points):
    summary = {"format": "?", "has_signature": signature}
    if band is not None:
        summary["packer_band"] = band
    assert battar.compute_risk_verdict(summary)[0] == points


@pytest.mark.parametrize("count,points", [(0, 0), (1, 1), (12, 1)])
def test_capa_matches(battar, count, points):
    assert battar.compute_risk_verdict({"format": "?", "capa_count": count})[0] == points


@pytest.mark.parametrize(
    "top,points",
    [("CRITICAL", 3), ("HIGH", 2), ("MEDIUM", 1), ("LOW", 0), (None, 0), ("BOGUS", 0)],
)
def test_dangerous_severity_points(battar, top, points):
    assert battar.compute_risk_verdict(
        {"format": "?", "dangerous_count": 7, "dangerous_top": top}
    )[0] == points


def test_dangerous_top_without_count_key_is_ignored(battar):
    """Only ``dangerous_count`` gates the block; ``dangerous_top`` alone adds nothing."""
    assert battar.compute_risk_verdict({"format": "?", "dangerous_top": "CRITICAL"})[0] == 0


@pytest.mark.parametrize("count,points", [(0, 0), (1, 1), (99, 1)])
def test_interesting_strings(battar, count, points):
    assert battar.compute_risk_verdict({"format": "?", "interesting_count": count})[0] == points


@pytest.mark.parametrize(
    "strategy,points", [("A", 2), ("B", 1), ("C", 1), ("D", 1), (None, 0), ("Z", 0)]
)
def test_exploit_strategy_points(battar, strategy, points):
    assert battar.compute_risk_verdict({"format": "?", "exploit_strategy": strategy})[0] == points


def test_system_double_count_is_frozen(battar):
    """Known v1 defect, pinned deliberately (not fixed in M0).

    ``system`` is HIGH in DANGEROUS_FUNCS (2 points) *and* selecting exploit
    strategy A adds another 2. The sum is asserted so the M9 risk-engine
    rewrite must consciously show the change.
    """
    summary = _elf(nx=False, pie=False, canary=False, relro="None")
    summary.update({"dangerous_count": 1, "dangerous_top": "HIGH", "exploit_strategy": "A"})
    assert battar.compute_risk_verdict(summary)[0] == 6 + 2 + 2


# ---------------------------------------------------------------------------
# verdict bands
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "summary,expected",
    [
        ({"format": "?"}, (0, "LOW")),
        ({"format": "?", "entropy": 7.2}, (1, "LOW")),
        ({"format": "?", "packer_findings": 1}, (2, "LOW")),
        ({"format": "?", "packer_findings": 1, "capa_count": 1}, (3, "MEDIUM")),
        ({"format": "?", "packer_findings": 1, "capa_count": 1, "tls_callbacks": 1}, (4, "MEDIUM")),
        (
            {"format": "?", "packer_findings": 1, "capa_count": 1, "tls_callbacks": 1,
             "overlay_size": 4097},
            (5, "MEDIUM"),
        ),
        (
            {"format": "?", "packer_findings": 1, "capa_count": 1, "tls_callbacks": 1,
             "overlay_size": 4097, "interesting_count": 1},
            (6, "HIGH"),
        ),
    ],
)
def test_verdict_band_boundaries(battar, summary, expected):
    assert battar.compute_risk_verdict(summary) == expected


@pytest.mark.parametrize(
    "summary,expected",
    [
        (_elf(nx=False, pie=False, canary=False, relro="None"), (6, "HIGH")),
        (_elf(nx=False, pie=False, canary=False, relro=None), (5, "MEDIUM")),
        (_elf(relro="Partial"), (1, "LOW")),
        ({**_elf(), "entropy": 7.5}, (1, "LOW")),
        ({**_elf(), "entropy": 7.5, "packer_band": "MEDIUM"}, (3, "MEDIUM")),
        (
            {
                **_elf(nx=False, pie=False, canary=False, relro="Partial"),
                "entropy": 7.5,
                "packer_band": "HIGH",
                "has_signature": False,
                "dangerous_count": 3,
                "dangerous_top": "CRITICAL",
                "interesting_count": 4,
                "exploit_strategy": "A",
                "gadgets_found": 9,
            },
            (6 + 1 + 3 + 1 + 3 + 1 + 2, "HIGH"),
        ),
        (
            {
                **_pe(aslr=False, dep=False, cfg=False),
                "overlay_size": 8192,
                "tls_callbacks": 2,
                "has_signature": False,
                "capa_count": 2,
                "packer_band": "HIGH",
            },
            (4 + 1 + 1 + 1 + 1 + 3, "HIGH"),
        ),
    ],
)
def test_realistic_score_compositions(battar, summary, expected):
    assert battar.compute_risk_verdict(summary) == expected


def test_gadgets_found_is_not_scored(battar):
    """``gadgets_found`` is reported but intentionally carries no risk weight."""
    assert battar.compute_risk_verdict({**_elf(), "gadgets_found": 500})[0] == 0


# ---------------------------------------------------------------------------
# build_json_report -- legacy schema inventory
# ---------------------------------------------------------------------------


def _keys(report):
    return set(report)


def test_elf_report_required_keys(battar):
    report = battar.build_json_report("tests/fixtures/elf64_basic.elf", _elf())
    assert _keys(report) == {"file", "format", "protections", "risk"}
    assert report["format"] == "ELF"
    assert report["protections"] == {
        "nx": True, "pie": True, "canary": True, "relro": "Full", "stripped": None,
    }
    assert report["risk"] == {"score": 0, "verdict": "LOW"}
    assert os.path.isabs(report["file"])


def test_pe_report_required_keys(battar):
    summary = {
        **_pe(aslr=False),
        "is_dotnet": True,
        "overlay_size": 8192,
        "has_signature": False,
        "tls_callbacks": 2,
        "has_versioninfo": True,
    }
    report = battar.build_json_report("sample.exe", summary)
    assert _keys(report) == {
        "file", "format", "protections", "risk",
        "dotnet", "overlay_size", "has_signature", "tls_callbacks", "has_versioninfo",
    }
    assert report["protections"] == {"aslr": False, "dep": True, "cfg": True}
    assert report["dotnet"] is True
    assert report["overlay_size"] == 8192
    assert report["has_signature"] is False
    assert report["tls_callbacks"] == 2
    assert report["has_versioninfo"] is True
    # aslr off (+1) + overlay 8192 (+1) + 2 TLS callbacks (+1) = 3
    assert report["risk"] == {"score": 3, "verdict": "MEDIUM"}


def test_unknown_format_has_empty_protections(battar):
    report = battar.build_json_report("x.bin", {"format": "?"})
    assert report["protections"] == {}
    assert report["format"] == "?"


@pytest.mark.parametrize(
    "extra,expected_keys",
    [
        ({"entropy": 7.5}, {"entropy"}),
        ({"packer_findings": 2}, {"packer_findings"}),
        ({"capa_count": 3}, {"capa_capability_count"}),
        (
            {"packer_name": "UPX", "packer_confidence": 95, "packer_band": "HIGH"},
            {"packer_verdict"},
        ),
        (
            {"dangerous_count": 2, "dangerous_top": "HIGH"},
            {"dangerous_functions"},
        ),
        ({"interesting_count": 5}, {"interesting_strings"}),
        ({"gadgets_found": 11}, {"gadgets_found"}),
        ({"exploit_strategy": "A"}, {"exploit"}),
    ],
)
def test_optional_keys_appear_only_when_present(battar, extra, expected_keys):
    base = battar.build_json_report("x", _elf())
    assert expected_keys.isdisjoint(_keys(base))

    report = battar.build_json_report("x", {**_elf(), **extra})
    assert expected_keys <= _keys(report)


def test_packer_verdict_shape(battar):
    report = battar.build_json_report("x", {
        **_elf(), "packer_name": "UPX", "packer_confidence": 95, "packer_band": "HIGH",
    })
    assert report["packer_verdict"] == {"name": "UPX", "confidence": 95, "band": "HIGH"}


def test_dangerous_functions_shape(battar):
    report = battar.build_json_report("x", {
        **_elf(), "dangerous_count": 4, "dangerous_top": "CRITICAL",
    })
    assert report["dangerous_functions"] == {"count": 4, "highest_severity": "CRITICAL"}


@pytest.mark.parametrize(
    "strategy,description",
    [
        ("A", "ret2system (direct, no leak)"),
        ("B", "ret2libc (leak needed)"),
        ("C", "execve syscall chain (no libc needed)"),
        ("D", "open/read/write flag chain (no libc needed)"),
        (None, None),
    ],
)
def test_exploit_description_mapping(battar, strategy, description):
    report = battar.build_json_report("x", {**_elf(), "exploit_strategy": strategy})
    assert report["exploit"] == {"strategy": strategy, "description": description}


def test_capa_count_maps_to_a_different_key_name(battar):
    """The summary key is ``capa_count`` but the report key is ``capa_capability_count``."""
    report = battar.build_json_report("x", {**_elf(), "capa_count": 2})
    assert report["capa_capability_count"] == 2
    assert "capa_count" not in report


def test_report_risk_matches_compute_risk_verdict(battar):
    summary = {
        **_pe(aslr=False, dep=False, cfg=False),
        "overlay_size": 8192,
        "packer_band": "HIGH",
        "has_signature": False,
    }
    score, verdict = battar.compute_risk_verdict(summary)
    report = battar.build_json_report("x.exe", summary)
    assert report["risk"] == {"score": score, "verdict": verdict}


def test_report_has_no_nan_or_unknown_objects(battar):
    """The report must be JSON-serialisable as-is."""
    import json

    summary = {
        **_elf(nx=False),
        "entropy": 7.9,
        "packer_findings": 1,
        "packer_name": None,
        "packer_confidence": 0,
        "packer_band": "NONE",
        "dangerous_count": 0,
        "dangerous_top": None,
        "interesting_count": 0,
        "gadgets_found": 0,
        "exploit_strategy": None,
        "capa_count": 0,
    }
    report = battar.build_json_report("x", summary)
    assert json.loads(json.dumps(report)) == report


# ---------------------------------------------------------------------------
# show_summary rendering of the verdict line
# ---------------------------------------------------------------------------


def test_show_summary_prints_band_and_name(battar, capture):
    _result, text = capture(battar.show_summary, _elf(nx=False, pie=False, canary=False, relro="None"))
    assert "[ HIGH RISK ]" in text
    assert "Overall verdict" in text


def test_show_summary_low_risk(battar, capture):
    _result, text = capture(battar.show_summary, _elf())
    assert "[ LOW RISK ]" in text


def test_show_summary_pe_optional_rows(battar, capture):
    _result, text = capture(battar.show_summary, {
        **_pe(), "is_dotnet": False, "overlay_size": 8192, "has_signature": False,
        "tls_callbacks": 1, "capa_count": 0, "packer_name": None, "packer_band": "NONE",
        "packer_confidence": 0,
    })
    assert "Overlay" in text
    assert "Digital Signature" in text and "Absent" in text
    assert "TLS Callbacks" in text
    assert "None detected" in text


def test_show_summary_packer_findings_fallback_row(battar, capture):
    _result, text = capture(battar.show_summary, {"format": "?", "packer_findings": 3})
    assert "3 finding(s)" in text


def test_show_summary_exploit_labels(battar, capture):
    _result, text = capture(battar.show_summary, {"format": "?", "exploit_strategy": "B"})
    assert "ret2libc (leak needed)" in text

    _result, text = capture(battar.show_summary, {"format": "?", "exploit_strategy": None})
    assert "none found" in text
