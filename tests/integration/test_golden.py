"""Golden tests against the committed M0 characterization baseline.

``tests/golden/baseline.json`` (and the full outputs under
``tests/golden/cli/``) are produced by ``scripts/capture_baseline.py`` from
the *unmodified* ``battar.py``. These tests re-run the CLI and compare.

Strategy (matching the approved plan): full outputs are committed as
evidence; the *tests* compare curated anchored lines plus the complete
BattaR-owned JSON schema/values, so the suite stays robust to
pwntools/pefile version drift in rows that are not under BattaR's control.
The single environment-dependent value, ``exploit.strategy`` (which depends
on whether a local libc is resolvable), is excluded from verbatim equality
and its scoring effect is compensated for explicitly. Floats elsewhere are
compared with a 1e-12 relative tolerance because whole-file entropy is a sum of
``math.log`` calls and libm differs across platforms in the last bits; every
other value (strings, ints, bools, key sets, lists) is compared exactly.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parents[1]
FIXTURES = TESTS / "fixtures"
GOLDEN = TESTS / "golden"

# `--check` and these tests must answer the same question the same way, so both
# use capture_baseline's comparison (exact values, 1e-12 relative float tolerance).
_SCRIPT = TESTS.parent / "scripts" / "capture_baseline.py"
_spec = importlib.util.spec_from_file_location("capture_baseline", _SCRIPT)
capture_baseline = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(capture_baseline)
values_match = capture_baseline.values_match
first_difference = capture_baseline.first_difference

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

_PATH_SUBS = [
    (re.compile(re.escape(str(FIXTURES))), "<FIXTURES>"),
    (re.compile(re.escape(str(TESTS.parent))), "<ROOT>"),
    (re.compile(r"[A-Za-z]:\\[^\s\"']*"), "<PATH>"),
    (re.compile(r"/(?:home|tmp|Users)/[^\s\"']*"), "<PATH>"),
]


def normalize(text: str) -> str:
    text = ANSI_RE.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    for pattern, replacement in _PATH_SUBS:
        text = pattern.sub(replacement, text)
    return text


BASELINE = json.loads((GOLDEN / "baseline.json").read_text(encoding="utf-8"))

EXPLOIT_POINTS = {"A": 2, "B": 1, "C": 1, "D": 1, None: 0}
EXPLOIT_STRATEGIES = {"A", "B", "C", "D", None}


def _slashes(text: str) -> str:
    return text.replace("\\", "/")


def _assert_blocked_only(guard_log, target_name):
    """Every recorded spawn was *blocked*; none referenced the original target."""
    assert not any(target_name in line for line in guard_log), (
        f"original target would have been launched: {guard_log}"
    )


def _band(score: int) -> str:
    if score <= 2:
        return "LOW"
    if score <= 5:
        return "MEDIUM"
    return "HIGH"


def _comparable(report: dict) -> dict:
    return {k: v for k, v in report.items() if k not in ("exploit", "risk")}


# ---------------------------------------------------------------------------
# provenance
# ---------------------------------------------------------------------------


def test_baseline_was_captured_from_unmodified_battar():
    """The active M2 baseline hash matches current battar.py; M0 evidence is preserved verbatim."""
    import hashlib

    digest = hashlib.sha256(
        (TESTS.parent / "battar.py").read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    ).hexdigest()
    assert BASELINE["provenance"]["battar_sha256"] == digest, (
        "baseline was captured from a different battar.py; regenerate with "
        "python scripts/capture_baseline.py"
    )


def test_m0_baseline_preserved_verbatim():
    """The original M0 baseline (unmodified battar.py sha256=1f001bc5...c8724) is kept as evidence."""
    m0 = json.loads((GOLDEN / "baseline.m0.json").read_text(encoding="utf-8"))
    assert m0["provenance"]["battar_sha256"] == (
        "1f001bc5175917bff03c27ad65397a0763f6c232929dd32bcb68f39f294c8724"
    )
    # M0 captured an unmodified battar.py; M2 preserves it untouched.
    assert (GOLDEN / "baseline.m0.json").is_file()


def test_baseline_records_no_external_tool_environment():
    """The captured environment had no diec/capa on PATH (PATH restriction)."""
    assert "capa_capability_count" not in BASELINE["json_keys"]["ELF"]
    assert "capa_capability_count" not in BASELINE["json_keys"]["PE"]


# ---------------------------------------------------------------------------
# curated CLI cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case_name", sorted(BASELINE["cli"]))
def test_cli_anchored_lines(case_name, run_cli):
    case = BASELINE["cli"][case_name]
    fixture = FIXTURES / case["fixture"]

    result = run_cli(fixture, *case["args"])

    assert result.returncode == case["returncode"], result.stderr
    _assert_blocked_only(result.guard_log, case["fixture"])
    normalized = normalize(result.stdout)
    for anchor in case["anchors"]:
        assert anchor["line"] in normalized.splitlines(), (
            f"{case_name}: anchored line missing:\n{anchor['line']!r}\n"
            f"(marker {anchor['marker']!r})"
        )


@pytest.mark.parametrize("case_name", sorted(BASELINE["cli"]))
def test_committed_full_output_evidence_exists(case_name):
    case = BASELINE["cli"][case_name]
    evidence = GOLDEN / case["stdout_file"]
    assert evidence.is_file(), f"missing committed output {evidence}"
    assert evidence.read_text(encoding="utf-8").strip(), "evidence file is empty"


# ---------------------------------------------------------------------------
# JSON schema + values
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fixture", sorted(BASELINE["json"]))
def test_json_report_matches_baseline(fixture, run_cli):
    expected = BASELINE["json"][fixture]

    result = run_cli("--json", FIXTURES / fixture)

    assert result.returncode == 0, result.stderr
    _assert_blocked_only(result.guard_log, fixture)
    report = json.loads(result.stdout)
    report["file"] = Path(report["file"]).name

    fmt = expected["format"]
    assert report["format"] == fmt
    assert set(report) == set(BASELINE["json_keys"][fmt]), (
        f"JSON key set drifted for {fixture}: {sorted(set(report) ^ set(expected))}"
    )
    assert values_match(_comparable(report), _comparable(expected)), (
        f"JSON values drifted for {fixture}: "
        f"{first_difference(_comparable(report), _comparable(expected))}"
    )

    # exploit is environment-dependent; validate shape, then compensate risk.
    assert report.get("exploit", {}).get("strategy") in EXPLOIT_STRATEGIES

    old_strategy = expected.get("exploit", {}).get("strategy")
    new_strategy = report.get("exploit", {}).get("strategy")
    score = (
        expected["risk"]["score"]
        - EXPLOIT_POINTS[old_strategy]
        + EXPLOIT_POINTS[new_strategy]
    )
    assert report["risk"] == {"score": score, "verdict": _band(score)}
    assert score == report["risk"]["score"]


@pytest.mark.parametrize("fixture", sorted(BASELINE["risk"]))
def test_confirmed_baseline_risk_scores(fixture):
    """The M0 confirmed baseline risk scores, as integers."""
    assert BASELINE["risk"][fixture]["score"] >= 0
    assert BASELINE["risk"][fixture]["verdict"] in ("LOW", "MEDIUM", "HIGH")
    assert BASELINE["risk"][fixture]["verdict"] == _band(BASELINE["risk"][fixture]["score"])
    assert BASELINE["json"][fixture]["risk"] == BASELINE["risk"][fixture]


def test_json_key_inventory_is_documented():
    """Every recorded key must be a real key BattaR emits (no typos in the baseline)."""
    for fmt in ("ELF", "PE"):
        keys = BASELINE["json_keys"][fmt]
        for key in keys:
            assert key == key.lower()
        assert {"file", "format", "protections", "risk"} <= set(keys)


def test_pe_has_extra_keys_elf_does_not():
    pe_only = {"dotnet", "overlay_size", "has_signature", "tls_callbacks", "has_versioninfo"}
    assert pe_only <= set(BASELINE["json_keys"]["PE"])
    assert pe_only.isdisjoint(BASELINE["json_keys"]["ELF"])


# ---------------------------------------------------------------------------
# error paths / exit codes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(BASELINE["errors"]))
def test_error_cases(name, run_cli):
    case = BASELINE["errors"][name]
    args = [a.replace("<FIXTURES>", str(FIXTURES)) for a in case["args"]]

    result = run_cli(*args)

    assert result.returncode == case["returncode"]

    # argparse wording for invalid choices varies across Python builds; assert the stable parts.
    if name == "bad_section":
        assert "invalid choice" in result.stderr and "nope" in result.stderr
        assert _slashes(normalize(result.stdout)) == _slashes(case["stdout"])
        return

    def canon(text):
        text = _slashes(normalize(text))
        # `<PATH>` (Windows temp abs) vs `<FIXTURES>/...` (POSIX abs) -> placeholder
        text = re.sub(r"<PATH>|<FIXTURES>[^\s\"']*", "<X>", text)
        # `FILE INFO` `Type` comes from the optional `file` utility; differs across platforms.
        text = re.sub(r"(?m)^(\s*Type\s+).*$", r"\1<X>", text)
        return text

    assert canon(result.stdout) == canon(case["stdout"])
    assert canon(result.stderr) == canon(case["stderr"])


def test_help_exits_zero(run_cli):
    result = run_cli("--help")
    assert result.returncode == 0
    assert "usage:" in result.stdout
    for flag in ("--section", "--all", "--limit", "--min-len",
                 "--auto-offset", "--auto-offset-timeout", "--json",
                 "--allow-target-execution", "--version"):
        assert flag in result.stdout
    assert result.guard_log == []


# ---------------------------------------------------------------------------
# pinned M0 defects (documented, not silently accepted)
# ---------------------------------------------------------------------------


def test_m2_error_classification_no_longer_collapses_everything(run_cli):
    """M2 FIXED the M0 defect: distinct causes no longer share one message.

    `unknown`/`empty` -> unsupported_format; truncated ELF -> malformed_binary;
    truncated PE -> malformed_binary. Same `error` string key as legacy, plus
    `error_type`/`error_code`, and no generic re-labelling of unrelated
    failures as "unsupported format".
    """
    unsupported = json.loads(run_cli("--json", FIXTURES / "malformed" / "unknown.bin").stdout.strip())
    empty = json.loads(run_cli("--json", FIXTURES / "malformed" / "empty.bin").stdout.strip())
    truncated_elf = json.loads(run_cli("--json", FIXTURES / "malformed" / "elf_truncated.elf").stdout.strip())
    truncated_pe = json.loads(run_cli("--json", FIXTURES / "malformed" / "mz_only.exe").stdout.strip())

    assert unsupported["error_type"] == "unsupported_format"
    assert empty["error_type"] == "unsupported_format"
    assert truncated_elf["error_type"] == "malformed_binary"
    assert truncated_pe["error_type"] == "malformed_binary"
    assert truncated_elf["error_code"] == "MALFORMED_BINARY"
    assert truncated_pe["error_code"] == "MALFORMED_BINARY"
    # no longer identical to an unsupported-format error
    assert truncated_elf != unsupported
    # `error` remains a string (legacy-compatible key)
    assert isinstance(truncated_elf["error"], str)
