"""`capture_baseline --check` separates content drift from environment drift.

The baseline is captured on one machine and committed. A different interpreter
or toolchain legitimately changes ``provenance.python``/``pwntools``/``pefile``
and whether the ``file`` utility exists, so a byte-exact comparison would fail
in CI without saying anything about BattaR's behaviour. Content -- the JSON
reports, risk scores, errors and CLI anchors -- must still match everywhere.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "capture_baseline.py"

spec = importlib.util.spec_from_file_location("capture_baseline", SCRIPT)
capture_baseline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture_baseline)


def _baseline(**over):
    provenance = {
        "battar_sha256": "a" * 64,
        "fixture_manifest_sha256": "b" * 64,
        "python": "3.14.0",
        "pwntools": "4.15.1",
        "pefile": "2024.8.26",
        "file": False,
    }
    provenance.update(over)
    return {"schema": 1, "provenance": provenance, "risk": {"elf64_basic.elf": {"score": 6}}}


def test_content_view_drops_only_environment_facts():
    view = capture_baseline._content_view(_baseline())
    assert set(view["provenance"]) == {"battar_sha256", "fixture_manifest_sha256"}
    assert view["risk"] == {"elf64_basic.elf": {"score": 6}}
    assert capture_baseline.VOLATILE_PROVENANCE == ("python", "pwntools", "pefile", "file")


def test_content_view_does_not_mutate_the_input():
    baseline = _baseline()
    capture_baseline._content_view(baseline)
    assert "python" in baseline["provenance"]


def test_environment_diff_is_silent_when_nothing_changed():
    assert capture_baseline._environment_diff(_baseline(), _baseline()) == []


def test_environment_diff_reports_each_changed_fact():
    saved = _baseline()
    captured = _baseline(python="3.13.18", file=True)

    differences = capture_baseline._environment_diff(saved, captured)

    assert len(differences) == 2
    assert any("python" in item and "3.14.0" in item and "3.13.18" in item for item in differences)
    assert any("file" in item and "True" in item for item in differences)


def test_content_still_matches_under_environment_drift():
    saved = _baseline()
    captured = _baseline(python="3.13.18", file=True, battar_sha256="c" * 64)

    assert capture_baseline._content_view(saved) != capture_baseline._content_view(captured)
    assert capture_baseline._environment_diff(saved, captured)


def test_committed_baseline_records_the_file_tool_fact():
    import json

    data = json.loads((Path(__file__).resolve().parents[1] / "golden" / "baseline.json")
                      .read_text(encoding="utf-8"))
    assert isinstance(data["provenance"]["file"], bool)
