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


# CPython 3.10/3.13 quote the choice list; 3.14 does not. Same behaviour, two texts.
QUOTED_CHOICES = (
    "usage: battar [-h]\nbattar: error: argument --section/--sections: invalid choice: "
    "'nope' (choose from 'build', 'packer', 'entropy')\n"
)
UNQUOTED_CHOICES = (
    "usage: battar [-h]\nbattar: error: argument --section/--sections: invalid choice: "
    "'nope' (choose from build, packer, entropy)\n"
)


def test_normalized_view_collapses_argparse_choice_wording():
    saved = {"errors": {"bad_section": {"stdout": "", "stderr": QUOTED_CHOICES, "returncode": 2}}}
    captured = {"errors": {"bad_section": {"stdout": "", "stderr": UNQUOTED_CHOICES, "returncode": 2}}}

    assert capture_baseline._content_view(saved) != capture_baseline._content_view(captured)
    assert capture_baseline.values_match(
        capture_baseline._normalized_view(saved), capture_baseline._normalized_view(captured)
    )
    assert "(choose from <choices>)" in capture_baseline._normalized_view(saved)["errors"]["bad_section"]["stderr"]


def test_normalized_view_keeps_every_other_error_detail():
    saved = {"errors": {"empty_json": {"stdout": '{\n  "error": "unsupported format"\n}\n',
                                       "stderr": "", "returncode": 1}}}
    changed = {"errors": {"empty_json": {"stdout": '{\n  "error": "malformed binary"\n}\n',
                                         "stderr": "", "returncode": 1}}}

    assert not capture_baseline.values_match(
        capture_baseline._normalized_view(saved), capture_baseline._normalized_view(changed)
    )


def test_normalized_view_collapses_which_placeholder_the_platform_recorded():
    saved = {"errors": {"missing_file_json": {"stdout": '{"error": "file not found: <PATH>"}', "stderr": ""}}}
    captured_posix = {"errors": {"missing_file_json": {"stdout": '{"error": "file not found: <FIXTURES>/no-such-file.bin"}', "stderr": ""}}}
    captured_windows = {"errors": {"missing_file_json": {"stdout": '{"error": "file not found: <PATH>"}', "stderr": ""}}}

    normalized = [capture_baseline._normalized_view(x) for x in (saved, captured_posix, captured_windows)]
    assert normalized[0] == normalized[1] == normalized[2]
    assert '"file not found: <X>"' in normalized[0]["errors"]["missing_file_json"]["stdout"]


def test_normalized_view_drops_exploit_and_risk_only_when_asked():
    saved = {"json": {"elf64_basic.elf": {"format": "ELF", "entropy": 3.0,
                                          "exploit": {"strategy": "A", "description": "execve"},
                                          "risk": {"score": 4, "verdict": "MEDIUM"}}},
             "risk": {"elf64_basic.elf": {"score": 4, "verdict": "MEDIUM"}}}
    captured = {"json": {"elf64_basic.elf": {"format": "ELF", "entropy": 3.0,
                                             "exploit": {"strategy": None, "description": None},
                                             "risk": {"score": 3, "verdict": "MEDIUM"}}},
                "risk": {"elf64_basic.elf": {"score": 3, "verdict": "MEDIUM"}}}

    assert not capture_baseline.values_match(
        capture_baseline._normalized_view(saved), capture_baseline._normalized_view(captured)
    )
    assert capture_baseline.values_match(
        capture_baseline._normalized_view(saved, drop_environment_dependent=True),
        capture_baseline._normalized_view(captured, drop_environment_dependent=True),
    )


def test_normalized_view_does_not_mutate_the_input():
    baseline = {"errors": {"bad_section": {"stderr": QUOTED_CHOICES, "stdout": ""}}}
    capture_baseline._normalized_view(baseline)
    assert baseline["errors"]["bad_section"]["stderr"] == QUOTED_CHOICES


# The observed CI drift: same fixture, last bits of `entropy` differ per libm.
WINDOWS_ENTROPY = 2.5677270346292733
LINUX_ENTROPY = 2.5677270346292698


def test_values_match_tolerates_libm_drift_in_floats():
    assert capture_baseline.values_match(
        {"entropy": LINUX_ENTROPY}, {"entropy": WINDOWS_ENTROPY}
    )
    assert capture_baseline.first_difference(
        {"entropy": LINUX_ENTROPY}, {"entropy": WINDOWS_ENTROPY}
    ) is None


def test_values_match_still_rejects_a_real_numeric_change():
    assert not capture_baseline.values_match({"entropy": 2.5677271}, {"entropy": WINDOWS_ENTROPY})
    assert not capture_baseline.values_match({"entropy": 2.56}, {"entropy": WINDOWS_ENTROPY})
    assert "entropy" in capture_baseline.first_difference(
        {"entropy": 2.56}, {"entropy": WINDOWS_ENTROPY}
    )


def test_values_match_is_exact_outside_floats():
    assert not capture_baseline.values_match({"nx": True}, {"nx": 1})
    assert not capture_baseline.values_match({"score": 6.0}, {"score": 6})
    assert not capture_baseline.values_match({"relro": "Partial"}, {"relro": "partial"})
    assert not capture_baseline.values_match({"a": [1, 2]}, {"a": [1, 2, 3]})
    assert not capture_baseline.values_match({"a": 1}, {"a": 1, "b": 2})


def test_values_match_walks_nested_structures():
    saved = {"json": {"elf64_basic.elf": {"format": "ELF", "entropy": WINDOWS_ENTROPY,
                                          "protections": {"nx": True}}}}
    captured = {"json": {"elf64_basic.elf": {"format": "ELF", "entropy": LINUX_ENTROPY,
                                             "protections": {"nx": True}}}}
    assert capture_baseline.values_match(captured, saved)

    captured["json"]["elf64_basic.elf"]["protections"]["nx"] = False
    assert not capture_baseline.values_match(captured, saved)
    assert capture_baseline.first_difference(captured, saved) == (
        "$.json.elf64_basic.elf.protections.nx: False != True"
    )
