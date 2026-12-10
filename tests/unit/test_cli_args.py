"""Characterization tests for CLI argument parsing and exit codes.

``parse_args`` reads ``sys.argv`` directly, so every test patches it. Argument
errors must stay argparse's ``SystemExit(2)`` -- changing that would break
scripts that branch on the exit status.
"""

from __future__ import annotations

import argparse

import pytest

ALL_SECTIONS = [
    "build", "packer", "entropy", "functions", "symbols", "plt", "got",
    "sections", "imports", "exports", "strings", "interesting", "dangerous",
    "exploit", "gadgets",
]


def _parse(battar, monkeypatch, argv):
    monkeypatch.setattr("sys.argv", ["battar", *argv])
    return battar.parse_args()


# ---------------------------------------------------------------------------
# defaults
# ---------------------------------------------------------------------------


def test_defaults(battar, monkeypatch):
    args = _parse(battar, monkeypatch, ["/tmp/sample"])
    assert args.binary == "/tmp/sample"
    assert args.section is None
    assert args.all is False
    assert args.limit == 40
    assert args.min_len == 4
    assert args.auto_offset is False
    assert args.auto_offset_timeout == 5
    assert args.json is False


def test_all_section_choices_are_complete(battar):
    assert battar.ALL_SECTIONS == ALL_SECTIONS
    assert battar.DEFAULT_LIMIT == 40


def test_version_exits_zero_and_prints_the_package_version(battar, capsys):
    """`battar --version` prints ``__version__`` and needs no target binary."""
    import battar as package

    assert battar.__version__ == package.__version__

    with pytest.raises(SystemExit) as excinfo:
        battar.parse_args(["--version"])

    assert excinfo.value.code == 0
    printed = capsys.readouterr().out.strip()
    assert printed == package.__version__


def test_version_via_main_needs_no_target(battar, capsys):
    with pytest.raises(SystemExit) as excinfo:
        battar.main(["--version"])

    assert excinfo.value.code == 0
    assert capsys.readouterr().out.strip() == battar.__version__


# ---------------------------------------------------------------------------
# accepted forms
# ---------------------------------------------------------------------------


def test_section_accepts_multiple_names(battar, monkeypatch):
    args = _parse(battar, monkeypatch, ["/tmp/sample", "--section", "entropy", "packer"])
    assert args.section == ["entropy", "packer"]


def test_sections_alias_is_equivalent(battar, monkeypatch):
    args = _parse(battar, monkeypatch, ["/tmp/sample", "--sections", "entropy", "packer"])
    assert args.section == ["entropy", "packer"]


def test_flags(battar, monkeypatch):
    args = _parse(
        battar, monkeypatch,
        ["/tmp/sample", "--all", "--json", "--auto-offset", "--limit", "0",
         "--min-len", "1", "--auto-offset-timeout", "30", "--section", "exploit"],
    )
    assert args.all is True
    assert args.json is True
    assert args.auto_offset is True
    assert args.limit == 0
    assert args.min_len == 1
    assert args.auto_offset_timeout == 30


def test_help_exits_zero(battar, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["battar", "--help"])
    with pytest.raises(SystemExit) as excinfo:
        battar.parse_args()
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for flag in ("--section", "--all", "--limit", "--min-len", "--auto-offset",
                 "--auto-offset-timeout", "--json", "--allow-target-execution"):
        assert flag in out


# ---------------------------------------------------------------------------
# rejections -- argparse SystemExit(2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["/tmp/sample", "--section", "nope"],
        ["/tmp/sample", "--limit", "-1"],
        ["/tmp/sample", "--limit", "abc"],
        ["/tmp/sample", "--min-len", "0"],
        ["/tmp/sample", "--min-len", "-3"],
        ["/tmp/sample", "--auto-offset-timeout", "0"],
        ["/tmp/sample", "--auto-offset-timeout", "x"],
        [],  # binary is required
    ],
)
def test_invalid_arguments_exit_two(battar, monkeypatch, capsys, argv):
    monkeypatch.setattr("sys.argv", ["battar", *argv])
    with pytest.raises(SystemExit) as excinfo:
        battar.parse_args()
    assert excinfo.value.code == 2
    assert capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        ["/tmp/sample", "--auto-offset"],
        ["/tmp/sample", "--auto-offset", "--section", "packer"],
        ["/tmp/sample", "--auto-offset", "--section", "packer", "entropy"],
        ["/tmp/sample", "--auto-offset", "--all"],
        ["/tmp/sample", "--auto-offset", "--section", "packer", "--allow-target-execution"],
    ],
)
def test_auto_offset_without_exploit_section_fails_fast(battar, monkeypatch, capsys, argv):
    """Item 10: `--auto-offset` outside `--section exploit` exits 2 before analysis."""
    monkeypatch.setattr("sys.argv", ["battar", *argv])
    with pytest.raises(SystemExit) as excinfo:
        battar.parse_args()
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "--auto-offset requires --section exploit" in err
    assert "usage:" in err


def test_auto_offset_invalid_combination_never_reaches_analysis(battar, tmp_path, monkeypatch):
    """Fail-fast happens before the target is even checked."""
    called = {"analysis": False}

    def _boom(*args, **kwargs):  # pragma: no cover - must not run
        called["analysis"] = True
        raise AssertionError("analysis reached")

    monkeypatch.setattr(battar, "analyze_elf", _boom)
    monkeypatch.setattr(battar, "analyze_pe", _boom)
    monkeypatch.setattr(battar, "detect_filetype", lambda p: (_ for _ in ()).throw(AssertionError("target inspected")))

    with pytest.raises(SystemExit) as excinfo:
        battar.main(["does-not-need-to-exist", "--auto-offset"])

    assert excinfo.value.code == 2
    assert called["analysis"] is False


def test_auto_offset_valid_combinations_parse_unchanged(battar, monkeypatch):
    for extra in (
        ["--auto-offset", "--section", "exploit"],
        ["--auto-offset", "--section", "exploit", "packer"],
        ["--section", "exploit", "--auto-offset"],
        ["--auto-offset", "--section", "exploit", "--allow-target-execution"],
    ):
        args = _parse(battar, monkeypatch, ["/tmp/sample", *extra])
        assert args.auto_offset is True
        assert "exploit" in args.section

    args = _parse(battar, monkeypatch, ["/tmp/sample", "--section", "exploit"])
    assert args.auto_offset is False


# ---------------------------------------------------------------------------
# _positive_int
# ---------------------------------------------------------------------------


def test_positive_int_accepts_boundary(battar):
    validate = battar._positive_int(0)
    assert validate("0") == 0
    assert validate("7") == 7


def test_positive_int_rejects_below_minimum(battar):
    validate = battar._positive_int(1)
    with pytest.raises(argparse.ArgumentTypeError):
        validate("0")


def test_positive_int_rejects_non_integer(battar):
    validate = battar._positive_int(0)
    with pytest.raises(argparse.ArgumentTypeError):
        validate("4.5")


def test_allow_target_execution_is_opt_in_off_by_default(battar, monkeypatch):
    """M2: ``--allow-target-execution`` exists and defaults to False; nothing else enables it."""
    args = _parse(battar, monkeypatch, ["/tmp/sample"])
    assert args.allow_target_execution is False
    assert args.auto_offset is False
    enabled = _parse(battar, monkeypatch, ["/tmp/sample", "--allow-target-execution"])
    assert enabled.allow_target_execution is True
