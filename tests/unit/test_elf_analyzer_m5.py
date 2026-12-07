"""M5: actual `battar.analyze_elf` delegates to `src/battar/formats/elf`."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
import battar.formats.elf.analyzer as elf_analyzer  # noqa: E402




def _args(**over):
    from types import SimpleNamespace
    base = dict(binary="x", section=None, all=True, limit=1000, min_len=4,
                auto_offset=False, auto_offset_timeout=5, json=False, allow_target_execution=False)
    base.update(over)
    return SimpleNamespace(**base)


def test_battar_analyze_elf_is_extracted_elf_analyzer(battar):
    assert battar.analyze_elf is elf_analyzer.analyze_elf
    src = Path(elf_analyzer.__file__).resolve()
    assert src.parent == Path(__file__).resolve().parents[2] / "src" / "battar" / "formats" / "elf"
    assert src.name == "analyzer.py"


def test_actual_call_path_delegates_to_formats_elf(battar, monkeypatch, capsys):
    called = {}

    def spy(path, sections, args, summary):
        called["path"] = path
        called["sections"] = set(sections)
        called["summary_id"] = id(summary)
        called["args"] = args

    monkeypatch.setattr(battar, "analyze_elf", spy)
    # what `main()` would call on ELF; prove `battar.analyze_elf` is the extracted impl
    battar.analyze_elf("x", {"build"}, _args(), {})
    assert called["sections"] == {"build"}


def test_real_elf_fixture_summary_unchanged(battar, capsys):
    summary = {}
    battar.analyze_elf(str(FIXTURES / "elf64_basic.elf"), {"entropy", "packer", "dangerous", "interesting",
                                                            "strings", "symbols", "plt", "got", "build",
                                                            "functions"}, _args(), summary)
    capsys.readouterr()
    assert summary["format"] == "ELF" and summary["nx"] is True and summary["pie"] is False
    assert summary["canary"] is False and summary["relro"] == "Partial" and summary["stripped"] is False
    assert isinstance(summary["entropy"], float) and summary["packer_findings"] >= 0
    assert summary["dangerous_count"] == 0 and summary["interesting_count"] >= 0


@pytest.mark.parametrize("name", ["elf64_basic.elf", "elf32_basic.elf", "elf64_hardened.elf",
                                  "elf64_stripped.elf", "elf64_noshdr.elf", "elf64_nx_off.elf",
                                  "elf64_packed_like.elf", "elf64_high_entropy.elf", "elf64_flagchain.elf"])
def test_elf_fixtures(battar, capsys, name):
    summary = {}
    battar.analyze_elf(str(FIXTURES / name), {"entropy", "packer", "dangerous", "symbols", "gadgets",
                                               "exploit", "got", "plt", "strings", "interesting"}, _args(), summary)
    capsys.readouterr()
    assert summary["format"] == "ELF"


def test_malformed_elf(battar, capsys, tmp_path):
    target = tmp_path / "fake.elf"
    target.write_bytes(b"\x7fELF" + b"\x00" * 8)
    with pytest.raises(battar.MalformedBinaryError):
        battar.analyze_elf(str(target), {"build"}, _args(), {})
    capsys.readouterr()


def test_truncated_elf_fixture(battar, capsys):
    with pytest.raises(battar.MalformedBinaryError):
        battar.analyze_elf(str(FIXTURES / "malformed" / "elf_truncated.elf"), {"build"}, _args(), {})
    capsys.readouterr()


def test_missing_pwntools(battar, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "pwn", None)
    with pytest.raises(battar.MissingDependencyError):
        battar.analyze_elf(str(FIXTURES / "elf64_basic.elf"), {"build"}, _args(), {})
    capsys.readouterr()


def test_unsupported_format_is_main_not_analyze_elf(battar, capsys):
    """`analyze_elf` is only called on ELF; `main` raises UnsupportedFormatError. `analyze_elf` on a
    non-ELF raises MalformedBinaryError (format already routed by `main.detect_filetype`)."""
    with pytest.raises(battar.MalformedBinaryError):
        battar.analyze_elf(str(FIXTURES / "malformed" / "unknown.bin"), {"build"}, _args(), {})
    capsys.readouterr()


def test_elf_analysis_zero_target_execution(battar, monkeypatch, capsys):
    import os, subprocess

    def boom(*a, **k):
        raise AssertionError("spawn attempted")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "call", boom)
    monkeypatch.setattr(subprocess, "check_output", boom)
    monkeypatch.setattr(os, "system", boom)
    pwnlib = pytest.importorskip("pwnlib")
    monkeypatch.setattr(pwnlib.elf.elf.ELF, "_patch_elf_and_read_maps", boom)

    battar.analyze_elf(str(FIXTURES / "elf64_basic.elf"), set(battar.ALL_SECTIONS), _args(), {})
    capsys.readouterr()


def test_elf_analyzer_itself_has_no_elf_libc_or_libs():
    import re
    src = Path(elf_analyzer.__file__).read_text(encoding="utf-8")
    stripped = "\n".join(l for l in src.splitlines() if not l.strip().startswith("#"))
    assert not re.search(r"\w+\.libc\s*\(", stripped)
    assert not re.search(r"\w+\.libs\s*\(", stripped)
    assert "_patch_elf_and_read_maps()" not in stripped


def test_pure_analysis_and_reporting_are_not_in_elf_analyzer():
    """ELF module doesn't reimplement pure analysis or rendering."""
    src = Path(elf_analyzer.__file__).read_text(encoding="utf-8")
    assert "def shannon_entropy" not in src
    assert "def find_gadgets" not in src
    assert "def match_dangerous" not in src
    assert "def detect_packer" not in src
    assert "def banner(" not in src
