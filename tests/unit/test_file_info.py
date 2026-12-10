"""`get_file_info()` type extraction: strip `file`'s echoed-path prefix safely."""

from __future__ import annotations

import subprocess

from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]


def test_echoed_path_containing_colon_yields_correct_type(battar):
    name = "we:ird:file.elf"
    output = f"{name}: ELF 64-bit LSB executable, x86-64"
    assert battar._file_description(output, name) == "ELF 64-bit LSB executable, x86-64"


def test_echoed_path_containing_colon_space_yields_correct_type(battar):
    name = "we: ird:file.elf"
    output = f"{name}: ELF 64-bit LSB executable"
    assert battar._file_description(output, name) == "ELF 64-bit LSB executable"


def test_absolute_path_containing_colon(battar, tmp_path):
    # `:` cannot appear in a Windows name; test pure matching instead of touching disk.
    name = str(tmp_path / "we:ird.elf")
    output = name + ": ELF 64-bit LSB executable"
    assert battar._file_description(output, name) == "ELF 64-bit LSB executable"
    resolved = str(Path(name).resolve())
    output = resolved + ": ELF 64-bit LSB executable"
    assert battar._file_description(output, name) == "ELF 64-bit LSB executable"


def test_description_may_itself_contain_colons(battar):
    name = "sample.elf"
    output = name + ": ELF 64-bit LSB executable, x86-64, version 1 (SYSV): stripped"
    assert battar._file_description(output, name) == "ELF 64-bit LSB executable, x86-64, version 1 (SYSV): stripped"


def test_fallback_is_not_a_bare_first_colon_split(battar):
    name = "we:ird.elf"
    # echoed verbatim -> prefix match, description extracted
    assert battar._file_description(name + ": ASCII text", name) == "ASCII text"
    # output can't match `name + ':'`; only a `: ` boundary is a safe fallback
    assert battar._file_description("other: ASCII text", name) == "ASCII text"
    assert battar._file_description("we:ird.elf:x", "sample.elf") == "we:ird.elf:x"  # no `: ` anywhere
    # nothing recognizable: return unchanged, don't slice at an arbitrary colon
    assert battar._file_description("something entirely else", name) == "something entirely else"
    assert battar._file_description("", name) == ""


def test_unknown_prefix_falls_back_to_space_colon_boundary(battar):
    output = "/tmp/x: ELF 64-bit LSB executable, x86-64"
    assert battar._file_description(output, "sample.elf") == "ELF 64-bit LSB executable, x86-64"


def test_get_file_info_passes_actual_path_and_renders_stripped_type(battar, capture, tmp_path, monkeypatch):
    target = tmp_path / "we:ird.elf"  # name can't exist on Windows; file(1) is mocked
    rendered = {}

    class _Capture:
        def __init__(self, name):
            self.name = name

        def print(self, text):
            rendered[self.name] = text

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 0, f"{cmd[1]}: ELF 64-bit", ""),
    )

    # `os.path.getsize` needs a real file; create it only when the FS allows `:`.
    try:
        target.write_bytes(b"\x7fELF")
    except OSError:
        return  # Windows: can't create a `:` name; pure matching tests above cover it
    _result, _text = capture(battar.get_file_info, str(target))
    assert "ELF 64-bit" in _text
    assert str(target) not in _text.split("ELF 64-bit")[0]
