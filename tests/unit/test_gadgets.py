"""Characterization tests for the ROP-gadget scanner.

The scanner is a plain byte-pattern search over ``.text`` plus an *optional*
external fallback (ROPgadget/ropper). The fallback is called out here with a
stubbed ``shutil.which``/``subprocess.run`` so both the parsing and the
once-per-binary cache are pinned without any process ever starting.
"""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest


class FakeElf:
    """Minimal stand-in exposing only what the gadget code touches."""

    def __init__(self, bits=64, pie=False, text=b"", text_addr=0x400000, libc=None):
        self.bits = bits
        self.pie = pie
        self.libc = libc
        self._text = text
        self._addr = text_addr

    def get_section_by_name(self, name):
        if name == ".text" and self._text:
            return SimpleNamespace(
                data=lambda: self._text,
                header=SimpleNamespace(sh_addr=self._addr),
            )
        return None


def _install_which(monkeypatch, available):
    def fake_which(cmd, *args, **kwargs):
        name = str(cmd).lower()
        return f"/usr/bin/{name}" if name in available else None

    monkeypatch.setattr("shutil.which", fake_which)


def _install_run(monkeypatch, stdout="", raises=None, calls=None):
    def fake_run(cmd, *args, **kwargs):
        if calls is not None:
            calls.append(list(cmd))
        if raises is not None:
            raise raises
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)


# ---------------------------------------------------------------------------
# get_text_section
# ---------------------------------------------------------------------------


def test_get_text_section_returns_data_and_vaddr(battar):
    elf = FakeElf(text=b"\x90\x90", text_addr=0x401000)
    assert battar.get_text_section(elf) == (b"\x90\x90", 0x401000)


def test_get_text_section_missing_returns_empty(battar):
    assert battar.get_text_section(FakeElf(text=b"")) == (b"", 0)


def test_get_text_section_swallows_library_exceptions(battar):
    class Broken:
        def get_section_by_name(self, name):
            raise ValueError("corrupt section table")

    assert battar.get_text_section(Broken()) == (b"", 0)


# ---------------------------------------------------------------------------
# find_gadgets
# ---------------------------------------------------------------------------


def test_find_gadgets_records_every_occurrence_in_order(battar):
    patterns = [("pop rdi; ret", b"\x5f\xc3")]
    data = b"\x5f\xc3" + b"\x90" * 8 + b"\x5f\xc3"
    assert battar.find_gadgets(data, 0x400000, patterns) == {
        "pop rdi; ret": [0x400000, 0x40000A]
    }


def test_find_gadgets_omits_absent_patterns(battar):
    patterns = [("pop rdi; ret", b"\x5f\xc3"), ("pop rsi; ret", b"\x5e\xc3")]
    assert battar.find_gadgets(b"\x5f\xc3", 0, patterns) == {"pop rdi; ret": [0]}


def test_find_gadgets_empty_data(battar):
    assert battar.find_gadgets(b"", 0, [("x", b"\xc3")]) == {}


def test_find_gadgets_treats_pattern_as_literal_bytes(battar):
    """``re.escape`` must neutralise regex metacharacters in the pattern."""
    patterns = [("pop rax; ret (meta)", b"\x58\xc3")]
    data = b"\x58\xc3\x5f\xc3"
    assert battar.find_gadgets(data, 0x1000, patterns) == {"pop rax; ret (meta)": [0x1000]}


def test_find_gadgets_advances_past_each_match(battar):
    """``re.finditer`` is non-overlapping: ``c3 c3 c3`` yields one match at +0."""
    patterns = [("ret; ret", b"\xc3\xc3")]
    assert battar.find_gadgets(b"\xc3\xc3\xc3", 0, patterns) == {"ret; ret": [0]}


# ---------------------------------------------------------------------------
# _first_gadget
# ---------------------------------------------------------------------------


def test_first_gadget_returns_lowest_address(battar):
    assert battar._first_gadget({"pop rdi; ret": [0x401000, 0x402000]}, "pop rdi; ret") == 0x401000


def test_first_gadget_missing_or_empty(battar):
    assert battar._first_gadget({}, "pop rdi; ret") is None
    assert battar._first_gadget({"pop rdi; ret": []}, "pop rdi; ret") is None


# ---------------------------------------------------------------------------
# _external_gadget_dump
# ---------------------------------------------------------------------------


def test_external_dump_without_any_tool_is_empty(battar):
    assert battar._external_gadget_dump("/tmp/x") == {}


def test_external_dump_parses_ropgadget_output(battar, monkeypatch):
    _install_which(monkeypatch, {"ropgadget"})
    _install_run(monkeypatch, stdout=(
        "Gadgets information\n"
        "============================================================\n"
        "0x0000000000401016 : pop rdi ; ret\n"
        "0x0000000000401018 : pop rdi ; ret\n"
        "0x0000000000401010 : syscall\n"
        "Unique gadgets found: 3\n"
    ))
    dump = battar._external_gadget_dump("/tmp/x")
    # Instruction text is normalised: whitespace around `;` is removed.
    assert dump["pop rdi; ret"] == [0x401016, 0x401018]
    assert dump["syscall"] == [0x401010]
    assert "Unique gadgets found: 3" not in dump


def test_external_dump_parses_ropper_output(battar, monkeypatch):
    _install_which(monkeypatch, {"ropper"})
    _install_run(monkeypatch, stdout=(
        "Gadgets\n"
        "=======\n"
        "0x0000000000401016: pop rdi; ret;\n"
        "0x0000000000401020: leave; ret;\n"
    ))
    dump = battar._external_gadget_dump("/tmp/x")
    assert dump["pop rdi; ret"] == [0x401016]
    assert dump["leave; ret"] == [0x401020]


def test_external_dump_sorts_and_deduplicates(battar, monkeypatch):
    _install_which(monkeypatch, {"ropgadget"})
    _install_run(monkeypatch, stdout=(
        "0x0000000000401020 : pop rdi ; ret\n"
        "0x0000000000401016 : pop rdi ; ret\n"
        "0x0000000000401020 : pop rdi ; ret\n"
    ))
    assert battar._external_gadget_dump("/tmp/x")["pop rdi; ret"] == [0x401016, 0x401020]


def test_external_dump_skips_unparseable_lines(battar, monkeypatch):
    _install_which(monkeypatch, {"ropgadget"})
    _install_run(monkeypatch, stdout="nonsense line\n0xZZZZ : pop rdi ; ret\n0x401000 : ret\n")
    assert battar._external_gadget_dump("/tmp/x") == {"ret": [0x401000]}


def test_external_dump_is_cached_per_binary(battar, monkeypatch):
    calls = []
    _install_which(monkeypatch, {"ropgadget"})
    _install_run(monkeypatch, stdout="0x401000 : ret\n", calls=calls)

    first = battar._external_gadget_dump("/tmp/same")
    second = battar._external_gadget_dump("/tmp/same")
    assert first is second
    assert len(calls) == 1

    battar._external_gadget_dump("/tmp/other")
    assert len(calls) == 2


def test_external_dump_prefers_ropgadget_over_ropper(battar, monkeypatch):
    calls = []
    _install_which(monkeypatch, {"ropgadget", "ropper"})
    _install_run(monkeypatch, stdout="0x401000 : ret\n", calls=calls)
    battar._external_gadget_dump("/tmp/x")
    assert calls[0][0].endswith("ropgadget")


def test_external_dump_timeout_is_cached_as_empty(battar, monkeypatch):
    calls = []
    _install_which(monkeypatch, {"ropgadget"})
    _install_run(monkeypatch, raises=subprocess.TimeoutExpired("ropgadget", 25), calls=calls)
    assert battar._external_gadget_dump("/tmp/x") == {}
    assert battar._external_gadget_dump("/tmp/x") == {}
    assert len(calls) == 1


# ---------------------------------------------------------------------------
# _first_gadget_with_fallback
# ---------------------------------------------------------------------------


def test_fallback_found_locally_never_shells_out(battar, monkeypatch):
    calls = []
    _install_which(monkeypatch, {"ropgadget"})
    _install_run(monkeypatch, stdout="0x401000 : ret\n", calls=calls)
    assert battar._first_gadget_with_fallback({"pop rdi; ret": [0x401234]}, "pop rdi; ret", "/tmp/x") == (
        0x401234, False
    )
    assert calls == []


def test_fallback_uses_external_tool_when_local_miss(battar, monkeypatch):
    _install_which(monkeypatch, {"ropgadget"})
    _install_run(monkeypatch, stdout="0x401500 : pop rdi ; ret\n")
    assert battar._first_gadget_with_fallback({}, "pop rdi; ret", "/tmp/x") == (0x401500, True)


def test_fallback_reports_no_address_when_nothing_available(battar):
    assert battar._first_gadget_with_fallback({}, "pop rdi; ret", "/tmp/x") == (None, False)


# ---------------------------------------------------------------------------
# show_gadgets
# ---------------------------------------------------------------------------


def test_show_gadgets_absent_text_section_warns(battar, make_args, capture):
    summary = {}
    _result, text = capture(battar.show_gadgets, FakeElf(text=b""), make_args(), None, summary)
    assert "No .text section data available" in text
    assert summary["gadgets_found"] == 0


def test_show_gadgets_renders_absolute_addresses_and_total(battar, make_args, capture):
    elf = FakeElf(text=b"\x5f\xc3\x90\x5e\xc3", text_addr=0x401000)
    summary = {}
    _result, text = capture(battar.show_gadgets, elf, make_args(), None, summary)
    # Every bare `ret` byte is also a gadget, so 4 rows come out of these 5 bytes.
    assert "From the binary itself (absolute address) — 4 total:" in text
    assert "0x0000000000401000    pop rdi; ret" in text
    assert "0x0000000000401003    pop rsi; ret" in text
    assert "0x0000000000401001    ret" in text
    assert summary["gadgets_found"] == 4


def test_show_gadgets_32bit_uses_eight_hex_digits(battar, make_args, capture):
    elf = FakeElf(bits=32, text=b"\x58\xc3", text_addr=0x8048000)
    _result, text = capture(battar.show_gadgets, elf, make_args(), None)
    assert "0x08048000    pop eax; ret" in text


def test_show_gadgets_rows_are_address_sorted(battar, make_args, capture):
    elf = FakeElf(text=b"\x5e\xc3" + b"\x90" * 6 + b"\x5f\xc3", text_addr=0x401000)
    _result, text = capture(battar.show_gadgets, elf, make_args(), None)
    assert text.index("pop rsi; ret") < text.index("pop rdi; ret")


def test_show_gadgets_truncates_and_reports_remainder(battar, make_args, capture):
    elf = FakeElf(text=b"\x5f\xc3\x5e\xc3\x5a\xc3", text_addr=0x401000)
    _result, text = capture(battar.show_gadgets, elf, make_args(limit=1), None)
    assert "6 total" in text
    assert "... 5 more not shown (showing first 1" in text
    assert "pop rsi; ret" not in text


def test_show_gadgets_all_flag_shows_everything(battar, make_args, capture):
    elf = FakeElf(text=b"\x5f\xc3\x5e\xc3\x5a\xc3", text_addr=0x401000)
    _result, text = capture(battar.show_gadgets, elf, make_args(all=True, limit=1), None)
    assert "more not shown" not in text
    assert text.count("; ret") == 3


def test_show_gadgets_pie_note(battar, make_args, capture):
    elf = FakeElf(pie=True, text=b"\x5f\xc3", text_addr=0x1000)
    _result, text = capture(battar.show_gadgets, elf, make_args(), None)
    assert "Binary is PIE" in text


def test_show_gadgets_non_pie_has_no_note(battar, make_args, capture):
    _result, text = capture(battar.show_gadgets, FakeElf(text=b"\x5f\xc3"), make_args(), None)
    assert "Binary is PIE" not in text


def test_show_gadgets_libc_section_is_offsets(battar, make_args, capture):
    libc = FakeElf(text=b"\x5f\xc3", text_addr=0x2A000)
    elf = FakeElf(text=b"\x5e\xc3", text_addr=0x401000)
    _result, text = capture(battar.show_gadgets, elf, make_args(), libc)
    assert "From the resolved libc (offset — add libc.address at runtime) — 2 total:" in text
    assert "libc + 0x2a000" in text


def test_show_gadgets_libc_without_text_is_skipped(battar, make_args, capture):
    _result, text = capture(
        battar.show_gadgets, FakeElf(text=b"\x5f\xc3"), make_args(), FakeElf(text=b"")
    )
    assert "From the resolved libc" not in text
