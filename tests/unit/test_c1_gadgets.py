"""M5 C1 renderer 7a: `show_gadgets` analysis / summary / rendering split."""

from __future__ import annotations

import contextlib
import io
from types import SimpleNamespace


class FakeElf:
    def __init__(self, bits=64, pie=False, text=b"", text_addr=0x401000):
        self.bits = bits
        self.pie = pie
        self._text = text
        self._addr = text_addr

    def get_section_by_name(self, name):
        if name == ".text" and self._text:
            return SimpleNamespace(data=lambda: self._text, header=SimpleNamespace(sh_addr=self._addr))
        return None


def _args(**over):
    base = {"all": True, "limit": 1000}
    base.update(over)
    return SimpleNamespace(**base)


def test_analyze_gadgets_is_pure(battar, capsys):
    elf = FakeElf(text=b"\x5f\xc3\x90\x5e\xc3", text_addr=0x401000)
    with contextlib.redirect_stdout(io.StringIO()):
        result = battar.analyze_gadgets(elf)
    assert capsys.readouterr().out == ""
    assert result["binary_gadgets"]["pop rdi; ret"] == [0x401000]
    assert result["binary_gadgets"]["pop rsi; ret"] == [0x401003]
    assert result["libc_gadgets"] == {} and result["bits"] == 64 and result["pie"] is False
    assert result["patterns"] == battar.GADGET_PATTERNS_64


def test_analyze_gadgets_32bit_and_libc(battar):
    libc = FakeElf(text=b"\x58\xc3", text_addr=0x2A000)
    elf = FakeElf(bits=32, text=b"\x5f\xc3", text_addr=0x8048000)
    result = battar.analyze_gadgets(elf, libc=libc)
    assert result["patterns"] == battar.GADGET_PATTERNS_32
    assert result["binary_gadgets"]  # 32-bit `pop edi; ret`
    assert result["libc_gadgets"]    # `pop eax; ret` in libc
    assert result["bits"] == 32


def test_update_summary_gadgets(battar):
    elf = FakeElf(text=b"\x5f\xc3\x5e\xc3", text_addr=0x401000)
    result = battar.analyze_gadgets(elf)
    summary = {}
    with contextlib.redirect_stdout(io.StringIO()):
        battar.update_summary_gadgets(summary, result)
    total = sum(len(v) for v in result["binary_gadgets"].values())
    assert summary == {"gadgets_found": total}


def test_render_gadgets_absolute_order_truncation_and_pie(battar):
    elf = FakeElf(pie=True, text=b"\x5f\xc3\x5e\xc3\x5a\xc3", text_addr=0x401000)
    result = battar.analyze_gadgets(elf)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_gadgets(result, _args(all=False, limit=1))
    out = buf.getvalue()
    assert "ROP GADGETS" in out
    assert "From the binary itself (absolute address)" in out
    total = sum(len(v) for v in result["binary_gadgets"].values())
    assert f"{total} total" in out
    assert f"... {total - 1} more not shown (showing first 1" in out
    assert "Binary is PIE" in out


def test_render_gadgets_prints_byte_scan_offsets_caveat(battar):
    """Item 13: printed offsets aren't instruction/runtime validated; may be mid-instruction."""
    elf = FakeElf(text=b"\x5f\xc3", text_addr=0x401000)
    result = battar.analyze_gadgets(elf)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_gadgets(result, _args())
    out = buf.getvalue()
    assert "byte-scan" in out.lower()
    assert "mid-instruction" in out
    assert "Verify instruction boundaries" in out
    assert "no instruction-boundary or runtime validation" in out
    assert "successfully validated" not in out.lower()
    assert "working exploit" not in out.lower()


def test_render_gadgets_empty(battar):
    result = battar.analyze_gadgets(FakeElf(text=b""))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_gadgets(result, _args())
    assert "No .text section data available" in buf.getvalue()


def test_show_exploit_helper_external_gadgets_are_marked_disassembler_derived(battar, monkeypatch, capsys):
    """Item 13: external ROPgadget/ropper results aren't BattaR byte-scan / validated."""
    elf = FakeElf(text=b"\x90\xc3")
    elf.plt = {}
    elf.symbols = {}
    elf.canary = False
    elf.search = lambda needle: iter(())
    monkeypatch.setattr(battar, "_first_gadget_with_fallback", lambda gadgets, name, path: (0x1234, True))
    monkeypatch.setattr(battar, "_first_gadget", lambda gadgets, name: None)

    args = SimpleNamespace(auto_offset=False, allow_target_execution=False, auto_offset_timeout=5)
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        battar.show_exploit_helper("/tmp/sample.elf", elf, args, {})

    out = buf.getvalue()
    assert "pop rdi; ret (binary)" in out
    assert "external ROPgadget/ropper disassembler output" in out
    assert "not BattaR byte-scan" in out
    assert "BattaR did not validate runtime use" in out
    assert "verify instruction boundaries" in out.lower()


def test_render_gadgets_libc_offsets(battar):
    libc = FakeElf(text=b"\x5f\xc3", text_addr=0x2A000)
    elf = FakeElf(text=b"\x5e\xc3", text_addr=0x401000)
    result = battar.analyze_gadgets(elf, libc=libc)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_gadgets(result, _args(all=False, limit=1))
    out = buf.getvalue()
    assert "From the resolved libc (offset" in out
    assert "libc + 0x" in out


def test_show_gadgets_render_false_summary_no_output_no_rendering(battar, monkeypatch, capsys):
    called = {"render": 0}
    monkeypatch.setattr(battar, "render_gadgets", lambda r, a: called.__setitem__("render", called["render"] + 1))
    elf = FakeElf(text=b"\x5f\xc3\x5e\xc3", text_addr=0x401000)
    summary = {}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ret = battar.show_gadgets(elf, _args(), summary=summary, render=False)
    assert buf.getvalue() == "" and capsys.readouterr().out == ""
    assert called["render"] == 0
    assert summary["gadgets_found"] >= 2
    summary2 = {}
    with contextlib.redirect_stdout(io.StringIO()):
        battar.show_gadgets(elf, _args(), summary=summary2, render=True)
    assert summary == summary2
