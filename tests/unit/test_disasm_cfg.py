"""Feature item 1: pure disassembly + observed xrefs + call graph."""

from __future__ import annotations

import io
import contextlib
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

from battar.analysis.disasm import (
    HEURISTIC_CAVEAT,
    STRIPPED_CAVEAT,
    Instruction,
    assemble_cfg,
    instruction_references,
    instruction_references_capstone,
    unavailable,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures"

CAPSTONE = importlib.util.find_spec("capstone") is not None


def _insn(address, mnemonic, op_str="", size=1, raw=b""):
    return Instruction(address=address, mnemonic=mnemonic, op_str=op_str, size=size, raw_bytes=raw)


def _ref(source, target, kind="call", instruction="call 0x2000"):
    return {
        "source": source,
        "target": target,
        "kind": kind,
        "instruction": instruction,
        "mnemonic": instruction.split(None, 1)[0],
        "op_str": instruction.split(None, 1)[1] if " " in instruction else "",
        "evidence": {
            "kind": "observed",
            "confidence": "confirmed",
            "source": "capstone",
            "description": f"Capstone observed {kind} reference at 0x{source:x} to 0x{target:x}.",
            "raw": instruction[:300],
        },
        "confidence": "confirmed",
    }


def test_disasm_is_opt_in_not_added_to_all_sections(battar):
    original = {
        "build", "packer", "entropy", "functions", "symbols", "plt", "got",
        "sections", "imports", "exports", "strings", "interesting", "dangerous",
        "exploit", "gadgets",
    }
    assert set(battar.ALL_SECTIONS) == original
    assert {"disasm", "xrefs", "callgraph"} <= set(battar.CLI_SECTIONS)
    assert not ({"disasm", "xrefs", "callgraph"} & set(battar.ALL_SECTIONS))

    args = battar.parse_args(["x", "--section", "disasm", "xrefs", "callgraph"])
    assert args.section == ["disasm", "xrefs", "callgraph"]


@pytest.mark.skipif(not CAPSTONE, reason="capstone optional extra not installed")
def test_capstone_x86_64_call_reference():
    # 5-byte near CALL rel32 at 0x1000 targets address_after_instruction + 0.
    rows = instruction_references_capstone(b"\xe8\x00\x00\x00\x00", 0x1000, bits=64, arch="x86_64")
    assert rows is not None
    calls = [row for row in rows if row["kind"] == "call"]
    assert calls
    assert calls[0]["source"] == 0x1000
    assert calls[0]["target"] == 0x1005
    evidence = calls[0]["evidence"]
    assert evidence["kind"] == "observed"
    assert evidence["confidence"] == "confirmed"
    assert evidence["source"] == "capstone"
    assert evidence["location"]["virtual_address"] == 0x1000


@pytest.mark.skipif(not CAPSTONE, reason="capstone optional extra not installed")
def test_capstone_x86_32_call_reference_and_unsupported_arch():
    rows = instruction_references_capstone(b"\xe8\x00\x00\x00\x00", 0x1000, bits=32, arch="i386")
    assert rows
    assert any(row["kind"] == "call" and row["target"] == 0x1005 for row in rows)
    assert instruction_references_capstone(b"\xe8\x00\x00\x00\x00", 0x1000, bits=32, arch="arm") == [] or \
        instruction_references_capstone(b"\xe8\x00\x00\x00\x00", 0x1000, bits=32, arch="arm") is None


def test_capstone_absence_degrades_to_none(monkeypatch):
    monkeypatch.setitem(__import__("sys").modules, "capstone", None)
    assert instruction_references_capstone(b"\x90", 0, bits=64, arch="x86_64") is None


def test_pure_regex_reference_extraction_rip_absolute_call_and_jump():
    lea = _insn(0x1000, "lea", "rax, [rip + 0x200]", size=7)
    rows = instruction_references(lea, bits=64)
    assert any(row["kind"] == "memory" and row["target"] == 0x1207 for row in rows)

    call = _insn(0x1100, "call", "0x1200", size=5)
    assert instruction_references(call, bits=64)[0]["kind"] == "call"
    assert instruction_references(call, bits=64)[0]["target"] == 0x1200

    jump = _insn(0x1100, "jne", "0x1200", size=6)
    assert instruction_references(jump, bits=64)[0]["kind"] == "jump"


def test_stack_reservations_are_observed_but_not_claimed_buffer_size():
    result = assemble_cfg(
        [_insn(0x1000, "sub", "rsp, 0x40", size=4), _insn(0x1004, "ret")],
        format="ELF",
    )
    reservations = result["stack_reservations"]
    assert reservations == [{
        "source": 0x1000,
        "kind": "stack_reservation",
        "stack_register": "rsp",
        "size": 0x40,
        "confidence": "inferred",
        "evidence": reservations[0]["evidence"],
    }]
    assert reservations[0]["evidence"]["kind"] == "observed"
    assert reservations[0]["evidence"]["value"]["adjustment"] == 0x40


def test_call_graph_internal_external_unknown_and_caller_attribution():
    instructions = [
        _insn(0x1000, "call", "0x2000", size=5),
        _insn(0x1005, "call", "0x3000", size=5),
        _insn(0x100A, "call", "0x4000", size=5),
        _insn(0x100F, "ret", size=1),
        _insn(0x2000, "ret", size=1),
    ]
    references = [
        _ref(0x1000, 0x2000),
        _ref(0x1005, 0x3000),
        _ref(0x100A, 0x4000),
    ]
    result = assemble_cfg(
        instructions,
        format="ELF",
        symbol_functions=[{"name": "caller", "address": 0x1000, "size": 0x10},
                          {"name": "callee", "address": 0x2000, "size": 1}],
        symbol_source=True,
        extra_targets={0x3000: "puts@plt"},
        references=references,
    )

    edges = result["callgraph"]["edges"]
    assert len(edges) == 3
    assert edges[0]["caller"] == "caller"
    assert {edge["callee"]: edge["kind"] for edge in edges} == {
        "callee": "internal",
        "puts@plt": "external",
        "sub_0x4000": "unknown",
    }
    assert all(edge["evidence"]["kind"] == "observed" for edge in edges)
    call_refs = [xref for xref in result["xrefs"] if xref["kind"] == "call"]
    assert all(xref["caller"] == "caller" for xref in call_refs)
    assert any(xref["target_name"] == "puts@plt" for xref in call_refs)
    assert not result["function_boundaries_heuristic"]


def test_xrefs_include_strings_and_evidence_and_kind():
    result = assemble_cfg(
        [_insn(0x1000, "lea", "rax, [rip + 0x10]", size=7)],
        format="PE",
        references=[_ref(0x1000, 0x2000, kind="memory", instruction="lea rax, [rip + 0x10]")],
        string_addresses={0x2000: "hello world"},
    )
    string_refs = [xref for xref in result["xrefs"] if xref["kind"] == "string"]
    assert len(string_refs) == 1
    assert string_refs[0]["string"] == "hello world"
    assert string_refs[0]["target_name"] == "hello world"
    assert string_refs[0]["evidence"]["kind"] == "observed"
    assert string_refs[0]["evidence"]["raw"]


def test_heuristic_stripped_caveat_when_no_symbols():
    result = assemble_cfg(
        [_insn(0x1000, "endbr64", size=4), _insn(0x1004, "ret", size=1)],
        format="ELF",
        symbol_functions=[],
        symbol_source=False,
        stripped=True,
    )
    assert result["available"]
    assert result["stripped"]
    assert result["function_boundaries_heuristic"]
    assert any("heuristic" in fn["boundary_source"] for fn in result["functions"])
    assert STRIPPED_CAVEAT in result["caveats"]
    assert HEURISTIC_CAVEAT in result["caveats"] or STRIPPED_CAVEAT in result["caveats"]


def test_unavailable_result_is_explicit_and_safe():
    result = unavailable("capstone not installed; install optional capstone", format="ELF")
    assert result["available"] is False
    assert "capstone" in result["reason"]
    assert result["instructions"] == []
    assert result["xrefs"] == []
    assert result["callgraph"] == {"nodes": [], "edges": []}


def test_rendering_sections_caveat_and_truncation(battar):
    result = assemble_cfg(
        [_insn(0x1000, "nop"), _insn(0x1001, "nop"), _insn(0x1002, "ret")],
        format="ELF",
    )
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        battar.render_cfg(result, SimpleNamespace(all=False, limit=1), "disasm")
    rendered = out.getvalue()
    assert "DISASSEMBLY" in rendered
    assert "0x1000  nop" in rendered
    assert "more not shown" in rendered
    assert "heuristic" in rendered.lower()


def test_show_cfg_render_false_does_not_render(battar, monkeypatch, capsys):
    monkeypatch.setattr(battar, "_cfg_result", lambda fmt, path, args: unavailable("x", format=fmt))
    capsys.readouterr()
    result = battar.show_disasm("x", "ELF", SimpleNamespace(all=False, limit=1, min_len=4), render=False)
    assert result["available"] is False
    assert capsys.readouterr().out == ""


@pytest.mark.skipif(not CAPSTONE, reason="capstone optional extra not installed")
def test_elf_and_pe_adapters_on_real_read_only_fixtures():
    from pwn import ELF
    from battar.formats.elf.cfg import build_elf_cfg

    elf_path = FIXTURES / "elf64_basic.elf"
    elf = ELF(str(elf_path), checksec=False)
    elf_result = build_elf_cfg(elf, str(elf_path))
    assert elf_result["available"]
    assert elf_result["instructions"]
    assert elf_result["format"] == "ELF"
    assert elf_result["evidence_kind"] == "observed"

    pefile = pytest.importorskip("pefile")
    from battar.formats.pe.cfg import build_pe_cfg

    pe_path = FIXTURES / "pe64_basic.exe"
    pe = pefile.PE(str(pe_path))
    try:
        pe_result = build_pe_cfg(pe, str(pe_path))
    finally:
        pe.close()
    assert pe_result["available"]
    assert pe_result["instructions"]
    assert pe_result["format"] == "PE"
    assert pe_result["evidence_kind"] == "observed"
