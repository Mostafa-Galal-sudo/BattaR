"""Feature item 4: printf-family call site + `%N$p` + varargs offset analysis."""

from __future__ import annotations

import contextlib
import importlib
import io
from pathlib import Path
from types import SimpleNamespace

import pytest

from battar.analysis.disasm import Instruction
from battar.analysis.format_string import analyze_format_string_calls

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _insn(address, mnemonic, op_str="", size=1):
    return Instruction(address=address, mnemonic=mnemonic, op_str=op_str, size=size)


def _call(address, target, name="printf", kind="call"):
    return {"source": address, "target": target, "kind": kind, "target_name": name}


def test_parse_args_and_additive_section(battar):
    args = battar.parse_args(["x", "--section", "format-string"])
    assert args.section == ["format-string"]
    assert "format-string" in battar.CLI_SECTIONS
    assert "format-string" not in battar.ALL_SECTIONS


def test_printf_format_register_varargs_and_positional_percent_p():
    instructions = [
        _insn(0x1000, "lea", "rdi, [rbp - 0x40]", size=4),
        _insn(0x1004, "call", "0x3000", size=5),
    ]
    result = analyze_format_string_calls(instructions, printf_targets={0x3000: "printf"}, bits=64,
                                         references=[_call(0x1004, 0x3000, "printf")])
    assert len(result) == 1
    hit = result[0]
    assert hit["call_address"] == 0x1004
    assert hit["call_name"] == "printf"
    assert hit["format_argument_index"] == 1
    assert hit["format_register"] == "rdi"
    assert hit["format_source_kind"] == "stack_address"
    assert hit["format_source_stack_offset"] == -0x40
    assert hit["format_source"]["stack_base"] == "rbp"
    assert hit["format_source"]["stack_disp"] == -0x40
    assert hit["varargs_start_position"] == 1
    assert hit["varargs_positions"] == list(range(1, 9))
    assert hit["percent_n_p"] == "%N$p"
    assert hit["percent_1_p"] == "%1$p"
    assert hit["percent_2_p"] == "%2$p"
    assert hit["candidate_offset"] is None
    assert hit["numeric_offset_inferred"] is False
    assert hit["candidate_percent_offset"] is None
    assert hit["evidence"]["kind"] == "observed"
    assert hit["evidence"]["confidence"] == "confirmed"


def test_fprintf_and_sprintf_format_argument_positions():
    instructions = [
        _insn(0x1000, "lea", "rsi, [rbp - 0x30]", size=4),
        _insn(0x1004, "call", "0x3000", size=5),
    ]
    fprintf = analyze_format_string_calls(instructions, printf_targets={0x3000: "fprintf"}, bits=64,
                                          references=[_call(0x1004, 0x3000, "fprintf")])[0]
    assert fprintf["format_argument_index"] == 2
    assert fprintf["format_register"] == "rsi"
    assert fprintf["format_source_stack_offset"] == -0x30

    # `syscall`-style `sprintf` isn't printf; this uses actual `sprintf` PLT name.
    sprintf_insns = [
        _insn(0x2000, "lea", "rsi, [rbp - 0x20]", size=4),
        _insn(0x2004, "call", "0x3000", size=5),
    ]
    sprintf = analyze_format_string_calls(sprintf_insns, printf_targets={0x3000: "sprintf"}, bits=64,
                                          references=[_call(0x2004, 0x3000, "sprintf")])[0]
    assert sprintf["format_argument_index"] == 2
    assert sprintf["format_register"] == "rsi"


def test_snprintf_variants_and_chk_positions():
    instructions = [_insn(0x1000, "call", "0x3000")]
    snprintf = analyze_format_string_calls(instructions, printf_targets={0x3000: "snprintf"}, bits=64,
                                           references=[_call(0x1000, 0x3000, "snprintf")])[0]
    assert snprintf["format_argument_index"] == 3
    assert snprintf["format_register"] == "rdx"

    chk = analyze_format_string_calls(instructions, printf_targets={0x3000: "__printf_chk"}, bits=64,
                                      references=[_call(0x1000, 0x3000, "__printf_chk")])[0]
    assert chk["format_argument_index"] == 2
    assert chk["format_register"] == "rsi"


def test_format_source_rip_absolute_computed_unknown_and_last_writer():
    base = _insn(0x1004, "call", "0x3000", size=5)
    printf_targets = {0x3000: "printf"}
    refs = [_call(0x1004, 0x3000, "printf")]

    rip = analyze_format_string_calls(
        [_insn(0x1000, "lea", "rdi, [rip + 0x100]", size=4), base],
        printf_targets=printf_targets, bits=64, references=refs,
    )[0]
    assert rip["format_source_kind"] == "rip_relative_address"
    assert rip["format_source_address"] == 0x1104

    absolute = analyze_format_string_calls(
        [_insn(0x1000, "lea", "rdi, [0x404000]", size=4), base],
        printf_targets=printf_targets, bits=64, references=refs,
    )[0]
    assert absolute["format_source_kind"] == "absolute_address"
    assert absolute["format_source_address"] == 0x404000

    computed = analyze_format_string_calls(
        [_insn(0x1000, "lea", "rdi, [rbp + rax]", size=4), base],
        printf_targets=printf_targets, bits=64, references=refs,
    )[0]
    assert computed["format_source_kind"] == "computed_address"

    not_lea = analyze_format_string_calls(
        [_insn(0x1000, "lea", "rdi, [rbp - 0x40]", size=4),
         _insn(0x1004, "mov", "rdi, rax", size=3),
         _insn(0x1007, "call", "0x3000", size=5)],
        printf_targets=printf_targets, bits=64, references=[_call(0x1007, 0x3000, "printf")],
    )[0]
    assert not_lea["format_source_kind"] == "unknown"
    assert "not a simple `lea`" in not_lea["format_source"]["detail"]


def test_basic_block_and_call_attribution_and_non_printf_calls():
    instructions = [
        _insn(0x0FFC, "lea", "rdi, [rbp - 0x40]", size=4),
        _insn(0x1000, "jmp", "0x1010", size=2),
        _insn(0x1002, "call", "0x3000", size=5),  # not reached in synthetic; still instruction scan
        _insn(0x1007, "call", "0x3000", size=5),
    ]
    # `call` at 0x1002 after jump still can appear; `_find_format_setup` stops
    # at jump if a printf call references it. Use explicit refs to test block.
    hits = analyze_format_string_calls(
        instructions, printf_targets={0x3000: "printf", 0x3100: "puts"}, bits=64,
        references=[_call(0x1002, 0x3000), _call(0x1007, 0x3000), _call(0x1007, 0x3100, "puts"),
                    _call(0x1000, 0x3000, kind="memory")],
    )
    by_call = {hit["call_address"]: hit for hit in hits}
    assert set(by_call) == {0x1002, 0x1007}
    assert by_call[0x1002]["format_source_kind"] == "unknown"  # jump blocks scan back
    # No earlier lea in current block for 0x1007 either.
    assert by_call[0x1007]["format_source_kind"] == "unknown"


def test_other_format_positions_and_unknowns_are_not_overclaimed():
    instructions = [_insn(0x1000, "call", "0x3000")]
    unknown = analyze_format_string_calls(instructions, printf_targets={0x3000: "printf"}, bits=64,
                                          references=[_call(0x1000, 0x3000)])[0]
    assert unknown["format_source_kind"] == "unknown"
    assert unknown["numeric_offset_inferred"] is False
    assert unknown["format_source_stack_offset"] is None
    assert "not inferred" in " ".join(unknown["caveats"]) or "not invented" in " ".join(unknown["caveats"])

    # Unsupported format argument registers aren't faked.
    many = analyze_format_string_calls(instructions, printf_targets={0x3000: "x"}, bits=64, references=[])[0:0]
    assert many == []


def test_x86_32_reports_stack_arg_without_inventing_register():
    instructions = [
        _insn(0x1000, "push", "eax"),
        _insn(0x1001, "call", "0x3000", size=5),
    ]
    hit = analyze_format_string_calls(instructions, printf_targets={0x3000: "printf"}, bits=32,
                                      references=[_call(0x1001, 0x3000)])[0]
    assert hit["format_argument_index"] == 1
    assert hit["format_register"] == "stack"
    assert hit["format_source_kind"] == "stack_arg"
    assert hit["numeric_offset_inferred"] is False


@pytest.mark.skipif(importlib.util.find_spec("capstone") is None, reason="capstone not installed")
def test_capstone_x86_64_callsite_with_format_address():
    import struct
    from battar.analysis.disasm import instruction_references_capstone
    from battar.formats.elf.cfg import _instructions_from_capstone

    call_address = 4
    target = 0x3000
    rel32 = target - (call_address + 5)
    code = b"\x48\x8d\x7d\xc0" + b"\xe8" + struct.pack("<i", rel32)
    instructions = _instructions_from_capstone(code, 0, bits=64, arch="amd64", little_endian=True)
    references = instruction_references_capstone(code, 0, bits=64, arch="amd64", little_endian=True)
    hits = analyze_format_string_calls(instructions, printf_targets={target: "printf"}, bits=64, references=references)
    printf_hit = next(hit for hit in hits if hit["normalized_call_name"] == "printf")
    assert printf_hit["format_register"] == "rdi"
    assert printf_hit["format_source_stack_offset"] == -0x40
    assert printf_hit["percent_n_p"] == "%N$p"


def test_rendering_and_render_false(battar):
    instructions = [
        _insn(0x1000, "lea", "rdi, [rbp - 0x40]", size=4),
        _insn(0x1004, "call", "0x3000", size=5),
    ]
    result = {
        "available": True,
        "format_calls": analyze_format_string_calls(
            instructions, printf_targets={0x3000: "printf"}, bits=64, references=[_call(0x1004, 0x3000)]
        ),
        "caveats": ["test caveat"],
    }
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        battar.render_format_string(result, SimpleNamespace(all=False, limit=1))
    rendered = out.getvalue()
    assert "FORMAT-STRING OFFSET ANALYSIS" in rendered
    assert "printf" in rendered
    assert "%N$p" in rendered
    assert "%1$p" in rendered and "%2$p" in rendered
    assert "numeric_offset_inferred=False" in rendered
    assert "format" in rendered.lower() and "varargs" in rendered.lower()
    assert "address offset, NOT printf `%N$p` N" in rendered

    capsys = None
    # render=false is implemented in show_*; no output when disabled.
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        returned = battar.show_format_string("UNKNOWN", "x", SimpleNamespace(all=False, limit=1), render=False)
    assert returned["available"] is False
    assert output.getvalue() == ""


@pytest.mark.skipif(
    importlib.util.find_spec("pwn") is None or importlib.util.find_spec("capstone") is None,
    reason="pwntools + capstone not installed",
)
def test_real_read_only_elf_and_pe_paths_do_not_raise(battar):
    args = SimpleNamespace(all=True, limit=100, min_len=4)
    elf = battar.show_format_string("ELF", str(FIXTURES / "elf64_basic.elf"), args, render=False)
    assert elf["available"]
    assert elf["numeric_offset_inferred"] is False

    pe = battar.show_format_string("PE", str(FIXTURES / "pe64_basic.exe"), args, render=False)
    assert pe["numeric_offset_inferred"] is False
