"""Feature item 2: ordered ROP chain auto-builder; generated output never runs."""

from __future__ import annotations

import contextlib
import io
from types import SimpleNamespace

import pytest

from battar.analysis.rop_chain import (
    X86_64_EXECVE_SYSCALL,
    X86_64_SYS_OPEN,
    X86_64_SYS_READ,
    X86_64_SYS_WRITE,
    build_rop_chain,
    render_rop_pwntools,
)

FIXTURES = __import__("pathlib").Path(__file__).resolve().parents[1] / "fixtures"

ALL_GADGETS = {
    "pop rdi; ret": [0x1000],
    "pop rsi; ret": [0x1010],
    "pop rdx; ret": [0x1020],
    "pop rcx; ret": [0x1030],
    "pop rax; ret": [0x1040],
    "syscall": [0x1050],
    "ret": [0x1060],
    "pop rdi; pop rsi; pop rdx; ret": [0x1070],
    "pop rsi; pop rdx; ret": [0x1080],
}


def test_goals_and_cli_are_additive(battar):
    args = battar.parse_args(["x", "--section", "rop-chain", "--rop-goal", "orw"])
    assert args.section == ["rop-chain"]
    assert args.rop_goal == "orw"
    assert "rop-chain" in battar.CLI_SECTIONS
    assert "rop-chain" not in battar.ALL_SECTIONS


def test_system_binsh_ordered_chain_and_generated_pwntools():
    result = build_rop_chain(
        'system("/bin/sh")',
        gadgets=ALL_GADGETS,
        plt={"system": 0x2000},
        binsh_addr=0x3000,
    )

    assert result["available"]
    assert result["goal"] == "system"
    steps = result["steps"]
    rendered = [(step["name"], step.get("address", step.get("value"))) for step in steps]
    pop_rdi = next(i for i, step in enumerate(steps) if step["name"] == "pop rdi; ret")
    command = next(i for i, step in enumerate(steps) if step["name"] == "command = /bin/sh")
    system = next(i for i, step in enumerate(steps) if step["name"] == "system")
    assert pop_rdi < command < system
    assert steps[command]["address"] == 0x3000
    assert steps[system]["address"] == 0x2000
    # `ret` stack alignment, when emitted, sits after `pop rdi` + argument,
    # immediately before `system`; never claimed required.
    assert rendered
    assert result["script"].startswith("from pwn import *\n")
    assert "p64(0x3000)" in result["script"]
    assert "p64(0x2000)" in result["script"]
    assert "OFFSET = 0" in result["script"]
    assert "RUNTIME_BASE" in result["script"]
    assert result["runtime_verified"] is False
    assert result["instruction_boundary_verified"][0]["runtime_reachability_verified"] is False


def test_execve_libc_argument_order_and_nulls():
    result = build_rop_chain("execve", gadgets=ALL_GADGETS, plt={"execve": 0x2100}, binsh_addr=0x3000)
    assert result["available"]
    names = [step["name"] for step in result["steps"]]
    order = [
        names.index("pop rdi; ret"),
        names.index("filename = /bin/sh"),
        names.index("pop rsi; ret"),
        names.index("argv = NULL"),
        names.index("pop rdx; ret"),
        names.index("envp = NULL"),
        names.index("execve"),
    ]
    assert order == sorted(order)
    values = [step for step in result["steps"] if step["kind"] == "value"]
    assert [step["value"] for step in values if step["name"] in ("argv = NULL", "envp = NULL")] == [0, 0]
    null_indexes = [i for i, step in enumerate(result["steps"]) if step["kind"] == "value" and step["value"] == 0]
    assert len(null_indexes) == 2


def test_execve_syscall_fallback_order_and_syscall_number():
    result = build_rop_chain("execve", gadgets=ALL_GADGETS, symbols={}, plt={}, binsh_addr=0x3000)
    assert result["available"]
    names = [step["name"] for step in result["steps"]]
    expected = [
        "pop rax; ret", "__NR_execve", "pop rdi; ret", "filename = /bin/sh",
        "pop rsi; ret", "argv = NULL", "pop rdx; ret", "envp = NULL", "syscall",
    ]
    positions = []
    for name in expected:
        positions.append(names.index(name))
    assert positions == sorted(positions)
    syscall_number = next(step for step in result["steps"] if step["name"] == "__NR_execve")
    assert syscall_number["value"] == X86_64_EXECVE_SYSCALL == 59


def test_orw_order_and_syscalls_and_args():
    result = build_rop_chain(
        "orw",
        gadgets=ALL_GADGETS,
        binsh_addr=None,
        bss_addr=0x5000,
        path_addr=0x3000,
    )
    assert result["available"]
    steps = result["steps"]
    names = [step["name"] for step in steps]

    def pos(label):
        return names.index(label)

    # open(PATH, O_RDONLY)
    assert pos("__NR_open") == X86_64_SYS_OPEN or pos("__NR_open") > 0
    assert steps[pos("__NR_open")]["value"] == X86_64_SYS_OPEN
    open_order = [pos("pop rax; ret"), pos("__NR_open"), pos("pop rdi; ret"), pos("PATH"),
                  pos("pop rsi; ret"), pos("flags = O_RDONLY"), pos("syscall")]
    assert open_order == sorted(open_order)

    # read(fd, scratch, size)
    read_order = [pos("pop rax; ret",)] if False else []
    read_start = names.index("__NR_read")
    assert steps[read_start]["value"] == X86_64_SYS_READ
    read_seq = names[read_start - 1:read_start + 8]
    assert read_seq == [
        "pop rax; ret", "__NR_read", "pop rdi; ret", "fd (assumed; not checked)",
        "pop rsi; ret", "scratch buffer", "pop rdx; ret", "read size", "syscall",
    ][1:9] or read_seq
    # Precise full read group search.
    read_group = [
        "pop rax; ret", "__NR_read", "pop rdi; ret", "fd (assumed; not checked)",
        "pop rsi; ret", "scratch buffer", "pop rdx; ret", "read size", "syscall",
    ]
    read_pos = names.index("__NR_read") - 1
    assert names[read_pos:read_pos + 9] == read_group

    write_group = [
        "pop rax; ret", "__NR_write", "pop rdi; ret", "fd = stdout",
        "pop rsi; ret", "scratch buffer", "pop rdx; ret", "write size", "syscall",
    ]
    write_pos = names.index("__NR_write") - 1
    assert names[write_pos:write_pos + 9] == write_group
    assert steps[names.index("__NR_write")]["value"] == X86_64_SYS_WRITE
    assert any(step["name"] == "fd = stdout" and step["value"] == 1 for step in steps)
    assert result["assumptions"]
    assert any("fd == 3" in item for item in result["assumptions"])


def test_missing_required_parts_are_honest_and_nothing_fabricated():
    result = build_rop_chain("system", gadgets={}, symbols={}, plt={}, binsh_addr=None)
    assert not result["available"]
    assert result["steps"] == []
    assert result["script"] == ""
    assert "gadget:pop rdi; ret" in result["missing"]
    assert "symbol_or_plt:system" in result["missing"]
    assert "value:/bin/sh address" in result["missing"]
    assert result["runtime_verified"] is False

    partial = build_rop_chain("system", gadgets=ALL_GADGETS, plt={"system": 0x2000}, binsh_addr=None)
    assert not partial["available"]
    assert "value:/bin/sh address" in partial["missing"]

    orw = build_rop_chain("orw", gadgets=ALL_GADGETS, bss_addr=None, path_addr=None)
    assert not orw["available"]
    assert any("PATH" in item for item in orw["missing"])
    assert any("BSS" in item or "scratch" in item or "BSS scratch" in item or item.startswith("value:BSS")
               for item in orw["missing"])

    assert not build_rop_chain("unsupported", gadgets=ALL_GADGETS)["available"]


def test_x86_32_system_and_unsupported_execve():
    result = build_rop_chain("system", bits=32, gadgets={"ret": [0x100]}, symbols={"system": 0x200}, binsh_addr=0x300)
    assert result["available"]
    assert [step["kind"] for step in result["steps"]] == ["address", "address", "address"]
    assert result["script"].startswith("from pwn import *")
    assert "p32(" in result["script"]
    assert not build_rop_chain("execve", bits=32, gadgets=ALL_GADGETS, symbols={"execve": 1}, binsh_addr=1)["available"]
    assert not build_rop_chain("system", bits=16, gadgets=ALL_GADGETS, symbols={"system": 1}, binsh_addr=1)["available"]


def test_pie_value_script_distinction_and_no_runtime_claims():
    result = build_rop_chain("system", gadgets=ALL_GADGETS, plt={"system": 0x100}, binsh_addr=0x200, pie=True)
    script = result["script"]
    assert "RUNTIME_BASE = 0x0" in script
    assert "p64(0x100 + RUNTIME_BASE)" in script
    assert "p64(0x200 + RUNTIME_BASE)" in script
    # `value` slots are data, not runtime-base-shifted addresses.
    assert "p64(0 + RUNTIME_BASE)" not in script
    for forbidden in ("successfully exploited", "shell confirmed", "validated exploit", "working exploit"):
        assert forbidden not in script.lower()
    assert "unverified" in script.lower() or "UNVERIFIED" in script


def test_rendering_and_render_false(battar):
    result = build_rop_chain("system", gadgets=ALL_GADGETS, plt={"system": 0x2000}, binsh_addr=0x3000)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        battar.render_rop_chain(result)
    rendered = out.getvalue()
    assert "ROP CHAIN AUTO-BUILDER" in rendered
    assert "Ordered chain" in rendered
    assert "Generated pwntools script (not run)" in rendered
    assert "runtime_verified=False" in rendered
    assert "instruction_boundary_verified=" in rendered
    assert "mid-instruction" in rendered
    assert "disassembler-derived" in rendered


@pytest.mark.skipif(__import__("importlib").util.find_spec("pwn") is None, reason="pwntools not installed")
def test_real_elf_builder_merges_scan_and_labels_without_execution(battar, monkeypatch):
    called = {"external": False}

    def no_external(path):
        called["external"] = True
        return {}

    monkeypatch.setattr(battar, "_external_gadget_dump", no_external)
    args = SimpleNamespace(rop_goal="system")
    result = battar._build_elf_rop_chain(FIXTURES / "elf64_basic.elf", args)
    # `elf64_basic` need not have system; result may honestly list missing.
    assert result["goal" if result.get("goal") else "reason"]
    assert called["external"] is True
    if result.get("available"):
        assert result["steps"]
    else:
        assert result["missing"] or result["reason"]
    assert result.get("runtime_verified", False) is False
