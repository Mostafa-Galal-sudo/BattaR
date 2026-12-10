"""Static format-string call-site + varargs-position analysis.

No target runs, no `%N$p` probing, no output measurement. Numeric `N` is not
invented: output reports `%N$p`, format argument position, varargs start, and
(where observed) which register/stack location supplies the format string.
A numeric N would require runtime evidence (e.g. which output contains an
injected marker) or a separately verified vararg slot.
"""

from __future__ import annotations

import re
from typing import Any

from battar.analysis.disasm import Instruction

CAVEATS = [
    "Static call-site analysis cannot prove attacker control; it only checks which argument supplies `format`.",
    "`%N$p` reads the N-th vararg; `format` itself is not counted. `%1$p`, `%2$p`, ... enumerate available "
    "varargs; numeric `N` is not inferred without runtime marker evidence.",
    "An attacker-controlled *format string* can read/write only after separate verification; format-string "
    "presence isn't exploitation. `%n` additionally requires a writable target and separate checks; no `%n` "
    "chain is generated.",
    "Indirect calls, aliases, wrappers, tail calls, register restores, nonstandard calling conventions, "
    "conditional branches, obfuscation, and malformed disassembly can hide or misattribute call sites.",
    "No dynamic `printf` probing, no payload injection, no target execution; no claim shell/leak confirmed.",
]

PRINTF_FORMAT_ARG_INDEX = {
    "printf": 1,
    "vprintf": 1,
    "printf_chk": 2,
    "__printf_chk": 2,
    "fprintf": 2,
    "vfprintf": 2,
    "fprintf_chk": 3,
    "__fprintf_chk": 3,
    "sprintf": 2,
    "vsprintf": 2,
    "sprintf_chk": 3,
    "__sprintf_chk": 3,
    "snprintf": 3,
    "vsnprintf": 3,
    "snprintf_chk": 4,
    "__snprintf_chk": 4,
}

X86_64_ARG_REGISTERS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_PRINTF_NAMES = frozenset(PRINTF_FORMAT_ARG_INDEX)


def _clean_name(name: str) -> str:
    value = (name or "").strip().lower()
    value = value.split("@", 1)[0].split(".", 1)[0].strip()
    return value


def _call_name(name: str | None) -> str | None:
    if not name:
        return None
    cleaned = _clean_name(name)
    if cleaned in _PRINTF_NAMES:
        return cleaned
    # Common C++/version aliases still identify printf-family calls; keep output
    # honest by naming the actual symbol.
    for base in _PRINTF_NAMES:
        if cleaned == "__isoc99_" + base:
            return base
    return None


def _int(text: str) -> int:
    return int(text.strip(), 0)


def _first_operand(op_str: str) -> str:
    return op_str.split(",", 1)[0].strip().lower()


def _memory_expression(op_str: str) -> str | None:
    if "," not in op_str:
        return None
    rest = op_str.split(",", 1)[1].strip()
    match = re.search(r"\[(?P<body>[^\]]+)\]", rest, re.IGNORECASE)
    return match.group("body").strip() if match else None


def _format_source(instruction: Instruction | None, register: str, *, bits: int) -> dict[str, Any]:
    if instruction is None:
        return {"kind": "unknown", "detail": "no preceding format-register setup found in scanned basic block"}
    if instruction.mnemonic.lower() != "lea":
        return {"kind": "unknown", "detail": f"format register set by `{instruction.mnemonic}`, not a simple `lea`",
                "setup_instruction": instruction.rendered}

    expression = _memory_expression(instruction.op_str)
    if expression is None:
        return {"kind": "unknown", "detail": "no memory expression in `lea`", "setup_instruction": instruction.rendered}

    normalized = expression.replace(" ", "").lower()
    stack_bases = ("ebp",) if bits == 32 else ("rbp", "rsp")
    for base in stack_bases:
        # `[rbp - 0x40]`, `[rbp+8]`, `[rsp+0x10]`; `disp` is an address
        # offset, NOT yet a printf `%N$p` argument offset.
        match = re.fullmatch(re.escape(base) + r"(?P<sign>[+-])(?P<disp>0x[0-9a-f]+|[0-9]+)", normalized)
        if match:
            disp = _int(match.group("disp"))
            if match.group("sign") == "-":
                disp = -disp
            return {
                "kind": "stack_address",
                "stack_base": base,
                "stack_disp": disp,
                "local_disp": -disp if disp < 0 and base in ("rbp", "ebp") else None,
                "stack_address_expression": expression,
                "setup_instruction": instruction.rendered,
            }
        if normalized == base:
            return {"kind": "stack_address", "stack_base": base, "stack_disp": 0,
                    "stack_address_expression": expression, "setup_instruction": instruction.rendered}

    if normalized.startswith("rip+") or normalized.startswith("rip-") or normalized == "rip":
        disp = 0
        sign_match = re.fullmatch(r"rip(?P<sign>[+-])(?P<disp>0x[0-9a-f]+|[0-9]+)", normalized)
        if sign_match:
            disp = _int(sign_match.group("disp"))
            if sign_match.group("sign") == "-":
                disp = -disp
        target = instruction.address + instruction.size + disp
        return {"kind": "rip_relative_address", "address": target, "rip_disp": disp,
                "stack_address_expression": expression, "setup_instruction": instruction.rendered}

    absolute = re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", normalized)
    if absolute:
        return {"kind": "absolute_address", "address": _int(normalized),
                "stack_address_expression": expression, "setup_instruction": instruction.rendered}

    return {"kind": "computed_address", "expression": expression, "setup_instruction": instruction.rendered}


def _find_format_setup(instructions: list[Instruction], call_index: int, register: str) -> Instruction | None:
    """Find last writer to `register` in current basic block (prefer no aliases)."""
    wanted = register.lower()
    for index in range(call_index - 1, -1, -1):
        insn = instructions[index]
        mnemonic = insn.mnemonic.lower()
        if mnemonic == "call" or mnemonic.startswith("j"):
            break
        if _first_operand(insn.op_str) != wanted:
            continue
        return insn
    return None


def analyze_format_string_calls(
    instructions: list[Instruction],
    *,
    printf_targets: dict[int, str],
    bits: int = 64,
    references: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Find printf-family call sites and explain format + varargs positions.

    `printf_targets` maps callable address -> symbol name; `references` are
    observed call references. If references aren't supplied, direct calls are
    extracted from rendered `call 0x...`. No claim attacker control by itself.
    """
    ordered = sorted(instructions, key=lambda insn: insn.address)
    by_address = {insn.address: index for index, insn in enumerate(ordered)}

    if references is None:
        references = []
        for insn in ordered:
            if insn.mnemonic.lower() != "call":
                continue
            match = re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", insn.op_str.strip())
            if match:
                target = _int(insn.op_str.strip())
                references.append({"source": insn.address, "target": target, "kind": "call"})

    normalized_targets = {int(address): name for address, name in printf_targets.items() if address is not None}
    hits = []
    for ref in references:
        if ref.get("kind") != "call":
            continue
        source = int(ref.get("source") or 0)
        target = int(ref.get("target") or 0)
        raw_name = normalized_targets.get(target)
        call_name = _call_name(raw_name)
        if call_name is None:
            # Some callers already annotate target_name without address map.
            call_name = _call_name(ref.get("target_name"))
        if call_name is None:
            continue

        call_index = by_address.get(source)
        if call_index is None:
            continue
        format_argument_index = PRINTF_FORMAT_ARG_INDEX[call_name]
        if bits == 64:
            format_register = X86_64_ARG_REGISTERS[format_argument_index - 1] if format_argument_index <= 6 else None
        else:
            format_register = None
        setup = _find_format_setup(ordered, call_index, format_register or "") if format_register else None
        source_info = _format_source(setup, format_register or "", bits=bits) if format_register else {
            "kind": "stack_arg" if bits == 32 else "unknown",
            "detail": "argument register inference not supported for this format argument on this architecture",
        }

        varargs_positions = [n for n in range(1, 9)]
        hits.append({
            "call_address": source,
            "call_target": target,
            "call_name": raw_name or call_name,
            "normalized_call_name": call_name,
            "format_argument_index": format_argument_index,
            "format_register": format_register or "stack",
            "format_source": source_info,
            "format_source_kind": source_info.get("kind"),
            "format_source_stack_offset": source_info.get("stack_disp"),
            "format_source_stack_disp": source_info.get("stack_disp"),
            "format_source_address": source_info.get("address"),
            "format_setup_instruction": source_info.get("setup_instruction"),
            "varargs_start_position": 1,
            "varargs_argument_index": format_argument_index,
            "varargs_positions": varargs_positions,
            "percent_n_p": "%N$p",
            "percent_positional_template": "%N$p",
            "percent_1_p": "%1$p",
            "percent_2_p": "%2$p",
            "percent_3_p": "%3$p",
            "candidate_offset": None,  # numeric N not inferred without runtime marker
            "numeric_offset_inferred": False,
            "candidate_percent_offset": None,
            "instruction": next((insn.rendered for insn in ordered if insn.address == source), ""),
            "evidence": {
                "kind": "observed",
                "confidence": "confirmed",
                "source": "capstone",
                "description": f"Capstone observed direct call to printf-family `{raw_name or call_name}` at 0x{source:x}.",
                "raw": next((insn.rendered for insn in ordered if insn.address == source), ""),
                "location": {"virtual_address": source},
            },
            "confidence": "inferred" if source_info.get("kind") != "unknown" else "unknown",
            "caveats": list(CAVEATS),
        })
    return sorted(hits, key=lambda hit: hit["call_address"])


def format_string_report(instructions, printf_targets, *, bits=64, references=None, format="ELF") -> dict[str, Any]:
    hits = analyze_format_string_calls(instructions, printf_targets=printf_targets, bits=bits, references=references)
    return {
        "available": bool(instructions),
        "reason": None if instructions else "no instructions produced",
        "format": format,
        "format_calls": hits,
        "xrefs": [],
        "caveats": list(CAVEATS),
        "numeric_offset_inferred": False,
        "evidence_kind": "observed",
    }
