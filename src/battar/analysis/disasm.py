"""Pure static disassembly, cross-reference, and call-graph primitives.

Capstone is optional. Nothing in this module reads authority from target output,
writes output, runs a shell, or executes target-derived code. Results describe
observed instruction bytes; function boundaries are explicitly symbol-backed or
heuristic. Unknown/unsupported inputs produce ``available=False`` rather than
raising into unrelated analysis.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable

from battar.core.enums import Confidence, EvidenceKind
from battar.core.evidence import Evidence, Location

CAPSTONE_MISSING = "capstone not installed; install the optional 'capstone' package"
UNSUPPORTED_ARCHITECTURE = "unsupported architecture; currently x86-32 and x86-64 only"
NO_TEXT = "no executable .text section bytes available"
HEURISTIC_CAVEAT = (
    "Function boundaries are heuristic, not from symbols; stripped/truncated/"
    "malformed binaries may have incorrect or incomplete boundaries."
)
STRIPPED_CAVEAT = (
    "No symbol-backed functions found; function boundaries are heuristic, not "
    "from symbols. Stripped binaries rely on addresses, prologues, entry point, "
    "and exports where available; output may be incomplete."
)
XREF_CAVEAT = (
    "Xrefs are observed Capstone instruction references; indirect references, "
    "relocations, obfuscation, self-modifying code, and malformed bytes may be "
    "missed. String/data targets are matches to scanned address-mapped strings, "
    "not proof of use intent."
)
CALLGRAPH_CAVEAT = (
    "Call edges are statically observed direct calls; indirect calls, tail calls, "
    "obfuscation, shared-library internals, and runtime targets may be missed. "
    "External targets are named when known but are not recursively analyzed."
)

_JUMPS = {"loop", "loope", "loopne", "loopnz", "loopz"}


@dataclass(frozen=True)
class Instruction:
    """One disassembled instruction, all data derived from read-only bytes."""

    address: int
    mnemonic: str
    op_str: str
    size: int
    raw_bytes: bytes = b""

    @property
    def rendered(self) -> str:
        operands = f" {self.op_str}" if self.op_str else ""
        return f"0x{self.address:x}  {self.mnemonic}{operands}"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["raw_bytes"] = self.raw_bytes.hex()
        data["rendered"] = self.rendered
        return data


def unavailable(reason: str, *, format: str = "unknown") -> dict[str, Any]:
    return {
        "available": False,
        "reason": reason,
        "format": format,
        "instructions": [],
        "functions": [],
        "stack_reservations": [],
        "xrefs": [],
        "callgraph": {"nodes": [], "edges": []},
        "disasm": [],
        "stripped": True,
        "function_boundaries_heuristic": True,
        "evidence_kind": EvidenceKind.OBSERVED.value,
        "confidence": Confidence.UNKNOWN.value,
        "caveats": [HEURISTIC_CAVEAT],
    }


def capstone_disasm(
    data: bytes,
    base_address: int,
    *,
    bits: int,
    arch: str = "x86",
    little_endian: bool = True,
) -> list[Instruction]:
    """Disassemble bytes with Capstone if present; empty list if unavailable.

    Callers needing an explicit reason use :func:`disassemble_x86`.
    """
    result = disassemble_x86(data, base_address, bits=bits, arch=arch, little_endian=little_endian)
    return [Instruction(**{k: v for k, v in row.items() if k in Instruction.__dataclass_fields__})
            for row in result.get("instructions_raw", [])] if result.get("available") else []


def disassemble_x86(
    data: bytes,
    base_address: int,
    *,
    bits: int,
    arch: str = "x86",
    little_endian: bool = True,
) -> dict[str, Any]:
    """Return raw instructions + status; never invoke Capstone on target output.

    Only x86-32/x86-64 are supported. Invalid bytes are skipped only where
    Capstone can resync; truncated/malformed sections can naturally stop or
    yield incomplete output. No exception escapes optional disassembly.
    """
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_MODE_LITTLE_ENDIAN, Cs
    except Exception:
        return {"available": False, "reason": CAPSTONE_MISSING, "instructions": []}

    if not data:
        return {"available": False, "reason": NO_TEXT, "instructions": []}
    if bits == 32:
        mode = CS_MODE_32
    elif bits == 64:
        mode = CS_MODE_64
    else:
        return {"available": False, "reason": UNSUPPORTED_ARCHITECTURE, "instructions": []}

    # Architecture naming varies (`i386`, `x86`, `amd64`, `x86_64`, `EM_386`).
    normalized = (arch or "").lower().replace("-", "_")
    x86_names = {
        "x86", "i386", "i486", "i586", "i686", "x86_32", "em_386", "80386",
        "x86_64", "x86_64_amd", "amd64", "x64", "em_x86_64", "x86_64_lsb", "x86_64_msb",
    }
    if normalized not in x86_names and not normalized.startswith("x86") and not normalized.startswith("i3") \
            and not normalized.startswith("i4") and not normalized.startswith("i5") and not normalized.startswith("i6"):
        return {"available": False, "reason": UNSUPPORTED_ARCHITECTURE, "instructions": []}

    if not little_endian:
        return {"available": False, "reason": UNSUPPORTED_ARCHITECTURE, "instructions": []}

    try:
        md = Cs(CS_ARCH_X86, mode | CS_MODE_LITTLE_ENDIAN)
        md.detail = True
        md.skipdata = True
        instructions: list[Instruction] = []
        for insn in md.disasm(bytes(data), int(base_address)):
            instructions.append(Instruction(
                address=int(insn.address),
                mnemonic=str(insn.mnemonic),
                op_str=str(insn.op_str),
                size=int(insn.size),
                raw_bytes=bytes(insn.bytes),
            ))
            # Retain Capstone's per-instruction detail separately for reference
            # extraction. We rebuild it lazily in `references()` from text when
            # detail objects aren't retained; capstone references are extracted
            # in `instruction_references_capstone()` from a second bounded pass.
        rendered = [insn.to_dict() for insn in instructions]
        raw = [{
            "address": insn.address,
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
            "size": insn.size,
            "raw_bytes": insn.raw_bytes,
        } for insn in instructions]
        return {"available": True, "instructions": rendered, "instructions_raw": raw}
    except Exception:
        return {"available": False, "reason": "Capstone disassembly failed safely; output may be incomplete",
                "instructions": []}


def instruction_references_capstone(
    data: bytes,
    base_address: int,
    *,
    bits: int,
    arch: str = "x86",
    little_endian: bool = True,
) -> list[dict[str, Any]] | None:
    """Capstone detail operand extraction in one pass; `None` if unavailable."""
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_MODE_LITTLE_ENDIAN, Cs
        from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_INVALID, X86_REG_RIP
    except Exception:
        return None

    if not data or bits not in (32, 64) or not little_endian:
        return None
    normalized = (arch or "").lower().replace("-", "_")
    if not (normalized.startswith("x86") or normalized.startswith("i3") or normalized.startswith("i4")
            or normalized.startswith("i5") or normalized.startswith("i6") or normalized in {
                "amd64", "x64", "x86_64", "x86_32", "em_386", "em_x86_64", "x86_64_amd"
            }):
        return None

    try:
        md = Cs(CS_ARCH_X86, (CS_MODE_64 if bits == 64 else CS_MODE_32) | CS_MODE_LITTLE_ENDIAN)
        md.detail = True
        md.skipdata = True
        rows: list[dict[str, Any]] = []
        for insn in md.disasm(bytes(data), int(base_address)):
            address = int(insn.address)
            mnemonic = str(insn.mnemonic)
            rendered = Instruction(address, mnemonic, str(insn.op_str), int(insn.size), bytes(insn.bytes)).rendered
            instruction = Instruction(address, mnemonic, str(insn.op_str), int(insn.size), bytes(insn.bytes))
            kind = _mnemonic_reference_kind(mnemonic)
            try:
                operands = list(insn.operands)
            except Exception:
                operands = []
            for op in operands:
                target: int | None = None
                reference_type = "memory"
                if op.type == X86_OP_IMM:
                    target = int(op.imm)
                    reference_type = kind
                elif op.type == X86_OP_MEM:
                    mem = op.mem
                    base = int(getattr(mem, "base", 0) or 0)
                    index = int(getattr(mem, "index", 0) or 0)
                    disp = int(getattr(mem, "disp", 0) or 0)
                    if base == X86_REG_RIP:
                        target = address + int(insn.size) + disp
                    elif base == X86_REG_INVALID and index == X86_REG_INVALID:
                        target = disp
                    if target is not None and target >= 0:
                        reference_type = "call" if kind == "call" else "memory"
                if target is not None and target >= 0:
                    rows.append(_reference(instruction, target, reference_type))
        return rows
    except Exception:
        return None


def _mnemonic_reference_kind(mnemonic: str) -> str:
    if mnemonic == "call":
        return "call"
    if mnemonic.startswith("j") or mnemonic in _JUMPS:
        return "jump"
    return "memory"


def _reference(instruction: Instruction, target: int, kind: str, *, source_tag: str = "capstone") -> dict[str, Any]:
    evidence = Evidence(
        description=f"Capstone observed {kind} reference at 0x{instruction.address:x} to 0x{target:x}.",
        kind=EvidenceKind.OBSERVED,
        confidence=Confidence.CONFIRMED,
        source=source_tag,
        value={"target": target, "kind": kind},
        location=Location(virtual_address=instruction.address),
        raw=instruction.rendered[:300],
        analysis_method="static_disassembly",
    )
    return {
        "source": instruction.address,
        "target": int(target),
        "kind": kind,
        "instruction": instruction.rendered,
        "mnemonic": instruction.mnemonic,
        "op_str": instruction.op_str,
        "evidence": evidence.to_dict(),
        "confidence": Confidence.CONFIRMED.value,
    }


def instruction_references(instruction: Instruction, *, bits: int) -> list[dict[str, Any]]:
    """Best-effort regex references for synthetic/pure callers without Capstone detail.

    Primary CLI extraction uses Capstone detail. This helper recognizes absolute
    addresses, x64 `rip + disp`, calls, and jumps without inventing indirect
    references. It exists so pure tests and already-disassembled input remain
    useful; no output claims completeness.
    """
    import re

    kind = _mnemonic_reference_kind(instruction.mnemonic)
    op = instruction.op_str.strip()
    results = []
    if kind in ("call", "jump"):
        match = re.fullmatch(r"(?:0x([0-9a-fA-F]+)|([0-9]+))", op)
        if match:
            target = int(match.group(1), 16) if match.group(1) is not None else int(match.group(2))
            results.append(_reference(instruction, target, kind, source_tag="pure_regex"))
            return results

    for match in re.finditer(r"\[(?P<body>[^\]]+)\]", op):
        body = match.group("body").replace(" ", "")
        absolute = re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", body)
        if absolute:
            target = int(body, 16) if body.lower().startswith("0x") else int(body)
            results.append(_reference(instruction, target, "memory", source_tag="pure_regex"))
            continue
        rip = re.fullmatch(r"rip(?P<sign>[+-])(?P<disp>0x[0-9a-fA-F]+|[0-9]+)", body, re.IGNORECASE)
        if bits == 64 and rip:
            disp = int(rip.group("disp"), 16) if rip.group("disp").lower().startswith("0x") else int(rip.group("disp"))
            if rip.group("sign") == "-":
                disp = -disp
            results.append(_reference(instruction, instruction.address + instruction.size + disp, "memory", source_tag="pure_regex"))
    if kind in ("call", "jump"):
        absolute = re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+).*", op)
        if absolute:
            token = op.split(None, 1)[0] if " " in op else op
            if token.lower().startswith("0x"):
                results.append(_reference(instruction, int(token, 16), kind, source_tag="pure_regex"))
            elif token.isdigit():
                results.append(_reference(instruction, int(token), kind, source_tag="pure_regex"))
    return results


def _parse_int(text: str) -> int | None:
    try:
        return int(text.strip(), 0)
    except (ValueError, TypeError):
        return None


def stack_reservations(instructions: Iterable[Instruction]) -> list[dict[str, Any]]:
    """Observed `sub rsp/esp, imm` stack reservations; not proof of buffer size.

    A reservation can cover saved registers, locals, alignment, callee shadow
    space, or a buffer; `size` is the immediate adjusted frame size in bytes.
    """
    rows = []
    for insn in sorted(instructions, key=lambda item: item.address):
        if insn.mnemonic.lower() != "sub":
            continue
        parts = insn.op_str.replace("dword ptr", "").replace("qword ptr", "").split(",", 1)
        if len(parts) != 2:
            continue
        stack_register = parts[0].strip().lower()
        if stack_register not in ("rsp", "esp", "sp"):
            continue
        amount = _parse_int(parts[1].strip().lower())
        if amount is None or amount < 0:
            continue
        evidence = Evidence(
            description=f"Capstone observed stack reservation adjustment at 0x{insn.address:x}.",
            kind=EvidenceKind.OBSERVED,
            confidence=Confidence.CONFIRMED,
            source="capstone",
            value={"stack_register": stack_register, "adjustment": amount},
            location=Location(virtual_address=insn.address),
            raw=insn.rendered[:300],
            analysis_method="static_disassembly",
        )
        rows.append({
            "source": insn.address,
            "kind": "stack_reservation",
            "stack_register": stack_register,
            "size": amount,
            "confidence": Confidence.INFERRED.value,  # reserved frame != proven buffer
            "evidence": evidence.to_dict(),
        })
    return rows


def _heuristic_prologues(instructions: Iterable[Instruction], *, bits: int) -> list[int]:
    ordered = sorted(instructions, key=lambda insn: insn.address)
    starts = []
    for index, insn in enumerate(ordered):
        if insn.mnemonic == "endbr64":
            starts.append(insn.address)
            continue
        if insn.mnemonic == "push" and insn.op_str.strip() in (("rbp", "ebp") if bits == 32 else ("rbp",)):
            wanted_register = "ebp" if bits == 32 else "rbp"
            wanted_mnemonic = "mov"
            if insn.op_str.strip() == ("ebp" if bits == 32 else "rbp") and index + 1 < len(ordered):
                nxt = ordered[index + 1]
                dest_src = nxt.op_str.replace(" ", "").lower()
                if nxt.mnemonic == wanted_mnemonic and dest_src in {
                    f"{wanted_register},esp" if bits == 32 else f"{wanted_register},rsp",
                    f"{wanted_register},rsp" if bits == 32 else f"{wanted_register},rsp",
                    "rbp,rsp" if wanted_register == "rbp" else "ebp,esp",
                }:
                    starts.append(insn.address)
                    continue
            if insn.op_str.strip() == ("ebp" if bits == 32 else "rbp") and index + 1 < len(ordered):
                nxt = ordered[index + 1]
                if nxt.mnemonic == wanted_mnemonic and nxt.op_str.replace(" ", "").lower() == (
                    "ebp,esp" if bits == 32 else "rbp,rsp"
                ):
                    starts.append(insn.address)
    return sorted(set(starts))


def assemble_cfg(
    instructions: list[Instruction],
    *,
    format: str,
    symbol_functions: list[dict[str, Any]] | None = None,
    symbol_source: bool = False,
    extra_targets: dict[int, str] | None = None,
    entry_point: int | None = None,
    text_end: int | None = None,
    bits: int = 64,
    stripped: bool = False,
    references: list[dict[str, Any]] | None = None,
    string_addresses: dict[int, str] | None = None,
) -> dict[str, Any]:
    """Assemble symbol/heuristic function boundaries + call graph + xrefs.

    ``references`` are observed instruction references. ``string_addresses``
    upgrades target-matching memory/immediate references to kind ``string`` and
    records which scanned string was referenced. No claim is made about
    indirect references, runtime reachability, or actual exploitability.
    """
    ordered = sorted(instructions, key=lambda insn: insn.address)
    symbol_functions = list(symbol_functions or [])
    extra_targets = dict(extra_targets or {})
    string_addresses = dict(string_addresses or {})

    symbol_seeds = []
    for fn in symbol_functions:
        try:
            address = int(fn.get("address") or 0)
        except Exception:
            continue
        if address <= 0:
            continue
        symbol_seeds.append({
            "name": str(fn.get("name") or f"sub_0x{address:x}"),
            "address": address,
            "size": int(fn.get("size") or 0),
            "boundary_source": "symbols",
            "confidence": Confidence.CONFIRMED.value,
        })

    starts = {seed["address"]: seed for seed in symbol_seeds}
    heuristic_needed = not symbol_seeds
    if heuristic_needed:
        for address in _heuristic_prologues(ordered, bits=bits):
            starts.setdefault(address, {
                "name": f"sub_0x{address:x}",
                "address": address,
                "size": 0,
                "boundary_source": "heuristic_prologue",
                "confidence": Confidence.INFERRED.value,
            })

    if entry_point:
        starts.setdefault(int(entry_point), {
            "name": "entry_point",
            "address": int(entry_point),
            "size": 0,
            "boundary_source": "entry_point_heuristic",
            "confidence": Confidence.INFERRED.value,
        })

    if not starts and ordered:
        first = ordered[0].address
        starts[first] = {
            "name": f"sub_0x{first:x}",
            "address": first,
            "size": 0,
            "boundary_source": "first_instruction_heuristic",
            "confidence": Confidence.INFERRED.value,
        }

    sorted_starts = sorted(starts.values(), key=lambda fn: fn["address"])
    final_text_end = int(text_end or (ordered[-1].address + ordered[-1].size if ordered else 0))
    functions = []
    for index, fn in enumerate(sorted_starts):
        start = int(fn["address"])
        next_start = int(sorted_starts[index + 1]["address"]) if index + 1 < len(sorted_starts) else final_text_end
        natural_end = min(next_start, final_text_end) if next_start > start else final_text_end
        declared_size = int(fn.get("size") or 0)
        end = start + declared_size if declared_size > 0 else natural_end
        if end <= start:
            end = natural_end if natural_end > start else start
        if fn["boundary_source"] == "symbols" and declared_size > 0:
            end = start + declared_size
        # Clip to a bounded section when possible; symbol sizes aren't proof of
        # which heuristic bytes are instructions, only what symbol metadata says.
        if final_text_end > start and end > final_text_end:
            end = final_text_end
        body = [insn for insn in ordered if start <= insn.address < max(start + 1, end)]
        if not body:
            body = [insn for insn in ordered if start <= insn.address < (natural_end if natural_end > start else start + 1)]
        functions.append({
            **fn,
            "start": start,
            "end": max(end, start),
            "size": int(fn.get("size") or max(0, max(end, start) - start)),
            "instructions": len(body),
            "format": format,
        })

    def containing(address: int, source: bool = False) -> dict[str, Any] | None:
        for fn in functions:
            start = int(fn["start"])
            end = max(int(fn["end"]), start + 1)
            if start <= address < end:
                return fn
        if source:
            return None
        return None

    xrefs = list(references or [])
    enriched_xrefs = []
    for xref in sorted(xrefs, key=lambda item: (int(item.get("source", 0)), int(item.get("target", 0)), item.get("kind", ""))):
        target = int(xref.get("target") or 0)
        source = int(xref.get("source") or 0)
        rendered = dict(xref)
        caller = containing(source, source=True)
        if caller is not None:
            rendered["caller"] = caller["name"]
            rendered["caller_address"] = caller["address"]
        rendered["target_name"] = (
            string_addresses.get(target)
            or extra_targets.get(target)
            or next((fn["name"] for fn in functions if int(fn["address"]) == target), None)
        )
        if target in string_addresses:
            rendered["kind"] = "string"
            rendered["string"] = string_addresses[target]
        enriched_xrefs.append(rendered)

    edges = []
    nodes: dict[str, dict[str, Any]] = {}
    for fn in functions:
        key = fn["name"]
        nodes[key] = {
            "name": key,
            "address": fn["address"],
            "kind": "internal",
            "boundary_source": fn["boundary_source"],
            "confidence": fn["confidence"],
        }

    for xref in enriched_xrefs:
        if xref.get("kind") != "call":
            continue
        source = int(xref.get("source") or 0)
        target = int(xref.get("target") or 0)
        caller = containing(source, source=True)
        caller_name = caller["name"] if caller else f"sub_0x{source:x}"
        caller_address = caller["address"] if caller else source
        internal = next((fn for fn in functions if int(fn["address"]) == target), None)
        external_name = extra_targets.get(target)
        if internal is not None:
            callee_name = internal["name"]
            callee_kind = "internal"
            callee_address: int | None = target
        elif external_name:
            callee_name = external_name
            callee_kind = "external"
            callee_address = target
            nodes.setdefault(callee_name, {
                "name": callee_name,
                "address": target,
                "kind": "external",
                "boundary_source": "symbol_table_or_plt",
                "confidence": Confidence.CONFIRMED.value,
            })
        else:
            callee_name = f"sub_0x{target:x}"
            callee_kind = "unknown"
            callee_address = target
            nodes.setdefault(callee_name, {
                "name": callee_name,
                "address": target,
                "kind": "unknown",
                "boundary_source": "direct_call_target",
                "confidence": Confidence.UNKNOWN.value,
            })
        edges.append({
            "caller": caller_name,
            "caller_address": caller_address,
            "callee": callee_name,
            "callee_address": callee_address,
            "source": source,
            "target": target,
            "kind": callee_kind,
            "confidence": xref.get("confidence", Confidence.UNKNOWN.value),
            "evidence": xref.get("evidence"),
        })

    heuristic = any(fn["boundary_source"] != "symbols" for fn in functions) or stripped or not symbol_source
    caveats = [XREF_CAVEAT, CALLGRAPH_CAVEAT]
    if heuristic:
        caveats.append(STRIPPED_CAVEAT if stripped or not symbol_seeds else HEURISTIC_CAVEAT)

    return {
        "available": bool(ordered),
        "reason": None if ordered else NO_TEXT,
        "format": format,
        "instructions": [insn.to_dict() for insn in ordered],
        "disasm": [insn.rendered for insn in ordered],
        "functions": functions,
        "stack_reservations": stack_reservations(ordered),
        "xrefs": enriched_xrefs,
        "callgraph": {
            "nodes": sorted(nodes.values(), key=lambda node: (node["kind"], node["name"], node.get("address") or 0)),
            "edges": sorted(edges, key=lambda edge: (edge["caller_address"], edge["target"], edge["callee"])),
        },
        "stripped": bool(stripped),
        "function_boundaries_heuristic": heuristic,
        "evidence_kind": EvidenceKind.OBSERVED.value,
        "confidence": Confidence.CONFIRMED.value if symbol_source else Confidence.INFERRED.value,
        "caveats": caveats,
    }
