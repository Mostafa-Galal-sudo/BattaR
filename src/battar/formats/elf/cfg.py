"""ELF adapter for the pure disassembly / xref / call-graph layer."""

from __future__ import annotations

from typing import Any

from battar.analysis.disasm import (
    UNSUPPORTED_ARCHITECTURE,
    assemble_cfg,
    instruction_references_capstone,
    unavailable,
)
from battar.analysis.strings import extract_strings


def _arch_and_bits(elf) -> tuple[str, int, bool]:
    arch = str(getattr(elf, "arch", "") or "")
    bits = int(getattr(elf, "bits", 64) or 64)
    endian = str(getattr(elf, "endian", "little") or "little").lower()
    little_endian = not endian.startswith("big")
    return arch, bits, little_endian


def _text(elf) -> tuple[bytes, int]:
    try:
        sec = elf.get_section_by_name(".text")
        if sec is not None:
            return sec.data() or b"", int(sec.header.sh_addr or 0)
    except Exception:
        pass
    # Fallback: first allocated executable section.
    try:
        for sec in elf.iter_sections():
            try:
                flags = int(sec.header.get("sh_flags", 0) or 0)
            except Exception:
                flags = 0
            name = str(getattr(sec, "name", "") or "")
            if name == ".text" or flags & 0x4:
                return sec.data() or b"", int(sec.header.sh_addr or 0)
    except Exception:
        pass
    return b"", 0


def _string_addresses(elf, path, min_len=4) -> dict[int, str]:
    result = {}
    try:
        rows = extract_strings(path, min_len=min_len)
    except Exception:
        return result
    for offset, text in rows:
        try:
            address = int(elf.offset_to_vaddr(offset))
        except Exception:
            continue
        if address >= 0:
            result[address] = text
    return result


def _extra_targets(elf) -> dict[int, str]:
    targets = {}
    for attr in ("plt", "symbols", "got"):
        try:
            mapping = getattr(elf, attr) or {}
        except Exception:
            mapping = {}
        for name, address in mapping.items():
            try:
                address = int(address)
            except Exception:
                continue
            if address >= 0:
                targets.setdefault(address, str(name))
    return targets


def build_elf_cfg(elf, path=None, *, min_len=4, format="ELF") -> dict[str, Any]:
    """Build additive CFG/xref output for an already-open pwntools ELF object."""
    arch, bits, little_endian = _arch_and_bits(elf)
    text_data, text_base = _text(elf)
    if not text_data:
        result = unavailable("no executable .text section bytes available", format=format)
        result["stripped"] = bool(getattr(elf, "stripped", False))
        return result
    if not little_endian:
        return unavailable(UNSUPPORTED_ARCHITECTURE, format=format)

    references = instruction_references_capstone(
        text_data, text_base, bits=bits, arch=arch, little_endian=little_endian
    )
    if references is None:
        reason = UNSUPPORTED_ARCHITECTURE
        try:
            from capstone import Cs  # noqa: F401
        except Exception:
            reason = "capstone not installed; install the optional 'capstone' package"
        return unavailable(reason, format=format)

    symbol_functions = []
    try:
        for name, fn in (getattr(elf, "functions", {}) or {}).items():
            symbol_functions.append({
                "name": str(name),
                "address": int(getattr(fn, "address", 0) or 0),
                "size": int(getattr(fn, "size", 0) or 0),
            })
    except Exception:
        pass

    strings = _string_addresses(elf, path, min_len=min_len) if path else {}
    return assemble_cfg(
        _instructions_from_capstone(text_data, text_base, bits=bits, arch=arch, little_endian=little_endian),
        format=format,
        symbol_functions=symbol_functions,
        symbol_source=bool(symbol_functions),
        extra_targets=_extra_targets(elf),
        entry_point=int(getattr(elf, "entry", 0) or 0) or None,
        text_end=text_base + len(text_data),
        bits=bits,
        stripped=bool(getattr(elf, "stripped", False)) or not symbol_functions,
        references=references,
        string_addresses=strings,
    )


def _instructions_from_capstone(data, base, *, bits, arch, little_endian=True):
    from battar.analysis.disasm import Instruction

    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_MODE_LITTLE_ENDIAN, Cs
    except Exception:
        return []
    md = Cs(CS_ARCH_X86, (CS_MODE_64 if bits == 64 else CS_MODE_32) | CS_MODE_LITTLE_ENDIAN)
    md.skipdata = True
    md.detail = True
    try:
        return [
            Instruction(int(insn.address), str(insn.mnemonic), str(insn.op_str), int(insn.size), bytes(insn.bytes))
            for insn in md.disasm(bytes(data), int(base))
        ]
    except Exception:
        return []
