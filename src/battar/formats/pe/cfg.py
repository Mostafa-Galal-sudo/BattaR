"""PE adapter for disassembly + xrefs + call graph (read-only `pefile`)."""

from __future__ import annotations

from typing import Any

from battar.analysis.disasm import (
    UNSUPPORTED_ARCHITECTURE,
    Instruction,
    assemble_cfg,
    instruction_references_capstone,
    unavailable,
)
from battar.analysis.strings import extract_strings


def _image_base(pe) -> int:
    try:
        return int(pe.OPTIONAL_HEADER.ImageBase or 0)
    except Exception:
        return 0


def _arch_and_bits(pe) -> tuple[str, int, int, bool]:
    try:
        machine = int(pe.FILE_HEADER.Machine or 0)
    except Exception:
        machine = 0
    if machine == 0x14C:
        return "i386", 32, 32, True
    if machine == 0x8664:
        return "x86_64", 64, 64, True
    return "", 0, 0, False


def _section_name(sec) -> str:
    try:
        return sec.Name.rstrip(b"\x00").decode("utf-8", "replace")
    except Exception:
        return ""


def _text(pe) -> tuple[bytes, int]:
    image_base = _image_base(pe)
    try:
        sections = list(pe.sections)
    except Exception:
        sections = []
    # Prefer `.text`; fall back to any executable section. Bound to section
    # data that `pefile` can read; no malformed structure can run anything.
    for sec in sections:
        if _section_name(sec).lower() != ".text":
            continue
        try:
            raw = sec.get_data() or b""
            try:
                virtual_size = int(sec.Misc_VirtualSize or 0)
            except Exception:
                virtual_size = 0
            if virtual_size > 0:
                raw = raw[:virtual_size]
            return raw, image_base + int(sec.VirtualAddress or 0)
        except Exception:
            return b"", image_base
    for sec in sections:
        try:
            executable = bool(int(sec.Characteristics or 0) & 0x20000000)
        except Exception:
            executable = False
        if not executable:
            continue
        try:
            return sec.get_data() or b"", image_base + int(sec.VirtualAddress or 0)
        except Exception:
            continue
    return b"", image_base


def _string_addresses(pe, path, min_len=4) -> dict[int, str]:
    result = {}
    image_base = _image_base(pe)
    try:
        rows = extract_strings(path, min_len=min_len)
    except Exception:
        return result
    for offset, text in rows:
        try:
            rva = pe.get_rva_from_offset(offset)
        except Exception:
            continue
        if rva is not None and int(rva) >= 0:
            result[image_base + int(rva)] = text
    return result


def _extra_targets(pe) -> dict[int, str]:
    targets = {}
    image_base = _image_base(pe)
    # Imported targets may have no local disassembly; external IAT calls still
    # show external edges where the target address can be named.
    try:
        iat = getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []
        for dll in iat:
            for imp in getattr(dll, "imports", []) or []:
                try:
                    address = int(imp.address or 0)
                except Exception:
                    continue
                name = imp.name.decode("utf-8", "replace") if isinstance(imp.name, bytes) else imp.name
                if address >= 0 and name:
                    targets[address] = name
                elif address >= 0:
                    targets[address] = f"ordinal_{imp.ordinal}"
    except Exception:
        pass
    try:
        for exp in getattr(pe.DIRECTORY_ENTRY_EXPORT, "symbols", []) or []:
            try:
                address = image_base + int(exp.address or 0)
            except Exception:
                continue
            name = exp.name.decode("utf-8", "replace") if isinstance(exp.name, bytes) else exp.name
            if address >= 0 and name:
                targets.setdefault(address, name)
            elif address >= 0:
                targets.setdefault(address, f"ordinal_{exp.ordinal}")
    except Exception:
        pass
    return targets


def _symbol_functions(pe) -> list[dict[str, Any]]:
    """Symbol/export-seeded boundaries; COFF symbol tables aren't assumed."""
    image_base = _image_base(pe)
    functions = []
    try:
        exports = getattr(pe.DIRECTORY_ENTRY_EXPORT, "symbols", []) or []
    except Exception:
        exports = []
    for exp in exports:
        try:
            address = image_base + int(exp.address or 0)
        except Exception:
            continue
        name = exp.name.decode("utf-8", "replace") if isinstance(exp.name, bytes) else exp.name
        if address <= 0:
            continue
        functions.append({
            "name": name or f"ordinal_{exp.ordinal}",
            "address": address,
            "size": 0,
        })
    return functions


def _capstone_instructions(data, base, *, bits, arch) -> list[Instruction]:
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_MODE_LITTLE_ENDIAN, Cs
        md = Cs(CS_ARCH_X86, (CS_MODE_64 if bits == 64 else CS_MODE_32) | CS_MODE_LITTLE_ENDIAN)
        md.skipdata = True
        md.detail = True
        return [
            Instruction(int(insn.address), str(insn.mnemonic), str(insn.op_str), int(insn.size), bytes(insn.bytes))
            for insn in md.disasm(bytes(data), int(base))
        ]
    except Exception:
        return []


def build_pe_cfg(pe, path=None, *, min_len=4, format="PE") -> dict[str, Any]:
    """Build additive CFG/xref output for an already-open `pefile.PE` object."""
    arch, bits, _address_bits, supported = _arch_and_bits(pe)
    if not supported:
        return unavailable(UNSUPPORTED_ARCHITECTURE, format=format)
    text_data, text_base = _text(pe)
    if not text_data:
        return unavailable("no executable .text section bytes available", format=format)

    references = instruction_references_capstone(text_data, text_base, bits=bits, arch=arch, little_endian=True)
    if references is None:
        reason = UNSUPPORTED_ARCHITECTURE
        try:
            from capstone import Cs  # noqa: F401
        except Exception:
            reason = "capstone not installed; install the optional 'capstone' package"
        return unavailable(reason, format=format)

    symbol_functions = _symbol_functions(pe)
    return assemble_cfg(
        _capstone_instructions(text_data, text_base, bits=bits, arch=arch),
        format=format,
        symbol_functions=symbol_functions,
        symbol_source=bool(symbol_functions),
        extra_targets=_extra_targets(pe),
        entry_point=(
            image_base + int(pe.OPTIONAL_HEADER.AddressOfEntryPoint or 0)
            if (image_base := _image_base(pe)) is not None else None
        ) or None,
        text_end=text_base + len(text_data),
        bits=bits,
        stripped=not symbol_functions,
        references=references,
        string_addresses=_string_addresses(pe, path, min_len=min_len) if path else {},
    )
