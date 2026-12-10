"""ELF adapter for static format-string call-site analysis."""

from __future__ import annotations

from typing import Any

from battar.analysis.disasm import instruction_references_capstone
from battar.analysis.format_string import _call_name, format_string_report
from battar.formats.elf.cfg import _arch_and_bits, _instructions_from_capstone, _text


def _printf_targets(elf) -> dict[int, str]:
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
            if address >= 0 and _call_name(str(name)):
                targets[address] = str(name)
    return targets


def build_elf_format_string(elf, *, format="ELF") -> dict[str, Any]:
    arch, bits, little_endian = _arch_and_bits(elf)
    text_data, text_base = _text(elf)
    if not text_data:
        return format_string_report([], {}, bits=bits or 64, format=format) | {"reason": "no executable .text bytes"}
    if not little_endian or bits not in (32, 64):
        return format_string_report([], {}, bits=bits or 64, format=format) | {"reason": "unsupported architecture"}

    instructions = _instructions_from_capstone(text_data, text_base, bits=bits, arch=arch, little_endian=little_endian)
    references = instruction_references_capstone(text_data, text_base, bits=bits, arch=arch, little_endian=little_endian)
    if references is None:
        return format_string_report([], {}, bits=bits, format=format) | {"reason": "capstone unavailable"}

    return format_string_report(
        instructions,
        _printf_targets(elf),
        bits=bits,
        references=references,
        format=format,
    )
