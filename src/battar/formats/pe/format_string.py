"""PE adapter for static printf-family format-string call-site analysis."""

from __future__ import annotations

from typing import Any

from battar.analysis.disasm import instruction_references_capstone
from battar.analysis.format_string import _call_name, format_string_report
from battar.formats.pe.cfg import _arch_and_bits, _capstone_instructions, _extra_targets, _text


def build_pe_format_string(pe, *, format="PE") -> dict[str, Any]:
    arch, bits, _address_bits, supported = _arch_and_bits(pe)
    if not supported or bits not in (32, 64):
        return format_string_report([], {}, bits=bits or 64, format=format) | {"reason": "unsupported architecture"}
    text_data, text_base = _text(pe)
    if not text_data:
        return format_string_report([], {}, bits=bits, format=format) | {"reason": "no executable .text bytes"}

    instructions = _capstone_instructions(text_data, text_base, bits=bits, arch=arch)
    references = instruction_references_capstone(text_data, text_base, bits=bits, arch=arch, little_endian=True)
    if references is None:
        return format_string_report([], {}, bits=bits, format=format) | {"reason": "capstone unavailable"}

    printf_targets = {
        address: name
        for address, name in _extra_targets(pe).items()
        if _call_name(name)
    }
    return format_string_report(
        instructions,
        printf_targets,
        bits=bits,
        references=references,
        format=format,
    )
