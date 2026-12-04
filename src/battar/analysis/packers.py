"""M3: pure packer/protector heuristics. No external tools, no I/O, no execution.

DIE/capa external-tool invocation (`run_diec`, `run_capa`, `shutil`, etc.)
is **not** here; external tool integration stays in `battar.py`/`integrations`
(M7). `diec_is_dotnet` / `diec_display_name` / `build_verdict` operate on an
already-parsed `diec_result` dict and are pure.
"""

from __future__ import annotations

import re
from collections import Counter

_DIEC_LINE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 /]*?)\s*:\s*(.+?)\s*$")

# Section-name signatures for common packers/protectors.
KNOWN_PACKER_SECTIONS = {
    "UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX", ".UPX0": "UPX", ".UPX1": "UPX",
    ".ASPACK": "ASPack", ".ADATA": "ASPack",
    ".PETITE": "Petite",
    ".THEMIDA": "Themida", ".TMDATA": "Themida", ".TMTHDR": "Themida",
    ".VMP0": "VMProtect", ".VMP1": "VMProtect", ".VMP2": "VMProtect",
    ".ENIGMA1": "Enigma Protector", ".ENIGMA2": "Enigma Protector",
    ".NSP0": "NsPack", ".NSP1": "NsPack", ".NSP2": "NsPack",
    ".MPRESS1": "MPRESS", ".MPRESS2": "MPRESS",
    "!EPACK": "EPack",
    ".PECOMPACT2": "PECompact",
    ".PACKED": "Generic packer",
}

BENIGN_NONSTANDARD_SECTIONS = {
    ".gopclntab", ".noptrdata", ".itablink", ".typelink", ".go.buildinfo",
    ".data.rel.ro", ".rustc", ".debug_gdb_scripts",
    ".didat", ".crt", ".gfids", ".00cfg", ".voltbl",
}

STANDARD_SECTION_NAMES = {
    ".text", ".data", ".rdata", ".rsrc", ".reloc", ".idata", ".edata",
    ".pdata", ".xdata", ".tls", ".bss", ".init", ".fini", ".plt", ".got",
    ".got.plt", ".dynamic", ".dynsym", ".dynstr", ".rodata", ".symtab",
    ".strtab", ".shstrtab", ".comment", ".note", ".interp", ".eh_frame",
    ".eh_frame_hdr", ".init_array", ".fini_array", ".hash", ".gnu.hash",
    ".gnu.version", ".gnu.version_r", ".rela.dyn", ".rela.plt",
}

ENTRY_POINT_SIGNATURES = [
    ("UPX", re.compile(rb"\x60\xbe.{4}\x8d\xbe.{4}\x57", re.DOTALL)),
    ("ASPack", re.compile(rb"\x60\xe8\x00{3}\x00", re.DOTALL)),
    ("PECompact", re.compile(rb"\xb8.{4}\x50\x64\xff\x35", re.DOTALL)),
    ("Generic packed stub (pushad+popad pattern)", re.compile(rb"\x60.{0,24}\x61", re.DOTALL)),
]

UNPACKER_STUB_IMPORTS = {
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
    "GetProcAddress", "VirtualAlloc", "VirtualAllocEx", "VirtualProtect",
    "VirtualFree", "ExitProcess", "GetModuleHandleA", "GetModuleHandleW",
}

RESOURCE_TYPE_NAMES = {
    1: "RT_CURSOR", 2: "RT_BITMAP", 3: "RT_ICON", 4: "RT_MENU",
    5: "RT_DIALOG", 6: "RT_STRING", 7: "RT_FONTDIR", 8: "RT_FONT",
    9: "RT_ACCELERATOR", 10: "RT_RCDATA", 11: "RT_MESSAGETABLE",
    12: "RT_GROUP_CURSOR", 14: "RT_GROUP_ICON", 16: "RT_VERSION",
    17: "RT_DLGINCLUDE", 19: "RT_PLUGPLAY", 20: "RT_VXD",
    21: "RT_ANICURSOR", 22: "RT_ANIICON", 23: "RT_HTML", 24: "RT_MANIFEST",
}
RESOURCE_TYPES_HIGH_ENTROPY_NORMAL = {1, 2, 3, 12, 14, 21, 22}


def diec_is_dotnet(diec_result) -> bool:
    if not diec_result:
        return False
    libs = " ".join(diec_result.get("libraries") or []).lower()
    return ".net" in libs or "mono" in libs


def diec_display_name(diec_result):
    if not diec_result:
        return None
    return diec_result.get("protector") or diec_result.get("packer") or None


def detect_packer(section_names, section_entropies, is_pe=False, import_count=None,
                  overall_entropy=None, has_sections=True):
    findings = []
    for raw_name in section_names:
        key = raw_name.strip("\x00").strip().upper()
        if key in KNOWN_PACKER_SECTIONS:
            findings.append(("HIGH", f"Section '{raw_name.strip(chr(0))}' matches known packer: "
                                     f"{KNOWN_PACKER_SECTIONS[key]}"))
    if section_entropies:
        max_name, max_val = max(section_entropies.items(), key=lambda x: x[1])
        if max_val >= 7.5:
            findings.append(("MEDIUM", f"Section '{max_name}' has very high entropy "
                                       f"({max_val:.2f}/8.0) — likely packed or encrypted"))
    if not is_pe and not has_sections and overall_entropy is not None:
        sev = "HIGH" if overall_entropy >= 7.0 else "MEDIUM"
        findings.append((sev, f"No section headers present and overall entropy is "
                              f"{overall_entropy:.2f}/8.0 — classic signature of a stripped/packed "
                              f"ELF (e.g. UPX strips the section table when packing)"))
    if is_pe and import_count is not None and import_count <= 3:
        findings.append(("MEDIUM", f"Only {import_count} imported function(s) total — the binary may "
                                   f"resolve APIs dynamically (LoadLibrary/GetProcAddress) to evade "
                                   f"static analysis"))
    return findings


def nonstandard_section_ratio(section_names) -> float:
    names = [n.strip("\x00").strip() for n in section_names if n.strip("\x00").strip()]
    if not names:
        return 0.0
    unusual = 0
    numbered = re.compile(r"^/\d+$")
    for n in names:
        low, up = n.lower(), n.upper()
        if low in STANDARD_SECTION_NAMES or low in BENIGN_NONSTANDARD_SECTIONS or up in KNOWN_PACKER_SECTIONS \
                or numbered.match(n):
            continue
        unusual += 1
    return unusual / len(names)


def build_verdict(diec_result, signals, kind="Packer/Protector"):
    diec_name = diec_display_name(diec_result)
    if diec_name:
        return {"name": diec_name, "confidence": 95, "band": "HIGH",
                "source": "diec", "signals": signals, "kind": kind}
    score = min(100, sum(w for w, _, _ in signals))
    named = [n for _, _, n in signals if n]
    name = Counter(named).most_common(1)[0][0] if named else None
    if score >= 70:
        band = "HIGH"
    elif score >= 35:
        band = "MEDIUM"
    elif score > 0:
        band = "LOW"
    else:
        band = "NONE"
    return {"name": name or ("Unknown" if score > 0 else None), "confidence": score,
            "band": band, "source": "heuristic", "signals": signals, "kind": kind}


def match_entry_point_signature(data):
    if not data:
        return None
    for name, pattern in ENTRY_POINT_SIGNATURES:
        if pattern.match(data):
            return name
    return None
