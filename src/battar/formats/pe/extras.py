"""PE format helpers: .NET detection, overlay, TLS, resource, entry checks.

Moved verbatim out of the compatibility entry point; ``battar.py`` re-exports
these names. Read-only; nothing here executes any target.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess

from battar.analysis.entropy import shannon_entropy
from battar.analysis.packers import (
    RESOURCE_TYPE_NAMES,
    RESOURCE_TYPES_HIGH_ENTROPY_NORMAL,
    diec_is_dotnet,
)

logger = logging.getLogger("battar")


def pe_is_dotnet(pe, diec_result=None, path=None):
    """CLR/.NET check with three independent fallbacks, since a protector
    (e.g. Confuser) can tamper with the optional header in ways that make
    pefile fail to auto-populate DIRECTORY_ENTRY_COM_DESCRIPTOR even though
    the file genuinely is a .NET assembly:
      1. pefile's normal parsed attribute (works for untampered files)
      2. the raw COM-descriptor data-directory entry (index 14) checked by
         hand — survives a shrunk NumberOfRvaAndSizes or other quirks that
         stop pefile from building the attribute
      3. diec's opinion, if it ran
      4. `file`/libmagic's opinion (path given) — this is what caught it
         when the other three missed a Confuser-protected sample: `file`
         reported '... Mono/.Net assembly' straight from its own signature
         database, independent of anything pefile parses
    """
    if hasattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR"):
        return True
    try:
        dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(dd) > 14 and dd[14].VirtualAddress and dd[14].Size:
            return True
    except Exception:
        pass
    if diec_is_dotnet(diec_result):
        return True
    if path:
        try:
            out = subprocess.run(["file", path], capture_output=True, text=True, timeout=5).stdout
            if re.search(r"mono|\.net", out, re.IGNORECASE):
                return True
        except Exception:
            pass
    return False


def pe_entry_point_bytes(pe, n=32):
    try:
        rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        return pe.get_data(rva, n)
    except Exception:
        return None


# `match_entry_point_signature` extracted to `src/battar/analysis/packers.py`.

def pe_section_perms(sec):
    r = bool(sec.IMAGE_SCN_MEM_READ)
    w = bool(sec.IMAGE_SCN_MEM_WRITE)
    x = bool(sec.IMAGE_SCN_MEM_EXECUTE)
    return r, w, x


def pe_overlay_info(path, pe):
    """Bytes appended after the last section AND after any Authenticode
    certificate table / COFF symbol table — i.e. data the PE format doesn't
    account for at all. A large unexplained overlay is a classic
    self-extracting-dropper / trojanized-installer technique. Legitimate
    non-stripped MinGW/MSVC debug builds routinely carry a COFF symbol
    table appended after the last section — that's excluded here so it
    isn't mistaken for a dropper payload. Returns (overlay_size, cert_present)."""
    try:
        file_size = os.path.getsize(path)
        end_of_sections = max((s.PointerToRawData + s.SizeOfRawData) for s in pe.sections)
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]  # IMAGE_DIRECTORY_ENTRY_SECURITY
        cert_present = bool(sec_dir.VirtualAddress and sec_dir.Size)
        # For this one directory entry, VirtualAddress is actually a raw
        # file offset (PE spec special-case), not an RVA.
        end_of_known = max(end_of_sections, sec_dir.VirtualAddress + sec_dir.Size) if cert_present else end_of_sections

        sym_ptr = pe.FILE_HEADER.PointerToSymbolTable
        num_syms = pe.FILE_HEADER.NumberOfSymbols
        if sym_ptr and num_syms:
            # 18-byte fixed-size symbol records, followed by a 4-byte string
            # table length field (itself included in that length).
            sym_table_end = sym_ptr + num_syms * 18
            try:
                str_table_len = int.from_bytes(open(path, "rb").read()[sym_table_end:sym_table_end + 4] or b"\x00\x00\x00\x00", "little")
            except Exception:
                logger.debug("COFF symbol-table length unreadable in %s", path, exc_info=True)
                str_table_len = 0
            end_of_known = max(end_of_known, sym_table_end + max(str_table_len, 4))

        overlay = max(0, file_size - end_of_known)
        return overlay, cert_present
    except Exception:
        logger.debug("overlay computation failed for %s", path, exc_info=True)
        return 0, False


def pe_tls_callback_count(pe):
    """Number of TLS callbacks registered (0 if no TLS directory). Executing
    before the real entry point, these are a common anti-debug/anti-analysis
    spot for packers and protectors — currently invisible to this tool."""
    if not hasattr(pe, "DIRECTORY_ENTRY_TLS"):
        return 0
    try:
        tls = pe.DIRECTORY_ENTRY_TLS.struct
        cb_va = tls.AddressOfCallBacks
        if not cb_va:
            return 0
        is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B
        ptr_size = 8 if is_64 else 4
        base = pe.OPTIONAL_HEADER.ImageBase
        rva = cb_va - base
        count = 0
        for i in range(64):  # sane upper bound, real lists are tiny
            raw = pe.get_data(rva + i * ptr_size, ptr_size)
            val = int.from_bytes(raw, "little")
            if val == 0:
                break
            count += 1
        return count
    except Exception:
        return 0


def pe_resource_scan(pe):
    """Walk the resource tree (Type -> Name -> Language -> leaf data) and
    flag entries whose entropy is high AND whose type isn't one where high
    entropy is normal (icons/bitmaps/cursors are already-compressed image
    data — flagging those as 'packed' is a common false positive). Also
    reports whether a VERSION resource exists at all, since legitimate
    signed software usually carries one and malware/packed samples often
    don't."""
    suspicious = []
    has_version = False
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return suspicious, has_version

    try:
        for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            type_id = res_type.struct.Id if res_type.name is None else None
            type_name = RESOURCE_TYPE_NAMES.get(type_id, str(res_type.name) if res_type.name else f"ID_{type_id}")
            if type_id == 16:
                has_version = True
            if not hasattr(res_type, "directory"):
                continue
            for res_name in res_type.directory.entries:
                if not hasattr(res_name, "directory"):
                    continue
                for res_lang in res_name.directory.entries:
                    data_entry = getattr(res_lang, "data", None)
                    if not data_entry:
                        continue
                    try:
                        raw = pe.get_data(data_entry.struct.OffsetToData, data_entry.struct.Size)
                    except Exception:
                        continue
                    if not raw:
                        continue
                    ent = shannon_entropy(raw)
                    if ent >= 7.5 and type_id not in RESOURCE_TYPES_HIGH_ENTROPY_NORMAL:
                        suspicious.append((type_name, ent, len(raw)))
    except Exception:
        pass
    return suspicious, has_version
