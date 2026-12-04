#!/usr/bin/env python3
"""Deterministic synthetic test-fixture builder for BattaR.

Every fixture in this directory is generated here from literal bytes. No
fixture is downloaded, copied from the internet, or produced by a compiler,
so there is no question about provenance and nothing executable-by-accident
is ever committed.

Design rules
------------
* stdlib only -- this must run on a bare interpreter.
* byte-for-byte deterministic -- rebuilding produces identical hashes, which
  is asserted in ``tests/unit/test_fixtures.py``.
* structurally *honest* -- an ELF/PE here is a real ELF/PE as far as the
  header tables go, but it is **not** a runnable program. Some fixtures are
  deliberately labelled "packed-like": they merely carry packer-shaped
  section names / entropy, they are not packed executables.
* no fixture is ever meant to be executed. The test suite forbids execution.

Usage
-----
    python tests/fixtures/build_fixtures.py            # build all
    python tests/fixtures/build_fixtures.py --verify   # rebuild + compare hashes
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

FIXTURE_DIR = Path(__file__).resolve().parent

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _align(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) // alignment * alignment


def _high_entropy(seed: bytes, size: int) -> bytes:
    """Deterministic pseudo-random bytes with near-8.0 entropy, no RNG state."""
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(seed + counter.to_bytes(4, "little")).digest()
        counter += 1
    return bytes(out[:size])


def _strtab(names: list[str]) -> tuple[bytes, dict[str, int]]:
    blob = bytearray(b"\x00")
    offsets: dict[str, int] = {}
    for name in names:
        if name in offsets:
            continue
        offsets[name] = len(blob)
        blob += name.encode("ascii") + b"\x00"
    return bytes(blob), offsets


# ---------------------------------------------------------------------------
# ELF
# ---------------------------------------------------------------------------

EHDR_SIZE = {32: 52, 64: 64}
PHDR_SIZE = {32: 32, 64: 56}
SHDR_SIZE = {32: 40, 64: 64}
SYM_SIZE = {32: 16, 64: 24}

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

STB_LOCAL = 0
STB_GLOBAL = 1
STT_FUNC = 2
STT_OBJECT = 1

DT_NULL = 0
DT_BIND_NOW = 24

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

ELF_BASE = 0x400000

# A tiny "code" blob that contains real ROP-gadget byte patterns so the
# gadget scanner has something deterministic to find.
DEFAULT_TEXT = (
    b"\x55\x48\x89\xe5"                          # push rbp; mov rbp, rsp
    + b"\x90" * 4                                # nop padding
    + b"\x5f\xc3"                                # pop rdi; ret        @ +0x08
    + b"\x90" * 2
    + b"\x5e\x5a\xc3"                            # pop rsi; pop rdx; ret
    + b"\x90" * 2
    + b"\x58\xc3"                                # pop rax; ret
    + b"\x90" * 2
    + b"\x0f\x05\xc3"                            # syscall; ret
    + b"\x90" * 2
    + b"\x5f\x5e\x5a\xc3"                        # pop rdi; pop rsi; pop rdx; ret
    + b"\xc3"                                    # ret
    + b"\xc9\xc3"                                # leave; ret
)

DEFAULT_RODATA = b"Hello from a synthetic fixture\x00/bin/sh\x00"

DEFAULT_SYMBOLS = [
    ("main", 0x00, 0x10),
    ("vulnerable", 0x10, 0x10),
    ("win", 0x20, 0x10),
]


def build_elf(
    *,
    bits: int = 64,
    text: bytes = DEFAULT_TEXT,
    data: bytes = b"\x01\x02\x03\x04" * 8,
    rodata: bytes = DEFAULT_RODATA,
    comment: bytes = b"GCC: (synthetic fixture) 12.2.0",
    symbols: list[tuple[str, int, int]] = DEFAULT_SYMBOLS,
    extra_symbols: list[tuple[str, int, int]] = (),
    stack_exec: bool = False,
    relro: str = "partial",
    bind_now: bool = False,
    with_sections: bool = True,
    stripped: bool = False,
    etype: int = 2,
) -> bytes:
    """Build a minimal, structurally valid ELF image.

    ``relro`` is one of ``none`` / ``partial`` / ``full``. ``full`` requires
    ``bind_now=True`` so a ``DT_BIND_NOW`` entry exists (that is what makes
    pwntools report "Full"). ``stripped`` drops ``.symtab``/``.strtab``.
    """
    if bits not in (32, 64):
        raise ValueError("bits must be 32 or 64")
    if relro not in ("none", "partial", "full"):
        raise ValueError("relro must be none/partial/full")

    machine = 0x3E if bits == 64 else 0x03
    ehsize = EHDR_SIZE[bits]
    phentsize = PHDR_SIZE[bits]
    shentsize = SHDR_SIZE[bits]
    symsize = SYM_SIZE[bits]

    want_dynamic = bind_now
    phnum = 2 + (1 if relro != "none" else 0) + (1 if want_dynamic else 0)
    phoff = ehsize

    # ---- declare sections (name, type, flags, size-or-bytes) -------------
    # Sizes are fixed up front so offsets can be assigned before any address
    # is known; symtab depends on addresses so it is produced later.
    sym_names = [s[0] for s in ([] if stripped else list(symbols) + list(extra_symbols))]
    sym_count = 0 if stripped else 1 + len(sym_names)
    strtab_bytes, strtab_offsets = _strtab(sym_names) if not stripped else (b"\x00", {})

    dynamic_size = (8 if bits == 64 else 4) * (2 if bind_now else 1)
    fixed = [
        (".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text),
        (".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, data),
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata),
    ]
    if want_dynamic:
        # A .dynamic section without a valid sh_link to a string table makes
        # elftools assert while iterating tags, so .dynstr is mandatory here.
        fixed += [
            (".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, b"\x00" * dynamic_size),
            (".dynstr", SHT_STRTAB, SHF_ALLOC, b"\x00"),
        ]
    fixed.append((".comment", SHT_PROGBITS, 0, comment))
    if not stripped:
        fixed.append((".symtab", SHT_SYMTAB, 0, b"\x00" * (symsize * sym_count)))
        fixed.append((".strtab", SHT_STRTAB, 0, strtab_bytes))

    names = [".text", ".data", ".rodata"]
    if want_dynamic:
        names += [".dynamic", ".dynstr"]
    names += [".comment"]
    if not stripped:
        names += [".symtab", ".strtab"]
    names += [".shstrtab"]
    shstrtab, shstr_offsets = _strtab(names)
    fixed.append((".shstrtab", SHT_STRTAB, 0, shstrtab))

    # ---- assign file offsets -------------------------------------------
    cursor = phoff + phnum * phentsize
    layout: list[dict] = []
    for name, sh_type, flags, blob in fixed:
        cursor = _align(cursor, 8)
        layout.append(
            {
                "name": name,
                "type": sh_type,
                "flags": flags,
                "offset": cursor,
                "size": len(blob),
                "blob": blob,
            }
        )
        cursor += len(blob)

    shoff = _align(cursor, 8)
    if with_sections:
        shnum = 1 + len(fixed)
        filesize = shoff + shnum * shentsize
    else:
        shnum = 0
        filesize = shoff

    by_name = {s["name"]: s for s in layout}
    sec_index = {s["name"]: i + 1 for i, s in enumerate(layout)}
    text_off = by_name[".text"]["offset"]
    entry = ELF_BASE + text_off

    # ---- build real .symtab now that addresses are known ----------------
    if not stripped:
        # index 0 is the mandatory all-zero null symbol
        symtab = bytearray(symsize)
        for name, value_off, size in list(symbols) + list(extra_symbols):
            st_name = strtab_offsets[name]
            st_value = ELF_BASE + text_off + value_off
            st_info = (STB_GLOBAL << 4) | STT_FUNC
            if bits == 64:
                symtab += struct.pack("<IBBHQQ", st_name, st_info, 0, 1, st_value, size)
            else:
                symtab += struct.pack("<IIIBBH", st_name, st_value, size, st_info, 0, 1)
        by_name[".symtab"]["blob"] = bytes(symtab)
        assert len(by_name[".symtab"]["blob"]) == by_name[".symtab"]["size"]

    if want_dynamic:
        dt_size = "Q" if bits == 64 else "I"
        dyn = struct.pack(f"<{dt_size}{dt_size}", DT_BIND_NOW, 0) + struct.pack(
            f"<{dt_size}{dt_size}", DT_NULL, 0
        )
        by_name[".dynamic"]["blob"] = dyn

    # ---- assemble body ---------------------------------------------------
    body = bytearray(filesize)
    for sec in layout:
        body[sec["offset"]: sec["offset"] + len(sec["blob"])] = sec["blob"]

    # ---- program headers -------------------------------------------------
    load_flags = PF_R | PF_W | PF_X
    phdrs = [
        (PT_LOAD, load_flags, 0, ELF_BASE, ELF_BASE, filesize, filesize, 0x1000),
        (
            PT_GNU_STACK,
            PF_R | PF_W | PF_X if stack_exec else PF_R | PF_W,
            0, 0, 0, 0, 0, 0x10,
        ),
    ]
    if relro != "none":
        relro_sec = by_name[".dynamic"] if want_dynamic else by_name[".data"]
        phdrs.append(
            (
                PT_GNU_RELRO,
                PF_R,
                relro_sec["offset"],
                ELF_BASE + relro_sec["offset"],
                ELF_BASE + relro_sec["offset"],
                relro_sec["size"],
                relro_sec["size"],
                0x1,
            )
        )
    if want_dynamic:
        dyn = by_name[".dynamic"]
        phdrs.append(
            (
                PT_DYNAMIC,
                PF_R | PF_W,
                dyn["offset"],
                ELF_BASE + dyn["offset"],
                ELF_BASE + dyn["offset"],
                dyn["size"],
                dyn["size"],
                0x8,
            )
        )

    if bits == 64:
        for p in phdrs:
            body[phoff:phoff + phentsize] = struct.pack(
                "<IIQQQQQQ", p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]
            )
            phoff += phentsize
    else:
        for p in phdrs:
            body[phoff:phoff + phentsize] = struct.pack(
                "<IIIIIIII", p[0], p[2], p[3], p[4], p[5], p[6], p[1], p[7]
            )
            phoff += phentsize

    # ---- section headers -------------------------------------------------
    if with_sections:
        shnum = 1 + len(fixed)
        shoff_cur = shoff
        # NULL section header
        body[shoff_cur: shoff_cur + shentsize] = b"\x00" * shentsize
        shoff_cur += shentsize
        for index, sec in enumerate(layout, start=1):
            sh_name = shstr_offsets[sec["name"]]
            link = 0
            info = 0
            entsize = 0
            if sec["type"] == SHT_SYMTAB:
                link = sec_index[".strtab"]
                info = 1
                entsize = symsize
            elif sec["type"] == SHT_DYNAMIC:
                link = sec_index[".dynstr"]
            sh_addr = ELF_BASE + sec["offset"] if sec["flags"] & SHF_ALLOC else 0
            if bits == 64:
                packed = struct.pack(
                    "<IIQQQQIIQQ",
                    sh_name, sec["type"], sec["flags"], sh_addr, sec["offset"],
                    sec["size"], link, info, 8, entsize,
                )
            else:
                packed = struct.pack(
                    "<IIIIIIIIII",
                    sh_name, sec["type"], sec["flags"], sh_addr, sec["offset"],
                    sec["size"], link, info, 8, entsize,
                )
            body[shoff_cur: shoff_cur + shentsize] = packed
            shoff_cur += shentsize
        shstrndx = sec_index[".shstrtab"]
    else:
        shnum = 0
        shoff = 0
        shstrndx = 0

    # ---- ELF header ------------------------------------------------------
    ident = bytearray(16)
    ident[0:4] = b"\x7fELF"
    ident[4] = 2 if bits == 64 else 1          # EI_CLASS
    ident[5] = 1                               # EI_DATA = little endian
    ident[6] = 1                               # EI_VERSION
    ident[7] = 0                               # EI_OSABI = System V
    if bits == 64:
        header = struct.pack(
            "<16sHHIQQQIHHHHHH",
            bytes(ident), etype, machine, 1, entry, ehsize, shoff, 0,
            ehsize, phentsize, phnum, shentsize, shnum, shstrndx,
        )
    else:
        header = struct.pack(
            "<16sHHIIIIIHHHHHH",
            bytes(ident), etype, machine, 1, entry, ehsize, shoff, 0,
            ehsize, phentsize, phnum, shentsize, shnum, shstrndx,
        )
    assert len(header) == ehsize
    body[0:ehsize] = header
    return bytes(body)


# ---------------------------------------------------------------------------
# PE
# ---------------------------------------------------------------------------

SA = 0x1000          # SectionAlignment
FA = 0x200           # FileAlignment

SCN_CNT_CODE = 0x00000020
SCN_CNT_INITIALIZED_DATA = 0x00000040
SCN_MEM_DISCARDABLE = 0x02000000
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000

RT_VERSION = 16
RT_RCDATA = 10


def _resource_section(resources: list[tuple[int, int, bytes]]):
    """Return a ``builder(rva) -> bytes`` for a 3-level resource tree.

    Level 1 = type id, level 2 = name id, level 3 = language (0x409), whose
    entry points at an IMAGE_RESOURCE_DATA_ENTRY.
    """
    grouped: dict[int, list[tuple[int, bytes]]] = {}
    for type_id, name_id, payload in resources:
        grouped.setdefault(type_id, []).append((name_id, payload))

    lang_id = 0x409

    root_size = 16 + 8 * len(grouped)
    pos = root_size
    type_off: dict[int, int] = {}
    for type_id, items in grouped.items():
        type_off[type_id] = pos
        pos += 16 + 8 * len(items)
    name_off: dict[tuple[int, int], int] = {}
    for type_id, items in grouped.items():
        for name_id, _payload in items:
            name_off[(type_id, name_id)] = pos
            pos += 16 + 8 * 1
    entry_off: dict[tuple[int, int], int] = {}
    for type_id, items in grouped.items():
        for name_id, _payload in items:
            entry_off[(type_id, name_id)] = pos
            pos += 16
    pos = _align(pos, 8)
    blob_off: dict[tuple[int, int], int] = {}
    for type_id, items in grouped.items():
        for name_id, payload in items:
            blob_off[(type_id, name_id)] = pos
            pos += _align(len(payload), 8)
    total = pos

    def builder(rva: int) -> bytes:
        out = bytearray(total)

        def put_dir(offset: int, entries: list[tuple[int, int, bool]]) -> None:
            struct.pack_into("<IIHHHH", out, offset, 0, 0, 0, 0, 0, len(entries))
            cursor = offset + 16
            for entry_id, target, is_dir in entries:
                struct.pack_into(
                    "<II", out, cursor, entry_id, target | (0x80000000 if is_dir else 0)
                )
                cursor += 8

        put_dir(0, [(t, type_off[t], True) for t in grouped])
        for type_id, items in grouped.items():
            put_dir(type_off[type_id], [(n, name_off[(type_id, n)], True) for n, _ in items])
        for type_id, items in grouped.items():
            for name_id, _ in items:
                put_dir(name_off[(type_id, name_id)], [(lang_id, entry_off[(type_id, name_id)], False)])
        for type_id, items in grouped.items():
            for name_id, payload in items:
                struct.pack_into(
                    "<IIII", out, entry_off[(type_id, name_id)],
                    rva + blob_off[(type_id, name_id)], len(payload), 0, 0,
                )
                start = blob_off[(type_id, name_id)]
                out[start:start + len(payload)] = payload
        return bytes(out)

    return builder, total


def _tls_section(count: int, bits: int, image_base: int, text_rva: int):
    ptr = 8 if bits == 64 else 4
    dir_size = 40 if bits == 64 else 24
    total = dir_size + ptr * (count + 1)

    def builder(rva: int) -> bytes:
        out = bytearray(total)
        cb_rva = rva + dir_size
        if bits == 64:
            struct.pack_into(
                "<QQQQII", out, 0, 0, 0, 0, image_base + cb_rva, 0, 0
            )
        else:
            struct.pack_into(
                "<IIIIII", out, 0, 0, 0, 0, image_base + cb_rva, 0, 0
            )
        for i in range(count):
            struct.pack_into("<Q" if bits == 64 else "<I", out, dir_size + i * ptr,
                             image_base + text_rva + i * 0x10)
        # trailing zero terminator is already present
        return bytes(out)

    return builder, total


CLR_HEADER_SIZE = 72


def _clr_header() -> bytes:
    # cb, MajorRuntimeVersion, MinorRuntimeVersion, MetaData(VA,Size), Flags,
    # EntryPointToken, Resources(VA,Size), StrongName(VA,Size),
    # CodeManagerTable(VA,Size), VTableFixups(VA,Size),
    # ExportAddressTableJumps(VA,Size), ManagedNativeHeader(VA,Size)
    return struct.pack(
        "<IHH" + "I" * 16,
        CLR_HEADER_SIZE, 2, 5,
        0, 0, 1, 0x06000001,
        *([0] * 12),
    )


def build_pe(
    *,
    bits: int = 64,
    text: bytes | None = None,
    rdata: bytes | None = None,
    data: bytes = b"PE synthetic fixture data\x00",
    dll_characteristics: int = 0,
    subsystem: int = 3,
    overlay: bytes = b"",
    certificate: bytes = b"",
    tls_callbacks: int = 0,
    resources: list[tuple[int, int, bytes]] | None = None,
    is_dotnet: bool = False,
    image_base: int = 0x400000,
    ep_offset: int = 0,
) -> bytes:
    """Build a minimal, pefile-parseable PE32/PE32+ image."""
    if bits not in (32, 64):
        raise ValueError("bits must be 32 or 64")

    text = text if text is not None else DEFAULT_TEXT + b"\xC3"
    rdata = rdata if rdata is not None else b"".join(
        [b"synthetic rdata\x00", b"/bin/sh\x00", b"http://example.invalid/x\x00"]
    )
    machine = 0x8664 if bits == 64 else 0x14C
    opt_size = 240 if bits == 64 else 224

    specs: list[tuple[str, int, bytes | object, int]] = [
        (".text", 0, text, SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ),
        (".rdata", 0, rdata, SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ),
        (".data", 0, data, SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE),
    ]

    tls_builder = None
    if tls_callbacks:
        tls_builder, tls_len = _tls_section(tls_callbacks, bits, image_base, SA)
        specs.append((".tls", tls_len, tls_builder, SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE))

    rs = None
    if resources:
        rs, rs_len = _resource_section(resources)
        specs.append((".rsrc", rs_len, rs, SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ))

    if is_dotnet:
        specs.append((".clr", CLR_HEADER_SIZE, _clr_header(),
                      SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ))

    size_of_headers = _align(0x80 + 4 + 20 + opt_size + 40 * len(specs), FA)

    # pass 1: lengths (builders are called with rva=0 only to size them)
    lengths = []
    for _name, declared, blob, _chars in specs:
        if callable(blob):
            lengths.append(len(blob(0)))
        else:
            lengths.append(len(blob) if declared == 0 else declared)

    # assign RVAs and raw offsets
    rva = SA
    raw = size_of_headers
    placed = []
    for (name, _declared, _blob, chars), length in zip(specs, lengths):
        placed.append({
            "name": name,
            "rva": rva,
            "vsize": length,
            "raw": raw,
            "rawsize": _align(length, FA),
            "chars": chars,
        })
        rva = _align(rva + length, SA)
        raw += _align(length, FA)

    size_of_image = _align(rva, SA)
    last = placed[-1]
    end_of_sections = last["raw"] + last["rawsize"]

    by_name = {s["name"]: s for s in placed}

    # pass 2: real contents
    contents: dict[str, bytes] = {}
    for (name, _declared, blob, _chars) in specs:
        section = by_name[name]
        contents[name] = blob(section["rva"]) if callable(blob) else blob

    # data directories
    dirs = [(0, 0)] * 16
    if resources:
        dirs[2] = (by_name[".rsrc"]["rva"], by_name[".rsrc"]["vsize"])
    if tls_callbacks:
        dirs[9] = (by_name[".tls"]["rva"], by_name[".tls"]["vsize"])
    if is_dotnet:
        dirs[14] = (by_name[".clr"]["rva"], CLR_HEADER_SIZE)

    body = bytearray(size_of_headers)
    for section in placed:
        blob = contents[section["name"]]
        # Slice assignment past the end of a bytearray *appends* rather than
        # writing at the offset, so grow the buffer to the target raw offset
        # first. Without this the sections silently concatenate.
        needed = section["raw"] + len(blob)
        if len(body) < needed:
            body.extend(b"\x00" * (needed - len(body)))
        body[section["raw"]: section["raw"] + len(blob)] = blob

    # append any trailing raw padding so offsets line up with sizes
    if len(body) < end_of_sections:
        body.extend(b"\x00" * (end_of_sections - len(body)))

    cert_offset = len(body) if certificate else 0
    if certificate:
        dirs[4] = (cert_offset, len(certificate))
        body.extend(certificate)
    if overlay:
        body.extend(overlay)

    # ---- DOS header ----
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<H", dos, 0x02, 0x90)        # e_cblp
    struct.pack_into("<H", dos, 0x04, 0x03)        # e_cp
    struct.pack_into("<H", dos, 0x18, 0x40)        # e_lfarlc
    struct.pack_into("<I", dos, 0x3C, 0x80)        # e_lfanew
    body[0:0x80] = dos

    # ---- COFF header ----
    coff = struct.pack(
        "<HHIIIHH",
        machine, len(placed), 0, 0, 0, opt_size, 0x0102 if bits == 32 else 0x0022,
    )

    entry_rva = by_name[".text"]["rva"] + ep_offset
    size_of_code = sum(_align(s["vsize"], FA) for s in placed if s["chars"] & SCN_CNT_CODE) or _align(by_name[".text"]["vsize"], FA)
    size_of_init = sum(_align(s["vsize"], FA) for s in placed
                       if s["chars"] & SCN_CNT_INITIALIZED_DATA)

    if bits == 64:
        opt = struct.pack(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            0x20B, 14, 0,                             # magic, linker ver major/minor
            size_of_code, size_of_init, 0,
            entry_rva, by_name[".text"]["rva"],       # EP, BaseOfCode
            image_base, SA, FA,
            6, 0, 0, 0, 6, 0,                         # OS/image/subsystem versions
            0, size_of_image, size_of_headers, 0,
            subsystem, dll_characteristics,
            0x100000, 0x1000, 0x100000, 0x1000,
            0, 16,
        )
    else:
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x10B, 14, 0,
            size_of_code, size_of_init, 0,
            entry_rva, by_name[".text"]["rva"],
            by_name[".data"]["rva"],                  # BaseOfData
            image_base, SA, FA,
            6, 0, 0, 0, 6, 0,
            0, size_of_image, size_of_headers, 0,
            subsystem, dll_characteristics,
            0x100000, 0x1000, 0x100000, 0x1000,
            0, 16,
        )
    assert len(opt) == opt_size - 128, (len(opt), opt_size)
    opt += b"".join(struct.pack("<II", va, size) for va, size in dirs)
    assert len(opt) == opt_size

    # ---- section table ----
    section_table = bytearray()
    for section in placed:
        name = section["name"].encode("ascii")[:8].ljust(8, b"\x00")
        section_table += struct.pack(
            "<8sIIIIIIHHI",
            name,
            section["vsize"],
            section["rva"],
            section["rawsize"],
            section["raw"],
            0, 0, 0, 0,
            section["chars"],
        )

    header_end = 0x80 + len(b"PE\x00\x00") + len(coff) + len(opt) + len(section_table)
    if header_end > size_of_headers:
        raise AssertionError(f"headers overflow: {header_end} > {size_of_headers}")
    body[0x80:0x80 + 4] = b"PE\x00\x00"
    body[0x84:0x84 + len(coff)] = coff
    body[0x84 + len(coff):0x84 + len(coff) + len(opt)] = opt
    base = 0x84 + len(coff) + len(opt)
    body[base:base + len(section_table)] = section_table

    return bytes(body)


# ---------------------------------------------------------------------------
# fixture catalogue
# ---------------------------------------------------------------------------


def _pe_text_with_stub() -> bytes:
    # UPX-shaped decompression stub bytes: pushad; mov esi,...; lea edi,...
    return b"\x60\xbe\x00\x10\x40\x00\x8d\xbe\x00\x00\x00\x00\x57" + b"\xC3"


def build_all() -> dict[str, bytes]:
    """Return {filename: bytes} for the whole deterministic fixture set."""
    fixtures: dict[str, bytes] = {}

    # ---------------- ELF ----------------
    fixtures["elf64_basic.elf"] = build_elf(bits=64, relro="partial")

    fixtures["elf64_nx_off.elf"] = build_elf(
        bits=64, stack_exec=True, relro="none",
    )
    fixtures["elf64_hardened.elf"] = build_elf(
        bits=64, relro="full", bind_now=True,
        extra_symbols=[("__stack_chk_fail", 0x30, 0x08)],
    )
    fixtures["elf64_stripped.elf"] = build_elf(bits=64, stripped=True)
    fixtures["elf32_basic.elf"] = build_elf(bits=32, relro="partial")

    # "packed-like": packer-shaped section names and a high-entropy payload.
    # This is NOT a packed binary -- the name/entropy signals are what is
    # being tested, not real packing.
    fixtures["elf64_packed_like.elf"] = build_elf(
        bits=64, relro="partial",
        data=_high_entropy(b"elf-packed-like", 4096),
    )

    # No section headers at all + high entropy (UPX-style table stripping).
    fixtures["elf64_noshdr.elf"] = build_elf(
        bits=64, with_sections=False,
        data=_high_entropy(b"elf-noshdr", 4096),
    )

    fixtures["elf64_high_entropy.elf"] = build_elf(
        bits=64, data=_high_entropy(b"elf-high-entropy", 8192),
    )

    # A text blob with a 'flag' filename + writable .bss-like data, used to
    # exercise strategy-D detection without executing anything.
    fixtures["elf64_flagchain.elf"] = build_elf(
        bits=64, relro="partial",
        rodata=b"flag.txt\x00/bin/sh\x00",
        text=DEFAULT_TEXT,
    )

    good = build_elf(bits=64)
    fixtures["malformed/elf_truncated.elf"] = good[:100]
    bad = bytearray(build_elf(bits=64))
    struct.pack_into("<Q", bad, 0x28, 0xFFFFFF0)   # e_shoff -> far past EOF
    fixtures["malformed/elf_bad_shoff.elf"] = bytes(bad)
    fixtures["malformed/elf_magic_only.bin"] = b"\x7fELF"

    # ---------------- PE ----------------
    fixtures["pe32_basic.exe"] = build_pe(bits=32)
    fixtures["pe64_basic.exe"] = build_pe(bits=64)

    fixtures["pe64_hardened.exe"] = build_pe(
        bits=64, dll_characteristics=0x0040 | 0x0100 | 0x0020 | 0x0400 | 0x4000,
    )
    fixtures["pe64_overlay.exe"] = build_pe(
        bits=64, overlay=_high_entropy(b"pe-overlay", 8192),
    )
    fixtures["pe64_tls.exe"] = build_pe(bits=64, tls_callbacks=2)
    fixtures["pe64_dotnet.exe"] = build_pe(bits=64, is_dotnet=True)
    fixtures["pe64_rsrc.exe"] = build_pe(
        bits=64,
        resources=[
            (RT_VERSION, 1, b"\x00" * 64),
            (RT_RCDATA, 1, _high_entropy(b"pe-rsrc-rdata", 2048)),
        ],
    )
    fixtures["pe64_packed_like.exe"] = build_pe(
        bits=64,
        text=_pe_text_with_stub(),
        data=_high_entropy(b"pe-packed-like", 4096),
    )

    good_pe = build_pe(bits=64)
    fixtures["malformed/pe_truncated.exe"] = good_pe[:0x180]
    fixtures["malformed/pe_bad_optmagic.exe"] = good_pe[:0x98] + struct.pack("<H", 0x999) + good_pe[0x9A:]
    fixtures["malformed/mz_only.exe"] = b"MZ" + b"\x00" * 126

    # ---------------- neither ----------------
    fixtures["malformed/unknown.bin"] = b"JUNKJUNKJUNK" + _high_entropy(b"unknown", 64)
    fixtures["malformed/empty.bin"] = b""

    return {name: data for name, data in fixtures.items() if isinstance(data, bytes)}


MANIFEST_HEADER = """\
# BattaR synthetic fixture manifest
# Generated by tests/fixtures/build_fixtures.py -- do not edit by hand.
# Every entry is synthesized from literal bytes; none is a real-world sample.
# Columns: sha256  size  path
"""


def write_all() -> list[tuple[str, str, int]]:
    fixtures = build_all()
    rows: list[tuple[str, str, int]] = []
    for name, data in sorted(fixtures.items()):
        target = FIXTURE_DIR / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        rows.append((hashlib.sha256(data).hexdigest(), len(data), name))

    manifest = MANIFEST_HEADER
    for digest, size, name in rows:
        manifest += f"{digest}  {size:>7}  {name}\n"
    (FIXTURE_DIR / "MANIFEST.sha256").write_text(manifest, encoding="utf-8")
    return rows


def verify() -> int:
    fixtures = build_all()
    manifest_path = FIXTURE_DIR / "MANIFEST.sha256"
    if not manifest_path.exists():
        print("MANIFEST.sha256 missing; run without --verify first", file=sys.stderr)
        return 2
    expected = {}
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        digest, _size, name = line.split(None, 2)
        expected[name] = digest
    ok = True
    for name, data in sorted(fixtures.items()):
        actual = hashlib.sha256(data).hexdigest()
        if expected.get(name) != actual:
            print(f"MISMATCH {name}: {expected.get(name)} != {actual}", file=sys.stderr)
            ok = False
    missing = set(expected) - set(fixtures)
    for name in sorted(missing):
        print(f"MISSING {name}", file=sys.stderr)
        ok = False
    print("fixtures deterministic: OK" if ok else "fixtures NOT deterministic", file=sys.stderr)
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="build BattaR synthetic fixtures")
    parser.add_argument("--verify", action="store_true",
                        help="rebuild in memory and compare against MANIFEST.sha256")
    args = parser.parse_args(argv)
    if args.verify:
        return verify()
    rows = write_all()
    total = sum(size for _digest, size, _name in rows)
    print(f"wrote {len(rows)} fixtures ({total} bytes) to {FIXTURE_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
