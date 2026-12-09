"""PE-specific analysis extracted from `battar.py` (M6).

Format-independent analysis stays in `battar.analysis`; rendering in
`battar.reporting`; external tools unchanged (M7); no new execution.
Ordinary PE analysis never runs the target. No sandboxing.

PE limitations (not overstated):
- `has_signature`: Authenticode presence only, NOT validation/trust.
- `pe_overlay_info`: documented exclusions/limitations; not claiming none.
- `pe_resource_scan`: excludes known benign compressed-image types; not claiming completeness.
- `pe_is_dotnet`: detection fallbacks + malformed tolerance; not claiming CLR validation.
- PE `exploit`: no Linux ret2system/ret2libc; PE `gadgets`: no universal WinROP; structured limitations.
"""

from __future__ import annotations

import sys

from battar.reporting.terminal import C, banner, kv, note, remaining_note  # noqa: F401
from battar.analysis.strings import extract_strings, find_interesting_strings  # noqa: F401
from battar.analysis.packers import (  # noqa: F401
    KNOWN_PACKER_SECTIONS, UNPACKER_STUB_IMPORTS, detect_packer, nonstandard_section_ratio, build_verdict,
)
from battar.analysis.entropy import shannon_entropy, chi_square_stat, randomness_class, sliding_window_entropy  # noqa: F401


def _render():
    for n in ("battar_under_test", "battar", "__main__"):
        m = sys.modules.get(n)
        if m is not None and hasattr(m, "show_entropy"):
            return m
    return sys.modules.get("__main__")


def _forward(attr):
    def call(*a, **k):
        t = _render()
        fn = getattr(t, attr, None)
        if fn is None:
            raise RuntimeError(f"rendering/shared helper {attr!r} not available")
        return fn(*a, **k)
    call.__name__ = attr
    return call


show_entropy = _forward("show_entropy")
show_diec_result = _forward("show_diec_result")
show_capa = _forward("show_capa")
show_packer = _forward("show_packer")
show_build_info_pe = _forward("show_build_info_pe")
show_strings = _forward("show_strings")
show_interesting_strings = _forward("show_interesting_strings")
show_dangerous_functions = _forward("show_dangerous_functions")
addr_line = _forward("addr_line")

# Pure/shared PE helpers (implementations remain in `battar.py`, not moved in M6).
pe_is_dotnet = _forward("pe_is_dotnet")
pe_entry_point_bytes = _forward("pe_entry_point_bytes")
match_entry_point_signature = _forward("match_entry_point_signature")
pe_section_perms = _forward("pe_section_perms")
pe_overlay_info = _forward("pe_overlay_info")
pe_tls_callback_count = _forward("pe_tls_callback_count")
pe_resource_scan = _forward("pe_resource_scan")

# external integrations not extracted in M6 (M7); run_diec/run_capa read-only, never exec target
run_diec = _forward("run_diec")
run_capa = _forward("run_capa")

# M2 error classes bound from the compatibility module at call time.
def _exc(name):
    for mn in ("battar_under_test", "battar", "__main__"):
        m = sys.modules.get(mn)
        if m is not None and hasattr(m, name):
            return getattr(m, name)
    raise RuntimeError(name)


def analyze_pe(path, sections, args, summary):
    try:
        import pefile
    except ImportError as exc:
        msg = "pefile is not installed. Install with: pip install pefile"
        print(f"{C.RED}[!] {msg}{C.RESET}")
        raise _exc("MissingDependencyError")(msg) from exc

    try:
        pe = pefile.PE(path)
    except Exception as e:
        msg = f"Failed to load binary as PE: {e}"
        print(f"{C.RED}[!] {msg}{C.RESET}")
        raise _exc("MalformedBinaryError")(msg) from e

    banner("PROTECTIONS (PE)")

    dll_char = pe.OPTIONAL_HEADER.DllCharacteristics
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B

    aslr = bool(dll_char & 0x0040)          # DYNAMIC_BASE
    dep = bool(dll_char & 0x0100)           # NX_COMPAT
    high_entropy = bool(dll_char & 0x0020)  # HIGH_ENTROPY_VA
    no_seh = bool(dll_char & 0x0400)        # NO_SEH
    cfg = bool(dll_char & 0x4000)           # GUARD_CF

    aslr_color = C.RESET if aslr else C.RED
    kv("ASLR (Dynamic Base)", "Enabled" if aslr else "Disabled", aslr_color, key_width=26)
    note("Addresses are randomized each run, need an info-leak before any jump" if aslr
         else "Addresses are fixed, direct targeting is possible without a leak")

    dep_color = C.RESET if dep else C.RED
    kv("DEP/NX", "Enabled" if dep else "Disabled", dep_color, key_width=26)
    note("Stack/heap are non-executable, need ROP instead of direct shellcode" if dep
         else "Shellcode can be executed directly in writable memory")

    if is_64:
        he_color = C.RESET if high_entropy else C.RED
        kv("High-Entropy ASLR", "Enabled" if high_entropy else "Disabled", he_color, key_width=26)
        note("Full 64-bit address randomization, much larger brute-force space" if high_entropy
             else "Weaker ASLR randomization even though ASLR is on")

    cfg_color = C.RESET if cfg else C.RED
    kv("CFG (Control Flow Guard)", "Enabled" if cfg else "Disabled", cfg_color, key_width=26)
    note("Validates every indirect call target, makes ROP/JOP harder" if cfg
         else "No validation on indirect calls, an easier exploitation path")

    kv("SEH Usage", "Not Used" if no_seh else "Uses SEH", C.BLUE, key_width=26)
    if not no_seh:
        note("Program uses SEH — verify SafeSEH/SEHOP with a tool like mona.py before attempting SEH overwrite")

    kv("Machine", "x64" if is_64 else "x86", C.BLUE, key_width=26)
    kv("Entry Point", f"0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint + pe.OPTIONAL_HEADER.ImageBase:x}", C.BLUE, key_width=26)
    kv("Image Base", f"0x{pe.OPTIONAL_HEADER.ImageBase:x}", C.BLUE, key_width=26)

    summary["format"] = "PE"
    summary["aslr"] = aslr
    summary["dep"] = dep
    summary["cfg"] = cfg

    if "build" in sections:
        show_build_info_pe(pe)

    section_entropies = {}
    overall_entropy = None
    import_count = 0
    imported_names = set()
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                import_count += 1
                if imp.name:
                    imported_names.add(imp.name.decode(errors="ignore"))

    diec_result = None
    if "packer" in sections or "entropy" in sections:
        for sec in pe.sections:
            name = sec.Name.decode(errors="ignore").strip("\x00")
            try:
                data = sec.get_data()
                section_entropies[name] = shannon_entropy(data)
            except Exception:
                pass
        with open(path, "rb") as f:
            overall_entropy = shannon_entropy(f.read())

    is_dotnet = None
    if "packer" in sections:
        diec_result = run_diec(path)
        show_diec_result(diec_result)
        capa_results = run_capa(path)
        show_capa(capa_results, limit=args.limit, all=args.all)
        if capa_results is not None:
            summary["capa_count"] = len(capa_results)

        is_dotnet = pe_is_dotnet(pe, diec_result, path=path)

        raw_names = [sec.Name.decode(errors="ignore") for sec in pe.sections]
        base_findings = detect_packer(raw_names, section_entropies, is_pe=True,
                                       import_count=None if is_dotnet else import_count)

        # --- extra signals feeding the consolidated verdict ---
        signals = []

        for raw_name in raw_names:
            key = raw_name.strip("\x00").strip().upper()
            if key in KNOWN_PACKER_SECTIONS:
                signals.append((35, f"section name matches {KNOWN_PACKER_SECTIONS[key]}",
                                 KNOWN_PACKER_SECTIONS[key]))

        ep_bytes = pe_entry_point_bytes(pe)
        ep_match = match_entry_point_signature(ep_bytes)
        if ep_match:
            base_findings.append(("HIGH", f"Entry-point byte signature matches known stub: {ep_match} "
                                           f"(heuristic — non-exhaustive, verify with diec/PEiD/ropper)"))
            signals.append((35, f"entry-point signature: {ep_match}", ep_match))

        rwx_sections = []
        for sec in pe.sections:
            r, w, x = pe_section_perms(sec)
            sname = sec.Name.decode(errors="ignore").strip("\x00")
            if w and x:
                ent = section_entropies.get(sname, 0.0)
                rwx_sections.append((sname, ent))
        for sname, ent in rwx_sections:
            sev = "HIGH" if ent >= 7.0 else "MEDIUM"
            base_findings.append((sev, f"Section '{sname}' is RWX (writable + executable) with entropy "
                                       f"{ent:.2f}/8.0 — classic self-decrypting unpacker-stub signature"))
            if ent >= 7.0:
                signals.append((15, "RWX section at high entropy", None))

        packer_notes = []
        if not is_dotnet and imported_names and imported_names.issubset(UNPACKER_STUB_IMPORTS) \
                and len(imported_names & UNPACKER_STUB_IMPORTS) >= 2:
            base_findings.append(("HIGH", f"Entire import table ({', '.join(sorted(imported_names))}) is a "
                                           f"subset of the classic runtime-unpacker-stub import set"))
            signals.append((15, "unpacker-stub import shape", None))
        else:
            if is_dotnet:
                packer_notes.append("Skipping low-import-count packer heuristic — this is a .NET/CLR binary "
                                     "(normal CLR exes import only _CorExeMain)")

        ratio = nonstandard_section_ratio(raw_names)
        if ratio >= 0.3:
            base_findings.append(("LOW", f"{ratio:.0%} of section names are non-standard/unrecognized — "
                                          f"consistent with a protector that randomizes section names"))
            signals.append((10, "unusual section-name ratio", None))

        overlay_size, cert_present = pe_overlay_info(path, pe)
        if overlay_size > 4096:
            base_findings.append(("MEDIUM", f"{overlay_size:,} bytes of overlay data after the last section "
                                             f"(and after any Authenticode certificate) — common in "
                                             f"self-extracting droppers"))
            signals.append((10, "large overlay", None))
        summary["overlay_size"] = overlay_size
        summary["has_signature"] = cert_present

        tls_count = pe_tls_callback_count(pe)
        if tls_count:
            base_findings.append(("MEDIUM", f"{tls_count} TLS callback(s) registered — code here runs "
                                             f"before the real entry point, a common anti-debug spot"))
            signals.append((10, "TLS callbacks present", None))
        summary["tls_callbacks"] = tls_count

        resource_hits, has_version = pe_resource_scan(pe)
        for type_name, ent, size in resource_hits[:10]:
            base_findings.append(("MEDIUM", f"Resource '{type_name}' ({size:,} bytes) has entropy "
                                             f"{ent:.2f}/8.0 — unusual for this resource type "
                                             f"(icons/bitmaps aside)"))
        if resource_hits:
            signals.append((10, "suspicious high-entropy resource(s)", None))
        if not has_version:
            base_findings.append(("LOW", "No VERSIONINFO resource present — legitimate signed software "
                                          "usually carries one"))
        summary["has_versioninfo"] = has_version

        if not cert_present:
            note_sev = "LOW" if not signals else "MEDIUM"
            base_findings.append((note_sev, "No Authenticode signature present (presence only — not "
                                             "validated/verified)"))

        verdict = build_verdict(diec_result, signals, kind="Packer/Protector")

        # possible multi-layer packing: an EP signature fired, but a *different*
        # section also independently looks packed
        if ep_match:
            other_hot = [n for n, e in rwx_sections if e >= 7.0] + \
                        [n for n, e in section_entropies.items() if e >= 7.5]
            other_hot = [n for n in set(other_hot)]
            if other_hot:
                packer_notes.append(f"Possible multi-layer protection — {ep_match} stub detected at the "
                                     f"entry point, plus independently high-entropy section(s): "
                                     f"{', '.join(other_hot[:3])}")

        show_packer(base_findings, summary=summary, verdict=verdict, diec_result=diec_result,
                    notes=packer_notes)
        summary["is_dotnet"] = is_dotnet

    if "entropy" in sections:
        show_entropy(overall_entropy, section_entropies, args, summary=summary)
        if overall_entropy is not None and overall_entropy >= 7.2:
            with open(path, "rb") as f:
                file_bytes = f.read()
            max_block, block_off = sliding_window_entropy(file_bytes)
            chi = chi_square_stat(file_bytes)
            rclass = randomness_class(overall_entropy, chi)
            note(f"Chi-square randomness read: {rclass} (chi²={chi:.1f}, "
                 f"expected ~255 for true randomness)")

    if "sections" in sections:
        banner("SECTIONS")
        rows = list(pe.sections)
        total = len(rows)
        shown = rows if args.all else rows[:args.limit]
        print(f"  {C.BOLD}{'Name':<12}{'VirtAddr':<14}{'VirtSize':<12}{'Perms'}{C.RESET}")
        print(f"  {C.GRAY}{'-' * 55}{C.RESET}")
        for sec in shown:
            name = sec.Name.decode(errors="ignore").strip("\x00")
            vaddr = sec.VirtualAddress + pe.OPTIONAL_HEADER.ImageBase
            vsize = sec.Misc_VirtualSize
            r = "R" if sec.IMAGE_SCN_MEM_READ else "-"
            w = "W" if sec.IMAGE_SCN_MEM_WRITE else "-"
            x = "X" if sec.IMAGE_SCN_MEM_EXECUTE else "-"
            perms = r + w + x
            perm_color = C.RED if (w == "W" and x == "X") else (C.YELLOW if x == "X" else C.RESET)
            print(f"  {name:<12}0x{vaddr:<12x}{vsize:<12}{perm_color}{perms}{C.RESET}")
        if not args.all and total > args.limit:
            remaining_note(total - args.limit, args.limit)

    string_rows = None
    if "strings" in sections or "interesting" in sections:
        string_rows = extract_strings(path, min_len=args.min_len)

    if "strings" in sections:
        show_strings(string_rows, args)

    if "interesting" in sections:
        show_interesting_strings(string_rows, args, summary=summary)

    if "imports" in sections:
        banner("IMPORTS (IAT) — by DLL")
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode(errors="ignore")
                print(f"\n  {C.BOLD}{C.BLUE}[{dll_name}]{C.RESET}")
                rows = list(entry.imports)
                total = len(rows)
                shown = rows if args.all else rows[:args.limit]
                for imp in shown:
                    name = imp.name.decode(errors="ignore") if imp.name else f"Ordinal_{imp.ordinal}"
                    if imp.address:
                        addr_line(imp.address, name, bits=64 if is_64 else 32)
                if not args.all and total > args.limit:
                    remaining_note(total - args.limit, args.limit)
        else:
            print(f"  {C.YELLOW}No imports found{C.RESET}")

    if "dangerous" in sections:
        name_set = set()
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        name_set.add(imp.name.decode(errors="ignore"))
        show_dangerous_functions(name_set, args, summary=summary)

    if "exploit" in sections:
        banner("EXPLOIT HELPER (ret2libc / ret2system)")
        print(f"  {C.YELLOW}ret2system/ret2libc chains are a Linux ELF concept and don't apply "
              f"to PE binaries — for Windows this would be a ROP/shellcode chain instead{C.RESET}")

    if "gadgets" in sections:
        banner("ROP GADGETS")
        print(f"  {C.YELLOW}The byte-pattern gadget search here targets x86/x64 System V calling "
              f"convention gadgets; for Windows ROP chains use a dedicated tool like ropper "
              f"against this PE{C.RESET}")

    if "exports" in sections:
        banner("EXPORTS")
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            base = pe.OPTIONAL_HEADER.ImageBase
            rows = list(pe.DIRECTORY_ENTRY_EXPORT.symbols)
            total = len(rows)
            shown = rows if args.all else rows[:args.limit]
            for exp in shown:
                name = exp.name.decode(errors="ignore") if exp.name else f"Ordinal_{exp.ordinal}"
                addr_line(base + exp.address, name, color=C.MAGENTA, bits=64 if is_64 else 32)
            if not args.all and total > args.limit:
                remaining_note(total - args.limit, args.limit)
        else:
            print(f"  {C.YELLOW}No exports (normal for a regular EXE, expected for a DLL){C.RESET}")
