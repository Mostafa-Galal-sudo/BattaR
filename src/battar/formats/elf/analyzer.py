"""M5: ELF-specific analysis extracted from `battar.py`.

Format-independent analysis stays in `battar.analysis`; rendering in
`battar.reporting`; external tools unchanged (M7); no new execution.
Ordinary ELF analysis never runs the target; `elf.libc`/`elf.libs` are not
accessed (M2); `show_exploit_helper` dynamic paths still require
`_DYNAMIC_AUTHORIZED`. No sandboxing.
"""

from __future__ import annotations

import contextvars
import re  # noqa: F401
import sys

from battar.reporting.terminal import C, banner, kv, note, remaining_note  # noqa: F401
from battar.analysis.strings import extract_strings, find_interesting_strings  # noqa: F401
from battar.analysis.dangerous_apis import match_dangerous  # noqa: F401
from battar.analysis.entropy import shannon_entropy, chi_square_stat, randomness_class  # noqa: F401
from battar.analysis.gadgets import find_gadgets  # noqa: F401
from battar.analysis.packers import (  # noqa: F401
    KNOWN_PACKER_SECTIONS, detect_packer, nonstandard_section_ratio, build_verdict,
)

# --- explicit rendering wiring (no sys.modules name scanning) --------------
#
# The compatibility entry point registers the module that owns the rendering
# helpers, once, at import time. Tests can additionally pass ``renderer=`` to
# ``analyze_elf`` to inject a different object without monkeypatching globals.
# Lookup is still performed with ``getattr`` at call time so existing tests
# that monkeypatch ``battar.show_*`` keep working.

_RENDERING_MODULE = None
_ACTIVE_RENDERER: contextvars.ContextVar[object | None] = contextvars.ContextVar(
    "battar_elf_renderer", default=None
)


def set_rendering_module(module) -> None:
    """Register the object that exposes rendering helpers such as ``show_entropy``."""
    global _RENDERING_MODULE
    _RENDERING_MODULE = module


def get_rendering_module():
    """Return the explicit per-call renderer, else the registered module."""
    explicit = _ACTIVE_RENDERER.get()
    return explicit if explicit is not None else _RENDERING_MODULE


def _render(renderer=None):
    module = get_rendering_module() if renderer is None else renderer
    if module is None:
        raise RuntimeError(
            "no rendering module registered; call set_rendering_module(module) "
            "or pass renderer= to analyze_elf()"
        )
    return module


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
show_packer = _forward("show_packer")
show_capa = _forward("show_capa")
show_build_info_elf = _forward("show_build_info_elf")
show_strings = _forward("show_strings")
show_interesting_strings = _forward("show_interesting_strings")
show_dangerous_functions = _forward("show_dangerous_functions")
show_exploit_helper = _forward("show_exploit_helper")
show_gadgets = _forward("show_gadgets")
addr_line = _forward("addr_line")
run_diec = _forward("run_diec")
run_capa = _forward("run_capa")

# --- M2 error classes bound from the explicitly registered compatibility module ---
# Core already defines a proper exception hierarchy. There is NO sys.modules
# name scan and NO synthetic placeholder type. Root `battar.py` registers its
# rendering/compatibility module (and its public exception classes) explicitly;
# standalone use can fall back to battar.core.exceptions without losing identity.

from battar.core import exceptions as _core_exceptions


def _exc(name):
    module = get_rendering_module()
    if module is not None and hasattr(module, name):
        return getattr(module, name)
    if hasattr(_core_exceptions, name):
        return getattr(_core_exceptions, name)
    raise RuntimeError(name)


def _pick(name):
    try:
        return _exc(name)
    except Exception:
        return None


BattaRError = _pick("BattaRError") or _core_exceptions.BattaRError
MissingDependencyError = _pick("MissingDependencyError") or _core_exceptions.MissingDependencyError
MalformedBinaryError = _pick("MalformedBinaryError") or _core_exceptions.MalformedBinaryError
AnalysisError = _pick("AnalysisError") or _core_exceptions.AnalysisError
UnsupportedFormatError = _pick("UnsupportedFormatError") or _core_exceptions.UnsupportedFormatError

__all__ = ["analyze_elf", "get_rendering_module", "set_rendering_module"]


def _render_print(render, *args, **kwargs):
    if render:
        print(*args, **kwargs)


def _render_kv(render, *args, **kwargs):
    if render:
        kv(*args, **kwargs)


def _render_note(render, *args, **kwargs):
    if render:
        note(*args, **kwargs)


def _render_banner(render, *args, **kwargs):
    if render:
        banner(*args, **kwargs)


def _analyze_elf(path, sections, args, summary, *, render=True):
    try:
        from pwn import ELF, context
    except ImportError as exc:
        msg = "pwntools is not installed. Install with: pip install pwntools"
        _render_print(render, f"{C.RED}[!] {msg}{C.RESET}")
        raise _exc("MissingDependencyError")(msg) from exc

    context.log_level = "error"

    try:
        elf = ELF(path, checksec=False)
    except Exception as e:
        msg = f"Failed to load binary as ELF: {e}"
        _render_print(render, f"{C.RED}[!] {msg}{C.RESET}")
        raise _exc("MalformedBinaryError")(msg) from e

    _render_banner(render, "PROTECTIONS (checksec)")

    nx_color = C.GREEN if elf.nx else C.RED
    _render_kv(render, "NX", "Enabled" if elf.nx else "Disabled", nx_color)
    _render_note(render, "Stack is non-executable, need ROP/ret2libc instead of direct shellcode" if elf.nx
                 else "Stack is executable, shellcode can be placed and run directly")

    pie_color = C.GREEN if elf.pie else C.RED
    _render_kv(render, "PIE", "Enabled" if elf.pie else "Disabled", pie_color)
    _render_note(render, "Addresses are randomized each run, need an info-leak before any jump" if elf.pie
                 else "Addresses are fixed (static base), can target addresses directly without a leak")
    if elf.pie:
        _render_kv(render, "PIE Base", f"0x{elf.address:x}", C.CYAN)
        _render_note(render, "Static/default base as loaded from disk (0x0 unless mapped) — real runtime base needs a leak")

    canary_color = C.GREEN if elf.canary else C.RED
    _render_kv(render, "Canary", "Enabled" if elf.canary else "Disabled", canary_color)
    _render_note(render, "A guard value sits before the return address, need a leak or bypass" if elf.canary
                 else "No protection on the return address, a classic buffer overflow may work directly")

    relro_val = elf.relro if elf.relro else "None"
    if elf.relro == "Full":
        relro_color = C.GREEN
        relro_note = "GOT is fully read-only after linking, GOT overwrite is not possible"
    elif elf.relro == "Partial":
        relro_color = C.YELLOW
        relro_note = "Part of the GOT is writable, check which entries are still open"
    else:
        relro_color = C.RED
        relro_note = "GOT is fully writable, GOT overwrite is a direct exploitation path"
    _render_kv(render, "RELRO", str(relro_val), relro_color)
    _render_note(render, relro_note)

    stripped_color = C.YELLOW if elf.stripped else C.RESET
    _render_kv(render, "Stripped", "Yes" if elf.stripped else "No", stripped_color)
    _render_note(render, "No function names available, you'll rely on addresses and patterns only" if elf.stripped
                 else "Function names are available, analysis is much easier")

    summary["format"] = "ELF"
    summary["nx"] = bool(elf.nx)
    summary["pie"] = bool(elf.pie)
    summary["canary"] = bool(elf.canary)
    summary["relro"] = str(relro_val)
    summary["stripped"] = bool(elf.stripped)

    try:
        fortify_color = C.GREEN if elf.fortify else C.RED
        _render_kv(render, "Fortify", "Enabled" if elf.fortify else "Disabled", fortify_color)
    except AttributeError:
        pass

    _render_kv(render, "Arch", f"{elf.arch} ({elf.bits}-bit, {elf.endian})", C.BLUE)

    if "build" in sections:
        show_build_info_elf(path, elf, render=render)

    section_entropies = {}
    overall_entropy = None
    has_sections = True
    if "packer" in sections or "entropy" in sections:
        num_sections = 0
        for sec in elf.iter_sections():
            num_sections += 1
            if sec.name and sec.header.sh_size:
                try:
                    data = sec.data()
                except Exception:
                    continue
                if data:
                    section_entropies[sec.name] = shannon_entropy(data)
        has_sections = num_sections > 0
        with open(path, "rb") as f:
            overall_entropy = shannon_entropy(f.read())

    if "packer" in sections:
        diec_result = run_diec(path)
        show_diec_result(diec_result, render=render)
        capa_results = run_capa(path)
        show_capa(capa_results, limit=args.limit, all=args.all, render=render)
        if capa_results is not None:
            summary["capa_count"] = len(capa_results)

        findings = detect_packer(list(section_entropies.keys()), section_entropies, is_pe=False,
                                  overall_entropy=overall_entropy, has_sections=has_sections)

        signals = []
        for raw_name in section_entropies.keys():
            key = raw_name.strip("\x00").strip().upper()
            if key in KNOWN_PACKER_SECTIONS:
                signals.append((35, f"section name matches {KNOWN_PACKER_SECTIONS[key]}",
                                 KNOWN_PACKER_SECTIONS[key]))
        if section_entropies:
            _, max_val = max(section_entropies.items(), key=lambda x: x[1])
            if max_val >= 7.5:
                signals.append((10, "high-entropy section", None))
        if has_sections:
            ratio = nonstandard_section_ratio(section_entropies.keys())
            if ratio >= 0.3:
                findings.append(("LOW", f"{ratio:.0%} of section names are non-standard/unrecognized"))
                signals.append((10, "unusual section-name ratio", None))
        elif overall_entropy is not None and overall_entropy >= 7.0:
            signals.append((20, "no section headers + high overall entropy", None))

        verdict = build_verdict(diec_result, signals, kind="Packer/Protector")
        show_packer(findings, summary=summary, verdict=verdict, diec_result=diec_result, render=render)

    if "entropy" in sections:
        show_entropy(overall_entropy, section_entropies, args, summary=summary, render=render)
        if overall_entropy is not None and overall_entropy >= 7.2:
            with open(path, "rb") as f:
                file_bytes = f.read()
            chi = chi_square_stat(file_bytes)
            rclass = randomness_class(overall_entropy, chi)
            _render_note(render, f"Chi-square randomness read: {rclass} (chi²={chi:.1f}, "
                                 f"expected ~255 for true randomness)")

    funcs = elf.functions

    if "functions" in sections:
        _render_banner(render, "FUNCTIONS")
        if not funcs:
            _render_print(render, f"  {C.YELLOW}No functions available (likely stripped){C.RESET}")
        else:
            rows = sorted(funcs.items(), key=lambda x: x[1].address)
            total = len(rows)
            shown = rows if args.all else rows[:args.limit]
            _render_print(render, f"  {C.BOLD}{'Address':<20}{'Size':<10}{'Name'}{C.RESET}")
            _render_print(render, f"  {C.GRAY}{'-' * 60}{C.RESET}")
            for name, f in shown:
                width = 8 if elf.bits == 32 else 16
                addr_str = f"0x{f.address:0{width}x}"
                styled = f"{C.BOLD}{C.CYAN}{addr_str}{C.RESET}"
                pad = 20 + len(C.BOLD) + len(C.CYAN) + len(C.RESET)
                _render_print(render, f"  {styled:<{pad}}{C.BOLD}{f.size:<10}{name}{C.RESET}")
            if render and not args.all and total > args.limit:
                remaining_note(total - args.limit, args.limit)

    string_rows = None
    if "strings" in sections or "interesting" in sections:
        string_rows = extract_strings(path, min_len=args.min_len)

    if "strings" in sections:
        show_strings(string_rows, args, render=render)

    if "interesting" in sections:
        show_interesting_strings(string_rows, args, summary=summary, render=render)

    if "symbols" in sections:
        _render_banner(render, "SYMBOLS")
        syms = elf.symbols
        if not syms:
            _render_print(render, f"  {C.YELLOW}No symbols found{C.RESET}")
        else:
            rows = sorted(syms.items(), key=lambda x: x[1])
            total = len(rows)
            shown = rows if args.all else rows[:args.limit]
            _render_print(render, f"  {C.BOLD}{'Address':<20}{'Name'}{C.RESET}")
            _render_print(render, f"  {C.GRAY}{'-' * 60}{C.RESET}")
            if render:
                for name, addr in shown:
                    addr_line(addr, name, bits=elf.bits, funcs=funcs)
            if render and not args.all and total > args.limit:
                remaining_note(total - args.limit, args.limit)

    if "dangerous" in sections:
        name_set = set(elf.plt.keys()) | set(elf.symbols.keys())
        show_dangerous_functions(name_set, args, summary=summary, render=render)

    if "exploit" in sections:
        show_exploit_helper(path, elf, args, summary=summary, render=render)

    if "gadgets" in sections:
        # M2: never call `elf.libc`/`elf.libs` (would execute a patched copy
        # of the target via pwntools). Static-only scan; libc section omitted.
        show_gadgets(elf, args, libc=None, summary=summary, render=render)

    if "plt" in sections:
        _render_banner(render, "PLT (Procedure Linkage Table)")
        plt = elf.plt
        if plt:
            rows = sorted(plt.items(), key=lambda x: x[1])
            total = len(rows)
            shown = rows if args.all else rows[:args.limit]
            _render_print(render, f"  {C.BOLD}{'Address':<20}{'Name'}{C.RESET}")
            _render_print(render, f"  {C.GRAY}{'-' * 60}{C.RESET}")
            if render:
                for name, addr in shown:
                    addr_line(addr, name, bits=elf.bits, funcs=funcs)
            if render and not args.all and total > args.limit:
                remaining_note(total - args.limit, args.limit)
        else:
            _render_print(render, f"  {C.YELLOW}No PLT entries (likely a static binary){C.RESET}")

    if "got" in sections:
        _render_banner(render, "GOT (Global Offset Table)")
        got = elf.got
        if got:
            rows = sorted(got.items(), key=lambda x: x[1])
            total = len(rows)
            shown = rows if args.all else rows[:args.limit]
            _render_print(render, f"  {C.BOLD}{'Address':<20}{'Name'}{C.RESET}")
            _render_print(render, f"  {C.GRAY}{'-' * 60}{C.RESET}")
            if render:
                for name, addr in shown:
                    addr_line(addr, name, color=C.MAGENTA, bits=elf.bits, funcs=funcs)
            if render and not args.all and total > args.limit:
                remaining_note(total - args.limit, args.limit)
        else:
            _render_print(render, f"  {C.YELLOW}No GOT entries{C.RESET}")


def analyze_elf(path, sections, args, summary, *, render=True, renderer=None):
    """Analyze an ELF and optionally render it.

    ``renderer`` is an optional explicit object exposing the rendering helpers
    (the compatibility module satisfies this). When omitted, the module
    registered through :func:`set_rendering_module` is used. The injection is
    scoped to this call via a context variable, so concurrent analyses do not
    leak a renderer into each other.
    """
    token = _ACTIVE_RENDERER.set(renderer) if renderer is not None else None
    try:
        return _analyze_elf(path, sections, args, summary, render=render)
    finally:
        if token is not None:
            _ACTIVE_RENDERER.reset(token)

