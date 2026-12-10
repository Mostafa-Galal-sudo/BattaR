"""Capture the M0 characterization baseline from the *unmodified* ``battar.py``.

What this records
-----------------
1. ``cli``    -- normalized terminal output for a small, curated set of
                 section selections, stored as full text files plus
                 "anchored lines" (the exact lines that contain a marker).
                 The full files are the evidence; the anchors are what the
                 golden test compares, so the suite does not become brittle
                 on harmless pwntools/pefile version drift in unrelated rows.
2. ``json``   -- the exact ``--json`` report for every parseable fixture
                 (all sections run). This is BattaR's own schema and values,
                 so the golden test compares it verbatim.
3. ``errors`` -- exit codes and messages for the failure paths, including
                 the known "any SystemExit(1) becomes unsupported-format"
                 defect in ``main()``.
4. ``risk``   -- score + verdict per fixture, derived from the JSON reports.

How it runs
-----------
Every child is started the same way the test suite does it: a restricted
``PATH`` (so no optional external tool exists), a UTF-8 stdio encoding, and
the child-process audit hook loaded from ``tests/guards``. That makes the
capture itself proof that the recorded behaviour needs no external tool and
never executes the analysed file.

Usage::

    python scripts/capture_baseline.py            # write tests/golden/
    python scripts/capture_baseline.py --check    # compare, exit 1 on drift
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"
FIXTURES = TESTS / "fixtures"
GUARDS = TESTS / "guards"
GOLDEN = TESTS / "golden"
BATTAR_PY = ROOT / "battar.py"

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

_PATH_SUBS = [
    (re.compile(re.escape(str(FIXTURES))), "<FIXTURES>"),
    (re.compile(re.escape(str(ROOT))), "<ROOT>"),
    (re.compile(r"[A-Za-z]:\\[^\s\"']*"), "<PATH>"),
    (re.compile(r"/(?:home|tmp|Users)/[^\s\"']*"), "<PATH>"),
]


def normalize(text: str) -> str:
    text = ANSI_RE.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    for pattern, replacement in _PATH_SUBS:
        text = pattern.sub(replacement, text)
    # `FILE INFO` `Type` depends on optional `file` utility; mask cross-platform.
    text = re.sub(r"(?m)^(\s*Type\s+).*$", r"\1<X>", text)
    # canonicalize Windows `\` vs POSIX `/` INSIDE normalized placeholder paths
    def _slash_placeholder(match):
        return match.group(0).replace("\\", "/")
    text = re.sub(r"<(FIXTURES|ROOT|PATH)>[\\/][^\s\"']*", _slash_placeholder, text)
    return text


def sha256_file(path: Path) -> str:
    """SHA-256 with **normalized line endings** (CRLF/CR -> LF) for cross-platform stability."""
    data = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return hashlib.sha256(data).hexdigest()


def run_cli(args, timeout=300):
    """Run battar.py exactly as the test suite does (guarded, tool-less PATH)."""
    env = os.environ.copy()
    env["BATTAR_EXEC_GUARD"] = "1"
    env["BATTAR_EXEC_GUARD_LOG"] = ""  # capture mode: record nothing to disk
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    env["PATH"] = os.path.dirname(sys.executable)
    env["PYTHONPATH"] = str(GUARDS)
    # pwntools prints a `_curses.error` setupterm preamble to stderr when TERM
    # can't be resolved; that depends on the calling shell, not BattaR output.
    # The pytest suite already runs children with PWNLIB_NOTERM set (pwntools
    # sets it itself once init fails); `--check` pins it for reproducibility.
    env["PWNLIB_NOTERM"] = "1"

    proc = subprocess.run(
        [sys.executable, str(BATTAR_PY), *[str(a) for a in args]],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        timeout=timeout,
    )
    return (
        proc.returncode,
        proc.stdout.decode("utf-8", "replace"),
        proc.stderr.decode("utf-8", "replace"),
    )


# ---------------------------------------------------------------------------
# curated CLI cases: (name, fixture, extra args, anchor markers)
# ---------------------------------------------------------------------------

CLI_CASES = [
    (
        "elf64_basic_narrow",
        "elf64_basic.elf",
        ["--section", "entropy", "packer", "dangerous", "interesting", "functions"],
        [
            "battar —",
            "FILE INFO",
            "PROTECTIONS (checksec)",
            "NX",
            "PIE",
            "Canary",
            "RELRO",
            "Stripped",
            "ENTROPY",
            "PACKER DETECTION",
            "DANGEROUS FUNCTIONS",
            "INTERESTING STRINGS",
            "FUNCTIONS",
            "RISK SUMMARY",
            "Overall verdict",
            "Recon completed.",
        ],
    ),
    (
        "elf64_hardened_narrow",
        "elf64_hardened.elf",
        ["--section", "entropy", "packer", "dangerous"],
        ["PROTECTIONS (checksec)", "Canary", "RELRO", "ENTROPY", "Overall verdict"],
    ),
    (
        "elf64_packed_like_narrow",
        "elf64_packed_like.elf",
        ["--section", "entropy", "packer"],
        ["ENTROPY", "PACKER DETECTION", "Packer/Protector", "Overall verdict"],
    ),
    (
        "elf64_noshdr_narrow",
        "elf64_noshdr.elf",
        ["--section", "packer", "entropy"],
        ["PROTECTIONS (checksec)", "PACKER DETECTION", "Overall verdict"],
    ),
    (
        "pe64_basic_narrow",
        "pe64_basic.exe",
        ["--section", "entropy", "packer", "dangerous", "exports"],
        [
            "PROTECTIONS (PE)",
            "ASLR (Dynamic Base)",
            "DEP/NX",
            "CFG (Control Flow Guard)",
            "ENTROPY",
            "PACKER DETECTION",
            "DANGEROUS FUNCTIONS",
            "EXPORTS",
            "Overall verdict",
            "Recon completed.",
        ],
    ),
    (
        "pe64_hardened_narrow",
        "pe64_hardened.exe",
        ["--section", "entropy", "packer"],
        ["PROTECTIONS (PE)", "ASLR (Dynamic Base)", "CFG (Control Flow Guard)", "Overall verdict"],
    ),
    (
        "pe64_rsrc_narrow",
        "pe64_rsrc.exe",
        ["--section", "packer"],
        ["PACKER DETECTION", "RT_RCDATA", "Overall verdict"],
    ),
    (
        "pe64_dotnet_narrow",
        "pe64_dotnet.exe",
        ["--section", "packer"],
        ["PROTECTIONS (PE)", ".NET/CLR", "PACKER DETECTION", "Overall verdict"],
    ),
]

JSON_FIXTURES = [
    "elf32_basic.elf",
    "elf64_basic.elf",
    "elf64_flagchain.elf",
    "elf64_hardened.elf",
    "elf64_high_entropy.elf",
    "elf64_noshdr.elf",
    "elf64_nx_off.elf",
    "elf64_packed_like.elf",
    "elf64_stripped.elf",
    "pe32_basic.exe",
    "pe64_basic.exe",
    "pe64_dotnet.exe",
    "pe64_hardened.exe",
    "pe64_overlay.exe",
    "pe64_packed_like.exe",
    "pe64_rsrc.exe",
    "pe64_tls.exe",
]

# Failure paths. `expect_stdout_anchor` is matched as a substring of stdout.
ERROR_CASES = [
    ("missing_file_json", ["--json", str(FIXTURES / "no-such-file.bin")], 1, "file not found"),
    ("missing_file_text", [str(FIXTURES / "no-such-file.bin")], 1, "[!] File not found"),
    ("unknown_format_json", ["--json", str(FIXTURES / "malformed" / "unknown.bin")], 1,
     "unsupported format"),
    ("unknown_format_text", [str(FIXTURES / "malformed" / "unknown.bin")], 1,
     "[!] Unsupported format"),
    ("truncated_elf_json", ["--json", str(FIXTURES / "malformed" / "elf_truncated.elf")], 1,
     "malformed_binary"),
    ("truncated_elf_text", [str(FIXTURES / "malformed" / "elf_truncated.elf")], 1,
     "[!] Failed to load binary as ELF"),
    ("mz_only_json", ["--json", str(FIXTURES / "malformed" / "mz_only.exe")], 1,
     "malformed_binary"),
    ("mz_only_text", [str(FIXTURES / "malformed" / "mz_only.exe")], 1,
     "[!] Failed to load binary as PE"),
    ("empty_json", ["--json", str(FIXTURES / "malformed" / "empty.bin")], 1,
     "unsupported format"),
    ("no_args", [], 2, "usage:"),
    ("bad_section", ["x", "--section", "nope"], 2, "invalid choice"),
    ("bad_limit", ["x", "--limit", "-1"], 2, "must be >= 0"),
    ("bad_min_len", ["x", "--min-len", "0"], 2, "must be >= 1"),
]


def _anchors(text: str, markers, case_name: str) -> list[dict]:
    lines = text.splitlines()
    recorded = []
    for marker in markers:
        match = next((line for line in lines if marker in line), None)
        if match is None:
            raise SystemExit(f"{case_name}: anchor marker not found in output: {marker!r}")
        recorded.append({"marker": marker, "line": match})
    return recorded


def _package_version(name: str) -> str | None:
    try:
        import importlib.metadata as md

        return md.version(name)
    except Exception:
        return None


# Environment facts, not BattaR behaviour. They describe the machine that
# captured the baseline, so a different interpreter/toolchain legitimately
# changes them; `--check` compares content and reports these separately.
VOLATILE_PROVENANCE = ("python", "pwntools", "pefile", "file")


def _content_view(baseline: dict) -> dict:
    """Baseline without the capture-machine facts."""
    view = dict(baseline)
    provenance = dict(view.get("provenance", {}))
    for key in VOLATILE_PROVENANCE:
        provenance.pop(key, None)
    view["provenance"] = provenance
    return view


# argparse owns the "invalid choice" wording, not BattaR: CPython 3.10/3.13 quote
# the choice list (`'build', 'packer', ...`) while 3.14.3 does not, so the same
# behaviour produces two different stderr strings. The list itself is stable, the
# quoting is not, so the comparison collapses it in both the saved and the freshly
# captured baseline. The committed baseline keeps the verbatim text as evidence.
ARGPARSE_CHOICES_RE = re.compile(r"\(choose from [^)]*\)")

# Free-form error output can name the offending file. Which placeholder
# `normalize()` recorded depends on the platform: on Windows a JSON-escaped
# `C:\\...` path can only match the `<PATH>` regex, while a POSIX absolute path
# is claimed by `<FIXTURES>`. `tests/integration/test_golden.py::canon` applies
# this same collapse; `--check` must not disagree with it.
ERROR_PATH_RE = re.compile(r"<PATH>|<FIXTURES>[^\s\"']*")


def _normalized_view(baseline: dict, drop_environment_dependent: bool = False) -> dict:
    """Content view with interpreter-owned wording collapsed to placeholders.

    With ``drop_environment_dependent``, per-fixture ``exploit`` + ``risk`` (and
    the top-level risk mirror) are omitted: which concrete exploit BattaR finds
    and which risk points follow from it vary with libc/gadget discovery per
    platform, which is why test_golden strips ``exploit`` + ``risk``,
    validates exploit shape, checks ``strategy``, and checks risk with exploit
    compensation instead of verbatim equality. Used by ``--check`` only when
    the capture environment differs; on the capture host nothing is dropped.
    """
    view = _content_view(baseline)
    errors = {}
    for name, case in view.get("errors", {}).items():
        case = dict(case)
        for field in ("stdout", "stderr"):
            value = case.get(field)
            if isinstance(value, str):
                value = ARGPARSE_CHOICES_RE.sub("(choose from <choices>)", value)
                value = ERROR_PATH_RE.sub("<X>", value)
                case[field] = value
        errors[name] = case
    view["errors"] = errors
    if drop_environment_dependent:
        reports = {}
        for name, report in view.get("json", {}).items():
            report = dict(report)
            report.pop("exploit", None)
            report.pop("risk", None)
            reports[name] = report
        view["json"] = reports
        view.pop("risk", None)
    return view


def _environment_diff(saved: dict, captured: dict) -> list[str]:
    differences = []
    for key in VOLATILE_PROVENANCE:
        before = saved.get("provenance", {}).get(key)
        after = captured.get("provenance", {}).get(key)
        if before != after:
            differences.append(f"{key} {before!r} -> {after!r}")
    return differences


# Whole-file entropy is a sum of `math.log` calls, so the last bits of the value
# come from the platform's libm and not from BattaR: the same fixture scores
# 2.5677270346292733 on the Windows capture host and 2.5677270346292698 on the CI
# Linux image (2e-15 relative). Floats are therefore compared with a 1e-12
# relative tolerance while every other value stays exact; a genuine change in the
# algorithm moves entropy by many orders of magnitude more than that. `--check`
# and the golden suite share this one implementation so they cannot disagree.
FLOAT_REL_TOL = 1e-12
FLOAT_ABS_TOL = 1e-12


def values_match(actual, expected) -> bool:
    """Structural equality in which floats may differ within ``FLOAT_*_TOL``."""
    if isinstance(actual, bool) or isinstance(expected, bool):
        return actual is expected
    if isinstance(actual, float) or isinstance(expected, float):
        if not (isinstance(actual, float) and isinstance(expected, float)):
            return False
        return math.isclose(actual, expected, rel_tol=FLOAT_REL_TOL, abs_tol=FLOAT_ABS_TOL)
    if isinstance(actual, dict) and isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            values_match(actual[key], expected[key]) for key in actual
        )
    if isinstance(actual, list) and isinstance(expected, list):
        return len(actual) == len(expected) and all(
            values_match(left, right) for left, right in zip(actual, expected)
        )
    return actual == expected


def first_difference(actual, expected, path: str = "$") -> str | None:
    """Path and values of the first mismatch, for an actionable failure message."""
    if isinstance(actual, dict) and isinstance(expected, dict):
        for key in sorted(set(actual) | set(expected), key=str):
            if key not in actual or key not in expected:
                return f"{path}.{key}: present on one side only"
            found = first_difference(actual[key], expected[key], f"{path}.{key}")
            if found:
                return found
        return None
    if isinstance(actual, list) and isinstance(expected, list):
        if len(actual) != len(expected):
            return f"{path}: length {len(actual)} != {len(expected)}"
        for index, (left, right) in enumerate(zip(actual, expected)):
            found = first_difference(left, right, f"{path}[{index}]")
            if found:
                return found
        return None
    if values_match(actual, expected):
        return None
    return f"{path}: {actual!r} != {expected!r}"


def capture() -> dict:
    if not BATTAR_PY.is_file():
        raise SystemExit("battar.py not found next to scripts/")

    (GOLDEN / "cli").mkdir(parents=True, exist_ok=True)

    result = {
        "schema": 1,
        "note": (
            "Characterization baseline for the unmodified battar.py at M0. "
            "Regenerate with: python scripts/capture_baseline.py"
        ),
        "provenance": {
            "battar_sha256": sha256_file(BATTAR_PY),
            "fixture_manifest_sha256": sha256_file(FIXTURES / "MANIFEST.sha256"),
            "python": platform.python_version(),
            "pwntools": _package_version("pwntools"),
            "pefile": _package_version("pefile"),
            "file": shutil.which("file") is not None,
        },
        "cli": {},
        "json": {},
        "errors": {},
    }

    for name, fixture, extra, markers in CLI_CASES:
        code, raw_out, raw_err = run_cli([str(FIXTURES / fixture), *extra])
        if code != 0:
            raise SystemExit(f"{name}: expected exit 0, got {code}\n{raw_err}")
        out = normalize(raw_out)
        (GOLDEN / "cli" / f"{name}.txt").write_text(out, encoding="utf-8")
        result["cli"][name] = {
            "fixture": fixture,
            "args": extra,
            "returncode": code,
            "anchors": _anchors(out, markers, name),
            "stdout_file": f"cli/{name}.txt",
        }

    risks = {}
    for fixture in JSON_FIXTURES:
        code, raw_out, raw_err = run_cli(["--json", str(FIXTURES / fixture)])
        if code != 0:
            raise SystemExit(f"--json {fixture}: expected exit 0, got {code}\n{raw_err}")
        report = json.loads(raw_out)
        report["file"] = os.path.basename(report["file"])
        result["json"][fixture] = report
        risks[fixture] = dict(report["risk"])

    result["risk"] = risks

    json_keys = {"ELF": set(), "PE": set()}
    for fixture, report in result["json"].items():
        fmt = report.get("format")
        if fmt in json_keys:
            json_keys[fmt].update(report)
    result["json_keys"] = {k: sorted(v) for k, v in json_keys.items()}

    for name, args, expected_code, anchor in ERROR_CASES:
        code, raw_out, raw_err = run_cli(args)
        out, err = normalize(raw_out), normalize(raw_err)
        combined = out + err
        if code != expected_code:
            raise SystemExit(f"{name}: expected exit {expected_code}, got {code}")
        if anchor not in combined:
            raise SystemExit(f"{name}: expected {anchor!r} in output/err, got:\n{out}\n{err}")
        result["errors"][name] = {
            # Paths are stored relative to <FIXTURES> so the baseline is portable.
            "args": [str(a).replace(str(FIXTURES), "<FIXTURES>").replace("\\", "/") for a in args],
            "returncode": code,
            "stdout": out,
            "stderr": err,
        }

    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="compare against the committed baseline instead of writing it")
    args = parser.parse_args()

    baseline_path = GOLDEN / "baseline.json"
    cli_dir = GOLDEN / "cli"

    if args.check:
        # `--check` must NOT mutate the working tree. `capture()` rewrites
        # `cli/*.txt`; snapshot + restore + compare against the generated.
        if not baseline_path.is_file():
            print("baseline.json missing; run without --check first", file=sys.stderr)
            return 1
        saved_baseline = baseline_path.read_text(encoding="utf-8")
        cli_dir.mkdir(parents=True, exist_ok=True)
        saved_cli = {p.name: p.read_text(encoding="utf-8") for p in cli_dir.glob("*.txt") if p.is_file()}

        try:
            captured = capture()
        finally:
            pass
        generated_cli = {p.name: p.read_text(encoding="utf-8") for p in cli_dir.glob("*.txt") if p.is_file()}

        # restore working tree
        for p in cli_dir.glob("*.txt"):
            if p.name in saved_cli:
                p.write_text(saved_cli[p.name], encoding="utf-8")
            else:
                p.unlink()
        for name, content in saved_cli.items():
            (cli_dir / name).write_text(content, encoding="utf-8")
        baseline_path.write_text(saved_baseline, encoding="utf-8")  # harmless; check doesn't write baseline

        saved = json.loads(saved_baseline)
        # Ambient platform differences are recorded before deciding which
        # comparison is meaningful.
        environment = _environment_diff(saved, captured)
        drop_environment_dependent = bool(environment)
        saved_view = _normalized_view(saved, drop_environment_dependent)
        captured_view = _normalized_view(captured, drop_environment_dependent)
        ok_baseline = values_match(saved_view, captured_view)
        difference = None if ok_baseline else first_difference(captured_view, saved_view)
        # Full CLI text is byte-exact only on the capture environment (the
        # unanchored rows carry `file` output and library formatting). Anchors
        # are compared through baseline.json above and by the golden suite.
        ok_cli = True if environment else saved_cli == generated_cli
        if not ok_baseline or not ok_cli:
            which = []
            if not ok_baseline:
                which.append("baseline.json" + (f" ({difference})" if difference else ""))
            if not ok_cli:
                diffs = sorted(set(saved_cli) ^ set(generated_cli)) + sorted(
                    k for k in saved_cli.keys() & generated_cli.keys() if saved_cli[k] != generated_cli[k]
                )
                which.append("cli: " + ", ".join(diffs))
            print("BASELINE DRIFT: " + "; ".join(which), file=sys.stderr)
            return 1
        if environment:
            print("baseline matches (content); CLI snapshots not compared, "
                  "environment differs: " + ", ".join(environment))
            return 0
        print("baseline matches")
        return 0

    captured = capture()
    rendered = json.dumps(captured, indent=2, sort_keys=True) + "\n"
    baseline_path.write_text(rendered, encoding="utf-8")
    print(f"wrote {baseline_path.relative_to(ROOT)} and {len(CLI_CASES)} CLI snapshots")
    print(f"json reports: {len(JSON_FIXTURES)} fixtures")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
