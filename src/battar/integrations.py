"""Optional read-only external integrations.

External analyzer programs inspect target bytes; they are not target execution.
No integration in this module requires an optional tool, runs a shell, or changes
analysis output when a tool is absent. Failure at an individual integration is
reported to its caller and must not make unrelated analysis fail.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable
from typing import Optional

from battar.core import ToolIntegrationResult


# Tool name, accepted executable names, capabilities. Versions are intentionally
# not probed: availability discovery must not invoke arbitrary installed tools.
OPTIONAL_TOOLS: tuple[tuple[str, tuple[str, ...], list[str]], ...] = (
    ("diec", ("diec", "die"), ["format", "linker", "compiler", "libraries", "protector", "packer"]),
    ("capa", ("capa",), ["capability matching", "ATT&CK mappings", "namespaces"]),
    ("ROPgadget", ("ROPgadget",), ["ROP/JOP gadget discovery"]),
    ("ropper", ("ropper",), ["ROP gadget discovery"]),
    ("file", ("file",), ["file-type identification"]),
    ("yara", ("yara",), ["signature matching"]),
    ("binwalk", ("binwalk",), ["embedded-data discovery", "explicit extraction"]),
    ("upx", ("upx",), ["allow-listed static unpacking on a private copy"]),
)


def probe_optional_tools(
    which: Optional[Callable[[str], Optional[str]]] = None,
) -> list[ToolIntegrationResult]:
    """Return availability for optional read-only tools without invoking them.

    ``which`` is injectable for tests. No version command, target analysis, or
    shell invocation is performed. A discovered executable is not proof that a
    later read-only invocation will succeed; callers still handle runtime
    timeout/error/output failures.
    """
    find_executable = shutil.which if which is None else which
    results: list[ToolIntegrationResult] = []

    for tool, executables, capabilities in OPTIONAL_TOOLS:
        executable = next((found for name in executables if (found := find_executable(name))), None)
        results.append(ToolIntegrationResult(
            tool=tool,
            available=executable is not None,
            success=executable is not None,
            version=None,
            capabilities=list(capabilities),
            limitations=(
                [] if executable is not None
                else ["Optional tool not found; built-in analysis/fallback remains available."]
            ),
            metadata={
                "executable": executable,
                "executable_names": list(executables),
                "version_checked": False,
            },
        ))

    return results


# ---------------------------------------------------------------------------
# Optional generated-detection + embedded-data tools (feature plan items 5/6)
# ---------------------------------------------------------------------------

YARA_TIMEOUT = 60
BINWALK_TIMEOUT = 60
_YARA_RULE_SUFFIXES = {".yar", ".yara"}
_LOGGER_NAME = "battar"


def _log():
    import logging

    return logging.getLogger(_LOGGER_NAME)


def _yara_rule_files(rules_dir) -> list:
    """Rule files in ``rules_dir``; a single rule file is accepted too.

    No network, no ruleset bundled; absent/empty locations produce no calls.
    Reading directory names doesn't read or execute rule-embedded payloads.
    """
    if not rules_dir:
        return []
    root = os.fspath(rules_dir)
    if os.path.isfile(root):
        return [os.path.abspath(root)]
    if not os.path.isdir(root):
        return []
    files = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            if os.path.splitext(filename)[1].lower() in _YARA_RULE_SUFFIXES:
                files.append(os.path.join(dirpath, filename))
    return sorted(os.path.abspath(p) for p in files)


def run_yara(path, rules_dir, timeout=YARA_TIMEOUT):
    """Best-effort `yara` matching against local rules; `None` on unavailability.

    ``rules_dir`` may contain `.yara`/`.yar` rule files (recursively) or name
    one rule file. Each rule file is run separately with argv (no shell),
    closed stdin, bounded timeout, `check=False`. Returns a sorted list of
    `{"rule", "rule_file", "target"}` matches on success, `[]` when rules ran
    with no match, and `None` when `yara`, rules, invocation, or output checks
    are unavailable. Never executes target-derived code; it reads target bytes.
    """
    exe = shutil.which("yara")
    if not exe:
        return None

    rule_files = _yara_rule_files(rules_dir)
    if not rule_files:
        return None

    target = os.fsdecode(os.fspath(path))
    matches = []
    for rule_file in rule_files:
        try:
            proc = subprocess.run(
                [exe, rule_file, target],
                capture_output=True,
                text=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
                check=False,
                shell=False,
                errors="replace",
            )
        except Exception:
            _log().debug("yara invocation failed for %s with rules %s", target, rule_file, exc_info=True)
            return None

        if proc.returncode != 0:
            _log().debug("yara exited %s for %s with rules %s: %s",
                         proc.returncode, target, rule_file, (proc.stderr or "")[:500])
            return None

        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            # `yara RULES TARGET` prints `<rule-name> <echoed-target>`.
            parts = line.split(" ", 1)
            rule_name = parts[0]
            if not rule_name:
                continue
            matches.append({
                "rule": rule_name,
                "rule_file": rule_file,
                "target": target,
            })

    matches.sort(key=lambda item: (item["rule"], item["rule_file"]))
    return matches


def run_binwalk(path, extract_dir=None, timeout=BINWALK_TIMEOUT):
    """Best-effort `binwalk` embedded-data scan; `None` on unavailability.

    Without ``extract_dir``, runs read-only binwalk scan output. With
    ``extract_dir``, passes `--extract --directory DIR` so binwalk can carve
    embedded files into that explicitly requested directory for separate
    review. No carved file is executed. Returns raw non-empty output lines,
    `[]` when binwalk ran with no reported findings, `None` on absent tool,
    invocation error, non-zero exit, or timeout. Never executes target code.
    """
    exe = shutil.which("binwalk")
    if not exe:
        return None

    target = os.fsdecode(os.fspath(path))
    args = [exe]
    if extract_dir:
        output_dir = os.fsdecode(os.fspath(extract_dir))
        try:
            os.makedirs(output_dir, exist_ok=True)
        except OSError:
            _log().debug("binwalk output directory unavailable: %s", output_dir, exc_info=True)
            return None
        args.extend(["--extract", "--directory", output_dir])
    args.append(target)

    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            check=False,
            shell=False,
            errors="replace",
        )
    except Exception:
        _log().debug("binwalk invocation failed for %s", target, exc_info=True)
        return None

    if proc.returncode != 0:
        _log().debug("binwalk exited %s for %s: %s", proc.returncode, target, (proc.stderr or "")[:500])
        return None

    output = ((proc.stdout or "") + (proc.stderr or "")).splitlines()
    return [line.strip() for line in output if line.strip()]
