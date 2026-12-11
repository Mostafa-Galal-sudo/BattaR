"""Opt-in static unpacking: strictly allow-listed, copy-only, no execution."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

# Entry values are `(executable, args_before_target)`. Each addition requires a
# separate cited review showing the transform is static decompression, not
# runtime key recovery, VM emulation, self-modifying stub execution, etc.
# UPX `-d` decompresses in place on the copied file; original isn't touched.
# Source reference: UPX project, `upx -d` decompresses a UPX-packed executable.
STATIC_UNPACKERS: dict[str, tuple[str, list[str]]] = {
    "UPX": ("upx", ["-d"]),
}

UNPACK_TIMEOUT = 60
UNSUPPORTED_MESSAGE = (
    "Protector detected: {name}. Static unpacking not supported for this packer — "
    "it requires running the sample to recover the original code. "
    "Use a dedicated dynamic-unpacking workflow (e.g. Scylla, PE-sieve) "
    "in an isolated, disposable VM."
)
NO_PACKER_MESSAGE = "No packer/protector detected; nothing to unpack."
UNKNOWN_PACKER = "UNKNOWN_PACKER"


def canonical_packer_name(packer_name: Any) -> str | None:
    """Conservative name normalization; no inferred packer identification."""
    if packer_name is None:
        return None
    if not isinstance(packer_name, str):
        packer_name = str(packer_name)
    name = packer_name.strip()
    if not name:
        return None
    # `UPX` itself is what current BattaR verdicts emit. Accept common rendered
    # `UPX!` suffix only as naming, not as new packer detection.
    if name.rstrip("!").strip().lower() == "upx":
        return "UPX"
    return name


def _cleanup_directory(path: str | None) -> None:
    if path:
        shutil.rmtree(path, ignore_errors=True)


def run_static_unpack(path, packer_name, timeout=UNPACK_TIMEOUT) -> dict[str, Any] | None:
    """Run an allow-listed read-only unpacker on a private copy; never original.

    Returns `None` for unsupported packer, absent `path`, absent tool, copy
    failure, timeout, invocation failure. A completed invocation returns
    `returncode`, `stderr`, `stdout`, `tool`, `success`, `unpacked_path`,
    `temp_dir`, `reason`. `unpacked_path=None` on failure. On returncode 0,
    `unpacked_path` points to the copied output; original file bytes and mtime
    aren't intentionally changed. No automatic deletion of successfully
    unpacked output; `_cleanup_directory(result['temp_dir'])` when inspection is
    done. Failed invocations clean up temporary dirs. No target code executes.
    """
    canonical = canonical_packer_name(packer_name)
    if canonical not in STATIC_UNPACKERS:
        return None
    source = Path(path)
    if not source.is_file():
        return None

    executable_name, tool_args = STATIC_UNPACKERS[canonical]
    exe = shutil.which(executable_name)
    if not exe:
        return None

    temp_dir = tempfile.mkdtemp(prefix="battar-static-unpack-")
    try:
        os.chmod(temp_dir, 0o700)
    except OSError:
        pass
    try:
        copied_path = Path(temp_dir) / (source.name or "target.bin")
        shutil.copyfile(source, copied_path)
    except Exception:
        _cleanup_directory(temp_dir)
        return None

    command = [exe, *tool_args, os.fsdecode(os.fspath(copied_path))]
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            check=False,
            shell=False,
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        _cleanup_directory(temp_dir)
        return None
    except Exception:
        _cleanup_directory(temp_dir)
        return None

    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    returncode = int(proc.returncode)
    success = returncode == 0
    if not success:
        _cleanup_directory(temp_dir)
        unpacked_path = None
        reason = f"`{executable_name}` exited {returncode}; no unpacked output claimed"
    elif not copied_path.is_file():
        _cleanup_directory(temp_dir)
        unpacked_path = None
        success = False
        reason = f"`{executable_name}` returned 0 but no output file was present; no unpacked output claimed"
    else:
        unpacked_path = os.fsdecode(os.fspath(copied_path))
        reason = "tool returned 0 and output file exists; verify unpacked output independently before further analysis"

    return {
        "unpacked_path": unpacked_path,
        "tool": exe,
        "returncode": returncode,
        "stderr": stderr,
        "stdout": stdout,
        "success": success,
        "temp_dir": temp_dir if success else None,
        "reason": reason,
        "command_name": executable_name,
        "packer": canonical,
    }


def detected_packer_name(summary: dict[str, Any]) -> str | None:
    """Read current packer verdict fields; no target content interpreted."""
    for key in ("packer_name", "protector", "packer", "name"):
        value = summary.get(key)
        name = canonical_packer_name(value)
        if name:
            return name
    verdict = summary.get("packer_verdict") or summary.get("verdict")
    if isinstance(verdict, dict):
        for key in ("name", "protector", "packer"):
            name = canonical_packer_name(verdict.get(key))
            if name:
                return name
    diec = summary.get("diec_result")
    if isinstance(diec, dict):
        for key in ("protector", "packer", "name"):
            name = canonical_packer_name(diec.get(key))
            if name:
                return name
    return None


def unpack_result(path, summary, *, format="UNKNOWN") -> dict[str, Any]:
    """Item3/4 result for `_main_single`, including honest refusal; no output mutation."""
    name = detected_packer_name(summary or {})
    base = {
        "attempted": False,
        "success": False,
        "packer": name,
        "name": name,
        "format": format,
        "unpacked_path": None,
    }
    if not name:
        return {**base, "reason": NO_PACKER_MESSAGE}

    canonical = canonical_packer_name(name)
    if canonical not in STATIC_UNPACKERS:
        return {**base, "reason": UNSUPPORTED_MESSAGE.format(name=name)}

    executable_name, _tool_args = STATIC_UNPACKERS[canonical]
    exe = shutil.which(executable_name)
    if not exe:
        return {
            **base,
            "packer": canonical,
            "name": name,
            "reason": f"Protector detected: {name}. `{executable_name}` isn't installed; no action. "
                      f"Static unpacking for {canonical} is supported when the optional tool is available; nothing attempted.",
        }

    raw = run_static_unpack(path, canonical)
    attempted = True
    if raw is None:
        return {
            **base,
            "packer": canonical,
            "name": name,
            "attempted": attempted,
            "reason": f"Protector detected: {name}. `{executable_name}` couldn't be run safely on a copy; no output claimed.",
        }

    return {
        **base,
        **raw,
        "packer": canonical,
        "name": name,
        "attempted": attempted,
        "reason": raw.get("reason"),
    }
