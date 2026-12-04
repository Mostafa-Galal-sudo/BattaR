"""Proof that static analysis never *executes* a target binary.

There are two distinct claims, and both are tested:

1. **No execution.** Every spawn boundary (``subprocess.*``, ``os.*``,
   pwntools' ``process``) is wrapped by the ``forbid_target_execution``
   fixture. A test can only pass if nothing that would start a process
   actually got through. This is stronger than "we happen not to call it".

2. **No target on the command line.** The analysed file is only ever *read*
   (by BattaR's own byte parsing, or by read-only analyzer tools like
   ``file``/``diec``). Nothing is invoked *as* the target.
"""

from __future__ import annotations

import inspect
import subprocess
import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
TARGET = FIXTURES / "elf64_basic.elf"


def _args(**over):
    from types import SimpleNamespace

    base = dict(binary="x", section=None, all=True, limit=1000, min_len=4,
                auto_offset=False, auto_offset_timeout=5, json=False)
    base.update(over)
    return SimpleNamespace(**base)


# ---------------------------------------------------------------------------
# pwntools coverage (this is a security-critical path)
# ---------------------------------------------------------------------------


def test_pwnlib_elf_libs_attempts_to_execute_but_is_blocked(battar):
    """Documented pwntools behaviour, neutralised by the guard.

    ``pwnlib.elf.elf.ELF.libs`` (and ``.libc``) call
    ``_patch_elf_and_read_maps()``, which patches shellcode into a *copy* of
    the target and calls ``process(path)`` on it. Stock pwntools would
    execute a target-derived binary; here ``pwnlib.elf.elf.process`` is a
    blocked stub and ``subprocess.Popen`` is guarded, so no execution can
    occur and pwntools silently falls back to an empty mapping.
    """
    pwnlib = pytest.importorskip("pwnlib")
    pwn_elf = pwnlib.elf.elf
    pwn_process = pwnlib.tubes.process

    # pwntools really does try to create a process inside `_patch_elf_and_read_maps`.
    src = inspect.getsource(pwn_elf.ELF._patch_elf_and_read_maps)
    assert "process(" in src
    assert "os.chmod" in src  # it even marks the patched copy executable

    # ...and its `process` name is exactly what the guard replaces.
    assert pwn_elf.process.__name__ == "_blocked_elf_pwnlib_process"
    assert pwn_process.process is not pwn_elf.ELF  # sanity
    with pytest.raises(RuntimeError, match="blocked pwntools attempt"):
        pwn_elf.process(str(TARGET))

    # And it cannot fall back to raw subprocess on its own:
    assert subprocess.Popen.__name__ == "wrapper"


def test_analyse_elf_with_all_sections_runs_clean_under_guard(battar, capsys):
    """A full analyse_elf (which touches `elf.libc`/`elf.libs`) must not spawn anything real."""
    summary = {}
    battar.analyze_elf(str(TARGET), set(battar.ALL_SECTIONS), _args(), summary)
    capsys.readouterr()
    assert summary["format"] == "ELF"
    # reaching here at all means the global execution guard recorded no violation


# ---------------------------------------------------------------------------
# the analysed file is data, never a command
# ---------------------------------------------------------------------------


def test_target_path_is_never_a_spawn_program(battar, monkeypatch, capsys, tmp_path):
    """Spy at the subprocess boundary: no argv ever starts *with* the target."""
    spawned = []

    class _Dummy:
        def __init__(self, *a, **k):
            spawned.append((a, k))
            raise RuntimeError("no real process")

    monkeypatch.setattr(subprocess, "Popen", _Dummy)

    summary = {}
    battar.analyze_elf(str(TARGET), set(battar.ALL_SECTIONS), _args(), summary)
    capsys.readouterr()

    target_str = str(TARGET)
    for args, kwargs in spawned:
        argv = []
        if args:
            first = args[0]
            argv = [str(first)] if not isinstance(first, (list, tuple)) else [str(x) for x in first]
        else:
            argv = [str(kwargs.get("args"))]
        program = argv[0] if argv else ""
        assert program != target_str, f"target used as the program to run: {argv}"
        # Only read-only analyzers may ever be invoked at all.
        if program:
            name = Path(program).name.lower()
            assert name in {
                "file", "diec", "die", "capa", "ropgadget", "ropper",
                "objdump", "readelf", "strings", "nm", "ldd",
            } or name.endswith(".py"), f"unexpected program spawned: {program!r}"
