"""M2 security suite.

Two proofs, both with synthetic fixtures and controlled test doubles; **no
real target is ever executed**:

1. **Zero target execution** for all ordinary static analysis (every CLI
   section, JSON mode, `--all`, exploit, gadgets, ELF + PE). The test checks
   that NO spawn API (`subprocess.*`, `os.*exec/spawn/fork`, pwntools
   `process`, `pwnlib.elf.elf._patch_elf_and_read_maps`) is used to run the
   target, and that `_DYNAMIC_AUTHORIZED` stays False.
2. **Dynamic execution policy**: explicit authorization, TTY confirmation,
   verified safe environment, no env/legacy bypass, structured refusal,
   hard backstop `_require_execution()`.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"

ANALYZER_PROGRAMS = {
    "file", "diec", "die", "capa", "ropgadget", "ropper",
    "objdump", "readelf", "strings", "nm", "ldd",
}


def _args(**over):
    base = dict(binary="x", section=None, all=True, limit=1000, min_len=4,
                auto_offset=False, auto_offset_timeout=5, json=False,
                allow_target_execution=False)
    base.update(over)
    return SimpleNamespace(**base)


def _real_spawn_apis():
    """Names of os.* exec/spawn/fork functions present on this platform."""
    names = ["system", "execv", "execve", "execvp", "execvpe", "execl", "execle",
             "execlp", "execlpe", "spawnv", "spawnve", "spawnl", "spawnle",
             "posix_spawn", "posix_spawnp", "fork", "forkpty"]
    return [n for n in names if hasattr(os, n)]


# ---------------------------------------------------------------------------
# 1. zero target execution for ordinary static analysis
# ---------------------------------------------------------------------------


def _spy_all_spawn_apis(monkeypatch, record):
    # Import pwntools BEFORE installing spies: `from pwn import ...` runs
    # `pwn/__init__.py`, which on Linux calls `subprocess.check_output(['file',...])`
    # for `platform.architecture()`. We must not spy on that import-time probe.
    try:
        import pwn  # noqa: F401
        import pwnlib.tubes.process  # noqa: F401
        import pwnlib.elf.elf  # noqa: F401
        try:
            pwn.context.log_level = "error"
        except Exception:
            pass
    except Exception:
        pass

    def make(name):
        def spy(*a, **k):
            record.append((name, a, k))
            raise RuntimeError(f"blocked {name}")
        return spy

    for fn in ("Popen", "run", "call", "check_output", "check_call"):
        monkeypatch.setattr(subprocess, fn, make(f"subprocess.{fn}"))
    for fn in _real_spawn_apis():
        monkeypatch.setattr(os, fn, make(f"os.{fn}"))
    try:
        import pwnlib.tubes.process as pp
        monkeypatch.setattr(pp, "process", make("pwnlib.tubes.process.process"))
    except Exception:
        pass
    try:
        import pwnlib.elf.elf as pe
        monkeypatch.setattr(pe, "process", make("pwnlib.elf.elf.process"))
    except Exception:
        pass


def test_analyze_elf_every_section_zero_target_execution(battar, monkeypatch, capsys):
    record = []
    _spy_all_spawn_apis(monkeypatch, record)
    summary = {}
    battar.analyze_elf(str(FIXTURES / "elf64_basic.elf"), set(battar.ALL_SECTIONS), _args(), summary)
    capsys.readouterr()
    assert battar._DYNAMIC_AUTHORIZED is False
    for name, a, k in record:
        _assert_not_target_exec(name, a, k, FIXTURES / "elf64_basic.elf")


def test_analyze_pe_every_section_zero_target_execution(battar, monkeypatch, capsys):
    record = []
    _spy_all_spawn_apis(monkeypatch, record)
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_basic.exe"), set(battar.ALL_SECTIONS), _args(), summary)
    capsys.readouterr()
    assert battar._DYNAMIC_AUTHORIZED is False
    for name, a, k in record:
        _assert_not_target_exec(name, a, k, FIXTURES / "pe64_basic.exe")


def _assert_not_target_exec(api_name, a, k, target):
    argv = _extract_argv(a, k)
    # the target may be passed as DATA to a read-only analyzer (e.g. `file <target>`);
    # it must never be the PROGRAM being run.
    if argv and not api_name.startswith("pwnlib"):
        program = Path(argv[0].replace("\\", "/")).name.lower().removesuffix(".exe")
        # the analyzed file itself is never the program; only read-only analyzers may run
        assert program != target.name.lower(), f"{api_name}: target as program {argv}"
        if program and program not in ANALYZER_PROGRAMS and not program.endswith(".py"):
            raise AssertionError(f"{api_name}: unexpected program spawned {program!r}")


def _extract_argv(a, k):
    if a:
        first = a[0]
        if isinstance(first, (list, tuple)):
            return [str(x) for x in first]
        return [str(first)]
    return [str(k.get("args") or k.get("cmd") or k.get("command") or "")]


@pytest.mark.parametrize("section", ["exploit", "gadgets", "build", "packer", "entropy",
                                     "dangerous", "strings", "symbols", "interesting", "plt", "got"])
def test_individual_sections_never_execute(battar, monkeypatch, capsys, section):
    record = []
    _spy_all_spawn_apis(monkeypatch, record)
    battar.analyze_elf(str(FIXTURES / "elf64_basic.elf"), {section}, _args(), {})
    capsys.readouterr()
    for name, a, k in record:
        _assert_not_target_exec(name, a, k, FIXTURES / "elf64_basic.elf")


def test_no_use_of_elf_libc_or_elf_libs_for_static_analysis(battar, monkeypatch, capsys):
    pwnlib = pytest.importorskip("pwnlib")
    pwn = pytest.importorskip("pwn")
    pwn.context.log_level = "error"
    ELFCls = pwnlib.elf.elf.ELF
    accessed = []

    def make_probe(attr):
        def probe(self):
            accessed.append(attr)
            raise AssertionError(f"accessed pwntools {attr} (would execute target)")
        return probe

    monkeypatch.setattr(ELFCls, "libc", property(make_probe("libc")))
    monkeypatch.setattr(ELFCls, "libs", property(make_probe("libs")))
    monkeypatch.setattr(ELFCls, "_populate_libraries", make_probe("_populate_libraries"))
    monkeypatch.setattr(ELFCls, "_patch_elf_and_read_maps", make_probe("_patch_elf_and_read_maps"))

    battar.analyze_elf(str(FIXTURES / "elf64_basic.elf"), set(battar.ALL_SECTIONS), _args(), {})
    capsys.readouterr()
    assert accessed == [], f"unsafe pwntools attributes accessed: {accessed}"


def test_pwnlib_patch_elf_and_read_maps_is_not_triggered(battar, monkeypatch, capsys):
    pwnlib = pytest.importorskip("pwnlib")
    called = []

    def boom(self):
        called.append("_patch_elf_and_read_maps")
        raise AssertionError("_patch_elf_and_read_maps called -> would execute patched target copy")

    monkeypatch.setattr(pwnlib.elf.elf.ELF, "_patch_elf_and_read_maps", boom)
    battar.analyze_elf(str(FIXTURES / "elf64_basic.elf"), set(battar.ALL_SECTIONS), _args(), {})
    capsys.readouterr()
    assert called == []


# CLI child-level proof (the child runs unguarded; our audit hook blocks + records)
def test_cli_json_mode_zero_target_execution_attempt(run_cli):
    result = run_cli("--json", FIXTURES / "elf64_basic.elf")
    assert result.returncode == 0, result.stderr
    assert not any("elf64_basic.elf" in line.split(",")[1] for line in result.guard_log if "," in line), result.guard_log
    # no spawn of the original target at all
    assert not any("elf64_basic.elf" in line for line in result.guard_log), result.guard_log


def test_cli_all_sections_json_zero_target_execution(run_cli):
    result = run_cli("--json", "--all", FIXTURES / "elf64_basic.elf")
    assert result.returncode == 0, result.stderr
    assert not any("elf64_basic.elf" in line for line in result.guard_log), result.guard_log


# ---------------------------------------------------------------------------
# 2. dynamic execution policy
# ---------------------------------------------------------------------------


def test_auto_offset_alone_does_not_execute(battar, monkeypatch, capsys):
    """`--auto-offset` without `--allow-target-execution` => refused, no spawn, static continues."""
    record = []
    _spy_all_spawn_apis(monkeypatch, record)
    summary = {}
    battar.show_exploit_helper(str(FIXTURES / "elf64_basic.elf"),
                               _real_elf(battar, "elf64_basic.elf"),
                               _args(auto_offset=True, allow_target_execution=False), summary)
    capsys.readouterr()
    assert record == [], f"something spawned: {record}"
    assert battar._DYNAMIC_AUTHORIZED is False
    rec = summary.get("execution_records", [])
    assert rec and rec[0]["requested"] is True and rec[0]["allowed"] is False
    assert rec[0]["performed"] is False and rec[0]["status"] == "refused"
    assert rec[0]["sandboxed"] is False and rec[0]["policy_version"] == "m2.1"


def test_auto_offset_with_flag_but_windows_refuses(battar, monkeypatch, capsys):
    """WINDOWS-ONLY. On Windows `_dynamic_environment_safe` refuses; no spawn even WITH the flag."""
    if not battar._is_windows():
        pytest.skip("Windows-only check")
    record = []
    _spy_all_spawn_apis(monkeypatch, record)
    summary = {}
    battar.show_exploit_helper(str(FIXTURES / "elf64_basic.elf"),
                               _real_elf(battar, "elf64_basic.elf"),
                               _args(auto_offset=True, allow_target_execution=True), summary)
    out = capsys.readouterr().out
    assert record == [], f"something spawned: {record}"
    assert summary["execution_records"][0]["allowed"] is False
    assert summary["execution_records"][0]["performed"] is False
    if battar._is_windows():
        assert "refusing dynamic execution" in out or "not safe" in out or "Windows" in out


def test_no_environment_variable_bypass(battar, monkeypatch):
    monkeypatch.setenv("BATTAR_LEGACY_DYNAMIC", "1")
    monkeypatch.setenv("BATTAR_ALLOW_TARGET_EXECUTION", "1")
    args = _args(allow_target_execution=False)
    assert battar._dynamic_permitted(args) is False


def test_dynamic_permitted_requires_explicit_flag(battar):
    assert battar._dynamic_permitted(_args(allow_target_execution=False)) is False
    assert battar._dynamic_permitted(_args(allow_target_execution=True)) is True
    assert battar._dynamic_permitted(SimpleNamespace()) is False  # attribute absent


def test_require_execution_hard_backstop(battar):
    battar._DYNAMIC_AUTHORIZED = False
    with pytest.raises(battar.DynamicExecutionRefused):
        battar._require_execution()
    try:
        battar._DYNAMIC_AUTHORIZED = True
        battar._require_execution()  # does not raise
    finally:
        battar._DYNAMIC_AUTHORIZED = False


def test_attempt_offset_once_requires_execution(battar):
    """`_attempt_offset_once` calls `_require_execution()` before any `process()`."""
    battar._DYNAMIC_AUTHORIZED = False
    with pytest.raises(battar.DynamicExecutionRefused):
        battar._attempt_offset_once(_real_elf(battar, "elf64_basic.elf"), 300, 1)


def test_find_offset_dynamic_requires_dynamic_authorized(battar, monkeypatch, capsys):
    record = []
    _spy_all_spawn_apis(monkeypatch, record)
    elf = _real_elf(battar, "elf64_basic.elf")
    with pytest.raises(battar.DynamicExecutionRefused):
        battar.find_offset_dynamic(str(FIXTURES / "elf64_basic.elf"), elf, dynamic_authorized=False)
    assert record == []


def test_dynamic_environment_safe_refuses_on_windows(battar):
    if not battar._is_windows():
        pytest.skip("Windows-only check")
    safe, reasons = battar._dynamic_environment_safe()
    assert safe is False and any("Windows" in r for r in reasons)


def test_dynamic_environment_safe_rejects_unreadable_core_pattern(battar, monkeypatch, tmp_path):
    """Linux logic (mocked; NOT a real Linux kernel run)."""
    if battar._is_windows():
        monkeypatch.setattr(battar, "_is_windows", lambda: False)
    monkeypatch.setattr(battar, "_read_text_file", lambda p: None)
    safe, reasons = battar._dynamic_environment_safe(work_dir=str(tmp_path))
    assert safe is False
    assert any("core_pattern" in r for r in reasons)


def test_dynamic_environment_safe_rejects_piped_core_pattern(battar, monkeypatch, tmp_path):
    """core_pattern piped to a handler => refuse (mocked Linux; not a real Linux run)."""
    monkeypatch.setattr(battar, "_is_windows", lambda: False)
    monkeypatch.setattr(battar, "_read_text_file", lambda p: "|/usr/lib/systemd/systemd-coredump %P")
    safe, reasons = battar._dynamic_environment_safe(work_dir=str(tmp_path))
    assert safe is False
    assert any("pipes cores" in r for r in reasons)


def test_dynamic_environment_safe_rejects_shared_workdir(battar, monkeypatch, tmp_path):
    monkeypatch.setattr(battar, "_is_windows", lambda: False)
    monkeypatch.setattr(battar, "_read_text_file", lambda p: "core\n")
    shared = tmp_path / "shared"; shared.mkdir(); os.chmod(shared, 0o777)
    safe, reasons = battar._dynamic_environment_safe(work_dir=str(shared))
    assert safe is False


def test_confirm_dynamic_tty_non_interactive_requires_flag(battar, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert battar._confirm_dynamic_tty("x") is True  # non-interactive: explicit flag suffices


def test_confirm_dynamic_tty_interactive_requires_yes(battar, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _p: "y")
    assert battar._confirm_dynamic_tty("x") is True
    monkeypatch.setattr("builtins.input", lambda _p: "n")
    assert battar._confirm_dynamic_tty("x") is False
    monkeypatch.setattr("builtins.input", lambda _p: (_ for _ in ()).throw(EOFError()))
    assert battar._confirm_dynamic_tty("x") is False


def _real_elf(battar, name):
    pwn = pytest.importorskip("pwn")
    pwn.context.log_level = "error"
    return pwn.ELF(str(FIXTURES / name), checksec=False)


# ---------------------------------------------------------------------------
# 3. structured error classification (M2 fix of the M0 defect)
# ---------------------------------------------------------------------------


def test_structured_errors_exist_and_do_not_alias(battar):
    assert issubclass(battar.UnsupportedFormatError, battar.BattaRError)
    assert issubclass(battar.MalformedBinaryError, battar.BattaRError)
    assert issubclass(battar.MissingDependencyError, battar.BattaRError)
    assert issubclass(battar.DynamicExecutionRefused, battar.BattaRError)
    assert issubclass(battar.BattaRFileNotFound, battar.BattaRError)
    assert issubclass(battar.BattaRPermissionError, battar.BattaRError)
    assert not issubclass(battar.UnsupportedFormatError, battar.MalformedBinaryError)


def test_analyze_raises_malformed_not_systemexit(battar, capsys):
    with pytest.raises(battar.MalformedBinaryError):
        battar.analyze_elf(str(FIXTURES / "malformed" / "elf_truncated.elf"), {"build"}, _args(), {})
    capsys.readouterr()
