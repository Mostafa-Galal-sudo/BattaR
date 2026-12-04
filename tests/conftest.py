"""Shared pytest fixtures and safety guards for the BattaR test suite.

Two invariants are enforced globally, not per-test:

1. **No target execution.** Static analysis must never run the analysed
   binary. Every spawn entry point is intercepted; only the handful of
   third-party *byte parsers* BattaR shells out to (``file``, ``diec``,
   ``capa``, ...) may pass through. CLI tests additionally start the child
   interpreter with an audit hook (``tests/guards/sitecustomize.py``) so the
   restriction survives the process boundary.
2. **No optional external tools.** ``shutil.which`` is masked for those same
   tools so the suite proves BattaR degrades gracefully when they are absent.

The module under test is imported from ``battar.py`` exactly as it exists on
disk. M0 does not modify it.
"""

from __future__ import annotations

import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

import pytest

# ---------------------------------------------------------------------------
# paths and module loading
# ---------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent
TESTS = Path(__file__).resolve().parent
FIXTURES = TESTS / "fixtures"
GOLDEN = TESTS / "golden"
GUARDS = TESTS / "guards"
BATTAR_PY = ROOT / "battar.py"

# Make the typed package (`src/battar`) importable for M1+ tests WITHOUT
# shadowing the compatibility module `battar.py`, which is loaded separately
# by path as `battar_under_test`. `src` is inserted first (and duplicates
# removed), so `battar` resolves to the `src/battar` PACKAGE, not the root
# `battar.py` compatibility script, even under `python -m pytest` + editable install.
_SRC = (ROOT / "src").resolve()
sys.modules.pop("battar", None)
sys.path = [str(_SRC)] + [p for p in sys.path if p != str(_SRC)]

MODULE_NAME = "battar_under_test"

# Captured before any guard patches the module attributes.
_REAL_POPEN = subprocess.Popen


def _load_by_path(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:  # pragma: no cover - defensive
        raise ImportError(f"cannot load {name} from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


guard_policy = _load_by_path("_battar_guard_policy", GUARDS / "_battar_guard_policy.py")


@pytest.fixture(scope="session")
def battar():
    """The unmodified ``battar.py`` imported as a module (never executed)."""
    return _load_by_path(MODULE_NAME, BATTAR_PY)


# ---------------------------------------------------------------------------
# execution guard
# ---------------------------------------------------------------------------


class TargetExecutionBlocked(RuntimeError):
    """Raised when something tries to run a target binary during tests."""


@dataclass
class _Violation:
    kind: str
    argv: list[str]


@dataclass
class _GuardState:
    violations: list[_Violation] = field(default_factory=list)


def _guard_wrapper(real, kind: str, state: _GuardState):
    def wrapper(*args, **kwargs):
        if guard_policy.spawn_allowed(kind, args, kwargs):
            return real(*args, **kwargs)
        argv = guard_policy.extract_argv(args, kwargs)
        state.violations.append(_Violation(kind=kind, argv=argv))
        raise TargetExecutionBlocked(
            f"blocked {kind} spawn of {argv!r}; static analysis must not run the target"
        )

    return wrapper


@pytest.fixture(autouse=True)
def forbid_target_execution(monkeypatch):
    """Fail any test that attempts to spawn a non-analyzer program."""
    state = _GuardState()

    monkeypatch.setattr(subprocess, "Popen", _guard_wrapper(_REAL_POPEN, "subprocess.Popen", state))
    monkeypatch.setattr(subprocess, "run", _guard_wrapper(subprocess.run, "subprocess.run", state))
    monkeypatch.setattr(subprocess, "call", _guard_wrapper(subprocess.call, "subprocess.call", state))
    monkeypatch.setattr(
        subprocess, "check_output", _guard_wrapper(subprocess.check_output, "subprocess.check_output", state)
    )

    for name in (
        "system", "execv", "execve", "execvp", "execvpe",
        "execl", "execle", "execlp", "execlpe",
        "spawnv", "spawnve", "spawnl", "spawnle",
        "posix_spawn", "posix_spawnp", "fork", "forkpty",
    ):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, _guard_wrapper(getattr(os, name), f"os.{name}", state))

    try:
        import pwnlib.tubes.process as pwn_process
    except Exception:  # pwntools is optional
        pwn_process = None
    if pwn_process is not None:
        monkeypatch.setattr(
            pwn_process, "process", _guard_wrapper(pwn_process.process, "pwnlib.process", state)
        )
        try:
            import pwnlib.elf.elf as pwn_elf
        except Exception:
            pwn_elf = None
        if pwn_elf is not None:
            # pwnlib.elf.elf binds `process` directly at import time; patch the
            # local reference too. `_populate_libraries()` uses it to patch
            # shellcode into a copy of the target and EXECUTE it (`elf.libs`,
            # `elf.libc`, and therefore BattaR's `exploit`/`gadgets` sections
            # on an unguarded pwntools). Blocking here means that spawn never
            # reaches `subprocess.Popen`, and pwntools falls back to `{}`.
            def _blocked_elf_pwnlib_process(*args, **kwargs):
                raise TargetExecutionBlocked(
                    "blocked pwntools attempt to execute a patched copy of the target"
                )

            monkeypatch.setattr(pwn_elf, "process", _blocked_elf_pwnlib_process)

    yield state

    if state.violations:
        rendered = ", ".join(f"{v.kind}{v.argv!r}" for v in state.violations)
        pytest.fail(f"test attempted to execute a target binary: {rendered}")


_OPTIONAL_TOOLS = ("diec", "die", "capa", "ROPgadget", "ropper", "file")


@pytest.fixture(autouse=True)
def forbid_external_tools(monkeypatch):
    """Pretend no optional external tool is installed, for every test."""
    real_which = shutil.which

    def fake_which(cmd, *args, **kwargs):
        name = os.path.basename(str(cmd)).lower()
        if name.endswith(".exe"):
            name = name[:-4]
        if name in {tool.lower() for tool in _OPTIONAL_TOOLS}:
            return None
        return real_which(cmd, *args, **kwargs)

    monkeypatch.setattr(shutil, "which", fake_which)
    yield


@pytest.fixture(autouse=True)
def reset_module_caches(battar):
    """Clear module-level caches so tests cannot influence each other."""
    cache = getattr(battar, "_ROPGADGET_DUMP_CACHE", None)
    if cache is not None:
        cache.clear()
    yield
    if cache is not None:
        cache.clear()


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# Paths and volatile values that would otherwise make snapshots machine-specific.
_PATH_SUBS = [
    (re.compile(re.escape(str(FIXTURES))), "<FIXTURES>"),
    (re.compile(re.escape(str(ROOT))), "<ROOT>"),
    (re.compile(r"[A-Za-z]:\\[^\s\"']*"), "<PATH>"),
    (re.compile(r"/(?:home|tmp|Users)/[^\s\"']*"), "<PATH>"),
]


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def normalize(text: str) -> str:
    """ANSI-strip, unify newlines, mask machine-specific paths."""
    text = strip_ansi(text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    for pattern, replacement in _PATH_SUBS:
        text = pattern.sub(replacement, text)
    return text


@pytest.fixture
def fx():
    """Resolve a fixture name to an absolute path, failing loudly if absent."""

    def resolve(name: str) -> str:
        path = FIXTURES / name
        if not path.exists():
            raise AssertionError(
                f"missing fixture {name!r}; run: python tests/fixtures/build_fixtures.py"
            )
        return str(path)

    return resolve


@pytest.fixture
def make_args():
    """Build an argparse-equivalent namespace with production defaults."""

    def build(**overrides):
        defaults = dict(
            binary="<fixture>",
            section=None,
            all=False,
            limit=40,
            min_len=4,
            auto_offset=False,
            auto_offset_timeout=5,
            json=False,
        )
        defaults.update(overrides)
        return SimpleNamespace(**defaults)

    return build


@pytest.fixture
def capture():
    """Run a callable with stdout captured; return (result, cleaned text)."""

    def run(func, *args, **kwargs):
        buffer = io.StringIO()
        import contextlib

        with contextlib.redirect_stdout(buffer):
            result = func(*args, **kwargs)
        return result, normalize(buffer.getvalue())

    return run


@dataclass
class CliResult:
    returncode: int
    stdout: str
    stderr: str
    guard_log: list[str]

    @property
    def text(self) -> str:
        return normalize(self.stdout)


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


@pytest.fixture
def run_cli(tmp_path):
    """Run ``python battar.py`` in a child interpreter under the audit guard."""

    def run(*args, timeout: int = 180, env_extra: dict | None = None) -> CliResult:
        log_path = tmp_path / "exec_guard.log"
        if log_path.exists():
            log_path.unlink()

        env = os.environ.copy()
        env["BATTAR_EXEC_GUARD"] = "1"
        env["BATTAR_EXEC_GUARD_LOG"] = str(log_path)
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        # Restrict PATH to the interpreter's own directory: proves the tool
        # works with no optional external tool available.
        env["PATH"] = os.path.dirname(sys.executable)
        existing = env.get("PYTHONPATH")
        env["PYTHONPATH"] = str(GUARDS) + (os.pathsep + existing if existing else "")
        if env_extra:
            env.update(env_extra)

        cmd = [sys.executable, str(BATTAR_PY), *[str(a) for a in args]]
        proc = _REAL_POPEN(
            cmd,
            cwd=str(tmp_path),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:  # pragma: no cover - safety net
            proc.kill()
            out, err = proc.communicate()

        guard_log: list[str] = []
        if log_path.exists():
            guard_log = [line for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]

        return CliResult(
            returncode=proc.returncode,
            stdout=_decode(out),
            stderr=_decode(err),
            guard_log=guard_log,
        )

    return run


# ---------------------------------------------------------------------------
# markers
# ---------------------------------------------------------------------------


def pytest_collection_modifyitems(config, items):
    if os.environ.get("BATTAR_TEST_ALLOW_EXECUTION") == "1":
        return
    skip = pytest.mark.skip(reason="set BATTAR_TEST_ALLOW_EXECUTION=1 to run execution tests")
    for item in items:
        if "dynamic_execution" in item.keywords:
            item.add_marker(skip)
