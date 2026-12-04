"""One shared execution policy for both test guards.

The invariant under test is: **static analysis never launches the analysed
file**. That is stricter than "never start any process" -- BattaR legitimately
shells out to third-party *parsers* (``file``, ``diec``, ``capa``,
``ROPgadget``/``ropper``) that read the bytes without executing them.

So the policy blocks a spawn unless its program is one of those known
analyzer tools. Anything else -- most importantly the target binary itself,
or a shell that would run it -- is blocked.
"""

from __future__ import annotations

import os

# Programs that parse a file's bytes. None of these executes its argument.
ANALYZER_PROGRAMS = frozenset({
    "file",
    "diec",
    "die",
    "capa",
    "ropgadget",
    "ropper",
    "objdump",
    "readelf",
    "strings",
    "nm",
    "ldd",
})


def _basename(program: str) -> str:
    name = os.path.basename(str(program).replace("\\", "/")).strip().lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return name


def extract_argv(args: tuple, kwargs: dict) -> list[str]:
    """Best-effort argv extraction for the many spawn entry points.

    CPython's ``subprocess.Popen`` audit event passes
    ``(executable, args, cwd, env)``, and on Windows ``executable`` is ``None``
    -- the command line lives in ``args[1]``. Handle that shape explicitly,
    otherwise the policy would see no program name and block a read-only
    analyzer call.
    """
    candidate = None
    if args:
        candidate = args[0]
        if candidate is None and len(args) > 1 and isinstance(args[1], (str, bytes, list, tuple)):
            candidate = args[1]
    if candidate is None:
        candidate = kwargs.get("args") or kwargs.get("cmd") or kwargs.get("command")

    if candidate is None:
        return []
    if isinstance(candidate, (str, bytes, os.PathLike)):
        text = candidate.decode("utf-8", "replace") if isinstance(candidate, bytes) else str(candidate)
        # A shell command line: split so the leading program can be classified.
        return text.split()
    try:
        return [str(item) for item in candidate]
    except TypeError:
        return [str(candidate)]


def spawn_allowed(kind: str, args: tuple, kwargs: dict) -> bool:
    """True when the spawn is a known read-only analyzer invocation."""
    argv = extract_argv(args, kwargs)
    if not argv:
        return False
    if kind in ("os.system", "os.exec", "os.fork", "os.forkpty"):
        # Shell strings / re-exec cannot be an analyzer invocation here.
        return False
    return _basename(argv[0]) in ANALYZER_PROGRAMS
