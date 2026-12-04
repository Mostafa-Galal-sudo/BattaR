"""Child-process execution guard for BattaR's CLI tests.

Loaded automatically by the interpreter that runs ``battar.py`` because this
directory is put on ``PYTHONPATH`` with ``BATTAR_EXEC_GUARD=1``.

Why a separate file: the in-process pytest guard can only see calls made
inside the pytest process. The CLI tests necessarily start a *child*
interpreter, so the child needs its own guard. A Python audit hook is the
strongest available option -- it fires for ``subprocess.Popen``,
``os.system``, ``os.exec*``, ``os.posix_spawn`` and ``os.fork`` regardless of
which library initiated them (including pwntools' ``process()``, which
ultimately reaches ``subprocess.Popen``).

Any blocked attempt is appended to ``$BATTAR_EXEC_GUARD_LOG`` and then
raised, so the child exits non-zero instead of quietly running a target.
"""

import os
import sys

from _battar_guard_policy import spawn_allowed

_ACTIVE = os.environ.get("BATTAR_EXEC_GUARD") == "1"
_LOG = os.environ.get("BATTAR_EXEC_GUARD_LOG")

_BLOCKED_EVENTS = {
    "subprocess.Popen",
    "os.system",
    "os.exec",
    "os.posix_spawn",
    "os.spawn",
    "os.fork",
    "os.forkpty",
}


def _record(message):
    if not _LOG:
        return
    try:
        with open(_LOG, "a", encoding="utf-8") as handle:
            handle.write(message + "\n")
    except Exception:
        pass


def _hook(event, args):
    if event not in _BLOCKED_EVENTS:
        return
    if spawn_allowed(event, args, {}):
        return
    rendered = repr(args)[:2000]
    _record(f"{event}: {rendered}")
    raise RuntimeError(
        "BATTAR_EXEC_GUARD: process creation blocked during the test suite "
        f"({event}) -> {rendered}"
    )


if _ACTIVE:
    sys.addaudithook(_hook)
