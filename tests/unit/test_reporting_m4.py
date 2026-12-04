"""M4: reporting modules + actual `battar.py` call paths + show_capa fix."""

from __future__ import annotations

import contextlib
import io
import json

import pytest

from battar.reporting import json as rjson
from battar.reporting import legacy, terminal
import battar.ui.animation as anim


def test_terminal_module_pure_exact_output():
    assert terminal.C.RESET == "\033[0m" and terminal.C.BOLD == "\033[1m"
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        terminal.banner("X")
        terminal.kv("k", "v")
        terminal.note("n")
        terminal.remaining_note(3, 40)
        print(terminal.badge("HIGH"))
    out = buf.getvalue()
    assert "\033[1m\033[96m" + "═" * 70 in out and " X" in out
    assert "k" in out and "v" in out and "└─ n" in out
    assert "... 3 more not shown (showing first 40" in out and "[HIGH]" in out
    assert terminal.entropy_bar(8.0, 24).count("█") == 24


def test_battar_uses_extracted_reporting(battar):
    assert battar.C is terminal.C and battar.banner is terminal.banner and battar.kv is terminal.kv
    assert battar.note is terminal.note and battar.remaining_note is terminal.remaining_note
    assert battar.badge is terminal.badge and battar.entropy_bar is terminal.entropy_bar
    assert battar._clear_screen is terminal._clear_screen
    assert battar.compute_risk_verdict is legacy.compute_risk_verdict
    assert battar.build_json_report is legacy.build_json_report
    assert battar.build_json_report("x", {"format": "ELF"})["format"] == "ELF"
    assert battar._CuttingAnimation is anim._CuttingAnimation
    assert battar.intro_banner is anim.intro_banner
    assert battar._sword_animation is anim._sword_animation
    assert hasattr(rjson, "to_json") and hasattr(rjson, "jsonable")


def test_reporting_json_serialization_and_legacy_compat(battar):
    assert json.loads(rjson.to_json({"a": 1, "b": [1, 2]})) == {"a": 1, "b": [1, 2]}
    with pytest.raises(Exception):
        rjson.to_json({"x": float("nan")})
    s = {"format": "ELF", "nx": True, "pie": False, "canary": False, "relro": "Partial", "stripped": False}
    assert legacy.build_json_report("x", s) == battar.build_json_report("x", s)
    assert legacy.compute_risk_verdict(s) == battar.compute_risk_verdict(s)


def test_pure_reporting_no_subprocess_or_analysis():
    import inspect

    for mod in (terminal, rjson, legacy, anim):
        src = inspect.getsource(mod)
        for forbidden in ("import subprocess", "subprocess.Popen", "subprocess.run",
                          "os.system", "os.exec", "os.fork", "shutil.which", "process("):
            assert forbidden not in src, (mod.__name__, forbidden)
