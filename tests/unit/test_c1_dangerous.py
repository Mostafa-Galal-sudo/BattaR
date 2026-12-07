"""M5 C1 renderer 4: `show_dangerous_functions` analysis / summary / rendering split."""

from __future__ import annotations

import contextlib
import io
from types import SimpleNamespace


def _args(**over):
    base = {"all": True, "limit": 1000}
    base.update(over)
    return SimpleNamespace(**base)


def test_analyze_dangerous_functions_is_pure_and_sorted(battar, capsys):
    with contextlib.redirect_stdout(io.StringIO()):
        found = battar.analyze_dangerous_functions(["printf", "gets", "strcpy", "x", "strcpy@GLIBC_2.2.5"])
    assert capsys.readouterr().out == ""
    assert [n for _s, n, _t in found] == ["gets", "strcpy", "printf"]
    assert found == battar.match_dangerous(["printf", "gets", "strcpy", "x", "strcpy@GLIBC_2.2.5"])


def test_update_summary_dangerous_functions(battar):
    found = battar.analyze_dangerous_functions(["printf", "gets"])
    summary = {}
    with contextlib.redirect_stdout(io.StringIO()):
        battar.update_summary_dangerous_functions(summary, found)
    assert summary == {"dangerous_count": 2, "dangerous_top": "CRITICAL"}


def test_update_summary_dangerous_functions_empty(battar):
    summary = {"x": 1}
    battar.update_summary_dangerous_functions(summary, [])
    assert summary["dangerous_count"] == 0 and summary["dangerous_top"] is None and summary["x"] == 1


def test_render_dangerous_functions_only_renders(battar):
    found = battar.analyze_dangerous_functions(["gets", "strcpy", "printf"])
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_dangerous_functions(found, _args(all=False, limit=1))
    out = buf.getvalue()
    assert "DANGEROUS FUNCTIONS" in out
    assert "gets" in out and "[CRITICAL]" in out
    assert "strcpy" not in out
    assert "... 2 more not shown (showing first 1" in out


def test_render_dangerous_functions_empty(battar):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_dangerous_functions([], _args())
    out = buf.getvalue()
    assert "No commonly-dangerous function names found" in out
    assert "absence isn't proof of safety" in out


def test_show_dangerous_render_false_summary_no_output_no_rendering(battar, monkeypatch, capsys):
    called = {"render": 0}
    monkeypatch.setattr(battar, "render_dangerous_functions", lambda f, a: called.__setitem__("render", called["render"] + 1))
    summary = {}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ret = battar.show_dangerous_functions(["gets", "printf"], _args(), summary, render=False)
    assert buf.getvalue() == "" and capsys.readouterr().out == ""
    assert called["render"] == 0
    assert summary == {"dangerous_count": 2, "dangerous_top": "CRITICAL"}
    summary2 = {}
    with contextlib.redirect_stdout(io.StringIO()):
        battar.show_dangerous_functions(["gets", "printf"], _args(), summary2, render=True)
    assert summary == summary2


def test_show_dangerous_render_true_spy(battar, monkeypatch):
    seen = {}
    monkeypatch.setattr(battar, "render_dangerous_functions", lambda f, a: seen.setdefault("args", (f, a)))
    summary = {}
    battar.show_dangerous_functions(["gets"], _args(all=False, limit=3), summary, render=True)
    assert seen["args"][1].all is False and seen["args"][1].limit == 3
    assert summary["dangerous_top"] == "CRITICAL"
