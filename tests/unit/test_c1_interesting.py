"""M5 C1 renderer 3: `show_interesting_strings` analysis / summary / rendering split."""

from __future__ import annotations

import contextlib
import io
from types import SimpleNamespace


def _args(**over):
    base = {"all": True, "limit": 1000, "min_len": 4}
    base.update(over)
    return SimpleNamespace(**base)


ROWS = [(16, "password = hunter2"), (0xFFFF, "https://example.invalid/x"), (10, "benign"), (99, "10.0.0.1")]


def test_analyze_interesting_strings_is_pure(battar, capsys):
    with contextlib.redirect_stdout(io.StringIO()):
        matches = battar.analyze_interesting_strings(ROWS)
    assert capsys.readouterr().out == ""
    assert matches == battar.find_interesting_strings(ROWS)
    # input order preserved
    assert matches[0][1] == 16


def test_update_summary_interesting(battar):
    summary = {}
    matches = battar.analyze_interesting_strings(ROWS)
    with contextlib.redirect_stdout(io.StringIO()):
        battar.update_summary_interesting_strings(summary, matches)
    assert summary == {"interesting_count": len(matches)}


def test_render_interesting_strings_only_renders(battar):
    matches = battar.analyze_interesting_strings(ROWS)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_interesting_strings(matches, _args(all=False, limit=1))
    raw = buf.getvalue()
    assert "INTERESTING STRINGS" in raw and "Tag" in raw and "Offset" in raw
    assert "password = hunter2" in raw
    assert "... " in raw and "more not shown (showing first 1" in raw
    assert "Categories: PRIVATE_KEY" in raw


def test_render_interesting_strings_empty(battar):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_interesting_strings([], _args())
    assert "No URLs, IPs, paths, credential-like strings, or format-string patterns found" in buf.getvalue()


def test_show_interesting_render_false_summary_no_output_no_rendering(battar, monkeypatch, capsys):
    called = {"render": 0}
    monkeypatch.setattr(battar, "render_interesting_strings", lambda m, a: called.__setitem__("render", called["render"] + 1))
    summary = {}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ret = battar.show_interesting_strings(ROWS, _args(), summary, render=False)
    assert buf.getvalue() == "" and capsys.readouterr().out == ""
    assert called["render"] == 0
    assert summary == {"interesting_count": len(ret)}
    # parity vs render=True summary
    summary2 = {}
    with contextlib.redirect_stdout(io.StringIO()):
        battar.show_interesting_strings(ROWS, _args(), summary2, render=True)
    assert summary == summary2


def test_show_interesting_render_true_spy(battar, monkeypatch):
    seen = {}
    monkeypatch.setattr(battar, "render_interesting_strings", lambda m, a: seen.setdefault("args", (m, a)))
    summary = {}
    battar.show_interesting_strings(ROWS, _args(all=False, limit=5), summary, render=True)
    assert seen["args"][1].all is False and seen["args"][1].limit == 5
    assert summary["interesting_count"] == len(seen["args"][0])


def test_default_render_is_true(battar, capsys):
    summary = {}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.show_interesting_strings(ROWS, _args(), summary)
    assert "INTERESTING STRINGS" in buf.getvalue()
