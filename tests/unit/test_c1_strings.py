"""M5 C1 renderer 2: `show_strings` analysis / rendering split."""

from __future__ import annotations

import contextlib
import io
import re
from types import SimpleNamespace

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _args(**over):
    base = {"all": True, "limit": 1000, "min_len": 4}
    base.update(over)
    return SimpleNamespace(**base)


ROWS = [(0x10, "hello"), (0xFFFF, "world"), (0x20, "A" * 200)]


def test_analyze_strings_is_pure(battar, capsys):
    with contextlib.redirect_stdout(io.StringIO()):
        out = battar.analyze_strings(ROWS)
    assert out == ROWS and out is not ROWS
    assert capsys.readouterr().out == ""


def test_render_strings_only_renders(battar):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_strings(ROWS, _args(all=False, limit=2))
    out = ANSI_RE.sub("", buf.getvalue())
    assert "STRINGS" in out and "Offset" in out
    assert "0x00000010    hello" in out
    assert "0x0000ffff    world" in out
    assert "... 1 more not shown (showing first 2" in out
    assert "min length: 4" in out


def test_render_strings_long_string_truncation_to_97_plus_dots(battar):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_strings([(0, "A" * 200)], _args())
    assert "A" * 97 + "..." in buf.getvalue()
    assert "A" * 98 not in buf.getvalue()


def test_render_strings_empty(battar):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_strings([], _args(min_len=4))
    assert "No printable strings found (min length 4)" in buf.getvalue()


def test_show_strings_render_false_summary_and_output(battar, monkeypatch, capsys):
    called = {"render": 0}
    monkeypatch.setattr(battar, "render_strings", lambda r, a: called.__setitem__("render", called["render"] + 1))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ret = battar.show_strings(ROWS, _args(), render=False)
    assert buf.getvalue() == "" and capsys.readouterr().out == ""
    assert called["render"] == 0
    assert ret == ROWS


def test_show_strings_render_true_default_and_spy(battar, monkeypatch):
    seen = {}
    monkeypatch.setattr(battar, "render_strings", lambda r, a: seen.setdefault("args", (r, a)))
    summary_rows = [(0, "x")]
    battar.show_strings(summary_rows, _args(all=False, limit=3, min_len=5))
    assert seen["args"][0] == summary_rows
    assert seen["args"][1].all is False and seen["args"][1].limit == 3 and seen["args"][1].min_len == 5
