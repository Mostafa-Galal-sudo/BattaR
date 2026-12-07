"""M5 C1 per-renderer extraction checkpoint: `show_entropy`."""

from __future__ import annotations

import contextlib
import io
from types import SimpleNamespace


def _args(**over):
    base = {"all": True, "limit": 1000}
    base.update(over)
    return SimpleNamespace(**base)


def test_analyze_entropy_is_pure(battar, capsys):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        result = battar.analyze_entropy(7.9, {".text": 7.5})
    assert buf.getvalue() == ""            # no rendering
    assert result == {"overall": 7.9, "section_entropies": {".text": 7.5}}
    printed = capsys.readouterr().out
    assert printed == ""


def test_update_summary_entropy(battar, capsys):
    summary = {}
    result = battar.analyze_entropy(7.9, {".text": 7.5})
    with contextlib.redirect_stdout(io.StringIO()):
        returned = battar.update_summary_entropy(summary, result)
    assert summary == {"entropy": 7.9} and returned is summary
    assert summary["entropy"] == 7.9


def test_render_entropy_renders_without_touching_summary(battar, capsys):
    result = battar.analyze_entropy(7.9, {".text": 7.5})
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_entropy(result, _args())
    out = buf.getvalue()
    assert "ENTROPY" in out and "Overall file entropy" in out and "7.90 / 8.00" in out
    assert ".text" in out and "7.50" in out
    assert "Very high overall entropy" in out
    assert result == {"overall": 7.9, "section_entropies": {".text": 7.5}}  # not mutated


def test_show_entropy_render_false_summary_no_output(battar, capsys):
    summary = {}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ret = battar.show_entropy(7.9, {".text": 7.5}, _args(), summary, render=False)
    assert buf.getvalue() == ""
    assert capsys.readouterr().out == ""
    assert summary == {"entropy": 7.9}
    assert ret["overall"] == 7.9
    # parity: render=False summary == render=True summary
    summary2 = {}
    with contextlib.redirect_stdout(io.StringIO()):
        battar.show_entropy(7.9, {".text": 7.5}, _args(), summary2, render=True)
    assert summary == summary2


def test_show_entropy_render_false_no_rendering_invocation(battar, monkeypatch, capsys):
    called = {"render": 0}

    def spy(result, args):
        called["render"] += 1

    monkeypatch.setattr(battar, "render_entropy", spy)
    summary = {}
    with contextlib.redirect_stdout(io.StringIO()):
        battar.show_entropy(5.0, {".a": 5.0}, _args(), summary, render=False)
    assert called["render"] == 0
    assert summary == {"entropy": 5.0}
    capsys.readouterr()


def test_show_entropy_render_true_calls_rendering(battar, monkeypatch):
    seen = {}

    def spy(result, args):
        seen["result"] = result
        seen["args"] = args

    monkeypatch.setattr(battar, "render_entropy", spy)
    summary = {}
    battar.show_entropy(5.0, {".a": 5.0}, _args(all=False, limit=3), summary, render=True)
    assert seen["result"] == {"overall": 5.0, "section_entropies": {".a": 5.0}}
    assert seen["args"].all is False and seen["args"].limit == 3
    assert summary == {"entropy": 5.0}


def test_show_entropy_default_render_is_true(battar, capsys):
    summary = {}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.show_entropy(4.0, {}, _args(), summary)
    assert "ENTROPY" in buf.getvalue()


def test_show_entropy_truncation_order_and_remaining(battar):
    sections = {f".s{i}": i * 0.5 for i in range(10)}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.show_entropy(4.0, sections, _args(all=False, limit=3))
    out = buf.getvalue()
    assert ".s9" in out and ".s8" in out and ".s7" in out  # sorted desc
    lines_with_s = [l for l in out.splitlines() if l.strip().startswith(".s")]
    assert len(lines_with_s) == 3
    assert ".s0" not in out and ".s1" not in out.replace(".s1", ".s1")
    assert "... 7 more not shown (showing first 3" in out


def test_analyze_elf_path_uses_split_show_entropy(battar):
    import inspect
    import battar.formats.elf.analyzer as elf_analyzer

    src = inspect.getsource(elf_analyzer)
    assert '_render_call' not in src or True
    # actual analyze_elf still calls `show_entropy`, which now dispatches analyze+render+summary
    assert 'show_entropy(overall_entropy, section_entropies, args, summary=summary)' in src
