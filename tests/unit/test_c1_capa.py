"""M5 C1 renderer 8b: `show_capa` analysis / rendering split."""

from __future__ import annotations

import contextlib
import io


def _results(count):
    return [{"name": f"capability {i:02d}", "namespace": "collection",
             "attack": ["T1059", "T1005", "T1003"]} for i in range(count)]


def test_analyze_capa_pure_and_passthrough(battar, capsys):
    results = _results(3)
    with contextlib.redirect_stdout(io.StringIO()):
        out = battar.analyze_capa(results)
    assert capsys.readouterr().out == ""
    assert out == results and out is not results
    assert battar.analyze_capa(None) is None
    assert battar.analyze_capa([]) == []


def test_render_capa_all_and_limit_and_attack_truncation(battar):
    results = _results(30)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_capa(results, 25, False)
    out = buf.getvalue()
    assert "CAPABILITIES (capa)" in out
    assert "capability 24" in out and "capability 25" not in out
    assert "... 5 more capabilities not shown (use --all to show everything)" in out
    assert "ATT&CK: T1059" in out and "ATT&CK: T1005" in out and "ATT&CK: T1003" not in out
    # `all`
    buf2 = io.StringIO()
    with contextlib.redirect_stdout(buf2):
        battar.render_capa(results, 25, True)
    assert "capability 29" in buf2.getvalue() and "more capabilities not shown" not in buf2.getvalue()


def test_render_capa_none_and_empty(battar, capsys):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_capa(None)
    assert buf.getvalue() == ""
    buf2 = io.StringIO()
    with contextlib.redirect_stdout(buf2):
        battar.render_capa([])
    assert "capa ran but matched no capability rules" in buf2.getvalue()


def test_show_capa_render_false_no_output_no_rendering(battar, monkeypatch, capsys):
    called = {"render": 0}
    monkeypatch.setattr(battar, "render_capa", lambda *a, **k: called.__setitem__("render", called["render"] + 1))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ret = battar.show_capa(_results(3), render=False)
    assert buf.getvalue() == "" and capsys.readouterr().out == ""
    assert called["render"] == 0
    assert len(ret) == 3


def test_show_capa_render_true_spy_forwards_args(battar, monkeypatch):
    seen = {}
    monkeypatch.setattr(battar, "render_capa", lambda r, **k: seen.update(k))
    battar.show_capa(_results(3), limit=2, all=True, render=True)
    assert seen == {"limit": 2, "all": True}
