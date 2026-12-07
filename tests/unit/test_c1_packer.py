"""M5 C1 renderer 5: `show_packer` analysis / summary / rendering split."""

from __future__ import annotations

import contextlib
import io

VERDICT = {"name": "UPX", "confidence": 95, "band": "HIGH", "source": "heuristic",
           "signals": [(35, "x", "UPX")], "kind": "Packer/Protector"}
FINDINGS = [("HIGH", "section matches known packer: UPX")]


def test_analyze_packer_is_pure(battar, capsys):
    with contextlib.redirect_stdout(io.StringIO()):
        result = battar.analyze_packer(FINDINGS, verdict=VERDICT, notes=["n1"])
    assert capsys.readouterr().out == ""
    assert result == {"findings": FINDINGS, "verdict": VERDICT, "diec_result": None, "notes": ["n1"]}
    # no mutation
    assert VERDICT["name"] == "UPX"


def test_update_summary_packer(battar):
    summary = {}
    result = battar.analyze_packer(FINDINGS, verdict=VERDICT)
    with contextlib.redirect_stdout(io.StringIO()):
        battar.update_summary_packer(summary, result["findings"], result["verdict"])
    assert summary["packer_findings"] == 1
    assert summary["packer_name"] == "UPX" and summary["packer_confidence"] == 95 and summary["packer_band"] == "HIGH"
    assert summary.keys() == {"packer_findings", "packer_name", "packer_confidence", "packer_band"}


def test_update_summary_packer_without_verdict_only_findings(battar):
    summary = {}
    battar.update_summary_packer(summary, FINDINGS, None)
    assert summary == {"packer_findings": 1}


def test_render_packer_verdict_and_findings(battar):
    result = battar.analyze_packer(FINDINGS, verdict=VERDICT, notes=["extra note"])
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_packer(result)
    out = buf.getvalue()
    assert "PACKER DETECTION" in out
    assert "UPX  (95% confidence, heuristic)" in out
    assert "[HIGH]" in out or "[ HIGH ]" in out or "HIGH" in out
    assert "section matches known packer: UPX" in out
    assert "extra note" in out


def test_render_packer_diec_via_note(battar):
    verdict = dict(VERDICT, source="diec", name="Themida", kind="Packer/Protector")
    diec = {"libraries": ["a", "b", "c", "d", "e"], "protector": "Themida", "packer": None}
    result = battar.analyze_packer([], verdict=verdict, diec_result=diec)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_packer(result)
    out = buf.getvalue()
    assert "Themida" in out and "(diec)" in out or "diec" in out
    assert "via diec" in out
    assert "a, b, c, d" in out and "e" not in out.split("via diec")[1].split("\n")[0]


def test_render_packer_unnamed_verdict(battar):
    verdict = {"name": None, "confidence": 0, "band": "NONE", "source": "heuristic",
               "signals": [], "kind": "Packer/Protector"}
    result = battar.analyze_packer([], verdict=verdict)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_packer(result)
    assert "None detected" in buf.getvalue()
    assert "No known packer signatures or high-entropy sections detected" in buf.getvalue()


def test_show_packer_render_false_summary_no_output_no_rendering(battar, monkeypatch, capsys):
    called = {"render": 0}
    monkeypatch.setattr(battar, "render_packer", lambda result: called.__setitem__("render", called["render"] + 1))
    summary = {}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ret = battar.show_packer(FINDINGS, summary=summary, verdict=VERDICT, render=False)
    assert buf.getvalue() == "" and capsys.readouterr().out == ""
    assert called["render"] == 0
    assert summary == {"packer_findings": 1, "packer_name": "UPX", "packer_confidence": 95, "packer_band": "HIGH"}
    summary2 = {}
    with contextlib.redirect_stdout(io.StringIO()):
        battar.show_packer(FINDINGS, summary=summary2, verdict=VERDICT, render=True)
    assert summary == summary2


def test_show_packer_render_true_spy_and_default(battar, monkeypatch):
    seen = {}
    monkeypatch.setattr(battar, "render_packer", lambda result: seen.setdefault("result", result))
    summary = {}
    battar.show_packer(FINDINGS, summary=summary, verdict=VERDICT, render=True)
    assert seen["result"]["verdict"] == VERDICT
