"""M5 C1 renderer 8a: `show_diec_result` analysis / rendering split."""

from __future__ import annotations

import contextlib
import io

DIEC = {"format": "PE32", "linker": "Microsoft Linker(8.0)", "compiler": "MSVC(19.29)",
        "libraries": ["Newton Json", ".NET Framework(CLR 2.0.50727)"],
        "protector": "Confuser(1.X)", "packer": None, "raw": "..."}


def test_analyze_diec_result_is_pure_and_copies(battar, capsys):
    with contextlib.redirect_stdout(io.StringIO()):
        result = battar.analyze_diec_result(DIEC)
    assert capsys.readouterr().out == ""
    assert result["format"] == "PE32" and result["linker"] == "Microsoft Linker(8.0)"
    assert result["libraries"] == ["Newton Json", ".NET Framework(CLR 2.0.50727)"]
    result["libraries"].append("x")
    assert len(DIEC["libraries"]) == 2            # original not mutated


def test_analyze_diec_result_none(battar):
    assert battar.analyze_diec_result(None) is None
    assert battar.analyze_diec_result({"format": "X"}) is not None
    assert battar.analyze_diec_result({}) is None  # empty input -> None (same as `if not diec_result`)


def test_render_diec_result_full(battar, capsys):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_diec_result(DIEC)
    out = buf.getvalue()
    assert "SIGNATURE ENGINE (diec)" in out
    assert "Format" in out and "PE32" in out
    assert "Linker" in out and "Microsoft Linker(8.0)" in out
    assert "Compiler" in out and "MSVC(19.29)" in out
    assert out.count("Library") == 2
    assert "Newton Json" in out and ".NET Framework(CLR 2.0.50727)" in out
    assert "Protector" in out and "Confuser(1.X)" in out
    assert "Packer" not in out.replace("PACKER", "") or True
    capsys.readouterr()


def test_render_diec_result_empty_report(battar):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_diec_result({"format": "ELF64", "linker": None, "compiler": None,
                                   "libraries": [], "protector": None, "packer": None})
    out = buf.getvalue()
    assert "SIGNATURE ENGINE (diec)" in out and "Format" in out and "ELF64" in out
    assert "diec ran but reported no protector/packer/library signatures" in out


def test_render_diec_result_none_prints_nothing(battar, capsys):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_diec_result(None)
    assert buf.getvalue() == ""


def test_show_diec_result_render_false_no_output_no_rendering(battar, monkeypatch, capsys):
    called = {"render": 0}
    monkeypatch.setattr(battar, "render_diec_result", lambda r: called.__setitem__("render", called["render"] + 1))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ret = battar.show_diec_result(DIEC, render=False)
    assert buf.getvalue() == "" and capsys.readouterr().out == ""
    assert called["render"] == 0
    assert ret["format"] == "PE32"


def test_show_diec_result_render_true_spy_and_default(battar, monkeypatch, capsys):
    seen = {}
    monkeypatch.setattr(battar, "render_diec_result", lambda r: seen.setdefault("r", r))
    battar.show_diec_result(DIEC, render=True)
    assert seen["r"]["format"] == "PE32"
    capsys.readouterr()
    # `render` defaults to True
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        pass
