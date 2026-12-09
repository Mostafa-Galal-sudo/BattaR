"""M5 full rendering checkpoint: `analyze_elf(render=...)` output + summary parity."""

from __future__ import annotations

import contextlib
import io
from pathlib import Path
from types import SimpleNamespace

import pytest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _args(**over):
    base = dict(
        binary="x",
        section=None,
        all=True,
        limit=1000,
        min_len=4,
        auto_offset=False,
        auto_offset_timeout=5,
        json=False,
        allow_target_execution=False,
    )
    base.update(over)
    return SimpleNamespace(**base)


def _run(battar, render, *, fixture="elf64_basic.elf", sections=None, omit_render=False, **over):
    summary = {}
    render_kwargs = {} if omit_render else {"render": render}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.analyze_elf(
            str(FIXTURES / fixture),
            set(battar.ALL_SECTIONS) if sections is None else sections,
            _args(**over),
            summary,
            **render_kwargs,
        )
    return buf.getvalue(), summary


def test_render_default_is_true_and_output_repeatable(battar, monkeypatch):
    monkeypatch.setattr(battar, "run_diec", lambda path: None)
    monkeypatch.setattr(battar, "run_capa", lambda path: None)

    default_out, default_summary = _run(battar, True, omit_render=True)
    rendered_out, rendered_summary = _run(battar, True)
    assert default_out == rendered_out
    assert default_summary == rendered_summary
    assert default_out != ""


def test_render_false_no_output_and_summary_parity(battar, monkeypatch, capsys):
    monkeypatch.setattr(battar, "run_diec", lambda path: None)
    monkeypatch.setattr(battar, "run_capa", lambda path: None)

    rendered_out, rendered_summary = _run(battar, True)
    quiet_out, quiet_summary = _run(battar, False)

    assert rendered_out != ""
    assert quiet_out == ""
    assert quiet_summary == rendered_summary
    assert capsys.readouterr().out == ""


def test_render_false_skips_rendering_leaves_and_rendering_helpers(battar, monkeypatch):
    called = []

    render_leaves = [
        "render_entropy",
        "render_diec_result",
        "render_capa",
        "render_packer",
        "render_dangerous_functions",
        "render_gadgets",
        "render_interesting_strings",
        "render_build_info_elf",
        "render_strings",
        "addr_line",
        "remaining_note",
        "print_verification_result",
    ]
    for name in render_leaves:
        def spy(*args, _name=name, **kwargs):
            called.append(_name)
            raise AssertionError(f"rendering leaf called: {_name}")
        monkeypatch.setattr(battar, name, spy, raising=False)

    monkeypatch.setattr(battar, "run_diec", lambda path: None)
    monkeypatch.setattr(battar, "run_capa", lambda path: None)

    out, _summary = _run(battar, False)
    assert out == ""
    assert called == []


def test_render_flag_propagates_to_split_renderers(battar, monkeypatch):
    seen = {}
    show_names = [
        "show_entropy",
        "show_diec_result",
        "show_capa",
        "show_packer",
        "show_build_info_elf",
        "show_strings",
        "show_interesting_strings",
        "show_dangerous_functions",
        "show_exploit_helper",
        "show_gadgets",
    ]
    for name in show_names:
        def spy(*args, _name=name, **kwargs):
            seen[_name] = kwargs.get("render", "<missing>")
        monkeypatch.setattr(battar, name, spy)

    monkeypatch.setattr(battar, "run_diec", lambda path: None)
    monkeypatch.setattr(battar, "run_capa", lambda path: None)
    _run(battar, False)
    assert seen == {name: False for name in show_names}


def test_render_true_output_order_and_truncation_unchanged(battar, monkeypatch):
    monkeypatch.setattr(battar, "run_diec", lambda path: None)
    monkeypatch.setattr(battar, "run_capa", lambda path: None)

    out, _summary = _run(
        battar,
        True,
        sections={"functions", "symbols", "plt", "got", "strings", "interesting"},
        all=False,
        limit=3,
        min_len=5,
    )

    assert out.index("FUNCTIONS") < out.index("SYMBOLS") < out.index("PLT (Procedure Linkage Table)") < out.index(
        "GOT (Global Offset Table)"
    )
    assert "STRINGS" in out
    assert "INTERESTING STRINGS" in out or "Interesting" in out or "INTERESTING" in out
    assert "more not shown" in out
    assert "showing first 3" in out


def test_malformed_render_false_suppresses_output_not_exception(battar, tmp_path):
    target = tmp_path / "malformed.elf"
    target.write_bytes(b"\x7fELF" + b"\x00" * 8)

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with pytest.raises(battar.MalformedBinaryError):
            battar.analyze_elf(str(target), {"build"}, _args(), {}, render=False)
    assert buf.getvalue() == ""

    rendered = io.StringIO()
    with contextlib.redirect_stdout(rendered):
        with pytest.raises(battar.MalformedBinaryError):
            battar.analyze_elf(str(target), {"build"}, _args(), {}, render=True)
    assert "Failed to load binary as ELF" in rendered.getvalue()


def test_missing_dependency_render_false_suppresses_output_not_exception(battar, monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "pwn", None)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with pytest.raises(battar.MissingDependencyError):
            battar.analyze_elf(str(FIXTURES / "elf64_basic.elf"), {"build"}, _args(), {}, render=False)
    assert buf.getvalue() == ""


def test_render_false_partial_fortify_metadata_and_summary_parity(battar, monkeypatch):
    class FortifylessELF:
        nx = True
        pie = False
        canary = False
        relro = None
        stripped = False
        address = 0
        arch = "x86_64"
        bits = 64
        endian = "little"
        functions = {}

        def __getattr__(self, name):
            raise AttributeError(name)

    import pwn

    monkeypatch.setattr(pwn, "ELF", lambda path, checksec=False: FortifylessELF(), raising=False)
    monkeypatch.setattr(battar, "show_build_info_elf", lambda *args, **kwargs: None)

    out_false, summary_false = _run(battar, False, sections={"build"})
    out_true, summary_true = _run(battar, True, sections={"build"})
    _ = out_true
    assert out_false == ""
    assert summary_false == summary_true
    assert "fortify" not in summary_false
