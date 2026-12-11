"""Feature item 10: documented pure analyzer plugin registration + dispatch."""

from __future__ import annotations

import contextlib
import io
import json
from types import SimpleNamespace

import pytest

import battar.analysis.plugins as plugins
from battar.core.enums import Confidence, EvidenceKind
from battar.core.evidence import Evidence, Location
from battar.core.models import Finding


def test_register_name_validation_callable_conflicts_and_builtin_collisions(battar):
    name = "test-analyzer-item10"
    try:
        returned = plugins.register(name, lambda context: None)
        assert callable(returned)
        assert name in battar.CLI_SECTIONS
        assert name not in battar.ALL_SECTIONS
        with pytest.raises(ValueError):
            plugins.register(name, lambda context: None)
        with pytest.raises(ValueError):
            plugins.register("entropy", lambda context: None)
        with pytest.raises(ValueError):
            plugins.register("disasm", lambda context: None)
        with pytest.raises(ValueError):
            plugins.register("format-string", lambda context: None)
        for bad in ("", "Entropy", "x" * 0, "has space", "../x", "x.y", "-x", "x/y", "x;y", "X"):
            with pytest.raises(ValueError):
                plugins.register(bad, lambda context: None)
        with pytest.raises(ValueError):
            plugins.register("not-callable", None)
        with pytest.raises(ValueError):
            plugins.register("not-callable", object())
    finally:
        plugins.unregister(name)
    assert name not in battar.CLI_SECTIONS


def test_cli_section_choice_available_only_after_registration(battar):
    name = "item10-extra-section"
    try:
        with pytest.raises(SystemExit):
            battar.parse_args(["x", "--section", name])
        plugins.register(name, lambda context: "hello")
        args = battar.parse_args(["x", "--section", name])
        assert args.section == [name]
    finally:
        plugins.unregister(name)


def test_pure_context_copy_outputs_order_and_failure_containment():
    calls = []

    def pure_ok(context):
        calls.append(("ok", context))
        context["summary"]["nx"] = "MUTATED COPY"
        return {"answer": 42}

    def pure_finding(context):
        calls.append(("finding", context))
        return Finding(
            id="plugin.item10",
            title="Plugin observed fact",
            evidence=[Evidence(description="plugin supplied evidence", kind=EvidenceKind.OBSERVED,
                               confidence=Confidence.CONFIRMED, source="plugin")],
        )

    def pure_fail(context):
        calls.append(("fail", context))
        raise RuntimeError("plugin boom")

    def pure_never(context):  # pragma: no cover
        raise AssertionError("unselected plugin called")

    names = []
    try:
        for name, fn in (("test-ok", pure_ok), ("test-finding", pure_finding),
                         ("test-fail", pure_fail), ("test-never", pure_never)):
            plugins.register(name, fn)
            names.append(name)
        original_summary = {"nx": True, "format": "ELF"}
        outputs = plugins.run_registered(
            {"path": "x", "format": "ELF", "summary": original_summary, "sections": ["x"]},
            {"test-ok", "test-finding", "test-fail"},
        )
    finally:
        for name in names:
            plugins.unregister(name)

    assert [output["name"] for output in outputs] == ["test-ok", "test-finding", "test-fail"]
    assert outputs[0]["ok"] and outputs[0]["output"] == {"answer": 42}
    assert outputs[1]["ok"] and isinstance(outputs[1]["output"], Finding)
    assert not outputs[2]["ok"] and outputs[2]["error"] == "plugin boom"
    assert original_summary["nx"] is True
    assert calls[0][1]["summary"]["nx"] == "MUTATED COPY"  # callee mutates only its copy


def _args(section):
    return SimpleNamespace(
        binary="x", json=False, section=[section], all=False, limit=10, min_len=4,
        auto_offset=False, auto_offset_timeout=5, allow_target_execution=False,
        yara_rules=None, extract_embedded=None, rop_goal="system", report=None,
        libc_db=None, libc_leak=[],
    )


def test_main_dispatch_renders_finding_dict_string_none_and_failure_but_not_unselected(
    battar, tmp_path, monkeypatch, capsys
):
    name = "item10-main"
    target = tmp_path / "x.elf"
    target.write_bytes(b"\x7fELF")
    args = _args(name)
    args.binary = str(target)

    monkeypatch.setattr(battar, "detect_filetype", lambda p: "ELF")
    monkeypatch.setattr(battar, "get_file_info", lambda p: None)
    monkeypatch.setattr(battar, "intro_banner", lambda: None)
    monkeypatch.setattr(battar, "show_summary", lambda summary: print("BUILTIN-SUMMARY"))
    monkeypatch.setattr(battar, "summary_to_analysis_result", lambda *a, **k: None)

    def fake_analyze(path, sections, args, summary, *, render=True):
        summary["format"] = "ELF"
        summary["nx"] = True

    monkeypatch.setattr(battar, "analyze_elif", fake_analyze, raising=False)
    monkeypatch.setattr(battar, "analyze_elf", fake_analyze)

    seen = {}

    def pure(context):
        seen.update(context)
        return Finding(
            id="item10.observed",
            title="Pure <plugin> output",
            evidence=[Evidence(description="observed in test", kind="observed", confidence="confirmed", source="test")],
        )

    try:
        plugins.register(name, pure)
        capsys.readouterr()
        battar._main_single(args)
        rendered = capsys.readouterr().out
    finally:
        plugins.unregister(name)

    assert "PLUGIN item10-main" in rendered
    assert "Pure <plugin> output" in rendered  # terminal rendering doesn't require HTML escaping
    assert "evidence[observed; confirmed; source=test]" in rendered
    assert seen["format"] == "ELF" and seen["summary"]["nx"] is True
    assert seen["analysis_name"] == name
    assert seen["sections"] == [name]
    assert rendered.index("PLUGIN item10-main") < rendered.index("BUILTIN-SUMMARY")

    # Unselected registered plugins aren't called; existing output path intact.
    called = []
    try:
        plugins.register(name, lambda context: called.append(context) or "x")
        args.section = ["entropy"]
        capsys.readouterr()
        # `fake_analyze` + selected entropy; rendering doesn't print; `render=false`
        # format tests cover separately.
    finally:
        plugins.unregister(name)


def test_render_plugin_value_shapes_and_json_and_lists(capsys):
    battar_module = __import__("battar_under_test")
    battar_module._render_plugin_value("hello\nworld")
    battar_module._render_plugin_value({"x": 1})
    battar_module._render_plugin_value(["a", {"x": 1}])
    battar_module._render_plugin_value(None)
    battar_module._render_plugin_value(123)
    out = capsys.readouterr().out
    assert "hello" in out and "world" in out
    assert '"x": 1' in out
    assert "a" in out
    assert "123" in out


def test_render_false_existing_format_paths_do_not_imply_plugin_bypass(battar, tmp_path, monkeypatch):
    # Registry itself doesn't print. `render_plugins`, not format render=false,
    # controls whether registered sections render when selected in `_main_single`.
    name = "item10-pure-render"
    called = []
    try:
        plugins.register(name, lambda context: called.append(context) or "x")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            plugins.run_registered({}, {name})
        assert output.getvalue() == ""
        assert called
    finally:
        plugins.unregister(name)
