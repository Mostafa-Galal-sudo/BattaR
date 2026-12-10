"""Item 3: rendering is injected explicitly, not discovered by ``sys.modules``.

The ELF analyzer lives in ``src/battar`` but its rendering helpers still live in
the compatibility entry point. Discovery used to be a name scan over
``sys.modules`` (``battar_under_test``/``battar``/``__main__``), which broke as
soon as the module was imported under a different name. Registration plus an
optional ``renderer=`` argument replaces the scan.
"""

from __future__ import annotations

import contextlib
import io
from pathlib import Path
from types import SimpleNamespace

import pytest

import battar.formats.elf.analyzer as elf_analyzer

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _args(**over):
    base = dict(binary="x", section=None, all=True, limit=1000, min_len=4,
                auto_offset=False, auto_offset_timeout=5, json=False,
                allow_target_execution=False)
    base.update(over)
    return SimpleNamespace(**base)


class _FakeRenderer:
    """Records what a renderer is asked to do; no printing, no summary writes."""

    def __init__(self):
        self.calls = []

    def show_entropy(self, overall, section_entropies, args, *, summary=None, render=True):
        self.calls.append(("show_entropy", overall, dict(section_entropies), render, summary))
        return None

    def show_build_info_elf(self, path, elf, *, render=True):
        self.calls.append(("show_build_info_elf", path, render, None))
        return None


@pytest.fixture
def restore_renderer():
    saved = elf_analyzer.get_rendering_module()
    try:
        yield
    finally:
        elf_analyzer.set_rendering_module(saved)


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------


def test_compatibility_module_registers_itself_on_import(battar):
    registered = elf_analyzer.get_rendering_module()

    assert registered is battar
    assert hasattr(registered, "show_entropy")
    assert hasattr(registered, "show_strings")


def test_registration_replaces_name_scanning(restore_renderer):
    fake = _FakeRenderer()
    elf_analyzer.set_rendering_module(fake)

    assert elf_analyzer.get_rendering_module() is fake
    assert elf_analyzer._render() is fake


def test_missing_registration_fails_loudly(restore_renderer):
    elf_analyzer.set_rendering_module(None)

    with pytest.raises(RuntimeError, match="no rendering module registered"):
        elf_analyzer._render()


def test_forwarded_helper_raises_when_the_renderer_lacks_it(restore_renderer):
    elf_analyzer.set_rendering_module(_FakeRenderer())
    with pytest.raises(RuntimeError, match="not available"):
        elf_analyzer.show_strings([], _args())


def test_source_no_longer_scans_sys_modules():
    src = Path(elf_analyzer.__file__).read_text(encoding="utf-8")
    assert 'sys.modules.get("battar_under_test")' not in src
    assert 'hasattr(m, "show_entropy")' not in src
    assert "for n in (" not in src


# ---------------------------------------------------------------------------
# per-call injection
# ---------------------------------------------------------------------------


def test_injected_renderer_is_used_for_the_call():
    fake = _FakeRenderer()
    summary: dict = {}
    buf = io.StringIO()

    with contextlib.redirect_stdout(buf):
        elf_analyzer.analyze_elf(
            str(FIXTURES / "elf64_basic.elf"),
            {"entropy"},
            _args(),
            summary,
            render=False,
            renderer=fake,
        )

    assert len(fake.calls) == 1
    name, overall, section_entropies, render, seen_summary = fake.calls[0]
    assert name == "show_entropy"
    assert isinstance(overall, float)
    assert section_entropies
    assert render is False
    assert seen_summary is summary
    # structure still comes from the analyzer, not the renderer
    assert summary["format"] == "ELF"
    assert summary["nx"] is True


def test_injected_renderer_does_not_persist_after_the_call(restore_renderer, battar):
    fake = _FakeRenderer()
    with contextlib.redirect_stdout(io.StringIO()):
        elf_analyzer.analyze_elf(
            str(FIXTURES / "elf64_basic.elf"),
            {"entropy"},
            _args(),
            {},
            render=False,
            renderer=fake,
        )

    assert elf_analyzer.get_rendering_module() is battar
    assert elf_analyzer._render() is battar


def test_injection_keeps_rendered_parity_with_the_real_renderer(battar, capsys):
    with_renderer = {}
    elf_analyzer.analyze_elf(
        str(FIXTURES / "elf64_basic.elf"), {"build"}, _args(), with_renderer,
        render=False, renderer=battar,
    )
    capsys.readouterr()

    default = {}
    elf_analyzer.analyze_elf(
        str(FIXTURES / "elf64_basic.elf"), {"build"}, _args(), default, render=False,
    )
    capsys.readouterr()

    assert with_renderer == default


def test_render_false_produces_no_output_and_passes_the_flag_through():
    fake = _FakeRenderer()
    summary: dict = {}
    buf = io.StringIO()
    fixture = str(FIXTURES / "elf64_basic.elf")

    with contextlib.redirect_stdout(buf):
        elf_analyzer.analyze_elf(
            fixture,
            {"build"},
            _args(),
            summary,
            render=False,
            renderer=fake,
        )

    assert buf.getvalue() == ""
    # helpers still run so the summary can be populated -- they receive render=False
    assert fake.calls == [("show_build_info_elf", fixture, False, None)]
    assert summary["format"] == "ELF"
