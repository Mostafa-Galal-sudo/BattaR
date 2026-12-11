"""M6: actual `battar.analyze_pe` delegates to `src/battar/formats/pe`."""

from __future__ import annotations

import inspect
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"

import battar.formats.pe.analyzer as pe_analyzer  # noqa: E402


def _args(**over):
    base = dict(binary="x", section=None, all=True, limit=1000, min_len=4,
                auto_offset=False, auto_offset_timeout=5, json=False, allow_target_execution=False)
    base.update(over)
    return SimpleNamespace(**base)


def test_battar_analyze_pe_is_extracted_pe_analyzer(battar):
    assert battar.analyze_pe is pe_analyzer.analyze_pe
    src = Path(pe_analyzer.__file__).resolve()
    assert src.parent == Path(__file__).resolve().parents[2] / "src" / "battar" / "formats" / "pe"
    assert src.name == "analyzer.py"


def test_actual_main_path_uses_formats_pe(battar):
    # `main()` dispatches; `_main_single` is the actual single-file pipeline.
    s = inspect.getsource(battar._main_single)
    assert 'analyze_pe(path, analysis_sections, args, summary)' in s
    assert battar.analyze_pe is pe_analyzer.analyze_pe


@pytest.mark.parametrize("name", ["pe32_basic.exe", "pe64_basic.exe", "pe64_hardened.exe", "pe64_overlay.exe",
                                  "pe64_rsrc.exe", "pe64_tls.exe", "pe64_dotnet.exe", "pe64_packed_like.exe"])
def test_pe_fixtures_accept_all_sections(battar, capsys, name):
    """Existing PE fixtures run through the complete section set without changing analysis APIs."""
    summary = {}
    battar.analyze_pe(str(FIXTURES / name), set(battar.ALL_SECTIONS), _args(), summary)
    capsys.readouterr()
    assert summary["format"] == "PE"


def test_pe_fixture_full_summary(battar, capsys):
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_basic.exe"), set(battar.ALL_SECTIONS), _args(), summary)
    capsys.readouterr()
    assert summary["format"] == "PE" and isinstance(summary["aslr"], bool) and isinstance(summary["dep"], bool)
    assert isinstance(summary["cfg"], bool) and isinstance(summary["entropy"], float)
    assert summary["overlay_size"] == 0 and summary["has_signature"] is False
    assert summary["tls_callbacks"] == 0 and summary["has_versioninfo"] is False and summary["is_dotnet"] is False
    assert summary["packer_findings"] >= 0 and summary["dangerous_count"] == 0


def test_pe_hardened(battar, capsys):
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_hardened.exe"), {"packer"}, _args(), summary)
    capsys.readouterr()
    assert summary["aslr"] and summary["dep"] and summary["cfg"]
    assert summary["has_signature"] is False   # presence only, NOT validated/trusted


def test_pe_dotnet(battar, capsys):
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_dotnet.exe"), {"packer"}, _args(), summary)
    capsys.readouterr()
    assert summary["is_dotnet"] is True


def test_pe_tls(battar, capsys):
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_tls.exe"), {"packer"}, _args(), summary)
    capsys.readouterr()
    assert summary["tls_callbacks"] == 2


def test_pe_overlay(battar, capsys):
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_overlay.exe"), {"packer"}, _args(), summary)
    capsys.readouterr()
    assert summary["overlay_size"] == 8192


def test_pe_rsrc_versioninfo_and_resource(battar, capsys):
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_rsrc.exe"), {"packer"}, _args(), summary)
    capsys.readouterr()
    assert summary["has_versioninfo"] is True


def test_pe_resource_scan_helper_fixture(battar):
    pefile = pytest.importorskip("pefile")
    pe = pefile.PE(str(FIXTURES / "pe64_rsrc.exe"))
    suspicious, has_version = battar.pe_resource_scan(pe)
    assert has_version is True and any(t[0] == "RT_RCDATA" for t in suspicious)


def test_pe_exploit_and_gadgets_are_structured_limitations(battar, capsys):
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_basic.exe"), {"exploit", "gadgets"}, _args(), summary)
    out = capsys.readouterr().out
    assert "don't apply" in out or "doesn't apply" in out or "don't apply to PE" in out
    assert "dedicated tool" in out or "ropper" in out


def test_pe_malformed(battar, capsys):
    with pytest.raises(battar.MalformedBinaryError):
        battar.analyze_pe(str(FIXTURES / "malformed" / "mz_only.exe"), {"build"}, _args(), {})
    capsys.readouterr()


def test_pe_missing_pefile(battar, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "pefile", None)
    with pytest.raises(battar.MissingDependencyError):
        battar.analyze_pe(str(FIXTURES / "pe64_basic.exe"), {"build"}, _args(), {})
    capsys.readouterr()


def test_pe_per_stage_helpers_fail_soft(battar):
    """Malformed per-stage PE metadata does not poison unrelated analysis; hard `pefile.PE` failure is separate."""
    def bad_get_data(*args):
        raise OSError("malformed data")

    pe = SimpleNamespace(
        DIRECTORY_ENTRY_TLS=SimpleNamespace(struct=SimpleNamespace(AddressOfCallBacks=1)),
        OPTIONAL_HEADER=SimpleNamespace(Magic=0x20B, ImageBase=0x1000),
        get_data=bad_get_data,
    )
    assert battar.pe_tls_callback_count(pe) == 0

    malformed_resource = SimpleNamespace(DIRECTORY_ENTRY_RESOURCE=SimpleNamespace(entries=[object()]))
    assert battar.pe_resource_scan(malformed_resource) == ([], False)


def test_pe_zero_target_execution(battar, monkeypatch, capsys):
    import os
    import subprocess

    def boom(*a, **k):
        raise AssertionError("spawn attempted")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "call", boom)
    monkeypatch.setattr(subprocess, "check_output", boom)
    monkeypatch.setattr(os, "system", boom)
    battar.analyze_pe(str(FIXTURES / "pe64_basic.exe"), set(battar.ALL_SECTIONS), _args(), {})
    capsys.readouterr()


def test_pe_pure_helpers_not_reimplemented():
    src = Path(pe_analyzer.__file__).read_text(encoding="utf-8")
    for name in ("def pe_is_dotnet", "def pe_overlay_info", "def pe_tls_callback_count", "def pe_resource_scan",
                 "def shannon_entropy", "def match_dangerous", "def detect_packer", "def build_verdict",
                 "def match_entry_point_signature", "def banner("):
        assert name not in src, name


def test_no_elf_libc_or_libs_and_no_target_exec():
    src = Path(pe_analyzer.__file__).read_text(encoding="utf-8")
    stripped = "\n".join(line for line in src.splitlines() if not line.strip().startswith("#"))
    assert not re.search(r"\w+\.libc\s*\(", stripped)
    assert not re.search(r"\w+\.libs\s*\(", stripped)
    assert "_patch_elf_and_read_maps()" not in stripped
    assert not re.search(r"\bos\.system\(", stripped)
    assert not re.search(r"\bsubprocess\.(Popen|run|call|check_output)\(", stripped)
