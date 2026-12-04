"""End-to-end pipeline tests for ``analyze_elf`` / ``analyze_pe``.

In-process (no child interpreter): the section renderers print, and the
caller receives a populated ``summary``. The global execution guard applies
to every test, so any attempt to launch the analysed file fails the test.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _args(**over):
    base = dict(binary="x", section=None, all=True, limit=10_000, min_len=4,
                auto_offset=False, auto_offset_timeout=5, json=False)
    base.update(over)
    return SimpleNamespace(**base)


def _pwn_elf(path):
    pwn = pytest.importorskip("pwn")
    pwn.context.log_level = "error"
    return pwn.ELF(str(path), checksec=False)


# ---------------------------------------------------------------------------
# ELF pipeline
# ---------------------------------------------------------------------------


def test_analyze_elf_populates_summary(battar, capsys):
    sections = {"entropy", "packer", "dangerous", "interesting", "strings",
                "functions", "symbols", "plt", "got", "build"}
    summary = {}
    battar.analyze_elf(str(FIXTURES / "elf64_basic.elf"), sections, _args(), summary)
    capsys.readouterr()

    assert summary["format"] == "ELF"
    assert summary["nx"] is True
    assert summary["pie"] is False
    assert summary["canary"] is False
    assert summary["relro"] == "Partial"
    assert summary["stripped"] is False
    assert isinstance(summary["entropy"], float)
    assert summary["packer_findings"] >= 0
    assert summary["packer_band"] in ("HIGH", "MEDIUM", "LOW", "NONE")
    assert summary["dangerous_count"] == 0
    assert summary["dangerous_top"] is None
    assert summary["interesting_count"] >= 0

    score, verdict = battar.compute_risk_verdict(summary)
    assert isinstance(score, int) and verdict in ("LOW", "MEDIUM", "HIGH")


def test_analyze_elf_only_writes_summary_keys_for_sections_run(battar, capsys):
    summary = {}
    battar.analyze_elf(str(FIXTURES / "elf64_basic.elf"), {"build"}, _args(), summary)
    capsys.readouterr()

    # Protections are always emitted...
    assert {"format", "nx", "pie", "canary", "relro", "stripped"} <= set(summary)
    # ...but section-driven keys are not invented.
    assert "entropy" not in summary
    assert "packer_findings" not in summary
    assert "dangerous_count" not in summary
    assert "interesting_count" not in summary
    assert "gadgets_found" not in summary
    assert "exploit_strategy" not in summary


def test_analyze_elf_hardened_fixture(battar, capsys):
    summary = {}
    battar.analyze_elf(str(FIXTURES / "elf64_hardened.elf"), {"entropy"}, _args(), summary)
    capsys.readouterr()
    assert summary["nx"] and summary["canary"]
    assert summary["relro"] == "Full"
    assert not summary["stripped"]
    # The `elf64_hardened.elf` fixture is hardened except that it is not PIE.
    assert summary["pie"] is False


def test_analyze_elf_nx_off(battar, capsys):
    """``elf.nx=None`` (no PT_GNU_STACK) collapses to False, not a crash."""
    summary = {}
    battar.analyze_elf(str(FIXTURES / "elf64_nx_off.elf"), {"entropy"}, _args(), summary)
    capsys.readouterr()
    assert summary["nx"] is False
    score, _ = battar.compute_risk_verdict(summary)
    assert score >= 2


def test_analyze_elf_sectionless(battar, capsys):
    summary = {}
    battar.analyze_elf(str(FIXTURES / "elf64_noshdr.elf"), {"packer", "entropy"}, _args(), summary)
    capsys.readouterr()
    assert summary["stripped"] is True
    assert summary["format"] == "ELF"


def test_analyze_elf_gadgets_section(battar, capsys):
    summary = {}
    battar.analyze_elf(str(FIXTURES / "elf64_basic.elf"), {"gadgets"}, _args(), summary)
    capsys.readouterr()
    assert isinstance(summary["gadgets_found"], int)
    assert summary["gadgets_found"] > 0


def test_analyze_elf_missing_pwntools(battar, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "pwn", None)
    with pytest.raises(SystemExit) as excinfo:
        battar.analyze_elf(str(FIXTURES / "elf64_basic.elf"), {"build"}, _args(), {})
    assert excinfo.value.code == 1
    assert "pwntools is not installed" in capsys.readouterr().out


def test_analyze_elf_unparseable_input(battar, capsys, tmp_path):
    target = tmp_path / "fake.elf"
    target.write_bytes(b"\x7fELF" + b"\x00" * 8)
    with pytest.raises(SystemExit) as excinfo:
        battar.analyze_elf(str(target), {"build"}, _args(), {})
    assert excinfo.value.code == 1
    assert "Failed to load binary as ELF" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# PE pipeline
# ---------------------------------------------------------------------------


def test_analyze_pe_populates_summary(battar, capsys):
    sections = {"entropy", "packer", "dangerous", "interesting", "strings",
                "sections", "imports", "exports", "build"}
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_basic.exe"), sections, _args(), summary)
    capsys.readouterr()

    assert summary["format"] == "PE"
    assert isinstance(summary["aslr"], bool)
    assert isinstance(summary["dep"], bool)
    assert isinstance(summary["cfg"], bool)
    assert isinstance(summary["entropy"], float)
    assert summary["overlay_size"] == 0
    assert summary["has_signature"] is False
    assert summary["tls_callbacks"] == 0
    assert summary["has_versioninfo"] is False
    assert summary["is_dotnet"] is False
    assert summary["dangerous_count"] == 0

    score, verdict = battar.compute_risk_verdict(summary)
    assert isinstance(score, int) and verdict in ("LOW", "MEDIUM", "HIGH")


def test_analyze_pe_hardened_fixture(battar, capsys):
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_hardened.exe"), {"packer"}, _args(), summary)
    capsys.readouterr()
    assert summary["aslr"] and summary["dep"] and summary["cfg"]
    assert summary["has_signature"] is False


def test_analyze_pe_dotnet_fixture(battar, capsys):
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_dotnet.exe"), {"packer"}, _args(), summary)
    capsys.readouterr()
    assert summary["is_dotnet"] is True


def test_analyze_pe_tls_fixture(battar, capsys):
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_tls.exe"), {"packer"}, _args(), summary)
    capsys.readouterr()
    assert summary["tls_callbacks"] == 2


def test_analyze_pe_overlay_fixture(battar, capsys):
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_overlay.exe"), {"packer"}, _args(), summary)
    capsys.readouterr()
    assert summary["overlay_size"] == 8192


def test_analyze_pe_resource_fixture(battar, capsys):
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_rsrc.exe"), {"packer"}, _args(), summary)
    capsys.readouterr()
    assert summary["has_versioninfo"] is True


def test_analyze_pe_missing_pefile(battar, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "pefile", None)
    with pytest.raises(SystemExit) as excinfo:
        battar.analyze_pe(str(FIXTURES / "pe64_basic.exe"), {"build"}, _args(), {})
    assert excinfo.value.code == 1
    assert "pefile is not installed" in capsys.readouterr().out


def test_analyze_pe_unparseable_input(battar, capsys):
    with pytest.raises(SystemExit) as excinfo:
        battar.analyze_pe(str(FIXTURES / "malformed" / "mz_only.exe"), {"build"}, _args(), {})
    assert excinfo.value.code == 1
    assert "Failed to load binary as PE" in capsys.readouterr().out


def test_analyze_pe_section_only_summary_is_small(battar, capsys):
    """With only `sections`, no packer keys are invented."""
    summary = {}
    battar.analyze_pe(str(FIXTURES / "pe64_basic.exe"), {"sections"}, _args(), summary)
    capsys.readouterr()
    assert {"format", "aslr", "dep", "cfg"} <= set(summary)
    assert "packer_findings" not in summary
    assert "overlay_size" not in summary
    assert "dangerous_count" not in summary
