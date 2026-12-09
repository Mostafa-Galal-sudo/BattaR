"""M7 optional read-only integration hardening; optional tools are never required."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

from battar.core import ToolIntegrationResult
from battar.integrations import OPTIONAL_TOOLS, probe_optional_tools


def test_probe_optional_tools_reports_availability_without_invoking():
    calls = []

    def fake_which(name):
        calls.append(name)
        return f"/opt/{name}" if name in {"diec", "capa", "ropper"} else None

    results = probe_optional_tools(which=fake_which)
    by_tool = {result.tool: result for result in results}

    assert len(results) == len(OPTIONAL_TOOLS)
    assert all(isinstance(result, ToolIntegrationResult) for result in results)
    assert by_tool["diec"].available is True
    assert by_tool["diec"].metadata["executable"] == "/opt/diec"
    assert by_tool["diec"].metadata["executable_names"] == ["diec", "die"]
    assert by_tool["capa"].available is True
    assert by_tool["ROPgadget"].available is False
    assert by_tool["ropper"].available is True
    assert by_tool["file"].available is False
    assert by_tool["capa"].metadata["version_checked"] is False
    assert by_tool["capa"].version is None
    assert by_tool["file"].limitations
    assert "shell" not in calls
    assert [result.tool for result in results] == [spec[0] for spec in OPTIONAL_TOOLS]


def test_probe_optional_tools_supports_die_alias():
    results = probe_optional_tools(which=lambda name: "/usr/bin/die" if name == "die" else None)
    diec = next(result for result in results if result.tool == "diec")
    assert diec.available and diec.metadata["executable"] == "/usr/bin/die"


def test_run_diec_uses_safe_readonly_argv_and_closed_stdin(battar, monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setattr(battar.shutil, "which", lambda name: "/tools/diec" if name == "diec" else None)

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["kwargs"] = kwargs
        return SimpleNamespace(stdout="PE32\nCompiler: MSVC\nLibrary: KERNEL32", stderr="", returncode=0)

    monkeypatch.setattr(battar.subprocess, "run", fake_run)
    target = tmp_path / "sample.exe"
    target.write_bytes(b"MZ")

    result = battar.run_diec(str(target), timeout=7)

    assert seen["argv"] == ["/tools/diec", "-i", str(target)]
    assert isinstance(seen["argv"], list)
    assert seen["kwargs"]["stdin"] is subprocess.DEVNULL
    assert seen["kwargs"]["shell"] is False
    assert seen["kwargs"]["check"] is False
    assert seen["kwargs"]["timeout"] == 7
    assert seen["kwargs"]["capture_output"] is True
    assert result["compiler"] == "MSVC"
    assert result["libraries"] == ["KERNEL32"]


def test_run_diec_timeout_and_bad_output_degrade_to_none(battar, monkeypatch):
    monkeypatch.setattr(battar.shutil, "which", lambda name: "/tools/diec" if name == "diec" else None)
    monkeypatch.setattr(
        battar.subprocess,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(subprocess.TimeoutExpired(args[0], 1)),
    )
    assert battar.run_diec("x") is None


def test_run_capa_uses_closed_stdin_safe_argv_and_schema_drift(battar, monkeypatch):
    seen = {}
    monkeypatch.setattr(battar.shutil, "which", lambda name: "/tools/capa" if name == "capa" else None)

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["kwargs"] = kwargs
        return SimpleNamespace(stdout='{"unexpected": {}}', stderr="", returncode=0)

    monkeypatch.setattr(battar.subprocess, "run", fake_run)
    assert battar.run_capa("x", timeout=9) == []
    assert seen["argv"] == ["/tools/capa", "-j", "x"]
    assert seen["kwargs"]["stdin"] is subprocess.DEVNULL
    assert seen["kwargs"]["shell"] is False
    assert seen["kwargs"]["check"] is False
    assert seen["kwargs"]["timeout"] == 9
