"""Feature item 6: optional read-only `binwalk`; explicit extraction only."""

from __future__ import annotations

import subprocess

import battar.integrations as integrations


def test_run_binwalk_absent_tool_returns_none(monkeypatch):
    monkeypatch.setattr(integrations.shutil, "which", lambda name: None)
    assert integrations.run_binwalk("firmware.bin") is None


def test_run_binwalk_scan_argv_and_raw_output(monkeypatch, tmp_path):
    monkeypatch.setattr(integrations.shutil, "which", lambda name: "/usr/bin/binwalk")
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, "\n0 0x0  header\n\n", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    target = tmp_path / "firmware.bin"
    target.write_bytes(b"x")

    results = integrations.run_binwalk(str(target), timeout=9)

    cmd, kwargs = calls[0]
    assert cmd == ["/usr/bin/binwalk", str(target)]
    assert kwargs["timeout"] == 9
    assert kwargs["stdin"] == subprocess.DEVNULL
    assert kwargs["check"] is False
    assert kwargs["shell"] is False
    assert kwargs["capture_output"] is True
    assert kwargs["errors"] == "replace"
    assert results == ["0 0x0  header"]


def test_run_binwalk_no_findings_and_failure(monkeypatch):
    monkeypatch.setattr(integrations.shutil, "which", lambda name: "/usr/bin/binwalk")

    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))
    assert integrations.run_binwalk("x") == []

    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "bad"))
    assert integrations.run_binwalk("x") is None

    def timeout(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(subprocess, "run", timeout)
    assert integrations.run_binwalk("x") is None


def test_run_binwalk_extract_is_explicit_and_output_directory(monkeypatch, tmp_path):
    monkeypatch.setattr(integrations.shutil, "which", lambda name: "/usr/bin/binwalk")
    output_dir = tmp_path / "carved"
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    assert integrations.run_binwalk("firmware.bin", extract_dir=output_dir) == []
    cmd, kwargs = calls[0]
    assert cmd == [
        "/usr/bin/binwalk",
        "--extract",
        "--directory",
        str(output_dir),
        "firmware.bin",
    ]
    assert output_dir.is_dir()
    assert kwargs["shell"] is False


def test_render_binwalk_does_not_claim_execution(battar, capsys, tmp_path):
    battar.render_binwalk(["0 embedded"], extract_dir=tmp_path)
    out = capsys.readouterr().out
    assert "0 embedded" in out
    assert "nothing extracted is executed" in out
    assert "separate manual review" in out
