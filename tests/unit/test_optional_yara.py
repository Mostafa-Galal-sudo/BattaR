"""Feature item 5: optional `yara`; no ruleset bundled; no execution."""

from __future__ import annotations

import subprocess
from pathlib import Path

import battar.integrations as integrations


def test_run_yara_absent_tool_returns_none(monkeypatch, tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "x.yara").write_text("rule x { condition: true }", encoding="utf-8")

    monkeypatch.setattr(integrations.shutil, "which", lambda name: None)
    assert integrations.run_yara("sample.exe", rules) is None


def test_run_yara_requires_local_rules(monkeypatch, tmp_path):
    monkeypatch.setattr(integrations.shutil, "which", lambda name: "/usr/bin/yara")
    assert integrations.run_yara("sample.exe", tmp_path / "missing") is None

    empty = tmp_path / "empty"
    empty.mkdir()
    assert integrations.run_yara("sample.exe", empty) is None
    assert integrations.run_yara("sample.exe", None) is None

    wrong = tmp_path / "wrong"
    wrong.mkdir()
    (wrong / "x.txt").write_text("not rules", encoding="utf-8")
    assert integrations.run_yara("sample.exe", wrong) is None


def test_run_yara_recursive_argv_timeout_closed_stdin_and_matches(monkeypatch, tmp_path):
    rules = tmp_path / "rules"
    (rules / "nested").mkdir(parents=True)
    (rules / "a.yara").write_text("rule A { condition: true }", encoding="utf-8")
    (rules / "nested" / "b.yar").write_text("rule B { condition: true }", encoding="utf-8")
    (rules / "nested" / "c.txt").write_text("not a rule", encoding="utf-8")

    monkeypatch.setattr(integrations.shutil, "which", lambda name: "/usr/bin/yara")
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        rule_file = cmd[1]
        target = cmd[2]
        rule_name = Path(rule_file).stem.upper()
        return subprocess.CompletedProcess(cmd, 0, f"{rule_name} {target}\n", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    results = integrations.run_yara("sample.exe", rules, timeout=12)

    assert all(call[0][1].endswith(("a.yara", "b.yar")) for call in calls)
    assert len(calls) == 2
    for cmd, kwargs in calls:
        assert cmd[0] == "/usr/bin/yara"
        assert cmd[2] == "sample.exe"
        assert kwargs["timeout"] == 12
        assert kwargs["stdin"] == subprocess.DEVNULL
        assert kwargs["check"] is False
        assert kwargs["shell"] is False
        assert kwargs["capture_output"] is True
        assert kwargs["errors"] == "replace"
    assert results == [
        {"rule": "A", "rule_file": str((rules / "a.yara").resolve()), "target": "sample.exe"},
        {"rule": "B", "rule_file": str((rules / "nested" / "b.yar").resolve()), "target": "sample.exe"},
    ]


def test_run_yara_no_match_and_single_rule_file(monkeypatch, tmp_path):
    rule = tmp_path / "only.yara"
    rule.write_text("rule Only { condition: false }", encoding="utf-8")
    monkeypatch.setattr(integrations.shutil, "which", lambda name: "/usr/bin/yara")

    seen = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert integrations.run_yara("x", rule) == []
    assert seen["cmd"][1] == str(rule.resolve())


def test_run_yara_failure_timeout_and_nonzero_are_none(monkeypatch, tmp_path):
    rule = tmp_path / "x.yara"
    rule.write_text("rule X { condition: true }", encoding="utf-8")
    monkeypatch.setattr(integrations.shutil, "which", lambda name: "/usr/bin/yara")

    def timeout(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(subprocess, "run", timeout)
    assert integrations.run_yara("x", rule) is None

    monkeypatch.setattr(subprocess, "run", lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, 1, "", "syntax error"))
    assert integrations.run_yara("x", rule) is None
