"""Feature item 8: `--batch GLOB`, directory/glob expansion, per-file JSON."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest


def test_parse_args_batch_does_not_require_binary(battar):
    args = battar.parse_args(["--batch", "samples/*.bin", "--json"])
    assert args.batch == "samples/*.bin"
    assert args.binary is None
    assert args.json is True


def test_parse_args_requires_binary_or_batch(battar):
    with pytest.raises(SystemExit) as excinfo:
        battar.parse_args([])
    assert excinfo.value.code == 2


def test_parse_args_binary_still_works_without_batch(battar, tmp_path):
    args = battar.parse_args(["sample.elf"])
    assert args.binary == "sample.elf"
    assert args.batch is None


def test_parse_args_accepts_optional_integrations(battar):
    args = battar.parse_args([
        "x", "--yara-rules", "rules/", "--extract-embedded", "out/",
    ])
    assert args.yara_rules == "rules/"
    assert args.extract_embedded == "out/"


def test_expand_batch_inputs_directory_glob_and_stable_order(battar, tmp_path):
    (tmp_path / "nested").mkdir()
    (tmp_path / "a.bin").write_bytes(b"a")
    (tmp_path / "b.txt").write_bytes(b"b")
    (tmp_path / "nested" / "c.bin").write_bytes(b"c")
    (tmp_path / "nested" / "d.bin").write_bytes(b"d")

    directory = sorted(os_path for os_path in [
        str((tmp_path / "a.bin").resolve()),
        str((tmp_path / "b.txt").resolve()),
        str((tmp_path / "nested" / "c.bin").resolve()),
        str((tmp_path / "nested" / "d.bin").resolve()),
    ])
    expanded = battar._expand_batch_inputs(str(tmp_path))
    assert expanded == directory

    assert battar._expand_batch_inputs(str(tmp_path / "*.bin")) == [str((tmp_path / "a.bin").resolve())]
    recursive = battar._expand_batch_inputs(str(tmp_path / "**" / "*.bin"))
    assert recursive == sorted([
        str((tmp_path / "a.bin").resolve()),
        str((tmp_path / "nested" / "c.bin").resolve()),
        str((tmp_path / "nested" / "d.bin").resolve()),
    ])

    explicit = battar._expand_batch_inputs(str(tmp_path / "a.bin"))
    assert explicit == [str((tmp_path / "a.bin").resolve())]
    assert battar._expand_batch_inputs(str(tmp_path / "no-such-*")) == []


def test_batch_json_emits_one_json_object_per_file(battar, monkeypatch, capsys):
    files = ["a.bin", "bad.bin", "c.bin"]
    processed = []

    def fake_single(args):
        processed.append(args.binary)
        print(json.dumps({"file": args.binary, "ok": not args.binary.startswith("bad")}))
        if args.binary.startswith("bad"):
            raise SystemExit(1)

    monkeypatch.setattr(battar, "_main_single", fake_single)
    monkeypatch.setattr(battar, "_expand_batch_inputs", lambda pattern: files)

    with pytest.raises(SystemExit) as excinfo:
        battar._main_batch(SimpleNamespace(batch="*.bin", json=True))

    assert excinfo.value.code == 1
    assert processed == files
    output = capsys.readouterr().out.strip()
    documents = [json.loads(line) for line in output.splitlines() if line.strip()]
    assert documents == [
        {"file": "a.bin", "ok": True},
        {"file": "bad.bin", "ok": False},
        {"file": "c.bin", "ok": True},
    ]


def test_batch_json_no_matches_is_json_error(battar, monkeypatch, capsys):
    monkeypatch.setattr(battar, "_expand_batch_inputs", lambda pattern: [])
    with pytest.raises(SystemExit) as excinfo:
        battar._main_batch(SimpleNamespace(batch="nothing", json=True))
    assert excinfo.value.code == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["error_type"] == "batch_no_matches"


def test_batch_terminal_continues_and_exit_code(battar, monkeypatch, capsys):
    processed = []

    def fake_single(args):
        processed.append(args.binary)
        print("output for", args.binary)
        if args.binary == "bad":
            raise SystemExit(1)

    monkeypatch.setattr(battar, "_main_single", fake_single)
    monkeypatch.setattr(battar, "_expand_batch_inputs", lambda pattern: ["a", "bad", "c"])

    with pytest.raises(SystemExit) as excinfo:
        battar._main_batch(SimpleNamespace(batch="*", json=False))

    assert excinfo.value.code == 1
    assert processed == ["a", "bad", "c"]
    out = capsys.readouterr().out
    for name in ("a", "bad", "c"):
        assert f"output for {name}" in out


def test_single_file_cli_dispatch_unchanged_and_batch_dispatch(battar, monkeypatch):
    called = {}

    def fake_single(args):
        called["single"] = args.binary
        return None

    def fake_batch(args):
        called["batch"] = args.batch
        return None

    monkeypatch.setattr(battar, "_main_single", fake_single)
    monkeypatch.setattr(battar, "_main_batch", fake_batch)
    monkeypatch.setattr(battar, "parse_args", lambda argv: SimpleNamespace(batch=None, binary="x"))
    monkeypatch.setattr(battar, "_configure_debug_logging", lambda: None)
    battar.main(["x"])
    assert called == {"single": "x"}

    called.clear()
    monkeypatch.setattr(battar, "parse_args", lambda argv: SimpleNamespace(batch="*.bin", binary=None))
    battar.main(["--batch", "*.bin"])
    assert called == {"batch": "*.bin"}
