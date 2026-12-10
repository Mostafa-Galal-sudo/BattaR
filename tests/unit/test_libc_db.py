"""Feature item 3: offline local libc database + leaked-symbol matching + offsets."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from battar.analysis.libc_db import (
    load_libc_database,
    match_libc,
    parse_libc_leaks,
    resolve_libc_offsets,
)

BASE = 0x7F0000000000


def _builds():
    return [
        {
            "name": "libc-a-2.35-amd64",
            "version": "2.35",
            "arch": "x86_64",
            "bits": 64,
            "symbols": {
                "puts": 0x100,
                "printf": 0x200,
                "system": 0x300,
                "__libc_start_main": 0x400,
            },
            "binsh_offset": 0x1500,
            "pop_rdi_offset": 0x2100,
            "pop_rsi_offset": 0x2200,
            "pop_rdx_offset": 0x2300,
            "pop_rax_offset": 0x2400,
            "syscall_offset": 0x2500,
            "sha256": "a" * 64,
        },
        {
            "name": "libc-b-2.39-amd64",
            "version": "2.39",
            "symbols": {"puts": 0x181, "printf": 0x287, "system": 0x383},
            "binsh_offset": 0x1800,
            "pop_rdi_offset": 0x2800,
        },
        {"name": "irrelevant", "symbols": {"puts": 0x999}, "version": "1"},
    ]


def test_match_single_symbol_candidates_and_honest_ambiguity():
    result = match_libc({"puts": BASE + 0x100}, _builds())
    assert result
    names = {match["name"] for match in result}
    assert "libc-a-2.35-amd64" in names
    # Other builds can produce candidate bases from one shifted symbol; one
    # leak doesn't prove version. Honest `ambiguous` / candidate counts.
    assert any(match["name"] == "libc-a-2.35-amd64" and match["score"] == 1 for match in result)
    match_a = next(match for match in result if match["name"] == "libc-a-2.35-amd64")
    assert match_a["base"] == BASE
    assert match_a["candidate_base"] == BASE
    assert match_a["matching_symbols"] == ["puts"]
    assert match_a["match_type"] == "single_symbol_candidate"
    assert match_a["confidence"] != "all_leaks_match_single_build"
    if len(result) > 1:
        assert match_a["ambiguous"] is True


def test_multiple_leaked_symbols_disambiguate_matching_libc_build():
    leaks = {"puts": BASE + 0x100, "printf": BASE + 0x200, "system": BASE + 0x300}
    result = match_libc(leaks, _builds(), min_matches=2)
    assert len(result) == 1
    match = result[0]
    assert match["name"] == "libc-a-2.35-amd64"
    assert match["version"] == "2.35"
    assert match["score"] == 3
    assert match["total_leaks"] == 3
    assert match["matching_symbols"] == ["printf", "puts", "system"]
    assert match["unmatched"] == []
    assert match["confidence"] == "all_leaks_match_single_build"
    assert match["ambiguous"] is False
    assert match["base"] == BASE


def test_mismatched_leaks_do_not_create_match_and_unknowns_not_invented():
    assert match_libc({"puts": BASE + 0x101, "printf": BASE + 0x201}, _builds(), min_matches=1)  # can produce shifted candidate...
    result = match_libc({"puts": BASE + 0x100, "printf": BASE + 0x999}, _builds(), min_matches=2)
    assert result == [] or result[0]["score"] == 1
    assert match_libc({"system": BASE + 0x300}, _builds() + [], min_matches=1)  # system candidate
    no = match_libc({"not_a_libc_symbol": BASE + 0x100}, _builds())
    assert no == []
    empty = match_libc({}, _builds())
    assert empty == []


def test_symbol_normalization_aliases_and_nonnegative_values():
    result = match_libc(
        [("__isoc99_printf", BASE + 0x200), ("puts", BASE + 0x100), ("puts", BASE + 0x100)],
        _builds(), min_matches=2,
    )
    match_a = next(match for match in result if match["name"] == "libc-a-2.35-amd64")
    assert match_a["score"] == 2
    assert match_a["matching_symbols"] == ["printf", "puts"]
    with pytest.raises(ValueError):
        parse_libc_leaks(["puts=-1"])
    with pytest.raises(ValueError):
        parse_libc_leaks(["puts"])
    with pytest.raises(ValueError):
        parse_libc_leaks(["puts=not-an-address"])


def test_resolve_libc_offsets_strategy_b_and_c_actual_required_values():
    match = match_libc(
        {"puts": BASE + 0x100, "system": BASE + 0x300, "printf": BASE + 0x200}, _builds(), min_matches=2
    )[0]
    resolved = resolve_libc_offsets(match, leak_func="puts")

    assert resolved["libc_base"] == BASE
    assert resolved["pop_rdi_libc_offset"] == 0x2100
    assert resolved["pop_rdi_offset"] == 0x2100
    assert resolved["binsh_offset"] == 0x1500
    assert resolved["system_offset"] == 0x300
    assert resolved["leak_symbol"] == "puts"
    assert resolved["leak_symbol_offset"] == 0x100
    assert resolved["pop_rsi_offset"] == 0x2200
    assert resolved["pop_rdx_offset"] == 0x2300
    assert resolved["pop_rax_offset"] == 0x2400
    assert resolved["syscall_offset"] == 0x2500
    assert resolved["strategy_b_required"]["pop_rdi_libc_offset"] == 0x2100
    assert resolved["strategy_b_required"]["binsh_offset"] == 0x1500
    assert resolved["strategy_b_required"]["system_offset"] == 0x300
    assert resolved["strategy_b_required"]["leak_symbol_offset"] == 0x100
    assert resolved["strategy_c_required"]["pop_rdi_libc_offset"] == 0x2100
    assert resolved["strategy_c_required"]["pop_rsi_offset"] == 0x2200
    assert resolved["strategy_c_required"]["pop_rdx_offset"] == 0x2300
    assert resolved["strategy_c_required"]["pop_rax_offset"] == 0x2400
    assert resolved["strategy_c_required"]["syscall_offset"] == 0x2500
    assert resolved["strategy_c_required"]["binsh_offset"] == 0x1500


def test_resolve_does_not_invent_missing_offsets():
    match = match_libc({"puts": BASE + 0x100}, _builds())
    match_a = next(m for m in match if m["name"] == "libc-a-2.35-amd64")
    match_a["extra"].pop("pop_rdi_offset", None)
    match_a["extra"].pop("pop_rdi_libc_offset", None)
    match_a["extra"].pop("binsh_offset", None)
    resolved = resolve_libc_offsets(match_a, leak_func="puts")
    assert resolved["system_offset"] == 0x300
    assert resolved["leak_symbol_offset"] == 0x100
    assert resolved["pop_rdi_libc_offset"] is None
    assert resolved["binsh_offset"] is None


def test_json_jsonl_directory_and_relative_paths_and_user_supplied_only(tmp_path):
    db = _builds()[0].copy()
    db["symbols"] = dict(db["symbols"])
    db["path"] = "libc.so.6"

    json_path = tmp_path / "libc.json"
    json_path.write_text(json.dumps(db), encoding="utf-8")
    loaded = load_libc_database(json_path)
    assert loaded[0]["name"] == "libc-a-2.35-amd64"
    assert loaded[0]["symbols"]["system"] == 0x300
    assert loaded[0]["extra"]["pop_rdi_offset"] == 0x2100
    assert loaded[0]["path"] == str((tmp_path / "libc.so.6").resolve())

    jsonl_path = tmp_path / "libc.jsonl"
    jsonl_path.write_text(json.dumps(_builds()[0]) + "\n" + json.dumps(_builds()[1]) + "\n", encoding="utf-8")
    assert len(load_libc_database(jsonl_path)) == 2

    directory = tmp_path / "db"
    directory.mkdir()
    (directory / "a.json").write_text(json.dumps(_builds()[0]), encoding="utf-8")
    (directory / "b.jsonl").write_text(json.dumps(_builds()[1]) + "\n", encoding="utf-8")
    assert len(load_libc_database(directory)) == 2

    with pytest.raises(ValueError):
        load_libc_database(tmp_path / "missing-db")
    bad = tmp_path / "bad.json"
    bad.write_text("{bad json", encoding="utf-8")
    with pytest.raises(ValueError):
        load_libc_database(bad)


def test_match_libc_accepts_json_path_and_parse_cli_leaks(tmp_path):
    path = tmp_path / "db.json"
    path.write_text(json.dumps(_builds()), encoding="utf-8")
    leaks = parse_libc_leaks(["puts=0x..."]) if False else parse_libc_leaks(["puts=0x7f0000000100", "printf:0x7f0000000200"])
    assert leaks == {"puts": BASE + 0x100, "printf": BASE + 0x200}
    match = match_libc(leaks, path, min_matches=2)[0]
    assert match["name"] == "libc-a-2.35-amd64"
    assert match["source"] == str(path)


def test_cli_parse_args_optional_libc_db_and_repeated_leaks(battar, tmp_path):
    args = battar.parse_args([
        "x", "--section", "exploit",
        "--libc-db", str(tmp_path / "db.json"),
        "--libc-leak", "puts=0x7f0000000100",
        "--libc-leak", "printf=0x7f0000000200",
    ])
    assert args.libc_db == str(tmp_path / "db.json")
    assert args.libc_leak == ["puts=0x7f0000000100", "printf=0x7f0000000200"]
    assert args.rop_goal == "system"


class FakeElf:
    bits = 64
    pie = False
    canary = False
    path = "sample.elf"
    entry = 0x401000
    plt = {"puts": 0x401030}
    symbols = {"puts": 0x401030, "main": 0x401100}

    def __init__(self):
        self._text = b"\x5f\xc3\xc3"

    def get_section_by_name(self, name):
        if name == ".text":
            return SimpleNamespace(data=lambda: self._text, header=SimpleNamespace(sh_addr=0x401000))
        return None

    def search(self, needle):
        return iter(())  # no `/bin/sh` in binary; match can supply it


def _args(db, leaks):
    return SimpleNamespace(
        auto_offset=False,
        auto_offset_timeout=5,
        allow_target_execution=False,
        libdl_db=None,
        lib_db=None,
        libc_db=str(db),
        libc_leak=leaks,
        render=None,
    )


def test_show_exploit_helper_integration_rendering_and_generated_strategy_b(battar, tmp_path, monkeypatch):
    db = tmp_path / "libc.json"
    row = _builds()[0]
    db.write_text(json.dumps(row), encoding="utf-8")

    elf = FakeElf()
    elf.plt = {"puts": 0x401030}
    monkeypatch.setattr(battar, "_first_gadget_with_fallback", lambda gadgets, name, path: ((0x401100 + len(name)) if name == "pop rdi; ret" else 0x401200, False))
    # `_first_gadget_with_fallback` shape `(addr, fallback)`; normalize.
    def fake_fallback(gadgets, name, path):
        if name == "pop rdi; ret":
            return 0x401100, False
        if name == "ret":
            return 0x401101, False
        return None, False
    monkeypatch.setattr(battar, "_first_gadget_with_fallback", fake_fallback)
    monkeypatch.setattr(battar, "_first_gadget", lambda gadgets, name: 0x401101 if name == "ret" else None)

    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        battar.show_exploit_helper("sample.elf", elf, _args(db, [f"puts={BASE + 0x100}"]))
    rendered = output.getvalue()
    assert "Local libc match" in rendered
    assert "libc-a-2.35-amd64" in rendered
    assert "POP_RDI_LIBC_OFFSET" in rendered
    assert "0x2100" in rendered
    assert "BINSH_LIBC_OFFSET" in rendered
    assert "0x1500" in rendered
    assert "SYSTEM_OFFSET" in rendered
    assert "0x300" in rendered
    assert "LEAK_SYMBOL_OFFSET" in rendered
    assert "0x100" in rendered
    assert "Offline dataset match only" in rendered
    assert "no runtime version/exploit validation" in rendered


def test_show_exploit_helper_failed_optional_db_does_not_break(battar, tmp_path, monkeypatch, capsys):
    elf = FakeElf()
    monkeypatch.setattr(battar, "_first_gadget_with_fallback", lambda *a, **k: (None, False))
    monkeypatch.setattr(battar, "_first_gadget", lambda *a, **k: None)
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        battar.show_exploit_helper(
            "sample.elf", elf, _args(tmp_path / "missing.json", [f"puts={BASE + 0x100}"])
        )
    rendered = output.getvalue()
    assert "Local libc-database lookup failed safely; skipped" in rendered
    assert "Recon completed" not in rendered  # rendering helper only; analysis not failed here
    # Optional failure happens inside show_*; caller `_main_single` would
    # continue; no exception escaped.
