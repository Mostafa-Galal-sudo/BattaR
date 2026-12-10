"""Feature item 7: `battar diff A B`, structural + matched-section byte diff."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from battar.analysis.binary_diff import byte_changes, diff_snapshots

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def test_pure_diff_structural_imports_entropy_protections_and_matched_sections():
    before = {
        "path": "a.elf", "format": "ELF", "entropy": 3.0,
        "protections": {"nx": True, "pie": False, "canary": True, "relro": "Partial"},
        "imports": ["puts", "printf", "gets"],
        "sections": [
            {"name": ".text", "size": 4, "address": 0x1000, "content": b"\x90\x90\xc3\xc3"},
            {"name": ".data", "size": 2, "address": 0x2000, "content": b"ab"},
            {"name": ".old", "size": 1, "address": 0x3000, "content": b"x"},
            {"name": ".renamed-old", "size": 1, "content": b"z"},
        ],
    }
    after = {
        "path": "b.elf", "format": "ELF", "entropy": 4.5,
        "protections": {"nx": False, "pie": False, "canary": True, "relro": "Full"},
        "imports": ["puts", "system", "read"],
        "sections": [
            {"name": ".text", "size": 4, "address": 0x1000, "content": b"\x90\x91\xc3\xc4"},
            {"name": ".data", "size": 3, "address": 0x2000, "content": b"acd"},
            {"name": ".new", "size": 1, "address": 0x3000, "content": b"y"},
            {"name": ".renamed-new", "size": 1, "content": b"z"},
        ],
    }
    result = diff_snapshots(before, after)

    assert result["format"]["old"] == result["format"]["new"] == "ELF"
    assert result["format"]["changed"] is False
    assert result["entropy"] == {"old": 3.0, "new": 4.5, "delta": pytest.approx(1.5)}
    assert result["protections"]["nx"] == {"old": True, "new": False}
    assert result["protections"]["relro"] == {"old": "Partial", "new": "Full"}
    assert "pie" not in result["protections"] and "canary" not in result["protections"]
    assert result["imports"]["added"] == ["read", "system"]
    assert result["imports"]["removed"] == ["gets", "printf"]
    assert result["imports"]["unchanged"] == ["puts"]

    sections = result["sections"]
    assert sections["added"] == [".new", ".renamed-new"]
    assert sections["removed"] == [".old", ".renamed-old"]
    assert ".renamed-old" not in [d["name"] for d in sections["changed"]]
    assert ".renamed-new" not in [d["name"] for d in sections["changed"]]
    assert ".text" in sections["matched"] and ".data" in sections["matched"]
    text_diff = next(d for d in result["byte_diffs"] if d["name"] == ".text")
    assert text_diff["changed_count"] == 2
    assert text_diff["changes"] == [
        {"offset": 1, "old": 0x90, "new": 0x91},
        {"offset": 3, "old": 0xC3, "new": 0xC4},
    ]
    data_diff = next(d for d in result["byte_diffs"] if d["name"] == ".data")
    assert data_diff["old_size"] == 2 and data_diff["new_size"] == 3
    assert data_diff["changes"] == [
        {"offset": 1, "old": ord("b"), "new": ord("c")},
        {"offset": 2, "old": None, "new": ord("d")},
    ]
    # No diff for unchanged `.old` name? removed; no inference renamed-old->new.
    assert len(result["byte_diffs"]) == 2


def test_byte_changes_handles_equal_prefix_shorter_longer_and_empty():
    assert byte_changes(b"abc", b"abc") == []
    assert byte_changes(b"abc", b"abd") == [{"offset": 2, "old": ord("c"), "new": ord("d")}]
    assert byte_changes(b"abc", b"ab") == [{"offset": 2, "old": ord("c"), "new": None}]
    assert byte_changes(b"ab", b"abc") == [{"offset": 2, "old": None, "new": ord("c")}]
    assert byte_changes(b"", b"") == []
    assert byte_changes(b"", b"\x00") == [{"offset": 0, "old": None, "new": 0}]


def test_identical_snapshot_has_no_diffs():
    snap = {"format": "PE", "sections": [{"name": ".text", "content": b"x"}], "imports": [], "protections": {}}
    result = diff_snapshots(snap, snap)
    assert result["sections"]["added"] == result["sections"]["removed"] == []
    assert result["sections"]["changed"] == [] and result["byte_diffs"] == []
    assert result["protections"] == {} and result["imports"]["added"] == result["imports"]["removed"] == []


def test_main_diff_json_on_identical_elf_and_byte_change_in_matched_text_section(battar, tmp_path, capsys):
    original = FIXTURES / "elf64_basic.elf"
    copy = tmp_path / "copy.elf"
    shutil.copyfile(original, copy)

    capsys.readouterr()
    battar.main(["diff", str(original), str(copy), "--json"])
    unchanged = json.loads(capsys.readouterr().out)
    assert unchanged["byte_diffs"] == []
    assert unchanged["sections"]["added"] == [] and unchanged["sections"]["removed"] == []
    assert unchanged["format"]["old"] == unchanged["format"]["new"] == "ELF"

    changed = tmp_path / "changed.elf"
    data = bytearray(copy.read_bytes())
    # Find `.text`, patch one raw content byte, leave headers untouched.
    pwntools = pytest.importorskip("pwn")
    elf = pwntools.ELF(str(copy), checksec=False)
    sec = elf.get_section_by_name(".text")
    assert sec is not None
    raw_offset = int(sec.header.sh_offset)
    raw_size = int(sec.header.sh_size)
    assert raw_size > 0
    data[raw_offset] ^= 1
    changed.write_bytes(data)

    battar.main(["diff", str(original), str(changed), "--json"])
    output = json.loads(capsys.readouterr().out)
    text_diff = next(d for d in output["byte_diffs"] if d["name"] == ".text")
    assert text_diff["changed_count"] >= 1
    assert text_diff["changes"][0]["offset"] == 0
    # Section metadata (size/address) didn't change; byte content did.
    assert any(d["name"] == ".text" and d["content_changed"] for d in output["sections"]["changed"])
    assert output["byte_level_diffs" if "byte_level_diffs" in output else "byte_diffs"]


def test_main_diff_pe_and_terminal_rendering_and_additive_single_file_unchanged(battar, tmp_path, capsys):
    original = FIXTURES / "pe64_basic.exe"
    copy = tmp_path / "copy.exe"
    shutil.copyfile(original, copy)

    battar.main(["diff", str(original), str(copy)])
    rendered = capsys.readouterr().out
    assert "BATTAR DIFF" in rendered
    assert "Sections added" in rendered and "Sections removed" in rendered
    assert "Imports added" in rendered and "Imports removed" in rendered
    assert "Entropy" in rendered and "Protections changed" in rendered
    assert "Byte-level diffs (name-matched sections only)" in rendered
    assert "Format  PE → PE" in rendered

    # Additive dispatch doesn't alter regular `battar <path>` argument parsing.
    args = battar.parse_args([str(original)])
    assert args.binary == str(original)


def test_main_diff_errors_json_and_requires_two_files(battar, tmp_path, capsys):
    with pytest.raises(SystemExit) as excinfo:
        battar._main_diff(["only-one"])
    assert excinfo.value.code == 2
    capsys.readouterr()

    with pytest.raises(SystemExit) as excinfo:
        battar.main(["diff", str(tmp_path / "a"), str(tmp_path / "b"), "--json"])
    assert excinfo.value.code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["error_type"] == "missing_file"
    assert payload["error_code"] == "BATTARFILENOTFOUND"
