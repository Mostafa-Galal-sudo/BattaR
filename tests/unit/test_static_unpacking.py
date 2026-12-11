"""Static-only unpacking item 1-4; no execution; originals never modified."""

from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

import pytest

from battar.analysis.unpacking import (
    NO_PACKER_MESSAGE,
    STATIC_UNPACKERS,
    UNSUPPORTED_MESSAGE,
    canonical_packer_name,
    run_static_unpack,
    unpack_result,
)


def test_allow_list_starts_with_upx_and_documented_command_only():
    assert STATIC_UNPACKERS == {"UPX": ("upx", ["-d"])}
    assert canonical_packer_name(" upx! ") == "UPX"
    assert canonical_packer_name("UPX") == "UPX"
    assert canonical_packer_name("Themida") == "Themida"
    assert canonical_packer_name("") is None
    assert canonical_packer_name(None) is None


def test_run_static_unpack_unsupported_absent_tool_and_missing_input(monkeypatch, tmp_path):
    called = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: called.append((a, k)))

    assert run_static_unpack(tmp_path / "x", "Themida") is None
    assert run_static_unpack(tmp_path / "x", "UPX") is None  # no real file + no test fallback
    target = tmp_path / "x.elf"
    target.write_bytes(b"x")
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert run_static_unpack(target, "UPX") is None
    assert called == []


def test_run_static_unpack_success_argv_copy_original_untouched_and_output_path(monkeypatch, tmp_path):
    original = tmp_path / "sample.elf"
    original.write_bytes(b"\x7fELF original bytes")
    original_mtime_ns = original.stat().st_mtime_ns
    original_bytes = original.read_bytes()
    calls = []

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/upx" if name == "upx" else None)

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        # `upx -d` would edit copy in place; output already exists because copy
        # was made by `run_static_unpack`; original isn't named.
        return subprocess.CompletedProcess(cmd, 0, "Unpacked 1 file.", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = run_static_unpack(original, "UPX", timeout=12)

    assert result is not None
    assert result["success"] is True
    assert result["unpacked_path"].endswith(original.name)
    assert result["unpacked_path"] != str(original)
    assert result["returncode"] == 0 and result["stderr"] == ""
    assert result["stdout"] == "Unpacked 1 file."
    assert result["tool"] == "/usr/bin/upx"
    assert result["temp_dir"]
    cmd, kwargs = calls[0]
    copied_path = cmd[2]
    assert cmd == ["/usr/bin/upx", "-d", copied_path]
    assert copied_path != str(original)
    assert copied_path.endswith(original.name)
    assert kwargs == {
        "capture_output": True,
        "text": True,
        "timeout": 12,
        "stdin": subprocess.DEVNULL,
        "check": False,
        "shell": False,
        "errors": "replace",
    }
    assert original.read_bytes() == original_bytes
    assert original.stat().st_mtime_ns == original_mtime_ns


def test_run_static_unpack_nonzero_exit_returncode_stderr_no_success(monkeypatch, tmp_path):
    original = tmp_path / "x.exe"
    original.write_bytes(b"MZ original")
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/upx")
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "out", "UPX! error"))
    original_bytes = original.read_bytes()

    result = run_static_unpack(original, "UPX")

    assert result is not None
    assert result["success"] is False
    assert result["unpacked_path"] is None
    assert result["returncode"] == 1
    assert result["stderr"] == "UPX! error"
    assert result["stdout"] == "out"
    assert result["reason"]
    assert original.read_bytes() == original_bytes


@pytest.mark.parametrize("failure", ["timeout", "oserror"])
def test_run_static_unpack_timeout_and_invocation_error_cleanup(monkeypatch, tmp_path, failure):
    original = tmp_path / "x"
    original.write_bytes(b"x")
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/upx")

    def fail(cmd, **kwargs):
        if failure == "timeout":
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
        raise OSError("cannot run")

    monkeypatch.setattr(subprocess, "run", fail)
    assert run_static_unpack(original, "UPX", timeout=1) is None


def test_unpack_result_no_packer_unsupported_named_refusal_and_attempted_false(monkeypatch, tmp_path):
    target = tmp_path / "x"
    target.write_bytes(b"x")

    no_match = unpack_result(target, {}, format="ELF")
    assert no_match == {
        "attempted": False, "success": False, "packer": None, "name": None,
        "format": "ELF", "unpacked_path": None, "reason": NO_PACKER_MESSAGE,
    }

    called = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: called.append(1))
    refused = unpack_result(target, {"packer_name": "Themida"}, format="PE")
    assert refused["attempted"] is False
    assert refused["success"] is False
    assert refused["name"] == "Themida" and refused["packer"] == "Themida"
    expected = UNSUPPORTED_MESSAGE.format(name="Themida")
    assert refused["reason"] == expected
    assert expected.startswith("Protector detected: Themida. Static unpacking not supported for this packer")
    assert "requires running the sample to recover the original code" in expected
    assert "Scylla, PE-sieve" in expected and "isolated, disposable VM" in expected
    assert called == []


def test_unpack_result_supported_tool_absent_and_completed_failure(monkeypatch, tmp_path):
    target = tmp_path / "x"
    target.write_bytes(b"x")

    monkeypatch.setattr("shutil.which", lambda name: None)
    absent = unpack_result(target, {"packer_name": "UPX"})
    assert absent["attempted"] is False and absent["success"] is False
    assert "isn't installed" in absent["reason"] and "nothing attempted" in absent["reason"]
    assert "requires running the sample" not in absent["reason"]  # no unsupported-packer mislabel

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/upx")
    monkeypatch.setattr(
        "battar.analysis.unpacking.run_static_unpack",
        lambda path, packer_name: {
            "returncode": 1, "stderr": "bad packed data", "stdout": "", "success": False,
            "unpacked_path": None, "tool": "/usr/bin/upx",
        },
    )
    failed = unpack_result(target, {"packer_name": "UPX"})
    assert failed["attempted"] is True and failed["success"] is False
    assert failed["returncode"] == 1 and failed["stderr"] == "bad packed data"


def test_render_unpack_refusal_terminal_and_no_false_attempt(battar, capsys):
    result = unpack_result("x", {"packer_name": "Enigma"})
    capsys.readouterr()
    battar.render_unpack(result)
    out = capsys.readouterr().out
    assert out.count("Protector detected: Enigma.") == 1
    assert "Static unpacking not supported for this packer" in out
    assert "attempted" not in out.lower().replace("no action", "")
    assert "Unpack attempt did not produce" not in out
    assert "Statically unpacked copy created" not in out


def _args(section, json_mode=False, target="x"):
    return SimpleNamespace(
        binary=target, json=json_mode, section=[section], all=False, limit=10, min_len=4,
        auto_offset=False, auto_offset_timeout=5, allow_target_execution=False,
        yara_rules=None, extract_embedded=None, rop_goal="system", report=None,
        libc_db=None, libc_leak=[],
    )


def _patch_single(battar, monkeypatch, packer_name, target):
    monkeypatch.setattr(battar, "detect_filetype", lambda p: "ELF")
    monkeypatch.setattr(battar, "get_file_info", lambda p: None)
    monkeypatch.setattr(battar, "intro_banner", lambda: None)
    monkeypatch.setattr(battar, "show_summary", lambda summary: None)
    monkeypatch.setattr(battar, "summary_to_analysis_result", lambda *a, **k: None)
    monkeypatch.setattr(battar, "build_legacy_json_from_result", lambda result: {"legacy": True})

    def fake_analyze(path, sections, args, summary, *, render=True):
        summary["format"] = "ELF"
        if "packer" in sections:
            summary["packer_name"] = packer_name

    monkeypatch.setattr(battar, "analyze_elf", fake_analyze)
    args = _args("unpack", json_mode=True, target=str(target))
    return args


def test_cli_unpack_section_additive_and_dispatch(battar, tmp_path, monkeypatch, capsys):
    assert "unpack" in battar.CLI_SECTIONS and "unpack" not in battar.ALL_SECTIONS
    parsed = battar.parse_args(["x", "--section", "unpack"])
    assert parsed.section == ["unpack"]

    target = tmp_path / "x.elf"
    target.write_bytes(b"x")
    args = _patch_single(battar, monkeypatch, "Themida", target)
    capsys.readouterr()
    battar._main_single(args)
    payload = json.loads(capsys.readouterr().out)
    assert payload["legacy"] is True
    assert payload["unpack"]["attempted"] is False
    assert payload["unpack"]["success"] is False
    assert payload["unpack"]["name"] == "Themida"
    assert payload["unpack"]["reason"] == UNSUPPORTED_MESSAGE.format(name="Themida")


def test_terminal_dispatch_unpack_for_upx_calls_static_copy(battar, tmp_path, monkeypatch, capsys):
    target = tmp_path / "x.elf"
    target.write_bytes(b"original")
    original = target.read_bytes()
    args = _patch_single(battar, monkeypatch, "UPX", target)
    args.json = False

    monkeypatch.setattr("shutil.which", lambda name: None)  # plugin etc unaffected
    capsys.readouterr()
    battar._main_single(args)
    out = capsys.readouterr().out
    # Absent `upx` no attempt; original intact; no output claim.
    assert "isn't installed" in out and "no action" in out
    assert "Statically unpacked copy created" not in out
    assert target.read_bytes() == original


def test_no_unpack_calls_or_output_without_explicit_section(battar, tmp_path, monkeypatch, capsys):
    target = tmp_path / "x.elf"
    target.write_bytes(b"x")
    args = _patch_single(battar, monkeypatch, "UPX", target)
    args.section = ["packer"]
    called = []
    monkeypatch.setattr("battar.analysis.unpacking.run_static_unpack", lambda *a, **k: called.append(1))
    capsys.readouterr()
    battar._main_single(args)
    payload = json.loads(capsys.readouterr().out)
    assert called == [] and "unpack" not in payload


def test_plugins_cannot_collide_with_unpack_section():
    import battar.analysis.plugins as plugins
    with pytest.raises(ValueError):
        plugins.register("unpack", lambda context: None)
