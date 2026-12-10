"""Item 14: bounded structural verification + optional python-magic; MZ routing."""

from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

FIXTURES = __import__("pathlib").Path(__file__).resolve().parents[1] / "fixtures"


def _make_file(tmp_path, name, data):
    target = tmp_path / name
    target.write_bytes(data)
    return target


def test_truncated_and_malformed_mz_are_routed_to_pe_and_malformed(battar, tmp_path):
    targets = [
        _make_file(tmp_path, "mz_only_truncated.exe", b"MZ"),
        _make_file(tmp_path, "mz_only_padded.exe", b"MZ" + b"\x00" * 126),
        _make_file(tmp_path, "mz_truncated_body.exe", b"MZ" + b"\x00" * 30),
    ]
    targets.append(FIXTURES / "malformed" / "mz_only.exe")
    targets.append(FIXTURES / "malformed" / "pe_truncated.exe")
    targets.append(FIXTURES / "malformed" / "pe_bad_optmagic.exe")

    for target in targets:
        assert battar.detect_filetype(str(target)) == "PE", target.name

    # Genuinely-MZ-only (no PE structure at all) -> analyzer reports malformed,
    # not "unsupported format"; truncated *bodies* keep their existing
    # printed-failure + partial-output behaviour (not re-labelled unsupported).
    mz_only = FIXTURES / "malformed" / "mz_only.exe"
    try:
        battar.analyze_pe(str(mz_only), set(), SimpleNamespace(), {})
    except battar.MissingDependencyError:
        pytest.skip("pefile optional extra not installed")
    except battar.MalformedBinaryError:
        pass
    else:
        pytest.fail(f"malformed PE not rejected: {mz_only}")


def test_elif_magic_only_still_elif(battar, tmp_path):
    target = _make_file(tmp_path, "magic_only.bin", b"\x7fELF")
    assert battar.detect_filetype(str(target)) == "ELF"


def test_declared_pe_signature_fallback_when_mz_is_absent(battar, tmp_path):
    data = bytearray(0x84)
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    data[0x80:0x84] = b"PE\x00\x00"
    target = _make_file(tmp_path, "declared_pe_header.bin", bytes(data))
    assert battar.detect_filetype(str(target)) == "PE"


def test_declared_pe_signature_checks_are_bounded_and_safe(battar, tmp_path):
    for e_lfanew in (0, 1, 0x3C, 0xFFFFFFFF, battar._MAX_DECLARED_PE_OFFSET + 1, 2**32 - 1):
        raw = bytearray(0x84)
        raw[0x3C:0x40] = int(e_lfanew).to_bytes(4, "little", signed=False)
        raw[0x80:0x84] = b"PE\x00\x00"
        target = _make_file(tmp_path, f"nonsense_{e_lfanew}.bin", bytes(raw))
        assert battar.detect_filetype(str(target)) == "UNKNOWN"


def test_truncated_declared_pe_header_is_no_match(battar, tmp_path):
    data = bytearray(0x80)
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    target = _make_file(tmp_path, "truncated_declared_pe.bin", bytes(data))
    assert battar.detect_filetype(str(target)) == "UNKNOWN"


def test_unknown_format_is_unknown_without_magic(battar, tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "magic", None)
    target = _make_file(tmp_path, "unknown.bin", b"\x00nope")
    assert battar.detect_filetype(str(target)) == "UNKNOWN"


def test_optional_magic_absence_changes_nothing(battar, tmp_path, monkeypatch):
    target = _make_file(tmp_path, "unknown.bin", b"\x00nope")
    monkeypatch.delitem(sys.modules, "magic", raising=False)

    real_import = __builtins__.__import__ if hasattr(__builtins__, "__import__") else __builtins__["__import__"]

    def no_magic(name, *args, **kwargs):
        if name == "magic":
            raise ModuleNotFoundError("No module named 'magic'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", no_magic)
    assert battar.detect_filetype(str(target)) == "UNKNOWN"


def test_optional_magic_can_add_matches_but_never_override_supported_magic(battar, tmp_path, monkeypatch):
    target = _make_file(tmp_path, "unknown.bin", b"\x00nope")
    calls = []

    fake = SimpleNamespace(
        from_file=lambda p: calls.append(p) or "PE32+ executable (GUI) Intel 80386 Mono/.Net assembly"
    )
    monkeypatch.setitem(sys.modules, "magic", fake)
    assert battar.detect_filetype(str(target)) == "PE"
    assert calls == [str(target)]


def test_optional_magic_elf_and_unknown_and_failures(battar, tmp_path, monkeypatch):
    target = _make_file(tmp_path, "unknown.bin", b"\x00nope")

    monkeypatch.setitem(sys.modules, "magic", SimpleNamespace(from_file=lambda p: b"ELF 64-bit LSB executable"))
    assert battar.detect_filetype(str(target)) == "ELF"

    monkeypatch.setitem(sys.modules, "magic", SimpleNamespace(from_file=lambda p: "ASCII text"))
    assert battar.detect_filetype(str(target)) == "UNKNOWN"

    def boom(p):
        raise RuntimeError("libmagic unavailable")

    monkeypatch.setitem(sys.modules, "magic", SimpleNamespace(from_file=boom))
    assert battar.detect_filetype(str(target)) == "UNKNOWN"
