"""Characterization tests for the PE helpers.

Where a real fixture exercises the helper end-to-end it is used (that is the
strongest evidence); structural edge cases use tiny fake objects so the
fallback branches are pinned without inventing new binaries.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


# ---------------------------------------------------------------------------
# pe_is_dotnet -- four independent fallbacks
# ---------------------------------------------------------------------------


def test_pe_is_dotnet_via_parsed_attribute(battar):
    pe = SimpleNamespace(DIRECTORY_ENTRY_COM_DESCRIPTOR=object())
    assert battar.pe_is_dotnet(pe) is True


def test_pe_is_dotnet_via_raw_directory_entry(battar):
    directory = [SimpleNamespace(VirtualAddress=0, Size=0) for _ in range(15)]
    directory[14] = SimpleNamespace(VirtualAddress=0x2000, Size=0x48)
    pe = SimpleNamespace(OPTIONAL_HEADER=SimpleNamespace(DATA_DIRECTORY=directory))
    assert battar.pe_is_dotnet(pe) is True


def test_pe_is_dotnet_directory_entry_needs_both_address_and_size(battar):
    directory = [SimpleNamespace(VirtualAddress=0, Size=0) for _ in range(15)]
    directory[14] = SimpleNamespace(VirtualAddress=0x2000, Size=0)
    pe = SimpleNamespace(OPTIONAL_HEADER=SimpleNamespace(DATA_DIRECTORY=directory))
    assert battar.pe_is_dotnet(pe) is False


def test_pe_is_dotnet_short_directory_list_is_tolerated(battar):
    pe = SimpleNamespace(OPTIONAL_HEADER=SimpleNamespace(DATA_DIRECTORY=[]))
    assert battar.pe_is_dotnet(pe) is False


def test_pe_is_dotnet_broken_optional_header_is_tolerated(battar):
    class Broken:
        OPTIONAL_HEADER = None

    assert battar.pe_is_dotnet(Broken()) is False


def test_pe_is_dotnet_falls_back_to_diec(battar):
    pe = SimpleNamespace(OPTIONAL_HEADER=SimpleNamespace(DATA_DIRECTORY=[]))
    diec = {"libraries": [".NET Framework(CLR 2.0.50727)"]}
    assert battar.pe_is_dotnet(pe, diec) is True


def test_pe_is_dotnet_falls_back_to_file_output(battar, monkeypatch):
    captured = []

    def fake_run(cmd, *args, **kwargs):
        captured.append(cmd)
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="PE32 executable, Mono/.Net assembly", stderr=""
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    pe = SimpleNamespace(OPTIONAL_HEADER=SimpleNamespace(DATA_DIRECTORY=[]))
    assert battar.pe_is_dotnet(pe, None, path="/tmp/x.exe") is True
    assert captured == [["file", "/tmp/x.exe"]]


def test_pe_is_dotnet_file_output_without_clr_is_false(battar, monkeypatch):
    monkeypatch.setattr(
        subprocess, "run",
        lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 0, "PE32 executable (GUI) Intel 80386", ""),
    )
    pe = SimpleNamespace(OPTIONAL_HEADER=SimpleNamespace(DATA_DIRECTORY=[]))
    assert battar.pe_is_dotnet(pe, None, path="/tmp/x.exe") is False


def test_pe_is_dotnet_missing_file_tool_is_false(battar, monkeypatch):
    def boom(cmd, *args, **kwargs):
        raise FileNotFoundError("file")

    monkeypatch.setattr(subprocess, "run", boom)
    pe = SimpleNamespace(OPTIONAL_HEADER=SimpleNamespace(DATA_DIRECTORY=[]))
    assert battar.pe_is_dotnet(pe, None, path="/tmp/x.exe") is False


def test_pe_is_dotnet_real_fixtures(battar):
    pefile = pytest.importorskip("pefile")
    assert battar.pe_is_dotnet(pefile.PE(str(FIXTURES / "pe64_dotnet.exe"))) is True
    assert battar.pe_is_dotnet(pefile.PE(str(FIXTURES / "pe64_basic.exe"))) is False


# ---------------------------------------------------------------------------
# pe_entry_point_bytes / match_entry_point_signature
# ---------------------------------------------------------------------------


def test_pe_entry_point_bytes_reads_at_ep(battar):
    seen = {}

    def get_data(rva, size):
        seen["args"] = (rva, size)
        return b"\x90" * size

    pe = SimpleNamespace(OPTIONAL_HEADER=SimpleNamespace(AddressOfEntryPoint=0x1234), get_data=get_data)
    assert battar.pe_entry_point_bytes(pe, 8) == b"\x90" * 8
    assert seen["args"] == (0x1234, 8)


def test_pe_entry_point_bytes_default_length_is_32(battar):
    pe = SimpleNamespace(
        OPTIONAL_HEADER=SimpleNamespace(AddressOfEntryPoint=0x1000),
        get_data=lambda rva, size: b"\x00" * size,
    )
    assert len(battar.pe_entry_point_bytes(pe)) == 32


def test_pe_entry_point_bytes_failure_returns_none(battar):
    def boom(rva, size):
        raise ValueError("RVA outside any section")

    pe = SimpleNamespace(OPTIONAL_HEADER=SimpleNamespace(AddressOfEntryPoint=0x999999), get_data=boom)
    assert battar.pe_entry_point_bytes(pe) is None


@pytest.mark.parametrize(
    "payload,expected",
    [
        (b"\x60\xbe\x11\x22\x33\x44\x8d\xbe\x55\x66\x77\x88\x57", "UPX"),
        (b"\x60\xe8\x00\x00\x00\x00", "ASPack"),
        (b"\xb8\x11\x22\x33\x44\x50\x64\xff\x35", "PECompact"),
        (b"\x60" + b"\x90" * 10 + b"\x61", "Generic packed stub (pushad+popad pattern)"),
    ],
)
def test_match_entry_point_signature_known_stubs(battar, payload, expected):
    assert battar.match_entry_point_signature(payload) == expected


def test_match_entry_point_signature_benign_code(battar):
    assert battar.match_entry_point_signature(b"\x55\x48\x89\xe5\x90\x90") is None


def test_match_entry_point_signature_empty_or_none(battar):
    assert battar.match_entry_point_signature(b"") is None
    assert battar.match_entry_point_signature(None) is None


def test_match_entry_point_signature_is_anchored_at_offset_zero(battar):
    """Signatures describe the entry stub, so a match later in the buffer must not count."""
    payload = b"\x90\x90\x60\xe8\x00\x00\x00\x00"
    assert battar.match_entry_point_signature(payload) != "ASPack"


# ---------------------------------------------------------------------------
# pe_section_perms
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "read,write,exec_,expected",
    [
        (1, 0, 0, (True, False, False)),
        (1, 1, 0, (True, True, False)),
        (1, 0, 1, (True, False, True)),
        (0x40000000, 0x80000000, 0x20000000, (True, True, True)),
        (0, 0, 0, (False, False, False)),
    ],
)
def test_pe_section_perms(battar, read, write, exec_, expected):
    sec = SimpleNamespace(
        IMAGE_SCN_MEM_READ=read,
        IMAGE_SCN_MEM_WRITE=write,
        IMAGE_SCN_MEM_EXECUTE=exec_,
    )
    assert battar.pe_section_perms(sec) == expected


# ---------------------------------------------------------------------------
# pe_overlay_info
# ---------------------------------------------------------------------------


def test_pe_overlay_fixture_reports_8192_bytes(battar):
    pefile = pytest.importorskip("pefile")
    path = str(FIXTURES / "pe64_overlay.exe")
    overlay, cert = battar.pe_overlay_info(path, pefile.PE(path))
    assert overlay == 8192
    assert cert is False


@pytest.mark.parametrize(
    "name",
    ["pe32_basic.exe", "pe64_basic.exe", "pe64_hardened.exe", "pe64_rsrc.exe"],
)
def test_pe_overlay_fixtures_without_overlay(battar, name):
    pefile = pytest.importorskip("pefile")
    path = str(FIXTURES / name)
    overlay, cert = battar.pe_overlay_info(path, pefile.PE(path))
    assert overlay == 0
    assert cert is False


def test_pe_overlay_unreadable_path_is_not_fatal(battar):
    assert battar.pe_overlay_info(str(FIXTURES / "does-not-exist.exe"), None) == (0, False)


# ---------------------------------------------------------------------------
# pe_tls_callback_count
# ---------------------------------------------------------------------------


def test_pe_tls_fixture_has_two_callbacks(battar):
    pefile = pytest.importorskip("pefile")
    assert battar.pe_tls_callback_count(pefile.PE(str(FIXTURES / "pe64_tls.exe"))) == 2


@pytest.mark.parametrize("name", ["pe32_basic.exe", "pe64_basic.exe", "pe64_hardened.exe"])
def test_pe_without_tls_directory_is_zero(battar, name):
    pefile = pytest.importorskip("pefile")
    assert battar.pe_tls_callback_count(pefile.PE(str(FIXTURES / name))) == 0


def test_pe_tls_zero_address_of_callbacks_is_zero(battar):
    pe = SimpleNamespace(
        DIRECTORY_ENTRY_TLS=SimpleNamespace(struct=SimpleNamespace(AddressOfCallBacks=0)),
        OPTIONAL_HEADER=SimpleNamespace(Magic=0x20B, ImageBase=0x400000),
    )
    assert battar.pe_tls_callback_count(pe) == 0


def test_pe_tls_broken_directory_is_zero(battar):
    class Broken:
        DIRECTORY_ENTRY_TLS = SimpleNamespace(struct=SimpleNamespace(AddressOfCallBacks=0x1234))

        class OPTIONAL_HEADER:
            Magic = 0x20B
            ImageBase = 0x400000

        @staticmethod
        def get_data(rva, size):
            raise ValueError("bad rva")

    assert battar.pe_tls_callback_count(Broken()) == 0


# ---------------------------------------------------------------------------
# pe_resource_scan
# ---------------------------------------------------------------------------


def test_pe_resource_fixture_flags_rdata_and_finds_version(battar):
    pefile = pytest.importorskip("pefile")
    suspicious, has_version = battar.pe_resource_scan(pefile.PE(str(FIXTURES / "pe64_rsrc.exe")))
    assert has_version is True
    assert len(suspicious) == 1
    type_name, entropy, size = suspicious[0]
    assert type_name == "RT_RCDATA"
    assert entropy >= 7.5
    assert size > 0


def test_pe_without_resources(battar):
    pefile = pytest.importorskip("pefile")
    pe = pefile.PE(str(FIXTURES / "pe64_basic.exe"))
    assert battar.pe_resource_scan(pe) == ([], False)


def test_pe_resource_scan_on_fake_object_without_directory(battar):
    assert battar.pe_resource_scan(SimpleNamespace()) == ([], False)


# ---------------------------------------------------------------------------
# get_file_info -- missing `file` utility must degrade gracefully
# ---------------------------------------------------------------------------


def test_get_file_info_without_file_utility(battar, capture, monkeypatch):
    def boom(cmd, *args, **kwargs):
        raise FileNotFoundError("file")

    monkeypatch.setattr(subprocess, "run", boom)
    _result, text = capture(battar.get_file_info, str(FIXTURES / "elf64_basic.elf"))
    assert "'file' utility not found on this system" in text
    # Size/path are still reported from pure Python.
    assert "bytes" in text
    assert "elf64_basic.elf" in text


def test_get_file_info_uses_file_output_when_available(battar, capture, monkeypatch):
    monkeypatch.setattr(
        subprocess, "run",
        lambda cmd, *a, **k: subprocess.CompletedProcess(
            cmd, 0, "/tmp/x: ELF 64-bit LSB executable, x86-64", ""
        ),
    )
    _result, text = capture(battar.get_file_info, str(FIXTURES / "elf64_basic.elf"))
    assert "ELF 64-bit LSB executable, x86-64" in text
