"""Fixture corpus tests: determinism, provenance, and parser-validity.

These tests are the foundation of every other module: if a fixture silently
changes bytes, or stops being parseable by the real libraries BattaR depends
on, every downstream expectation becomes meaningless.
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
BUILDER_PATH = FIXTURES / "build_fixtures.py"


def _load_builder():
    name = "battar_fixture_builder"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, BUILDER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def builder():
    return _load_builder()


@pytest.fixture(scope="module")
def built(builder):
    return builder.build_all()


def _manifest_rows():
    rows = {}
    for line in (FIXTURES / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        digest, size, name = line.split(None, 2)
        rows[name] = (digest, int(size))
    return rows


def test_manifest_covers_every_generated_fixture(built):
    assert set(_manifest_rows()) == set(built)


def test_on_disk_bytes_match_memory_build(built):
    """The committed fixtures must equal a fresh in-memory rebuild."""
    for name, data in built.items():
        on_disk = (FIXTURES / name).read_bytes()
        assert on_disk == data, f"{name} on disk differs from a fresh build"


def test_on_disk_hashes_match_manifest(built):
    for name, (digest, size) in _manifest_rows().items():
        data = (FIXTURES / name).read_bytes()
        assert len(data) == size, f"{name}: size drifted"
        assert hashlib.sha256(data).hexdigest() == digest, f"{name}: hash drifted"


def test_fixture_corpus_stays_small():
    total = sum(path.stat().st_size for path in FIXTURES.rglob("*") if path.is_file())
    assert total < 200_000, "fixture corpus should stay tiny and reviewable"


def test_no_fixture_is_a_real_world_binary():
    """All fixtures are synthesized; none should carry a PE signature blob."""
    for name in _manifest_rows():
        data = (FIXTURES / name).read_bytes()
        assert b"Microsoft" not in data[:2048]
        assert b"GCC: (Ubuntu" not in data
        assert b"GNU C17" not in data


# ---------------------------------------------------------------------------
# ELF fixtures must be parseable by the library BattaR actually uses
# ---------------------------------------------------------------------------


def test_elf_fixtures_parse_with_pwntools():
    pwn = pytest.importorskip("pwn")
    pwn.context.log_level = "error"
    for path in sorted(FIXTURES.glob("*.elf")):
        elf = pwn.ELF(str(path), checksec=False)
        assert elf.bits in (32, 64)
        assert elf.arch in ("i386", "amd64")


@pytest.mark.parametrize(
    "name,bits,stripped,canary,relro",
    [
        ("elf64_basic.elf", 64, False, False, "Partial"),
        ("elf32_basic.elf", 32, False, False, "Partial"),
        ("elf64_stripped.elf", 64, True, False, "Partial"),
        ("elf64_hardened.elf", 64, False, True, "Full"),
        ("elf64_nx_off.elf", 64, False, False, None),
    ],
)
def test_elf_fixture_protection_properties(name, bits, stripped, canary, relro):
    pwn = pytest.importorskip("pwn")
    pwn.context.log_level = "error"
    elf = pwn.ELF(str(FIXTURES / name), checksec=False)
    assert elf.bits == bits
    assert bool(elf.stripped) is stripped
    assert bool(elf.canary) is canary
    if relro is None:
        # No PT_GNU_RELRO segment at all; pwntools reports no verdict.
        assert not elf.relro
    else:
        assert elf.relro == relro


def test_elf_symbols_are_exposed_to_the_analyser():
    pwn = pytest.importorskip("pwn")
    pwn.context.log_level = "error"
    elf = pwn.ELF(str(FIXTURES / "elf64_basic.elf"), checksec=False)
    assert {"main", "vulnerable", "win"} <= set(elf.symbols)
    # The /bin/sh string must be findable, since strategy selection depends on it.
    assert next(elf.search(b"/bin/sh\x00")) > 0


def test_elf_noshdr_has_no_section_headers():
    from elftools.elf.elffile import ELFFile

    with open(FIXTURES / "elf64_noshdr.elf", "rb") as handle:
        elf = ELFFile(handle)
        assert elf.num_sections() == 0


# ---------------------------------------------------------------------------
# PE fixtures
# ---------------------------------------------------------------------------


def test_pe_fixtures_parse_with_pefile():
    pefile = pytest.importorskip("pefile")
    for path in sorted(FIXTURES.glob("*.exe")):
        pe = pefile.PE(str(path))
        assert pe.OPTIONAL_HEADER.Magic in (0x10B, 0x20B)
        assert len(pe.sections) >= 3


@pytest.mark.parametrize(
    "name,magic,dll_char",
    [
        ("pe32_basic.exe", 0x10B, 0x0000),
        ("pe64_basic.exe", 0x20B, 0x0000),
        ("pe64_hardened.exe", 0x20B, 0x4560),
    ],
)
def test_pe_headers(name, magic, dll_char):
    pefile = pytest.importorskip("pefile")
    pe = pefile.PE(str(FIXTURES / name))
    assert pe.OPTIONAL_HEADER.Magic == magic
    assert pe.OPTIONAL_HEADER.DllCharacteristics == dll_char


def test_pe_tls_fixture_exposes_two_callbacks(battar):
    pefile = pytest.importorskip("pefile")
    pe = pefile.PE(str(FIXTURES / "pe64_tls.exe"))
    assert battar.pe_tls_callback_count(pe) == 2


def test_pe_overlay_fixture(battar):
    pefile = pytest.importorskip("pefile")
    path = str(FIXTURES / "pe64_overlay.exe")
    pe = pefile.PE(path)
    overlay, cert = battar.pe_overlay_info(path, pe)
    assert overlay == 8192
    assert cert is False


def test_pe_resource_fixture(battar):
    pefile = pytest.importorskip("pefile")
    pe = pefile.PE(str(FIXTURES / "pe64_rsrc.exe"))
    suspicious, has_version = battar.pe_resource_scan(pe)
    assert has_version is True
    assert [entry[0] for entry in suspicious] == ["RT_RCDATA"]
    assert suspicious[0][1] >= 7.5


def test_pe_dotnet_fixture(battar):
    pefile = pytest.importorskip("pefile")
    pe = pefile.PE(str(FIXTURES / "pe64_dotnet.exe"))
    assert battar.pe_is_dotnet(pe) is True


# ---------------------------------------------------------------------------
# malformed inputs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,expected",
    [
        ("malformed/elf_truncated.elf", "ELF"),
        ("malformed/elf_magic_only.bin", "ELF"),
        ("malformed/mz_only.exe", "PE"),
        ("malformed/pe_truncated.exe", "PE"),
        ("malformed/unknown.bin", "UNKNOWN"),
        ("malformed/empty.bin", "UNKNOWN"),
    ],
)
def test_malformed_magic_detection(battar, name, expected):
    assert battar.detect_filetype(str(FIXTURES / name)) == expected


def test_truncated_elf_is_rejected_by_pwntools():
    pwn = pytest.importorskip("pwn")
    pwn.context.log_level = "error"
    with pytest.raises(Exception):
        pwn.ELF(str(FIXTURES / "malformed/elf_truncated.elf"), checksec=False)


def test_mz_only_is_rejected_by_pefile():
    pefile = pytest.importorskip("pefile")
    with pytest.raises(Exception):
        pefile.PE(str(FIXTURES / "malformed/mz_only.exe"))
