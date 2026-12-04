"""M3: pure analysis modules parity + no execution.

Each extracted function is proven equal to the unmodified `battar.py`
implementation on a corpus, is pure (no spawn; no output), and preserves
legacy semantics (dedup, '@' strip, case-insensitive match, ordered tag
priority, entropy gate, non-overlapping scan, architecture limitation, ...).
"""

from __future__ import annotations

import io
import contextlib

import pytest

from battar.analysis import entropy, strings, dangerous_apis, gadgets, packers

# ---------------------------------------------------------------------------
# entropy parity
# ---------------------------------------------------------------------------

def test_entropy_parity(battar):
    cases = [b"", b"\x00", b"\x00" * 100, b"AB" * 50, bytes(range(256)),
             bytes(range(256)) * 4, b"a" * 6 + b"b" * 2, bytes(range(256)) * 8]
    for data in cases:
        assert entropy.shannon_entropy(data) == battar.shannon_entropy(data)
    for block in (32, 128, 256):
        for data in (b"", b"\x00" * 31, b"\x00" * 1024 + bytes(range(256)) + b"\x00" * 1024):
            assert entropy.sliding_window_entropy(data, block) == battar.sliding_window_entropy(data, block)
    for data in (b"", b"\x00" * 100, bytes(range(256)) * 256, b"\x00" * 65536, bytes(range(256)) * 8):
        assert entropy.chi_square_stat(data) == battar.chi_square_stat(data)
    for ent, chi in [(0.0, 0.0), (7.19, 250.0), (7.2, 255.0), (8.0, 322.8), (8.0, 322.9), (7.9, 900.0)]:
        assert entropy.randomness_class(ent, chi) == battar.randomness_class(ent, chi)


# ---------------------------------------------------------------------------
# strings parity
# ---------------------------------------------------------------------------

def test_interesting_strings_parity(battar):
    rows = [
        (16, "-----BEGIN RSA PRIVATE KEY----- https://example.com/leak"),
        (0, "AKIAIOSFODNN7EXAMPLE"),
        (0, "password = hunter2"),
        (0, "https://example.invalid/x"),
        (0, "10.0.0.1:8080"),
        (0, "10.0.0.1"),
        (0, "Mozilla/5.0 (Windows NT 10.0) https://example.invalid"),
        (0, "%n%n%n"),
        (0, "A" * 40),
        (0, "password=AKIAIOSFODNN7EXAMPLE"),
        (100, "https://a.invalid/x"),
        (10, "password=1"),
    ]
    assert strings.find_interesting_strings(rows) == battar.find_interesting_strings(rows)
    assert strings.INTERESTING_PATTERNS == battar.INTERESTING_PATTERNS
    assert strings.find_interesting_strings([]) == []


def test_extract_strings_parity(battar, tmp_path):
    target = tmp_path / "s.bin"
    target.write_bytes(b"\x00\x00hello\x00ab\x00\x01" + b"x" * 5 + b"\xffword\n")
    for ml in (0, 1, 2, 4, 6):
        assert strings.extract_strings(str(target), ml) == battar.extract_strings(str(target), ml)
    assert strings.FLAG_FILENAME_PATTERN.pattern == battar.FLAG_FILENAME_PATTERN.pattern


# ---------------------------------------------------------------------------
# dangerous_apis parity
# ---------------------------------------------------------------------------

def test_dangerous_parity(battar, make_args, capture):
    assert dangerous_apis.DANGEROUS_FUNCS == battar.DANGEROUS_FUNCS
    assert dangerous_apis.SEV_ORDER == {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    for names in (["gets"], ["strcpy@GLIBC_2.2.5", "strcpy@GLIBC_2.17", "strcpy"],
                  ["STRCPY"], ["printf", "strcpy", "gets", "memcpy"], ["x"], []):
        found = dangerous_apis.match_dangerous(names)
        # compare against battar's rendering captured
        summary = {}
        _r, _t = capture(battar.show_dangerous_functions, names, make_args(all=True), summary)
        assert len(found) == summary["dangerous_count"]
        assert (found[0][0] if found else None) == summary["dangerous_top"]
    assert dangerous_apis.dangerous_summary(["gets", "printf"]) == (2, "CRITICAL")
    assert dangerous_apis.dangerous_summary(["zzz"]) == (0, None)


# ---------------------------------------------------------------------------
# gadgets parity
# ---------------------------------------------------------------------------

def test_gadgets_parity(battar):
    pats64 = battar.GADGET_PATTERNS_64
    pats32 = battar.GADGET_PATTERNS_32
    data = b"\x5f\xc3\x90\x5e\xc3\x5a\xc3" + b"\x90" * 4 + b"\x58\xc3" + b"\xc3\xc3"
    for pats in (pats64, pats32, [("pop rdi; ret", b"\x5f\xc3")], []):
        assert gadgets.find_gadgets(data, 0x400000, pats) == battar.find_gadgets(data, 0x400000, pats)
    assert gadgets.find_gadgets(b"", 0, pats64) == {}
    assert gadgets.first_gadget({"pop rdi; ret": [1, 2]}, "pop rdi; ret") == 1
    assert gadgets.first_gadget({}, "x") is None
    # architecture limitation is preserved, not pretended away
    assert gadgets.find_gadgets(data, 0, pats32) != gadgets.find_gadgets(data, 0, pats64)
    # re.escape literal + non-overlapping
    assert gadgets.find_gadgets(b"\xc3\xc3\xc3", 0, [("ret; ret", b"\xc3\xc3")]) == {"ret; ret": [0]}


# ---------------------------------------------------------------------------
# packers parity
# ---------------------------------------------------------------------------

def test_packers_parity(battar):
    assert packers.KNOWN_PACKER_SECTIONS == battar.KNOWN_PACKER_SECTIONS
    assert packers.BENIGN_NONSTANDARD_SECTIONS == battar.BENIGN_NONSTANDARD_SECTIONS
    assert packers.STANDARD_SECTION_NAMES == battar.STANDARD_SECTION_NAMES
    assert packers.UNPACKER_STUB_IMPORTS == battar.UNPACKER_STUB_IMPORTS
    assert packers.RESOURCE_TYPE_NAMES == battar.RESOURCE_TYPE_NAMES
    assert packers.RESOURCE_TYPES_HIGH_ENTROPY_NORMAL == battar.RESOURCE_TYPES_HIGH_ENTROPY_NORMAL
    assert len(packers.ENTRY_POINT_SIGNATURES) == len(battar.ENTRY_POINT_SIGNATURES)
    assert packers._DIEC_LINE.pattern == battar._DIEC_LINE.pattern

    cases = [
        (["UPX0", ".text"], {".text": 6.0}, {}, None, None, None),
        ([".text"], {".text": 7.5}, {}, None, None, None),
        ([".text"], {".text": 3.0}, {}, None, None, None),
        ([], {}, {"is_pe": True, "import_count": 3}, None, None, None),
        ([".text"], {".text": 3.0}, {"is_pe": True, "import_count": None}, None, None, None),
    ]
    for names, ents, kw, _a, _b, _c in cases:
        kwargs = kw
        assert packers.detect_packer(names, ents, **kwargs) == battar.detect_packer(names, ents, **kwargs)
    assert packers.detect_packer([], {}, is_pe=False, has_sections=False, overall_entropy=7.0) == \
        battar.detect_packer([], {}, is_pe=False, has_sections=False, overall_entropy=7.0)

    for names in ([], ["x", "y"], [".text", ".data"], ["!mmUPp", ".text"], ["/4", ".text"], ["UPX0"]):
        assert packers.nonstandard_section_ratio(names) == battar.nonstandard_section_ratio(names)

    sig = [(35, "x", "UPX"), (10, "y", None)]
    assert packers.build_verdict(None, sig) == battar.build_verdict(None, sig)
    assert packers.build_verdict({"protector": "Themida"}, sig) == battar.build_verdict({"protector": "Themida"}, sig)
    assert packers.diec_is_dotnet({"libraries": [".NET"]}) == battar.diec_is_dotnet({"libraries": [".NET"]})
    assert packers.diec_display_name({"packer": "UPX"}) == battar.diec_display_name({"packer": "UPX"})
    assert packers.match_entry_point_signature(b"\x60\xe8\x00\x00\x00\x00") == \
        battar.match_entry_point_signature(b"\x60\xe8\x00\x00\x00\x00")


# ---------------------------------------------------------------------------
# purity + no target execution
# ---------------------------------------------------------------------------

def test_extracted_functions_are_pure_and_do_not_execute(monkeypatch):
    import subprocess, os

    def boom(*a, **k):
        raise AssertionError("spawn attempted in pure analysis module")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "call", boom)
    monkeypatch.setattr(subprocess, "check_output", boom)
    monkeypatch.setattr(os, "system", boom)

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        entropy.shannon_entropy(b"abc")
        strings.find_interesting_strings([(0, "password=x")])
        dangerous_apis.match_dangerous(["gets"])
        gadgets.find_gadgets(b"\xc3", 0, [("ret", b"\xc3")])
        packers.detect_packer(["UPX0"], {"UPX0": 1.0})
        packers.build_verdict(None, [])
    assert buf.getvalue() == ""  # no rendering/output from pure modules
