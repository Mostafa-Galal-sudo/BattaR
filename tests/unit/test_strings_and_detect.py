"""Characterization tests for format detection, string extraction and the
interesting-string tagger.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


# ---------------------------------------------------------------------------
# detect_filetype -- magic only, exactly four bytes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload,expected",
    [
        (b"\x7fELF", "ELF"),
        (b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 9, "ELF"),
        (b"MZ", "PE"),
        (b"MZ" + b"\x00" * 100, "PE"),
        (b"\x7fEL", "UNKNOWN"),        # truncated magic
        (b"ZZZZ", "UNKNOWN"),
        (b"", "UNKNOWN"),
        (b"\x7fELG", "UNKNOWN"),
    ],
)
def test_detect_filetype_magic(battar, tmp_path, payload, expected):
    target = tmp_path / "sample.bin"
    target.write_bytes(payload)
    assert battar.detect_filetype(str(target)) == expected


def test_detect_filetype_does_not_validate_structure(battar, tmp_path):
    """Detection is pure magic sniffing -- a 4-byte ELF magic is reported ELF."""
    target = tmp_path / "magic-only.bin"
    target.write_bytes(b"\x7fELF")
    assert battar.detect_filetype(str(target)) == "ELF"


def test_detect_filetype_on_real_fixtures(battar):
    assert battar.detect_filetype(str(FIXTURES / "elf64_basic.elf")) == "ELF"
    assert battar.detect_filetype(str(FIXTURES / "pe64_basic.exe")) == "PE"


# ---------------------------------------------------------------------------
# extract_strings
# ---------------------------------------------------------------------------


def test_extract_strings_offsets_and_minlen(battar, tmp_path):
    payload = b"\x00\x00hello\x00ab\x00"
    target = tmp_path / "strings.bin"
    target.write_bytes(payload)

    rows = battar.extract_strings(str(target), min_len=4)
    assert rows == [(2, "hello")]

    rows = battar.extract_strings(str(target), min_len=2)
    assert rows == [(2, "hello"), (8, "ab")]

    rows = battar.extract_strings(str(target), min_len=1)
    assert [text for _, text in rows] == ["hello", "ab"]


def test_extract_strings_min_len_zero_is_clamped_to_one(battar, tmp_path):
    target = tmp_path / "clamp.bin"
    target.write_bytes(b"a\x00b")
    assert battar.extract_strings(str(target), min_len=0) == [(0, "a"), (2, "b")]


def test_extract_strings_accepts_tab_but_not_newline(battar, tmp_path):
    target = tmp_path / "tabs.bin"
    target.write_bytes(b"\t\t\t\t\x00line\nbreak")
    rows = battar.extract_strings(str(target), min_len=4)
    assert (0, "\t\t\t\t") in rows
    assert all("\n" not in text for _offset, text in rows)


def test_extract_strings_never_emits_partial_words(battar, tmp_path):
    target = tmp_path / "words.bin"
    target.write_bytes(b"abcdef\x00ghij")
    rows = battar.extract_strings(str(target), min_len=3)
    assert [text for _, text in rows] == ["abcdef", "ghij"]


def test_extract_strings_on_binary_garbage_does_not_raise(battar, tmp_path):
    target = tmp_path / "garbage.bin"
    target.write_bytes(bytes(range(256)) * 8)
    rows = battar.extract_strings(str(target), min_len=4)
    assert isinstance(rows, list)


# ---------------------------------------------------------------------------
# find_interesting_strings -- ordered tag priority + entropy gate
# ---------------------------------------------------------------------------


def _hex_blob_with_entropy(size: int = 64) -> str:
    return hashlib.sha256(b"hex-blob-seed").hexdigest()[:size]


def test_private_key_beats_url(battar):
    text = "-----BEGIN RSA PRIVATE KEY----- https://example.com/leak"
    matches = battar.find_interesting_strings([(16, text)])
    assert matches == [("PRIVATE_KEY", 16, text)]


def test_aws_key_detected(battar):
    text = "AKIAIOSFODNN7EXAMPLE"
    assert battar.find_interesting_strings([(0, text)])[0][0] == "AWS_KEY"


def test_credential_detected(battar):
    text = "password = hunter2"
    assert battar.find_interesting_strings([(0, text)])[0][0] == "CREDENTIAL"


def test_url_and_ip_port_priority(battar):
    assert battar.find_interesting_strings([(0, "https://example.invalid/x")])[0][0] == "URL"
    assert battar.find_interesting_strings([(0, "10.0.0.1:8080")])[0][0] == "IP_PORT"
    assert battar.find_interesting_strings([(0, "10.0.0.1")])[0][0] == "IP"


def test_user_agent_before_url(battar):
    text = "Mozilla/5.0 (Windows NT 10.0) https://example.invalid"
    assert battar.find_interesting_strings([(0, text)])[0][0] == "USER_AGENT"


def test_format_string_detected(battar):
    assert battar.find_interesting_strings([(0, "%n%n%n")])[0][0] == "FORMAT_STR"


def test_repetitive_hex_is_not_flagged_as_a_blob(battar):
    """40 x 'A' matches the HEX_BLOB regex but has ~0 bits of entropy."""
    assert battar.find_interesting_strings([(0, "A" * 40)]) == []


def test_random_hex_is_flagged_as_a_blob(battar):
    blob = _hex_blob_with_entropy(64)
    matches = battar.find_interesting_strings([(0, blob)])
    assert matches[0][0] == "HEX_BLOB"


def test_one_tag_per_string(battar):
    text = "password=AKIAIOSFODNN7EXAMPLE"
    matches = battar.find_interesting_strings([(0, text)])
    assert len(matches) == 1


def test_matches_preserve_input_offset_order(battar):
    rows = [(100, "https://a.invalid/x"), (10, "password=1")]
    matches = battar.find_interesting_strings(rows)
    assert [offset for _tag, offset, _text in matches] == [100, 10]


def test_empty_input_yields_no_matches(battar):
    assert battar.find_interesting_strings([]) == []
