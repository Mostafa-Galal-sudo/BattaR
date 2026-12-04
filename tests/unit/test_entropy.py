"""Characterization tests for the entropy suite.

These pin the *current* arithmetic of ``shannon_entropy``,
``sliding_window_entropy``, ``chi_square_stat`` and ``randomness_class``.
They are pure functions, so the expectations are exact and portable.
"""

from __future__ import annotations

import hashlib
import math

import pytest


def _random_like(seed: bytes, size: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(seed + counter.to_bytes(4, "little")).digest()
        counter += 1
    return bytes(out[:size])


# ---------------------------------------------------------------------------
# shannon_entropy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data,expected",
    [
        (b"", 0.0),
        (b"\x00", 0.0),
        (b"\x00" * 100, 0.0),
        (b"AB" * 50, 1.0),
        (bytes(range(256)), 8.0),
        (bytes(range(256)) * 4, 8.0),
    ],
)
def test_shannon_entropy_exact(battar, data, expected):
    assert battar.shannon_entropy(data) == pytest.approx(expected, abs=1e-12)


def test_shannon_entropy_matches_manual_calculation(battar):
    data = b"a" * 6 + b"b" * 2
    expected = -(0.75 * math.log2(0.75) + 0.25 * math.log2(0.25))
    assert battar.shannon_entropy(data) == pytest.approx(expected)


def test_shannon_entropy_is_bounded(battar):
    data = _random_like(b"entropy-bounds", 4096)
    value = battar.shannon_entropy(data)
    assert 7.5 <= value <= 8.0


# ---------------------------------------------------------------------------
# sliding_window_entropy
# ---------------------------------------------------------------------------


def test_sliding_window_empty(battar):
    assert battar.sliding_window_entropy(b"") == (0.0, 0)


def test_sliding_window_ignores_blocks_smaller_than_32(battar):
    assert battar.sliding_window_entropy(b"\x00" * 31) == (0.0, 0)


def test_sliding_window_locates_hidden_high_entropy_block(battar):
    block = _random_like(b"hot-block", 2048)
    data = b"\x00" * 4096 + block + b"\x00" * 4096
    best, offset = battar.sliding_window_entropy(data, block_size=2048)
    assert offset == 4096
    assert best >= 7.5


def test_sliding_window_does_not_dilute_a_small_hotspot(battar):
    """A whole-section average would hide this; the windowed scan must not."""
    block = _random_like(b"small-hotspot", 2048)
    data = b"\x41" * 8192 + block + b"\x41" * 8192
    best, offset = battar.sliding_window_entropy(data, block_size=2048)
    assert offset == 8192
    assert battar.shannon_entropy(data) < 1.5  # overall looks benign
    assert best >= 7.5


# ---------------------------------------------------------------------------
# chi_square_stat
# ---------------------------------------------------------------------------


def test_chi_square_empty(battar):
    assert battar.chi_square_stat(b"") == 0.0


def test_chi_square_perfectly_uniform_is_zero(battar):
    data = bytes(range(256)) * 256  # every byte exactly 256 times
    assert battar.chi_square_stat(data) == pytest.approx(0.0, abs=1e-9)


def test_chi_square_all_zero_is_huge(battar):
    assert battar.chi_square_stat(b"\x00" * 65536) > 1_000_000


def test_chi_square_random_lands_near_255(battar):
    """Expected value for 255 degrees of freedom is ~255 (std-dev ~23)."""
    data = _random_like(b"chi-square", 65536)
    value = battar.chi_square_stat(data)
    assert 120 < value < 450


# ---------------------------------------------------------------------------
# randomness_class
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "entropy,chi,expected",
    [
        (0.0, 0.0, None),
        (7.19, 250.0, None),
        (7.2, 255.0, "encrypted/random-like"),
        (8.0, 322.8, "encrypted/random-like"),   # inclusive boundary
        (8.0, 322.9, "compressed/structured"),
        (7.9, 900.0, "compressed/structured"),
    ],
)
def test_randomness_class_boundaries(battar, entropy, chi, expected):
    assert battar.randomness_class(entropy, chi) == expected


# ---------------------------------------------------------------------------
# entropy_bar (pure rendering helper, exact pinning)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value,filled",
    [(0.0, 0), (4.0, 12), (8.0, 24), (7.2, 22), (100.0, 24), (-1.0, 0)],
)
def test_entropy_bar_fill_width(battar, value, filled):
    import re

    text = battar.entropy_bar(value, width=24)
    stripped = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    inner = stripped.strip("[]")
    assert inner.count("█") == filled
    assert len(inner) == 24
