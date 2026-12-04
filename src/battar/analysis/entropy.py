"""M3: pure entropy analysis. No I/O, no execution, no output."""

from __future__ import annotations

from collections import Counter


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte (0.0 = uniform/empty, 8.0 = fully random)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * _log2(c / length) for c in counts.values())


def _log2(x: float) -> float:
    import math

    return math.log2(x)


def sliding_window_entropy(data: bytes, block_size: int = 256) -> tuple[float, int]:
    """Block-based entropy scan. Returns (max_block_entropy, offset_of_max)
    so a small encrypted/compressed stub hidden inside an otherwise normal
    (low-average-entropy) section still gets caught — a whole-section
    average can dilute a small hot spot down below any threshold."""
    if not data:
        return 0.0, 0
    best_val, best_off = 0.0, 0
    for off in range(0, len(data), block_size):
        block = data[off:off + block_size]
        if len(block) < 32:  # too small to give a meaningful entropy reading
            continue
        val = shannon_entropy(block)
        if val > best_val:
            best_val, best_off = val, off
    return best_val, best_off


def chi_square_stat(data: bytes) -> float:
    """Chi-square goodness-of-fit of the byte distribution against a
    uniform distribution (256 buckets, 255 degrees of freedom)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    expected = length / 256.0
    return sum(((counts.get(b, 0) - expected) ** 2) / expected for b in range(256))


def randomness_class(entropy: float, chi: float):
    """Coarse label distinguishing 'looks encrypted/random' from 'looks
    like compressed-but-structured data' at high entropy. Only meaningful
    when entropy is already high (>=7.2)."""
    if entropy < 7.2:
        return None
    # Expected chi-square for a uniform 256-bucket distribution: mean 255,
    # std-dev sqrt(2*255) ~= 22.6.
    return "encrypted/random-like" if chi <= 255 + 3 * 22.6 else "compressed/structured"
