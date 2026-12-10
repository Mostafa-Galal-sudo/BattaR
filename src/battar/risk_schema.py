"""Shared, single-source schema for the M0 ``summary`` mapping.

Risk v1 (``battar.reporting.legacy``) and risk v2 (``battar.risk_v2``) both
consume the same flat ``summary`` dict produced by the analyzers. Before this
module existed, each scorer spelled the key names by hand. A rename in one
place would silently degrade one scorer to a default (usually zero) while the
other kept working.

The registry below is deliberately small and explicit:

* :class:`SummaryKey` is the only place risk-relevant key names are written.
* :func:`get_summary_value` refuses unregistered keys, so a typo fails loudly
  during development instead of returning a default.
* :func:`summary_type_errors` reports shape drift; it is used by tests and is
  never called from the production analysis path.
* The optional-key sets record which keys each format is expected to produce.
  Tests compare live summaries against them, which catches a producer rename
  even when the old key simply disappears.

This module is pure: stdlib only, no I/O, no rendering, no execution.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final


class SummaryKey:
    """Canonical key names for the analyzer ``summary`` mapping."""

    FORMAT: Final = "format"
    NX: Final = "nx"
    PIE: Final = "pie"
    CANARY: Final = "canary"
    RELRO: Final = "relro"
    STRIPPED: Final = "stripped"
    ASLR: Final = "aslr"
    DEP: Final = "dep"
    CFG: Final = "cfg"
    ENTROPY: Final = "entropy"
    PACKER_NAME: Final = "packer_name"
    PACKER_CONFIDENCE: Final = "packer_confidence"
    PACKER_BAND: Final = "packer_band"
    PACKER_FINDINGS: Final = "packer_findings"
    OVERLAY_SIZE: Final = "overlay_size"
    TLS_CALLBACKS: Final = "tls_callbacks"
    HAS_SIGNATURE: Final = "has_signature"
    HAS_VERSIONINFO: Final = "has_versioninfo"
    IS_DOTNET: Final = "is_dotnet"
    CAPA_COUNT: Final = "capa_count"
    DANGEROUS_COUNT: Final = "dangerous_count"
    DANGEROUS_TOP: Final = "dangerous_top"
    INTERESTING_COUNT: Final = "interesting_count"
    EXPLOIT_STRATEGY: Final = "exploit_strategy"
    GADGETS_FOUND: Final = "gadgets_found"
    #: Only present on the M2 authorized dynamic-execution path.
    EXECUTION_RECORDS: Final = "execution_records"


ALL_SUMMARY_KEYS: Final[frozenset[str]] = frozenset({
    SummaryKey.FORMAT,
    SummaryKey.NX,
    SummaryKey.PIE,
    SummaryKey.CANARY,
    SummaryKey.RELRO,
    SummaryKey.STRIPPED,
    SummaryKey.ASLR,
    SummaryKey.DEP,
    SummaryKey.CFG,
    SummaryKey.ENTROPY,
    SummaryKey.PACKER_NAME,
    SummaryKey.PACKER_CONFIDENCE,
    SummaryKey.PACKER_BAND,
    SummaryKey.PACKER_FINDINGS,
    SummaryKey.OVERLAY_SIZE,
    SummaryKey.TLS_CALLBACKS,
    SummaryKey.HAS_SIGNATURE,
    SummaryKey.HAS_VERSIONINFO,
    SummaryKey.IS_DOTNET,
    SummaryKey.CAPA_COUNT,
    SummaryKey.DANGEROUS_COUNT,
    SummaryKey.DANGEROUS_TOP,
    SummaryKey.INTERESTING_COUNT,
    SummaryKey.EXPLOIT_STRATEGY,
    SummaryKey.GADGETS_FOUND,
    SummaryKey.EXECUTION_RECORDS,
})

#: Keys the v1/v2 scorers read. Kept separate from the full inventory so the
#: risk contract can be tested without depending on non-scoring metadata.
RISK_SUMMARY_KEYS: Final[frozenset[str]] = frozenset({
    SummaryKey.FORMAT,
    SummaryKey.NX,
    SummaryKey.PIE,
    SummaryKey.CANARY,
    SummaryKey.RELRO,
    SummaryKey.STRIPPED,
    SummaryKey.ASLR,
    SummaryKey.DEP,
    SummaryKey.CFG,
    SummaryKey.ENTROPY,
    SummaryKey.PACKER_BAND,
    SummaryKey.PACKER_FINDINGS,
    SummaryKey.OVERLAY_SIZE,
    SummaryKey.TLS_CALLBACKS,
    SummaryKey.HAS_SIGNATURE,
    SummaryKey.CAPA_COUNT,
    SummaryKey.DANGEROUS_COUNT,
    SummaryKey.DANGEROUS_TOP,
    SummaryKey.INTERESTING_COUNT,
    SummaryKey.EXPLOIT_STRATEGY,
})

#: Keys a successful ELF analysis is expected to populate.
ELF_EXPECTED_KEYS: Final[frozenset[str]] = frozenset({
    SummaryKey.FORMAT,
    SummaryKey.NX,
    SummaryKey.PIE,
    SummaryKey.CANARY,
    SummaryKey.RELRO,
    SummaryKey.STRIPPED,
})

#: Keys a successful PE analysis is expected to populate.
PE_EXPECTED_KEYS: Final[frozenset[str]] = frozenset({
    SummaryKey.FORMAT,
    SummaryKey.ASLR,
    SummaryKey.DEP,
    SummaryKey.CFG,
    SummaryKey.OVERLAY_SIZE,
    SummaryKey.HAS_SIGNATURE,
    SummaryKey.TLS_CALLBACKS,
    SummaryKey.HAS_VERSIONINFO,
    SummaryKey.IS_DOTNET,
})

# Optional-by-design fields may legitimately be ``None``.
_OPTIONAL_NONE_KEYS: Final[frozenset[str]] = frozenset({
    SummaryKey.RELRO,
    SummaryKey.PACKER_NAME,
    SummaryKey.PACKER_BAND,
    SummaryKey.DANGEROUS_TOP,
    SummaryKey.EXPLOIT_STRATEGY,
})

_KEY_TYPES: Final[dict[str, tuple[type, ...]]] = {
    SummaryKey.FORMAT: (str,),
    SummaryKey.NX: (bool,),
    SummaryKey.PIE: (bool,),
    SummaryKey.CANARY: (bool,),
    SummaryKey.RELRO: (str,),
    SummaryKey.STRIPPED: (bool,),
    SummaryKey.ASLR: (bool,),
    SummaryKey.DEP: (bool,),
    SummaryKey.CFG: (bool,),
    SummaryKey.ENTROPY: (int, float),
    SummaryKey.PACKER_NAME: (str,),
    SummaryKey.PACKER_CONFIDENCE: (int,),
    SummaryKey.PACKER_BAND: (str,),
    SummaryKey.PACKER_FINDINGS: (int,),
    SummaryKey.OVERLAY_SIZE: (int,),
    SummaryKey.TLS_CALLBACKS: (int,),
    SummaryKey.HAS_SIGNATURE: (bool,),
    SummaryKey.HAS_VERSIONINFO: (bool,),
    SummaryKey.IS_DOTNET: (bool,),
    SummaryKey.CAPA_COUNT: (int,),
    SummaryKey.DANGEROUS_COUNT: (int,),
    SummaryKey.DANGEROUS_TOP: (str,),
    SummaryKey.INTERESTING_COUNT: (int,),
    SummaryKey.EXPLOIT_STRATEGY: (str,),
    SummaryKey.GADGETS_FOUND: (int,),
    SummaryKey.EXECUTION_RECORDS: (list,),
}


def get_summary_value(summary: Mapping[str, Any], key: str, default: Any = None) -> Any:
    """Return ``summary[key]`` while refusing unregistered keys.

    Both risk engines must go through this accessor. A typo or an unregistered
    rename raises :class:`KeyError` immediately instead of silently returning
    ``default`` from only one scorer.
    """
    if key not in ALL_SUMMARY_KEYS:
        raise KeyError(f"unregistered summary key: {key!r}")
    return summary.get(key, default)


def summary_type_errors(summary: Mapping[str, Any]) -> list[str]:
    """Return human-readable shape errors without mutating ``summary``.

    ``bool`` is checked before ``int`` because it is a subclass of ``int``.
    Missing keys are not errors here; expected-key coverage is tested
    separately per format.
    """
    errors: list[str] = []
    for key, value in summary.items():
        if key not in ALL_SUMMARY_KEYS:
            errors.append(f"unregistered summary key: {key!r}")
            continue
        if value is None and key in _OPTIONAL_NONE_KEYS:
            continue
        expected = _KEY_TYPES.get(key)
        if expected is None:
            continue
        if isinstance(value, bool):
            if bool not in expected:
                errors.append(f"{key}: expected {expected}, got bool")
            continue
        if not isinstance(value, expected):
            errors.append(f"{key}: expected {expected}, got {type(value).__name__}")
    return errors


def expected_keys_for_format(fmt: Any) -> frozenset[str]:
    """Return the keys a successful analysis of ``fmt`` should populate."""
    if fmt == "ELF":
        return ELF_EXPECTED_KEYS
    if fmt == "PE":
        return PE_EXPECTED_KEYS
    return frozenset()


__all__ = [
    "ALL_SUMMARY_KEYS",
    "ELF_EXPECTED_KEYS",
    "PE_EXPECTED_KEYS",
    "RISK_SUMMARY_KEYS",
    "SummaryKey",
    "expected_keys_for_format",
    "get_summary_value",
    "summary_type_errors",
]
