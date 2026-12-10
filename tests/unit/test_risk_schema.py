"""Shared summary-key schema: risk v1 and risk v2 read one registry.

The point of these tests is drift detection. Before the shared schema existed,
each scorer spelled the ``summary`` key names by hand, so a producer rename
degraded only one scorer and only silently (a missing key scores as ``0``).
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

import battar.reporting.legacy as legacy
import battar.risk_v2 as risk_v2
from battar import risk_schema
from battar.risk_schema import (
    ALL_SUMMARY_KEYS,
    ELF_EXPECTED_KEYS,
    PE_EXPECTED_KEYS,
    RISK_SUMMARY_KEYS,
    SummaryKey,
    expected_keys_for_format,
    get_summary_value,
    summary_type_errors,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _declared_keys() -> set[str]:
    return {
        value
        for name, value in vars(SummaryKey).items()
        if name.isupper() and isinstance(value, str)
    }


def _args(**over):
    base = dict(binary="x", section=None, all=True, limit=1000, min_len=4,
                auto_offset=False, auto_offset_timeout=5, json=False,
                allow_target_execution=False)
    base.update(over)
    return SimpleNamespace(**base)


# ---------------------------------------------------------------------------
# registry shape
# ---------------------------------------------------------------------------


def test_every_declared_key_is_registered():
    """A key added to ``SummaryKey`` but not to the inventory would be invisible."""
    assert _declared_keys() == set(ALL_SUMMARY_KEYS)
    assert len(ALL_SUMMARY_KEYS) == len(_declared_keys())


def test_registry_is_immutable_and_complete():
    assert isinstance(ALL_SUMMARY_KEYS, frozenset)
    assert SummaryKey.FORMAT in ALL_SUMMARY_KEYS
    assert SummaryKey.NX in ALL_SUMMARY_KEYS
    assert SummaryKey.EXECUTION_RECORDS in ALL_SUMMARY_KEYS


def test_risk_keys_are_a_strict_subset():
    """Dynamic-execution records are inventory, not risk input."""
    assert RISK_SUMMARY_KEYS < ALL_SUMMARY_KEYS
    assert SummaryKey.EXECUTION_RECORDS not in RISK_SUMMARY_KEYS


def test_expected_keys_are_registered():
    assert ELF_EXPECTED_KEYS <= ALL_SUMMARY_KEYS
    assert PE_EXPECTED_KEYS <= ALL_SUMMARY_KEYS
    assert ELF_EXPECTED_KEYS != PE_EXPECTED_KEYS


@pytest.mark.parametrize(
    "fmt,expected",
    [("ELF", ELF_EXPECTED_KEYS), ("PE", PE_EXPECTED_KEYS),
     ("UNKNOWN", frozenset()), (None, frozenset())],
)
def test_expected_keys_for_format(fmt, expected):
    assert expected_keys_for_format(fmt) == expected


# ---------------------------------------------------------------------------
# accessor
# ---------------------------------------------------------------------------


def test_accessor_reads_values_and_defaults():
    summary = {SummaryKey.NX: False, SummaryKey.PACKER_FINDINGS: 0}
    assert get_summary_value(summary, SummaryKey.NX) is False
    assert get_summary_value(summary, SummaryKey.PACKER_FINDINGS) == 0
    # present-but-falsy must not be replaced by the default
    assert get_summary_value(summary, SummaryKey.PACKER_FINDINGS, 99) == 0
    assert get_summary_value(summary, SummaryKey.PIE) is None
    assert get_summary_value(summary, SummaryKey.PIE, True) is True


def test_accessor_refuses_unregistered_keys():
    """Fail loud: a typo must not silently score zero."""
    with pytest.raises(KeyError, match="unregistered summary key"):
        get_summary_value({SummaryKey.NX: True}, "nxx")
    with pytest.raises(KeyError):
        get_summary_value({}, "")


def test_accessor_does_not_mutate_the_summary():
    summary = {SummaryKey.FORMAT: "ELF"}
    before = dict(summary)
    get_summary_value(summary, SummaryKey.PIE, True)
    assert summary == before


# ---------------------------------------------------------------------------
# type gate
# ---------------------------------------------------------------------------


def test_type_errors_accept_a_well_formed_summary():
    summary = {
        SummaryKey.FORMAT: "ELF",
        SummaryKey.NX: True,
        SummaryKey.ENTROPY: 6.5,
        SummaryKey.RELRO: None,
        SummaryKey.EXECUTION_RECORDS: [],
    }
    assert summary_type_errors(summary) == []


def test_type_errors_report_shape_drift():
    assert summary_type_errors({SummaryKey.NX: "yes"})
    assert summary_type_errors({SummaryKey.ENTROPY: "high"})
    assert summary_type_errors({SummaryKey.PACKER_FINDINGS: True})  # bool is not int here
    assert summary_type_errors({SummaryKey.NX: None})  # nx is not optional-None
    assert summary_type_errors({"not_a_registered_key": 1})


def test_type_errors_allow_none_only_where_documented():
    for key in (SummaryKey.RELRO, SummaryKey.PACKER_NAME, SummaryKey.PACKER_BAND,
                SummaryKey.DANGEROUS_TOP, SummaryKey.EXPLOIT_STRATEGY):
        assert summary_type_errors({key: None}) == []


# ---------------------------------------------------------------------------
# both scorers use the shared schema
# ---------------------------------------------------------------------------


def _src(module) -> str:
    return Path(module.__file__).read_text(encoding="utf-8")


def test_both_scorers_read_through_the_shared_schema():
    for module in (legacy, risk_v2):
        src = _src(module)
        assert "risk_schema" in src
        assert "get_summary_value" in src
        for literal in ('summary.get("nx")', 'summary.get("pie")',
                        'summary.get("canary")', 'summary.get("aslr")',
                        'summary.get("dep")', 'summary.get("cfg")',
                        'summary.get("packer_band")', 'summary.get("entropy")'):
            assert literal not in src, f"{module.__name__} still hardcodes {literal}"
        assert 'summary["nx"]' not in src


def test_v1_and_v2_agree_on_which_keys_exist():
    """A rename in the registry fails here instead of degrading one scorer."""
    for key in sorted(RISK_SUMMARY_KEYS):
        assert key in ALL_SUMMARY_KEYS
        assert get_summary_value({}, key) is None


# ---------------------------------------------------------------------------
# live summaries match the declared shape
# ---------------------------------------------------------------------------


def test_live_elf_summary_matches_schema(battar, capsys):
    summary: dict = {}
    battar.analyze_elf(str(FIXTURES / "elf64_basic.elf"), {"build"}, _args(), summary)
    capsys.readouterr()

    assert expected_keys_for_format(summary[SummaryKey.FORMAT]) <= set(summary)
    assert summary_type_errors(summary) == []


def test_live_pe_summary_matches_schema(battar, capsys):
    summary: dict = {}
    battar.analyze_pe(str(FIXTURES / "pe64_basic.exe"), {"build", "packer", "entropy"},
                      _args(), summary)
    capsys.readouterr()

    assert expected_keys_for_format(summary[SummaryKey.FORMAT]) <= set(summary)
    assert summary_type_errors(summary) == []


def test_unknown_format_summary_has_no_expected_keys():
    assert expected_keys_for_format(risk_schema.SummaryKey.FORMAT) == frozenset()
