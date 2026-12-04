"""Characterization tests for dangerous-API matching.

``show_dangerous_functions`` both renders output and writes summary keys, so
it is tested here for behaviour: dedup, severity ordering, truncation and the
two summary fields the risk engine consumes.
"""

from __future__ import annotations

import pytest

BANNER_LINE = "═" * 70


def test_empty_set_prints_absence_note(battar, make_args, capture):
    summary = {}
    _result, text = capture(battar.show_dangerous_functions, ["benign_function"], make_args(), summary)
    assert "No commonly-dangerous function names found" in text
    assert "absence isn't proof of safety" in text
    assert summary == {"dangerous_count": 0, "dangerous_top": None}


def test_exact_output_for_gets(battar, make_args, capture):
    summary = {}
    _result, text = capture(battar.show_dangerous_functions, ["gets"], make_args(), summary)
    lines = text.splitlines()
    assert lines[0] == ""
    assert lines[1] == BANNER_LINE
    assert lines[2] == " DANGEROUS FUNCTIONS"
    assert lines[3] == BANNER_LINE
    assert lines[4] == "  gets                [CRITICAL]"
    assert lines[5] == "     └─ No bounds checking at all — classic unbounded buffer overflow vector."
    assert summary["dangerous_count"] == 1
    assert summary["dangerous_top"] == "CRITICAL"


def test_glibc_suffix_is_stripped_before_matching(battar, make_args, capture):
    summary = {}
    _result, text = capture(
        battar.show_dangerous_functions, ["strcpy@GLIBC_2.2.5"], make_args(), summary
    )
    assert "strcpy" in text
    assert "@GLIBC" not in text
    assert summary["dangerous_count"] == 1


def test_duplicate_versions_collapse_to_one_finding(battar, make_args, capture):
    summary = {}
    _result, text = capture(
        battar.show_dangerous_functions,
        ["strcpy@GLIBC_2.2.5", "strcpy@GLIBC_2.17", "strcpy"],
        make_args(),
        summary,
    )
    assert text.count("strcpy") == 1
    assert summary["dangerous_count"] == 1


def test_matching_is_case_insensitive_but_display_keeps_original_case(battar, make_args, capture):
    summary = {}
    _result, text = capture(battar.show_dangerous_functions, ["STRCPY"], make_args(), summary)
    assert "STRCPY" in text
    assert summary["dangerous_count"] == 1


def test_findings_are_sorted_by_severity(battar, make_args, capture):
    summary = {}
    _result, text = capture(
        battar.show_dangerous_functions,
        ["printf", "strcpy", "gets", "memcpy"],
        make_args(),
        summary,
    )
    order = [name for name in ("gets", "strcpy", "printf", "memcpy") if name in text]
    positions = [text.index(name) for name in order]
    assert positions == sorted(positions)
    assert summary["dangerous_top"] == "CRITICAL"
    assert summary["dangerous_count"] == 4


def test_dangerous_top_uses_most_severe_not_first(battar, make_args, capture):
    summary = {}
    capture(battar.show_dangerous_functions, ["printf", "gets"], make_args(), summary)
    assert summary["dangerous_top"] == "CRITICAL"


def test_low_severity_only(battar, make_args, capture):
    summary = {}
    capture(battar.show_dangerous_functions, ["printf"], make_args(), summary)
    assert summary["dangerous_top"] == "LOW"


def test_truncation_uses_limit_and_reports_remainder(battar, make_args, capture):
    summary = {}
    _result, text = capture(
        battar.show_dangerous_functions,
        ["gets", "strcpy", "sprintf", "system", "printf"],
        make_args(limit=2),
        summary,
    )
    assert summary["dangerous_count"] == 5
    assert "... 3 more not shown (showing first 2 — use --all to show everything" in text
    # Only two entries rendered, but the summary still counts all five.
    assert text.count("[CRITICAL]") + text.count("[HIGH]") == 2


def test_all_flag_suppresses_truncation_note(battar, make_args, capture):
    _result, text = capture(
        battar.show_dangerous_functions,
        ["gets", "strcpy", "sprintf", "system", "printf"],
        make_args(all=True, limit=2),
    )
    assert "more not shown" not in text


def test_unknown_names_are_ignored(battar, make_args, capture):
    summary = {}
    capture(battar.show_dangerous_functions, ["totally_made_up"], make_args(), summary)
    assert summary["dangerous_count"] == 0
