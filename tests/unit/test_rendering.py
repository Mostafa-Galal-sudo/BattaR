"""Characterization tests for terminal rendering helpers.

Rendering is where "just refactor it" silently breaks tools that parse output,
so the exact strings are pinned here. This file also records the known
``show_capa`` truncation defect (``--all`` is advertised but has no effect).
"""

from __future__ import annotations

import inspect

import pytest

BANNER_LINE = "═" * 70


def _capa_results(count: int):
    return [
        {
            "name": f"capability {index:02d}",
            "namespace": "collection",
            "attack": ["T1005" if index % 2 else "T1059"],
        }
        for index in range(count)
    ]


# ---------------------------------------------------------------------------
# banner / kv / note / badge
# ---------------------------------------------------------------------------


def test_banner_format(battar, capture):
    _result, text = capture(battar.banner, "SECTION")
    assert text.splitlines() == ["", BANNER_LINE, " SECTION", BANNER_LINE]


def test_kv_format_and_key_width(battar, capture):
    _result, text = capture(battar.kv, "Key", "Value")
    assert text.splitlines() == [f"  {'Key':<22}Value"]


def test_kv_custom_key_width(battar, capture):
    _result, text = capture(battar.kv, "Key", "Value", key_width=26)
    assert text.splitlines() == [f"  {'Key':<26}Value"]


def test_note_prefix(battar, capture):
    _result, text = capture(battar.note, "something happened")
    assert text.splitlines() == ["     └─ something happened"]


def test_remaining_note_wording(battar, capture):
    _result, text = capture(battar.remaining_note, 7, 40)
    assert text.splitlines() == [
        "  ... 7 more not shown (showing first 40 — use --all to show everything, "
        "or --limit N to change this)"
    ]


@pytest.mark.parametrize("severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"])
def test_badge_shape(battar, severity):
    import re

    stripped = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", battar.badge(severity))
    assert stripped == f"[{severity}]"


# ---------------------------------------------------------------------------
# show_strings
# ---------------------------------------------------------------------------


def test_show_strings_empty(battar, make_args, capture):
    _result, text = capture(battar.show_strings, [], make_args())
    assert "No printable strings found (min length 4)" in text


def test_show_strings_exact_rows(battar, make_args, capture):
    rows = [(0x10, "hello"), (0xFFFF, "world")]
    _result, text = capture(battar.show_strings, rows, make_args())
    lines = text.splitlines()
    assert lines[4] == "  Offset        String"
    assert "0x00000010    hello" in text
    assert "0x0000ffff    world" in text
    assert "min length: 4 (use --min-len N to change)" in text


def test_show_strings_truncates_long_strings(battar, make_args, capture):
    long_text = "A" * 200
    _result, text = capture(battar.show_strings, [(0, long_text)], make_args())
    assert "A" * 97 + "..." in text
    assert "A" * 98 not in text


def test_show_strings_truncation_note(battar, make_args, capture):
    rows = [(index, f"string{index}") for index in range(5)]
    _result, text = capture(battar.show_strings, rows, make_args(limit=2))
    assert "... 3 more not shown (showing first 2" in text


# ---------------------------------------------------------------------------
# show_capa -- including the known truncation defect
# ---------------------------------------------------------------------------


def test_show_capa_none_prints_nothing(battar, capture):
    _result, text = capture(battar.show_capa, None)
    assert text == ""


def test_show_capa_empty_list(battar, capture):
    _result, text = capture(battar.show_capa, [])
    assert "capa ran but matched no capability rules" in text


def test_show_capa_renders_name_namespace_and_attack(battar, capture):
    _result, text = capture(battar.show_capa, _capa_results(1))
    assert "capability 00" in text
    assert "[collection]" in text
    assert "ATT&CK: T1059" in text


def test_show_capa_only_shows_two_attack_techniques(battar):
    results = [{"name": "x", "namespace": "", "attack": ["T1", "T2", "T3"]}]
    _buffer = None
    import contextlib
    import io

    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        battar.show_capa(results)
    assert "T1" in buffer.getvalue() and "T2" in buffer.getvalue()
    assert "T3" not in buffer.getvalue()


def test_show_capa_default_limit_is_25(battar):
    signature = inspect.signature(battar.show_capa)
    assert signature.parameters["limit"].default == 25


def test_show_capa_all_shows_everything(battar, capture):
    """M4 FIXED the M0 defect: ``--all`` now reaches ``show_capa``.

    Hardcoded ``limit=25`` no longer ignores ``all``; truncation note only
    when not ``all``.
    """
    _result, text = capture(battar.show_capa, _capa_results(30), 25, True)
    assert "capability 24" in text and "capability 25" in text and "capability 29" in text
    assert "more capabilities not shown" not in text
    # default still truncates at 25 with accurate note
    _result2, text2 = capture(battar.show_capa, _capa_results(30))
    assert "capability 25" not in text2
    assert "... 5 more capabilities not shown (use --all to show everything)" in text2
    # explicit limit honoured
    _result3, text3 = capture(battar.show_capa, _capa_results(4), 2, False)
    assert "capability 02" not in text3 and "... 2 more capabilities not shown" in text3


def test_show_capa_explicit_limit_is_honoured(battar, capture):
    _result, text = capture(battar.show_capa, _capa_results(4), 2)
    assert "capability 01" in text
    assert "capability 02" not in text
    assert "... 2 more capabilities not shown" in text
