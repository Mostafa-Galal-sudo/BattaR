"""Item 4: fail-soft branches keep their behaviour but stop hiding exceptions.

Every optional step below already degraded gracefully. The defect was that the
exception disappeared with no trace, so a genuine bug looked like "tool not
installed". These tests pin two properties:

* the user-visible result is unchanged and the run stays silent by default;
* a DEBUG-enabled session records the exception *with* its traceback.
"""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest


def _battar_records(caplog):
    return [r for r in caplog.records if r.name == "battar"]


@pytest.fixture
def raising_run(monkeypatch, battar):
    def boom(*args, **kwargs):
        raise OSError("spawn failed")

    monkeypatch.setattr(battar.subprocess, "run", boom)
    return boom


# ---------------------------------------------------------------------------
# default: silent
# ---------------------------------------------------------------------------


def test_default_run_is_silent(battar, monkeypatch, capsys):
    def boom(*args, **kwargs):
        raise RuntimeError("extract failed")

    monkeypatch.setattr(battar, "extract_strings", boom)

    assert battar.find_flag_filename("whatever.bin", object()) == (None, None)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_python_logger_is_not_configured_by_import(battar):
    assert battar.logger.name == "battar"
    assert battar.logger.level == logging.NOTSET
    assert battar.logger.propagate is True


# ---------------------------------------------------------------------------
# DEBUG: the exception is recorded
# ---------------------------------------------------------------------------


def test_flag_filename_failure_is_logged(battar, monkeypatch, caplog):
    def boom(*args, **kwargs):
        raise RuntimeError("extract failed")

    monkeypatch.setattr(battar, "extract_strings", boom)

    with caplog.at_level(logging.DEBUG, logger="battar"):
        assert battar.find_flag_filename("whatever.bin", object()) == (None, None)

    records = _battar_records(caplog)
    assert records, "the swallowed exception was not logged"
    assert records[0].levelno == logging.DEBUG
    assert "flag-filename" in records[0].getMessage()
    assert records[0].exc_info is not None


def test_diec_invocation_failure_is_logged(battar, monkeypatch, caplog, raising_run):
    monkeypatch.setattr(battar.shutil, "which", lambda name: "diec" if name in ("diec", "die") else None)

    with caplog.at_level(logging.DEBUG, logger="battar"):
        assert battar.run_diec("sample.bin") is None

    records = _battar_records(caplog)
    assert records and "diec" in records[0].getMessage()
    assert records[0].exc_info is not None


def test_diec_absence_is_not_logged_as_an_error(battar, monkeypatch, caplog):
    monkeypatch.setattr(battar.shutil, "which", lambda name: None)

    with caplog.at_level(logging.DEBUG, logger="battar"):
        assert battar.run_diec("sample.bin") is None

    assert _battar_records(caplog) == []


def test_capa_invocation_failure_is_logged(battar, monkeypatch, caplog, raising_run):
    monkeypatch.setattr(battar.shutil, "which", lambda name: "capa" if name == "capa" else None)

    with caplog.at_level(logging.DEBUG, logger="battar"):
        assert battar.run_capa("sample.bin") is None

    records = _battar_records(caplog)
    assert records and "capa" in records[0].getMessage()
    assert records[0].exc_info is not None


def test_capa_non_json_output_is_logged(battar, monkeypatch, caplog):
    monkeypatch.setattr(battar.shutil, "which", lambda name: "capa" if name == "capa" else None)
    monkeypatch.setattr(battar.subprocess, "run",
                        lambda *a, **k: SimpleNamespace(stdout="not json", returncode=0))

    with caplog.at_level(logging.DEBUG, logger="battar"):
        assert battar.run_capa("sample.bin") is None

    records = _battar_records(caplog)
    assert records and "non-JSON" in records[0].getMessage()


def test_external_gadget_dump_failure_is_logged(battar, monkeypatch, caplog, raising_run):
    battar._ROPGADGET_DUMP_CACHE.clear()
    monkeypatch.setattr(battar.shutil, "which",
                        lambda name: "ROPgadget" if name == "ROPgadget" else None)
    try:
        with caplog.at_level(logging.DEBUG, logger="battar"):
            assert battar._external_gadget_dump("sample.bin") == {}
    finally:
        battar._ROPGADGET_DUMP_CACHE.clear()

    records = _battar_records(caplog)
    assert records and "gadget dump" in records[0].getMessage()
    assert records[0].exc_info is not None


def test_pe_overlay_failure_is_logged(battar, caplog):
    with caplog.at_level(logging.DEBUG, logger="battar"):
        assert battar.pe_overlay_info("sample.bin", SimpleNamespace()) == (0, False)

    records = _battar_records(caplog)
    assert records and "overlay" in records[0].getMessage()
    assert records[0].exc_info is not None


# ---------------------------------------------------------------------------
# opt-in switch
# ---------------------------------------------------------------------------


def test_debug_switch_is_opt_in(battar):
    assert battar.DEBUG_ENV_VAR == "BATTAR_DEBUG"
    assert battar._configure_debug_logging({}) is False
    assert battar._configure_debug_logging({"BATTAR_DEBUG": ""}) is False
    assert battar._configure_debug_logging({"BATTAR_DEBUG": "1"}) is True
