"""Item 9: streaming, lifecycle-safe capture in main(); --json purity; crash replay."""

from __future__ import annotations

import io
import json
import sys

import pytest


class _Tty(io.StringIO):
    def isatty(self):  # noqa: D102
        return True


class _FakeAnimation:
    """Cosmetic animation replaced so tests see only real output."""

    def __init__(self, *args, **kwargs):
        pass

    def start(self):
        pass

    def stop(self):
        pass


def _fixture(tmp_path, name="sample.bin"):
    target = tmp_path / name
    target.write_bytes(b"\x7fELF not really, but isfile passes")
    return str(target)


def _patch_analysis(battar, monkeypatch, action):
    monkeypatch.setattr(battar, "detect_filetype", lambda p: "ELF")
    monkeypatch.setattr(battar, "get_file_info", lambda p: print("FILE INFO PARTIAL"))
    monkeypatch.setattr(battar, "_CuttingAnimation", _FakeAnimation)
    monkeypatch.setattr(battar, "intro_banner", lambda: None)

    def _analyze(path, sections, args, summary):
        print("ANALYSIS PARTIAL OUTPUT")
        action()

    monkeypatch.setattr(battar, "analyze_elf", _analyze)


def test_crash_mid_run_emits_captured_output_streaming(battar, tmp_path, monkeypatch, capsys):
    """Non-TTY, non-JSON output is streamed; partial output can't vanish on a crash."""
    _patch_analysis(battar, monkeypatch, lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
    target = _fixture(tmp_path)

    with pytest.raises(KeyboardInterrupt):
        battar.main([target])

    out = capsys.readouterr().out
    assert "FILE INFO PARTIAL" in out
    assert "ANALYSIS PARTIAL OUTPUT" in out
    # teardown restored sys.stdout
    assert sys.stdout is not None


def test_crash_mid_run_replays_captured_output_buffered(battar, tmp_path, monkeypatch):
    """Buffered (TTY + animation) mode replays partial output once, then re-raises."""
    _patch_analysis(battar, monkeypatch, lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
    monkeypatch.setattr(battar, "_CuttingAnimation", _FakeAnimation)
    target = _fixture(tmp_path)

    out = _Tty()
    monkeypatch.setattr(sys, "stdout", out)

    with pytest.raises(KeyboardInterrupt):
        battar.main([target])

    rendered = out.getvalue()
    assert rendered.count("ANALYSIS PARTIAL OUTPUT") == 1
    assert rendered.count("FILE INFO PARTIAL") == 1


def test_handled_failure_still_emits_partial_output_and_exit_code(battar, tmp_path, monkeypatch, capsys):
    """A *handled* analysis error keeps partial output + structured error + exit code."""
    _patch_analysis(battar, monkeypatch, lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    target = _fixture(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        battar.main([target])

    assert excinfo.value.code == 1
    out = capsys.readouterr().out
    assert "ANALYSIS PARTIAL OUTPUT" in out
    assert "FILE INFO PARTIAL" in out


def test_json_mode_keeps_stdout_pure_when_inner_output_was_produced(battar, tmp_path, monkeypatch, capsys):
    """`--json`: inner output never reaches stdout; exactly one JSON document is printed."""
    _patch_analysis(battar, monkeypatch, lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    target = _fixture(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        battar.main(["--json", target])

    assert excinfo.value.code == 1
    captured = capsys.readouterr()
    assert "ANALYSIS PARTIAL OUTPUT" not in captured.out
    assert "FILE INFO PARTIAL" not in captured.out
    document = json.loads(captured.out)  # pure JSON, nothing before/after
    assert document["error_type"] == "internal_error"
    assert document["error"] == "boom"


def test_json_mode_prints_only_json_on_success_too(battar, tmp_path, monkeypatch, capsys):
    _patch_analysis(battar, monkeypatch, lambda: None)
    monkeypatch.setattr(battar, "show_summary", lambda summary: None)
    monkeypatch.setattr(battar, "summary_to_analysis_result", lambda path, summary, sections=None: None)
    monkeypatch.setattr(battar, "build_legacy_json_from_result", lambda result: {"ok": True, "note": "x"})
    target = _fixture(tmp_path)

    battar.main(["--json", target])

    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert document == {"ok": True, "note": "x"}
    assert "PARTIAL" not in captured.out


def test_tee_stream_forwards_incrementally_and_keeps_a_spool_copy(battar, tmp_path):
    spool = tmp_path / "spool.txt"
    with spool.open("w+", encoding="utf-8") as backing:
        backing.reset = None  # not used; clarity only
        live = io.StringIO()
        tee = battar._TeeStream(backing, live=live)
        tee.write("hello ")
        tee.writelines(["a", "b"])
        print("printed", file=tee)
        tee.flush()

        # live received every write as produced, in order
        assert live.getvalue() == "hello abprinted\n"

        backing.seek(0)
        assert backing.read() == "hello abprinted\n"

        assert tee.fileno() == backing.fileno()
        assert tee.encoding
        assert tee.closed is False
        assert tee.isatty() is False
