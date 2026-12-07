"""M5 C1 renderer 6: `show_build_info_elf` analysis / rendering split."""

from __future__ import annotations

import contextlib
import io
import subprocess


class _Sec:
    def __init__(self, data=b""):
        self._data = data
    def data(self):
        return self._data


class _Elf:
    def __init__(self, comment=b""):
        self._comment = comment
    def get_section_by_name(self, name):
        return _Sec(self._comment) if name == ".comment" and self._comment else None


def test_analyze_build_info_elf_comment_and_build_id(battar, monkeypatch, capsys):
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: subprocess.CompletedProcess(
        cmd, 0, "file: ELF BuildID[sha1]=deadBEEF123\n", ""))
    elf = _Elf(b"GCC: (Ubuntu 12.3.0)\x00extra\x00".replace(b"extra\x00", b"extra") + b"\x00")
    elf._comment = b"GCC: (Ubuntu 12.3.0)\x00" + b"extra"
    elf._comment = b"GCC: (Ubuntu 12.3.0)\x00extra\x00".replace(b"\x00extra\x00", b"\x00")
    elf._comment = b"GCC: (Ubuntu 12.3.0)" + bytes([0]) + b"extra" + bytes([0])
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        result = battar.analyze_build_info_elf("/tmp/x", elf)
    assert buf.getvalue() == ""                        # no rendering
    assert result["build_id"] == "deadBEEF123"
    assert result["comment"] is not None
    assert "\x00" not in result["comment"]
    capsys.readouterr()


def test_analyze_build_info_elf_no_comment_no_file(battar, monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError("file")
    monkeypatch.setattr(subprocess, "run", boom)
    result = battar.analyze_build_info_elf("/tmp/x", _Elf(b""))
    assert result == {"comment": None, "build_id": None}


def test_render_build_info_elf_with_comment_and_build_id(battar, capsys):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_build_info_elf({"comment": "GCC 12.3.0", "build_id": "abc123"})
    out = buf.getvalue()
    assert "BUILD INFO" in out
    assert "Compiler" in out and "GCC 12.3.0" in out
    assert "Build ID" in out and "abc123" in out


def test_render_build_info_elf_missing(battar):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.render_build_info_elf({"comment": None, "build_id": None})
    out = buf.getvalue()
    assert "Unknown (no .comment section)" in out
    assert "Likely stripped" in out
    assert "Not present" in out


def test_show_build_info_elf_render_false_no_output_no_rendering(battar, monkeypatch, capsys):
    called = {"render": 0}
    monkeypatch.setattr(battar, "render_build_info_elf", lambda r: called.__setitem__("render", called["render"] + 1))
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, "", ""))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ret = battar.show_build_info_elf("/tmp/x", _Elf(b"GCC"), render=False)
    assert buf.getvalue() == "" and capsys.readouterr().out == ""
    assert called["render"] == 0
    assert ret["comment"] == "GCC"


def test_show_build_info_elf_render_true_spy(battar, monkeypatch):
    seen = {}
    monkeypatch.setattr(battar, "render_build_info_elf", lambda r: seen.setdefault("result", r))
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, "", ""))
    battar.show_build_info_elf("/tmp/x", _Elf(b""), render=True)
    assert seen["result"] == {"comment": None, "build_id": None}
