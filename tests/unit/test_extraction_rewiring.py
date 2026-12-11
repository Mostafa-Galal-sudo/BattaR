"""M3 completion: prove `battar.py` actually uses the extracted pure modules.

Not merely that a package module *can* reproduce the same output — that the
real `battar.py` execution paths import and call `src/battar/analysis/*`.
"""

from __future__ import annotations

import io
import contextlib
from pathlib import Path

from battar.analysis import dangerous_apis, entropy, gadgets, packers, strings


# --- identity re-exports (same object, not a copy) ---

def test_battar_reexports_extracted_objects(battar):
    assert battar.shannon_entropy is entropy.shannon_entropy
    assert battar.sliding_window_entropy is entropy.sliding_window_entropy
    assert battar.chi_square_stat is entropy.chi_square_stat
    assert battar.randomness_class is entropy.randomness_class

    assert battar.INTERESTING_PATTERNS is strings.INTERESTING_PATTERNS
    assert battar.FLAG_FILENAME_PATTERN is strings.FLAG_FILENAME_PATTERN
    assert battar.extract_strings is strings.extract_strings
    assert battar.find_interesting_strings is strings.find_interesting_strings

    assert battar.DANGEROUS_FUNCS is dangerous_apis.DANGEROUS_FUNCS
    assert battar.SEV_ORDER is dangerous_apis.SEV_ORDER
    assert battar.match_dangerous is dangerous_apis.match_dangerous

    assert battar.find_gadgets is gadgets.find_gadgets
    assert battar.first_gadget is gadgets.first_gadget

    for name in (
        "KNOWN_PACKER_SECTIONS", "BENIGN_NONSTANDARD_SECTIONS", "STANDARD_SECTION_NAMES",
        "ENTRY_POINT_SIGNATURES", "UNPACKER_STUB_IMPORTS", "RESOURCE_TYPE_NAMES",
        "RESOURCE_TYPES_HIGH_ENTROPY_NORMAL", "_DIEC_LINE",
    ):
        assert getattr(battar, name) is getattr(packers, name), name
    for fn in ("diec_is_dotnet", "diec_display_name", "detect_packer",
               "nonstandard_section_ratio", "build_verdict", "match_entry_point_signature"):
        assert getattr(battar, fn) is getattr(packers, fn), fn


# --- rendering consumes extracted results ---

def test_show_dangerous_functions_consumes_match_dangerous(battar, make_args, monkeypatch):
    called = {}

    def spy(name_set):
        called["names"] = set(name_set)
        return [("HIGH", "strcpy", "x")]

    monkeypatch.setattr(battar, "match_dangerous", spy)
    summary = {}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.show_dangerous_functions(["strcpy@GLIBC_2.2.5"], make_args(all=True), summary)
    assert called["names"] == {"strcpy@GLIBC_2.2.5"}
    assert summary["dangerous_count"] == 1 and summary["dangerous_top"] == "HIGH"
    assert "strcpy" in buf.getvalue()


def test_show_interesting_strings_consumes_find_interesting_strings(battar, make_args, monkeypatch):
    called = {}

    def spy(rows):
        called["n"] = len(list(rows))
        return [("URL", 0, "https://x.invalid")]

    monkeypatch.setattr(battar, "find_interesting_strings", spy)
    summary = {}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        battar.show_interesting_strings([(0, "https://x.invalid")], make_args(all=True), summary)
    assert called["n"] == 1
    assert summary["interesting_count"] == 1
    assert "URL" in buf.getvalue()


def test_packer_path_uses_extracted_detect_packer_and_build_verdict(battar, monkeypatch, capsys):
    # analyze_elf "packer" calls extracted detect_packer + build_verdict
    seen = {"detect": 0, "verdict": 0}
    real_detect = packers.detect_packer
    real_verdict = packers.build_verdict

    def detect_spy(*a, **k):
        seen["detect"] += 1
        return real_detect(*a, **k)

    def verdict_spy(*a, **k):
        seen["verdict"] += 1
        return real_verdict(*a, **k)

    import battar.formats.elf.analyzer as elf_analyzer
    monkeypatch.setattr(elf_analyzer, "detect_packer", detect_spy)
    monkeypatch.setattr(elf_analyzer, "build_verdict", verdict_spy)
    summary = {}
    args = type("A", (), dict(binary="x", section=None, all=True, limit=1000, min_len=4,
                              auto_offset=False, auto_offset_timeout=5, json=False, allow_target_execution=False))()
    battar.analyze_elf("tests/fixtures/elf64_basic.elf", {"packer"}, args, summary)
    capsys.readouterr()
    assert seen["detect"] >= 1 and seen["verdict"] >= 1


def test_first_gadget_delegates_to_first_gadget(battar, monkeypatch):
    called = {}
    monkeypatch.setattr(battar, "first_gadget",
                        lambda g, n: (called.setdefault("hit", (g, n)), 0x1234)[1])
    assert battar._first_gadget({"x": [1]}, "x") == 0x1234
    assert called["hit"] == ({"x": [1]}, "x")


# --- pure modules still free of execution / output / external tools ---

def test_root_reexports_still_resolve_to_extracted_modules(battar):
    """Item 12: re-exports point at extracted implementations; calls unchanged."""
    assert battar.pe_is_dotnet.__module__ == "battar.formats.pe.extras"
    assert battar.pe_overlay_info.__module__ == "battar.formats.pe.extras"
    assert battar.pe_tls_callback_count.__module__ == "battar.formats.pe.extras"
    assert battar.pe_resource_scan.__module__ == "battar.formats.pe.extras"
    assert battar.pe_entry_point_bytes.__module__ == "battar.formats.pe.extras"
    assert battar.pe_section_perms.__module__ == "battar.formats.pe.extras"
    assert battar._TeeStream.__module__ == "battar.reporting.streaming"
    assert battar._positive_int.__module__ == "battar.cli_parsing"


def test_battar_line_count_materially_reduced():
    """Measured 2824 after ~810-line exploit extraction; ~176 headroom.

    Revisit explicitly, don't silently raise. Feature-expansion items should
    land in src/battar/ rather than growing this compatibility entry point.
    """
    root = Path(__file__).resolve().parents[2] / "battar.py"
    line_count = len(root.read_text(encoding="utf-8").splitlines())
    ceiling = 3000
    assert line_count < ceiling, f"battar.py has {line_count} lines; ceiling {ceiling}"


def test_pure_modules_have_no_subprocess_or_rendering():
    import inspect

    for mod in (entropy, strings, dangerous_apis, gadgets, packers):
        src = inspect.getsource(mod)
        for forbidden in ("import subprocess", "subprocess.Popen", "subprocess.run", "subprocess.call",
                          "subprocess.check_output", "os.system", "os.exec", "os.spawn", "os.posix_spawn",
                          "os.fork", "print(", "shutil.which"):
            assert forbidden not in src, f"{mod.__name__} contains {forbidden!r}"
