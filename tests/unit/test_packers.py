"""Characterization tests for diec/capa integration and the packer heuristics.

``run_diec``/``run_capa`` are only ever called when the external tool is on
``$PATH``. The whole suite masks those tools, so these tests install their own
``shutil.which`` stub and then stub ``subprocess.run`` -- no external process is
started, which keeps the suite hermetic and lets us pin the parser exactly.
"""

from __future__ import annotations

import json
import subprocess

import pytest


# ---------------------------------------------------------------------------
# stubbing helpers
# ---------------------------------------------------------------------------


def _install_which(monkeypatch, available):
    """Make ``shutil.which`` resolve exactly the names in ``available``."""

    def fake_which(cmd, *args, **kwargs):
        name = str(cmd).lower()
        return f"/usr/bin/{name}" if name in available else None

    monkeypatch.setattr("shutil.which", fake_which)


def _install_run(monkeypatch, stdout="", returncode=0, raises=None, record=None):
    def fake_run(cmd, *args, **kwargs):
        if record is not None:
            record.append(list(cmd))
        if raises is not None:
            raise raises
        return subprocess.CompletedProcess(args=cmd, returncode=returncode, stdout=stdout, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)


# ---------------------------------------------------------------------------
# run_diec
# ---------------------------------------------------------------------------


def test_run_diec_absent_tool_returns_none(battar):
    assert battar.run_diec("whatever") is None


def test_run_diec_prefers_diec_over_die(battar, monkeypatch):
    calls = []
    _install_which(monkeypatch, {"diec", "die"})
    _install_run(monkeypatch, stdout="ELF64\n", record=calls)
    battar.run_diec("/tmp/x")
    assert calls[0][0].endswith("diec")


def test_run_diec_falls_back_to_die(battar, monkeypatch):
    calls = []
    _install_which(monkeypatch, {"die"})
    _install_run(monkeypatch, stdout="ELF64\n", record=calls)
    battar.run_diec("/tmp/x")
    assert calls[0][0].endswith("die")


def test_run_diec_passes_info_flag_and_path(battar, monkeypatch):
    calls = []
    _install_which(monkeypatch, {"diec"})
    _install_run(monkeypatch, stdout="PE32\n", record=calls)
    battar.run_diec("/tmp/sample.exe")
    assert calls[0][1:] == ["-i", "/tmp/sample.exe"]


def test_run_diec_parses_every_documented_field(battar, monkeypatch):
    output = "\n".join([
        "PE32",
        "Linker: Microsoft Linker(8.0)",
        "Compiler: Microsoft Visual C/C++(19.29)",
        "Library: Newton Json",
        "Library: .NET Framework(CLR 2.0.50727)",
        "Protector: Confuser(1.X)",
        "Packer: UPX(3.96)",
    ])
    _install_which(monkeypatch, {"diec"})
    _install_run(monkeypatch, stdout=output)

    result = battar.run_diec("/tmp/sample.exe")
    assert result["format"] == "PE32"
    assert result["linker"] == "Microsoft Linker(8.0)"
    assert result["compiler"] == "Microsoft Visual C/C++(19.29)"
    assert result["libraries"] == ["Newton Json", ".NET Framework(CLR 2.0.50727)"]
    assert result["protector"] == "Confuser(1.X)"
    assert result["packer"] == "UPX(3.96)"
    assert result["raw"] == output


def test_run_diec_keeps_raw_output_when_only_format_line(battar, monkeypatch):
    _install_which(monkeypatch, {"diec"})
    _install_run(monkeypatch, stdout="ELF64\n")
    result = battar.run_diec("/tmp/x")
    assert result["format"] == "ELF64"
    assert result["protector"] is None and result["packer"] is None
    assert result["libraries"] == []


def test_run_diec_ignores_lines_that_are_not_key_value(battar, monkeypatch):
    _install_which(monkeypatch, {"diec"})
    _install_run(monkeypatch, stdout="ELF64\n---\nnot a field\n: empty key\n")
    result = battar.run_diec("/tmp/x")
    assert result["format"] == "ELF64"
    assert result["linker"] is None


def test_run_diec_empty_output_returns_none(battar, monkeypatch):
    _install_which(monkeypatch, {"diec"})
    _install_run(monkeypatch, stdout="   \n\n")
    assert battar.run_diec("/tmp/x") is None


def test_run_diec_timeout_is_not_fatal(battar, monkeypatch):
    _install_which(monkeypatch, {"diec"})
    _install_run(monkeypatch, raises=subprocess.TimeoutExpired("diec", 20))
    assert battar.run_diec("/tmp/x") is None


def test_run_diec_missing_binary_race_is_not_fatal(battar, monkeypatch):
    _install_which(monkeypatch, {"diec"})
    _install_run(monkeypatch, raises=FileNotFoundError("gone"))
    assert battar.run_diec("/tmp/x") is None


# ---------------------------------------------------------------------------
# diec_is_dotnet / diec_display_name
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "libraries,expected",
    [
        ([".NET Framework(CLR 2.0.50727)"], True),
        (["MONO/.NET assembly"], True),
        (["Newton Json"], False),
        ([], False),
    ],
)
def test_diec_is_dotnet(battar, libraries, expected):
    assert battar.diec_is_dotnet({"libraries": libraries}) is expected


def test_diec_is_dotnet_handles_missing_result(battar):
    assert battar.diec_is_dotnet(None) is False
    assert battar.diec_is_dotnet({}) is False
    assert battar.diec_is_dotnet({"libraries": None}) is False


@pytest.mark.parametrize(
    "result,expected",
    [
        ({"protector": "Confuser(1.X)", "packer": "UPX"}, "Confuser(1.X)"),
        ({"protector": None, "packer": "UPX"}, "UPX"),
        ({"protector": None, "packer": None}, None),
        ({}, None),
        (None, None),
    ],
)
def test_diec_display_name_priority(battar, result, expected):
    assert battar.diec_display_name(result) == expected


# ---------------------------------------------------------------------------
# run_capa
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"rules": {"rule-a": {"meta": {"name": "A", "namespace": "ns", "att&ck": ["T1005"]}}}},
        {"rule-a": {"meta": {"name": "A", "namespace": "ns", "attack": ["T1005"]}}},
    ],
)
def test_run_capa_accepts_both_known_schemas(battar, monkeypatch, payload):
    _install_which(monkeypatch, {"capa"})
    _install_run(monkeypatch, stdout=json.dumps(payload))
    results = battar.run_capa("/tmp/x")
    assert results == [{"name": "A", "namespace": "ns", "attack": ["T1005"]}]


def test_run_capa_normalises_scalar_attack_to_list(battar, monkeypatch):
    _install_which(monkeypatch, {"capa"})
    _install_run(monkeypatch, stdout=json.dumps(
        {"rules": {"r": {"meta": {"name": "R", "attack": "T1059"}}}}
    ))
    assert battar.run_capa("/tmp/x")[0]["attack"] == ["T1059"]


def test_run_capa_defaults_missing_meta_fields(battar, monkeypatch):
    _install_which(monkeypatch, {"capa"})
    _install_run(monkeypatch, stdout=json.dumps({"rules": {"plain-rule": {"meta": {}}}}))
    assert battar.run_capa("/tmp/x") == [
        {"name": "plain-rule", "namespace": "", "attack": []}
    ]


def test_run_capa_sorts_by_namespace_then_name(battar, monkeypatch):
    _install_which(monkeypatch, {"capa"})
    _install_run(monkeypatch, stdout=json.dumps({"rules": {
        "b": {"meta": {"name": "beta", "namespace": "z"}},
        "a": {"meta": {"name": "alpha", "namespace": "z"}},
        "c": {"meta": {"name": "gamma", "namespace": "a"}},
    }}))
    assert [r["name"] for r in battar.run_capa("/tmp/x")] == ["gamma", "alpha", "beta"]


@pytest.mark.parametrize("stdout", ["", "  \n", "not json at all", "{broken"])
def test_run_capa_unparseable_output_returns_none(battar, monkeypatch, stdout):
    _install_which(monkeypatch, {"capa"})
    _install_run(monkeypatch, stdout=stdout)
    assert battar.run_capa("/tmp/x") is None


def test_run_capa_ignores_non_dict_rule_entries(battar, monkeypatch):
    _install_which(monkeypatch, {"capa"})
    _install_run(monkeypatch, stdout=json.dumps({"meta": {"analysis": "x"}}))
    assert battar.run_capa("/tmp/x") == []


def test_run_capa_absent_tool_returns_none(battar):
    assert battar.run_capa("whatever") is None


# ---------------------------------------------------------------------------
# detect_packer
# ---------------------------------------------------------------------------


def test_detect_packer_known_section_name_is_high(battar):
    findings = battar.detect_packer(["UPX0", ".text"], {"UPX0": 3.0, ".text": 6.0})
    assert findings[0][0] == "HIGH"
    assert "UPX" in findings[0][1]


def test_detect_packer_section_name_is_case_and_nul_insensitive(battar):
    findings = battar.detect_packer([".upx1\x00"], {".upx1": 7.9})
    names = [msg for _sev, msg in findings]
    assert any("UPX" in msg for msg in names)


def test_detect_packer_high_entropy_section_is_medium(battar):
    findings = battar.detect_packer([".text"], {".text": 7.5})
    assert len(findings) == 1
    assert findings[0][0] == "MEDIUM"
    assert "7.50/8.0" in findings[0][1]


def test_detect_packer_entropy_below_threshold_is_silent(battar):
    assert battar.detect_packer([".text"], {".text": 7.49}) == []


def test_detect_packer_sectionless_elf_is_high_with_high_entropy(battar):
    findings = battar.detect_packer([], {}, is_pe=False, overall_entropy=7.0, has_sections=False)
    assert findings[0][0] == "HIGH"
    assert "No section headers" in findings[0][1]


def test_detect_packer_sectionless_elf_is_medium_at_low_entropy(battar):
    findings = battar.detect_packer([], {}, is_pe=False, overall_entropy=6.9, has_sections=False)
    assert findings[0][0] == "MEDIUM"


def test_detect_packer_sectionless_check_is_elf_only(battar):
    assert battar.detect_packer([], {}, is_pe=True, has_sections=False,
                                overall_entropy=7.9, import_count=50) == []


def test_detect_packer_pe_with_three_or_fewer_imports(battar):
    findings = battar.detect_packer([".text"], {".text": 3.0}, is_pe=True, import_count=3)
    assert findings[0][0] == "MEDIUM"
    assert "Only 3 imported function(s)" in findings[0][1]


def test_detect_packer_pe_import_count_none_is_skipped(battar):
    """A .NET assembly legitimately imports almost nothing -- not a signal."""
    assert battar.detect_packer([".text"], {".text": 3.0}, is_pe=True, import_count=None) == []


def test_detect_packer_pe_with_many_imports(battar):
    assert battar.detect_packer([".text"], {".text": 3.0}, is_pe=True, import_count=4) == []


def test_detect_packer_signals_accumulate(battar):
    findings = battar.detect_packer(["UPX1"], {"UPX1": 7.9}, is_pe=True, import_count=2)
    assert [sev for sev, _msg in findings] == ["HIGH", "MEDIUM", "MEDIUM"]


# ---------------------------------------------------------------------------
# nonstandard_section_ratio
# ---------------------------------------------------------------------------


def test_nonstandard_ratio_empty_is_zero(battar):
    assert battar.nonstandard_section_ratio([]) == 0.0
    assert battar.nonstandard_section_ratio(["\x00", "  "]) == 0.0


def test_nonstandard_ratio_all_standard_is_zero(battar):
    assert battar.nonstandard_section_ratio([".text", ".data", ".bss", ".rodata"]) == 0.0


def test_nonstandard_ratio_is_case_insensitive(battar):
    assert battar.nonstandard_section_ratio([".TEXT", ".DATA"]) == 0.0


def test_nonstandard_ratio_excludes_benign_toolchain_sections(battar):
    assert battar.nonstandard_section_ratio([".gopclntab", ".itablink", ".rustc"]) == 0.0


def test_nonstandard_ratio_excludes_known_packer_sections(battar):
    assert battar.nonstandard_section_ratio(["UPX0", ".VMP1"]) == 0.0


def test_nonstandard_ratio_treats_coff_long_name_refs_as_normal(battar):
    assert battar.nonstandard_section_ratio(["/4", "/125"]) == 0.0


def test_nonstandard_ratio_counts_garbage_names(battar):
    assert battar.nonstandard_section_ratio([".text", "!mmUPp", "xQ7"]) == pytest.approx(2 / 3)


def test_nonstandard_ratio_strips_nul_padding(battar):
    assert battar.nonstandard_section_ratio([".text\x00\x00", "junk\x00"]) == 0.5


# ---------------------------------------------------------------------------
# build_verdict
# ---------------------------------------------------------------------------


def test_build_verdict_diec_hit_short_circuits_heuristics(battar):
    verdict = battar.build_verdict(
        {"protector": "Themida(3.X)", "packer": None},
        [(10, "high-entropy section", None)],
    )
    assert verdict["name"] == "Themida(3.X)"
    assert verdict["confidence"] == 95
    assert verdict["band"] == "HIGH"
    assert verdict["source"] == "diec"
    assert verdict["kind"] == "Packer/Protector"


def test_build_verdict_no_signals_is_none_band(battar):
    verdict = battar.build_verdict(None, [])
    assert verdict == {
        "name": None, "confidence": 0, "band": "NONE",
        "source": "heuristic", "signals": [], "kind": "Packer/Protector",
    }


@pytest.mark.parametrize(
    "weight,band",
    [(1, "LOW"), (34, "LOW"), (35, "MEDIUM"), (69, "MEDIUM"), (70, "HIGH"), (100, "HIGH")],
)
def test_build_verdict_band_boundaries(battar, weight, band):
    verdict = battar.build_verdict(None, [(weight, "signal", None)])
    assert verdict["confidence"] == weight
    assert verdict["band"] == band


def test_build_verdict_confidence_is_capped_at_100(battar):
    verdict = battar.build_verdict(None, [(80, "a", None), (80, "b", None)])
    assert verdict["confidence"] == 100
    assert verdict["band"] == "HIGH"


def test_build_verdict_name_is_the_most_frequent_signal_name(battar):
    verdict = battar.build_verdict(None, [
        (35, "section name matches UPX", "UPX"),
        (10, "high-entropy section", None),
        (35, "entry-point signature: UPX", "UPX"),
        (35, "other", "ASPack"),
    ])
    assert verdict["name"] == "UPX"
    assert verdict["confidence"] == 100


def test_build_verdict_unnamed_signals_report_unknown(battar):
    verdict = battar.build_verdict(None, [(10, "high-entropy section", None)])
    assert verdict["name"] == "Unknown"
    assert verdict["band"] == "LOW"


def test_build_verdict_custom_kind(battar):
    verdict = battar.build_verdict(None, [], kind="Protector")
    assert verdict["kind"] == "Protector"
