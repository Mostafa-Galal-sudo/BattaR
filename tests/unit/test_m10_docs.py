"""M10 documentation completeness + accuracy + safety boundaries."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
READme = ROOT / "Readme.md"


def test_professional_reference_and_milestone_docs_exist():
    required = [
        ROOT / "docs" / name
        for name in (
            "ARCHITECTURE.md",
            "INTEGRATIONS.md",
            "RISK_V2.md",
            "PACKAGING.md",
            "SAFETY.md",
            "LEGACY_README.md",
            "execution-path-inventory.md",
            "security.md",
        )
    ]
    assert READme.is_file()
    assert all(path.is_file() and path.stat().st_size > 0 for path in required)


def test_original_readme_is_preserved():
    original = (ROOT / "docs" / "LEGACY_README.md").read_text(encoding="utf-8")
    assert len(original.splitlines()) == 672
    assert "The blade that doesn't just point at the target" in original
    assert original != READme.read_text(encoding="utf-8")


def test_readme_documents_verified_scope_and_accurate_install():
    text = READme.read_text(encoding="utf-8")
    required = [
        "Python **3.10+**",
        "python -m pip install .",
        "python -m pip install '.[elf]' '.[pe]'",
        "python -m pip install '.[dev]'",
        "battar binary",
        "python battar.py",
        "render=true",
        "render=false",
        "rendering checkpoint (M5)".lower(),
        "risk v1",
        "compute_risk_v2",
        "probe_optional_tools",
        "analyze_elf",
        "analyze_pe",
        "formats.elf.analyzer",
        "formats.pe.analyzer",
        "legacy JSON",
        "MissingDependencyError",
        "MalformedBinaryError",
        "UnsupportedFormatError",
    ]
    for phrase in required:
        assert phrase.lower() in text.lower(), phrase


def test_docs_preserve_dynamic_execution_and_pe_limitations():
    combined = "\n".join(
        (ROOT / name).read_text(encoding="utf-8")
        for name in ("Readme.md", "docs/SAFETY.md", "docs/ARCHITECTURE.md")
    )
    required = [
        "ordinary analysis never executes",
        "_DYNAMIC_AUTHORIZED",
        "_require_execution",
        "_dynamic_permitted",
        "_dynamic_environment_safe",
        "--allow-target-execution",
        "--auto-offset",
        "TTY",
        "nothing is sandboxed",
        "authorized",
        "isolated",
    ]
    for phrase in required:
        assert phrase.lower() in combined.lower(), phrase

    pe = (ROOT / "Readme.md").read_text(encoding="utf-8")
    pe_required = [
        "presence only",
        "not validity",
        "not full CLR validation",
        "not provide a universal Windows ROP scanner",
        "does not apply Linux ret2system/ret2libc",
        "pe_overlay_info",
        "pe_resource_scan",
        "malformed-tolerant",
    ]
    pe_normalized = " ".join(pe.lower().split())
    for phrase in pe_required:
        assert phrase.lower() in pe_normalized, phrase

    # Correct actual verified names.
    assert "pe_tls_callback_count" in (ROOT / "src/battar/formats/pe/analyzer.py").read_text(encoding="utf-8")


def test_docs_do_not_repeat_historical_overclaims_in_current_readme():
    text = READme.read_text(encoding="utf-8")
    forbidden_current = [
        "verified live",
        "forges working exploits",
        "confirms shell",
        "runs the exploit locally",
        "self-verifies",
        "no guesswork",
        "single-file Python",
        "python 3.8",
        "MIT license",
    ]
    for phrase in forbidden_current:
        assert phrase.lower() not in text.lower(), phrase


def test_safety_policy_is_consolidated_with_short_pointers():
    """Item 11: one authoritative safety document; no duplicated policy bodies."""
    docs = ROOT / "docs"
    authoritative = docs / "SAFETY.md"
    text = authoritative.read_text(encoding="utf-8")

    assert "single authoritative" in (docs / "security.md").read_text(encoding="utf-8")

    security = (docs / "security.md").read_text(encoding="utf-8")
    assert len(security.splitlines()) < 32, "security.md should be a short pointer"
    assert "[**Safety and execution policy**](SAFETY.md)" in security
    assert security.count("nothing is sandboxed") + security.count("No claim of sandboxing") <= 2
    assert not re.search(r"RLIMIT_CORE|systemd-coredump", security), "duplicated policy in pointer"

    readme = (docs / "README.md").read_text(encoding="utf-8")
    assert readme.count("**Safety:**") == 1
    assert "[Safety](SAFETY.md), the single authoritative safety document" in readme
    assert "RLIMIT_CORE" not in readme

    # Unique verified-enforcement + platform detail was merged, not dropped.
    for phrase in (
        "tests/security/test_zero_execution.py",
        "RLIMIT_CORE/FSIZE/CPU/AS/NOFILE",
        "returns `(False, [...Windows...])`",
        "JSON error shape",
    ):
        assert phrase in text

    # The original 672-line legacy document is untouched.
    legacy = (docs / "LEGACY_README.md").read_text(encoding="utf-8")
    assert len(legacy.splitlines()) == 672


def test_docs_markdown_links_resolve():
    docs = [READme, *(ROOT / "docs").glob("*.md")]
    link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
    for doc in docs:
        if doc.name == "LEGACY_README.md":
            continue
        for target in link_re.findall(doc.read_text(encoding="utf-8")):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            path_part = target.split("#", 1)[0]
            if not path_part:
                continue
            assert (doc.parent / path_part).resolve().is_file(), (doc, target)


def test_docs_have_no_accidental_placeholder_or_generated_noise():
    docs = [READme, *(ROOT / "docs").glob("*.md")]
    erroneous_backtick_dot_star = re.compile(r"`[^`]+?\.\*\*`|`[^`]+?`\.\*\*")
    for doc in docs:
        if doc.name == "LEGACY_README.md":
            continue
        text = doc.read_text(encoding="utf-8")
        assert chr(34) * 3 not in text, doc
        assert not erroneous_backtick_dot_star.search(text), doc
        assert ".** no" not in text, doc
