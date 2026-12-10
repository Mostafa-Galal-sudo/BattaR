"""Item 6: explicit MIT licence; metadata + LICENSE + docs agree; legacy untouched."""

from __future__ import annotations

from pathlib import Path

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[2]

MIT_PHRASES = [
    "Permission is hereby granted, free of charge, to any person obtaining a copy",
    "of this software and associated documentation files",
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND',
    "The above copyright notice and this permission notice shall be included in all",
    "copies or substantial portions of the Software.",
]

CANONICAL_MIT_CONDITIONS = [
    "including without limitation the rights",
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
    "copies of the Software, and to permit persons to whom the Software is",
    "furnished to do so",
]


def test_mit_license_file_is_verbatim_and_copyright_is_attributed():
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")

    assert license_text.startswith("MIT License\n\nCopyright (c) 2026 Mostafa Galal\n")
    for phrase in [*MIT_PHRASES, *CANONICAL_MIT_CONDITIONS]:
        assert phrase in license_text, phrase
    # no proprietary contradiction
    lowered = license_text.lower()
    assert "proprietary" not in lowered
    assert "all rights reserved" not in lowered


def test_pyproject_metadata_agrees_mit_and_keeps_license_file():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]

    license_field = project["license"]
    license_text = license_field if isinstance(license_field, str) else license_field["text"]
    assert license_text == "MIT"
    assert project["license-files"] == ["LICENSE"]
    assert "Proprietary" not in license_text
    assert (ROOT / "LICENSE").is_file()
    # don't claim other licences
    rendered = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'text = "Proprietary"' not in rendered
    assert 'license = "MIT"' in rendered or '"MIT"' in rendered


def test_readme_and_packaging_docs_agree_mit_without_touching_legacy():
    readme = (ROOT / "Readme.md").read_text(encoding="utf-8")
    packaging = (ROOT / "docs" / "PACKAGING.md").read_text(encoding="utf-8")

    assert "[MIT License](LICENSE)" in readme
    assert "`LICENSE`" in readme
    assert "MIT" in readme and "mit license" in readme.lower()
    assert 'license = "MIT"' in readme

    assert "MIT" in packaging
    assert "`LICENSE`" in packaging
    assert 'license = "MIT"' in packaging
    assert "LICENSE" in packaging

    # Requirement: docs/LEGACY_README.md stays untouched, still 672 lines,
    # original historical claims preserved verbatim, not rewritten to match.
    legacy = (ROOT / "docs" / "LEGACY_README.md").read_text(encoding="utf-8")
    assert len(legacy.splitlines()) == 672


def test_license_file_nonempty_and_wheel_license_files_configured(tmp_path):
    """Source checks only; actual `pip wheel` contents are verified separately."""
    # Kept lightweight: config checks + file checks. `pip wheel` + wheel
    # contents are verified in session; no spawn allowed inside the suite.
    assert (ROOT / "LICENSE").stat().st_size > 500
    rendered = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "license-files" in rendered
