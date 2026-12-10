"""Item 15: .gitattributes for generated demo/media; documented migration choice."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_gitattributes_covers_current_and_future_demo_media():
    attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    for pattern in (
        "assets/*.gif",
        "assets/*.png",
        "assets/*.jpg",
        "assets/*.jpeg",
        "assets/*.webp",
        "assets/*.mp4",
        "assets/*.mov",
        "assets/*.webm",
    ):
        assert pattern in attributes, pattern
    assert "binary" in attributes
    # explicitly NOT migrated to LFS
    assert "filter=lfs" not in attributes
    assert not (ROOT / ".lfsconfig").exists()


def test_asset_policy_documents_measurement_and_history_decision():
    doc = (ROOT / "docs" / "ASSETS.md").read_text(encoding="utf-8")
    assert "assets/demo.gif" in doc
    assert "21,049,422 bytes" in doc
    for phrase in (
        "-diff",
        "-merge",
        "-text",
        "existing commits",
        "Do not migrate to Git LFS",
        "rewrite history",
        "explicit approval",
        "git check-attr",
    ):
        assert phrase in doc, phrase

    # linked from the docs index
    index = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
    assert "[Repository assets](ASSETS.md)" in index


def test_gitattributes_uses_git_binary_alias():
    attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    demo_lines = [line for line in attributes.splitlines() if line.strip().startswith("assets/*.gif")]
    assert demo_lines == ["assets/*.gif    binary"]
    assert "binary` alias is `-diff -merge -text`" in (
        ROOT / "docs" / "ASSETS.md"
    ).read_text(encoding="utf-8") or "`-diff -merge -text`" in (
        ROOT / "docs" / "ASSETS.md"
    ).read_text(encoding="utf-8")