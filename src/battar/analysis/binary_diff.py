"""Structural + matched-section byte diffing for two read-only binaries.

Additive `battar diff A B`. No analysis of one file influences analysis of the
other; no target execution, no shell, no optional tools, no output writes. The
existing per-format analyzers are used for shared protections + whole-file
entropy; format libraries read section/import data read-only. Byte-level diffs
are emitted only for sections whose names match in both files. Unknown/truncated
or malformed inputs are reported as errors by the caller, not run.

Structural fields include section name/size/address + per-section entropy when
available; imports; overall entropy; protections. No finding claims safety,
vulnerability, exploitability, signature trust, or runtime equivalence.
"""

from __future__ import annotations

from typing import Any


PROTECTION_FIELDS = (
    # ELF
    "nx", "pie", "canary", "relro", "stripped", "fortify",
    # PE
    "aslr", "dep", "cfg", "high_entropy", "no_seh", "machine",
)
SECTION_METADATA_FIELDS = ("size", "address", "raw_size", "raw_offset", "virtual_size", "characteristics")
UNKNOWN = object()


def _name(value: bytes | str | None, default="") -> str:
    if value is None:
        return default
    if isinstance(value, bytes):
        return value.rstrip(b"\x00").decode("utf-8", "replace").strip("\x00")
    return str(value).strip("\x00")


def _section_by_name(sections: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {section["name"]: section for section in sections if section.get("name")}


def _value_changes(before: dict[str, Any], after: dict[str, Any], fields) -> dict[str, dict[str, Any]]:
    changes = {}
    for key in fields:
        old = before.get(key, UNKNOWN)
        new = after.get(key, UNKNOWN)
        if old is UNKNOWN and new is UNKNOWN:
            continue
        if old != new:
            changes[key] = {"old": None if old is UNKNOWN else old, "new": None if new is UNKNOWN else new}
    return changes


def byte_changes(before: bytes, after: bytes) -> list[dict[str, int | None]]:
    """Complete ordered byte-level diff for one matched section (no truncation)."""
    changes = []
    common = min(len(before), len(after))
    for offset in range(common):
        if before[offset] != after[offset]:
            changes.append({"offset": offset, "old": before[offset], "new": after[offset]})
    if len(before) > len(after):
        for offset in range(common, len(before)):
            changes.append({"offset": offset, "old": before[offset], "new": None})
    elif len(after) > len(before):
        for offset in range(common, len(after)):
            changes.append({"offset": offset, "old": None, "new": after[offset]})
    return changes


def diff_snapshots(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Compare two independently collected snapshots; matching section name is key."""
    before_sections = _section_by_name(list(before.get("sections", [])))
    after_sections = _section_by_name(list(after.get("sections", [])))
    before_names = set(before_sections)
    after_names = set(after_sections)
    matched_names = sorted(before_names & after_names)
    added_sections = sorted(after_names - before_names)
    removed_sections = sorted(before_names - after_names)

    section_diffs = []
    byte_diffs = []
    for name in matched_names:
        old_section = before_sections[name]
        new_section = after_sections[name]
        metadata_changes = _value_changes(old_section, new_section, SECTION_METADATA_FIELDS + ("entropy",))
        if metadata_changes or old_section.get("content", b"") != new_section.get("content", b""):
            section_diffs.append({"name": name, "metadata_changes": metadata_changes,
                                  "content_changed": old_section.get("content", b"") != new_section.get("content", b"")})
        # Byte-level diff is restricted to matched sections; no attempt to map
        # renamed sections, relocated content, shifted offsets, or insertions
        # outside a named section. Length changes are represented explicitly.
        changes = byte_changes(old_section.get("content", b""), new_section.get("content", b""))
        if changes:
            byte_diffs.append({
                "name": name,
                "old_size": len(old_section.get("content", b"")),
                "new_size": len(new_section.get("content", b"")),
                "changed_count": len(changes),
                "unchanged_prefix": _unchanged_prefix(old_section.get("content", b""), new_section.get("content", b"")),
                "changes": changes,
                "note": "Byte diff only for name-matched section; no rename/content relocation/section insertion inference.",
            })

    old_imports = set(before.get("imports", []))
    new_imports = set(after.get("imports", []))
    old_format = before.get("format", "UNKNOWN")
    new_format = after.get("format", "UNKNOWN")

    protections = _value_changes(before.get("protections", {}), after.get("protections", {}), PROTECTION_FIELDS)
    old_entropy = before.get("entropy")
    new_entropy = after.get("entropy")
    entropy_diff = {
        "old": old_entropy,
        "new": new_entropy,
        "delta": (new_entropy - old_entropy) if isinstance(old_entropy, (int, float)) and isinstance(new_entropy, (int, float)) else None,
    }

    return {
        "format": {"old": old_format, "new": new_format, "changed": old_format != new_format},
        "binary": {"old_path": before.get("path"), "new_path": after.get("path")},
        "sections": {
            "added": added_sections,
            "removed": removed_sections,
            "matched": matched_names,
            "changed": section_diffs,
            "byte_level_scope": "name-matched sections only; complete changed list; no inferred rename/move",
        },
        "imports": {"added": sorted(new_imports - old_imports), "removed": sorted(old_imports - new_imports),
                    "unchanged": sorted(old_imports & new_imports)},
        "entropy": entropy_diff,
        "protections": protections,
        "byte_diffs": byte_diffs,
        "byte_level_scope": "name-matched sections only; complete changed list; no inferred rename/move",
        "same_content": before.get("content", b"") == after.get("content", b"") if before.get("content") else None,
    }


def _unchanged_prefix(before: bytes, after: bytes) -> int:
    count = 0
    for old, new in zip(before, after):
        if old != new:
            break
        count += 1
    return count
