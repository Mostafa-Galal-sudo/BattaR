"""Evidence and location primitives.

Evidence always distinguishes **observed** facts from **inferred** conclusions
(``EvidenceKind``). A ``Location`` is a lightweight, optional pointer into the
analyzed artifact; any field may be ``None`` when not applicable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .enums import Confidence, EvidenceKind


@dataclass
class Location:
    """Optional pointer into the analyzed binary or a producing tool."""

    file_offset: Optional[int] = None
    virtual_address: Optional[int] = None
    raw_address: Optional[int] = None
    section: Optional[str] = None
    segment: Optional[str] = None
    function: Optional[str] = None
    symbol: Optional[str] = None
    import_name: Optional[str] = None
    export_name: Optional[str] = None
    resource_type: Optional[str] = None
    file_path: Optional[str] = None
    line: Optional[int] = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = {
            "file_offset": self.file_offset,
            "virtual_address": self.virtual_address,
            "raw_address": self.raw_address,
            "section": self.section,
            "segment": self.segment,
            "function": self.function,
            "symbol": self.symbol,
            "import_name": self.import_name,
            "export_name": self.export_name,
            "resource_type": self.resource_type,
            "file_path": self.file_path,
            "line": self.line,
            "extra": dict(self.extra),
        }
        return {k: v for k, v in data.items() if v not in (None, {}, [])}


@dataclass
class Evidence:
    """A single fact or inference supporting a finding."""

    description: str
    kind: EvidenceKind = EvidenceKind.OBSERVED
    confidence: Confidence = Confidence.CONFIRMED
    source: Optional[str] = None          # e.g. "elf_header", "bytes", "diec", "capa"
    value: Any = None
    location: Optional[Location] = None
    raw: Optional[str] = None             # verbatim snippet (truncated by caller)
    analysis_method: Optional[str] = None

    def __post_init__(self) -> None:
        if isinstance(self.kind, str):
            self.kind = EvidenceKind.from_value(self.kind)
        if isinstance(self.confidence, str):
            self.confidence = Confidence.from_value(self.confidence)
        if not isinstance(self.description, str):
            raise ValueError("Evidence.description must be a string")

    def to_dict(self) -> dict[str, Any]:
        return {
            "description": self.description,
            "kind": self.kind.value,
            "confidence": self.confidence.value,
            "source": self.source,
            "value": _jsonable(self.value),
            "location": self.location.to_dict() if self.location else None,
            "raw": self.raw,
            "analysis_method": self.analysis_method,
        }


def _jsonable(value: Any) -> Any:
    """Best-effort conversion of ``value`` to JSON-safe primitives."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    return repr(value)
