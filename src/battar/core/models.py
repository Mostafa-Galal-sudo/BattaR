"""Typed core models for BattaR analysis results (schema 2.0.0).

All models are plain dataclasses. ``to_dict()`` yields JSON-safe primitives;
``to_json()`` serializes and raises :class:`SerializationError` on failure.
Enums are validated. ``Finding.evidence`` is a **collection** of
:class:`~battar.core.evidence.Evidence`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Optional

from .. import SCHEMA_VERSION  # noqa: F401  (re-export)
from .enums import (
    AnalysisMethod,
    BinaryFormat,
    Category,
    Confidence,
    EvidenceKind,
    ExecutionStatus,
    RiskVerdict,
    Severity,
)
from .evidence import Evidence, Location
from .exceptions import SerializationError, ValidationError


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if hasattr(value, "value") and isinstance(value.value, str):
        return value.value
    return repr(value)


def to_json(model: Any, *, indent: int | None = 2) -> str:
    """Serialize a model to JSON, raising :class:`SerializationError` on failure."""
    try:
        return json.dumps(_jsonable(model.to_dict() if hasattr(model, "to_dict") else model),
                          indent=indent, ensure_ascii=False, allow_nan=False, sort_keys=True)
    except (TypeError, ValueError) as exc:
        raise SerializationError(f"cannot serialize {type(model).__name__}: {exc}") from exc


def _require_enum(value, enum, field_name):
    try:
        return enum.from_value(value)
    except ValidationError as exc:
        raise ValidationError(f"{field_name}: {exc}") from exc


# ---------------------------------------------------------------------------
# BinaryInfo
# ---------------------------------------------------------------------------


@dataclass
class BinaryInfo:
    """Format-agnostic facts about the analyzed file."""

    format: BinaryFormat = BinaryFormat.UNKNOWN
    path: Optional[str] = None
    size: Optional[int] = None
    sha256: Optional[str] = None
    architecture: Optional[str] = None
    bits: Optional[int] = None
    endianness: Optional[str] = None
    entry_point: Optional[int] = None
    file_type: Optional[str] = None
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.format = _require_enum(self.format, BinaryFormat, "BinaryInfo.format")
        if self.bits is not None and self.bits not in (8, 16, 32, 64, 128):
            raise ValidationError(f"BinaryInfo.bits invalid: {self.bits!r}")
        if self.size is not None and self.size < 0:
            raise ValidationError("BinaryInfo.size must be >= 0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format.value,
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
            "architecture": self.architecture,
            "bits": self.bits,
            "endianness": self.endianness,
            "entry_point": self.entry_point,
            "file_type": self.file_type,
            "extra": _jsonable(self.extra),
        }


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    """A single evidence-backed result."""

    id: str
    title: str
    category: Category = Category.OTHER
    severity: Severity = Severity.UNKNOWN
    confidence: Confidence = Confidence.UNKNOWN
    analysis_method: AnalysisMethod = AnalysisMethod.STATIC_STRUCTURE
    conclusion: Optional[str] = None
    evidence: list[Evidence] = field(default_factory=list)
    locations: list[Location] = field(default_factory=list)
    recommendation: Optional[str] = None
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.id or not isinstance(self.id, str):
            raise ValidationError("Finding.id must be a non-empty string")
        if not isinstance(self.title, str) or not self.title:
            raise ValidationError("Finding.title must be a non-empty string")
        self.category = _require_enum(self.category, Category, "Finding.category")
        self.severity = _require_enum(self.severity, Severity, "Finding.severity")
        self.confidence = _require_enum(self.confidence, Confidence, "Finding.confidence")
        self.analysis_method = _require_enum(self.analysis_method, AnalysisMethod, "Finding.analysis_method")

        # evidence must be a collection of Evidence; accept a single one for convenience
        if isinstance(self.evidence, Evidence):
            self.evidence = [self.evidence]
        self.evidence = list(self.evidence)
        for item in self.evidence:
            if not isinstance(item, Evidence):
                raise ValidationError(f"Finding.evidence items must be Evidence, got {type(item).__name__}")

        self.locations = [loc if isinstance(loc, Location) else Location(**loc) for loc in self.locations]
        self.tags = [str(t) for t in self.tags]

    def add_evidence(self, evidence: Evidence) -> None:
        if not isinstance(evidence, Evidence):
            raise ValidationError("add_evidence requires an Evidence instance")
        self.evidence.append(evidence)

    @property
    def has_observed_evidence(self) -> bool:
        return any(e.kind is EvidenceKind.OBSERVED for e in self.evidence)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category.value,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "analysis_method": self.analysis_method.value,
            "conclusion": self.conclusion,
            "evidence": [e.to_dict() for e in self.evidence],
            "locations": [loc.to_dict() for loc in self.locations],
            "recommendation": self.recommendation,
            "tags": list(self.tags),
            "metadata": _jsonable(self.metadata),
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return to_json(self, indent=indent)


# ---------------------------------------------------------------------------
# ToolIntegrationResult
# ---------------------------------------------------------------------------


@dataclass
class ToolIntegrationResult:
    """Outcome of invoking (or probing) an optional external tool."""

    tool: str
    available: bool = False
    success: bool = False
    version: Optional[str] = None
    returncode: Optional[int] = None
    stdout: Optional[str] = None
    stderr: Optional[str] = None
    timed_out: bool = False
    error: Optional[str] = None
    capabilities: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "available": self.available,
            "success": self.success,
            "version": self.version,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "error": self.error,
            "capabilities": list(self.capabilities),
            "limitations": list(self.limitations),
            "metadata": _jsonable(self.metadata),
        }


# ---------------------------------------------------------------------------
# Warning / Error records
# ---------------------------------------------------------------------------


@dataclass
class WarningRecord:
    code: str
    message: str
    source: Optional[str] = None
    severity: Severity = Severity.LOW
    context: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.severity = _require_enum(self.severity, Severity, "WarningRecord.severity")

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "source": self.source,
            "severity": self.severity.value,
            "context": _jsonable(self.context),
        }


@dataclass
class ErrorRecord:
    code: str
    message: str
    source: Optional[str] = None
    exception_type: Optional[str] = None
    recoverable: bool = True
    context: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "source": self.source,
            "exception_type": self.exception_type,
            "recoverable": self.recoverable,
            "context": _jsonable(self.context),
        }


# ---------------------------------------------------------------------------
# ExecutionRecord
# ---------------------------------------------------------------------------


@dataclass
class ExecutionRecord:
    """Explicit, auditable record of a dynamic-execution decision.

    Nothing here implies sandboxing: ``sandboxed`` defaults to ``False`` and
    must only be set when a real isolation mechanism was used and verified.
    """

    requested: bool = False
    allowed: bool = False
    performed: bool = False
    status: ExecutionStatus = ExecutionStatus.NOT_REQUESTED
    reason: Optional[str] = None
    command: list[str] = field(default_factory=list)   # argv; no secrets injected
    cwd: Optional[str] = None
    authorized_by: Optional[str] = None
    ttl_confirmation: bool = False
    pid: Optional[int] = None
    returncode: Optional[int] = None
    signal: Optional[int] = None
    timed_out: bool = False
    duration_seconds: Optional[float] = None
    created_files: list[str] = field(default_factory=list)
    cleaned_up: bool = False
    sandboxed: bool = False
    policy_version: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.status = _require_enum(self.status, ExecutionStatus, "ExecutionRecord.status")
        self.command = [str(c) for c in self.command]

    def to_dict(self) -> dict[str, Any]:
        return {
            "requested": self.requested,
            "allowed": self.allowed,
            "performed": self.performed,
            "status": self.status.value,
            "reason": self.reason,
            "command": list(self.command),
            "cwd": self.cwd,
            "authorized_by": self.authorized_by,
            "ttl_confirmation": self.ttl_confirmation,
            "pid": self.pid,
            "returncode": self.returncode,
            "signal": self.signal,
            "timed_out": self.timed_out,
            "duration_seconds": self.duration_seconds,
            "created_files": list(self.created_files),
            "cleaned_up": self.cleaned_up,
            "sandboxed": self.sandboxed,
            "policy_version": self.policy_version,
            "metadata": _jsonable(self.metadata),
        }


# ---------------------------------------------------------------------------
# Risk
# ---------------------------------------------------------------------------


@dataclass
class RiskScore:
    score: int
    verdict: RiskVerdict
    engine: str = "v1"
    contributing_findings: list[str] = field(default_factory=list)
    explanation: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not isinstance(self.score, int):
            raise ValidationError("RiskScore.score must be an int")
        self.verdict = _require_enum(self.verdict, RiskVerdict, "RiskScore.verdict")

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "verdict": self.verdict.value,
            "engine": self.engine,
            "contributing_findings": list(self.contributing_findings),
            "explanation": list(self.explanation),
            "limitations": list(self.limitations),
        }


# ---------------------------------------------------------------------------
# AnalysisResult
# ---------------------------------------------------------------------------


@dataclass
class AnalysisResult:
    """Top-level typed result."""

    schema_version: str = SCHEMA_VERSION
    binary_info: BinaryInfo = field(default_factory=BinaryInfo)
    format: BinaryFormat = BinaryFormat.UNKNOWN
    findings: list[Finding] = field(default_factory=list)
    warnings: list[WarningRecord] = field(default_factory=list)
    errors: list[ErrorRecord] = field(default_factory=list)
    tool_results: list[ToolIntegrationResult] = field(default_factory=list)
    execution_records: list[ExecutionRecord] = field(default_factory=list)
    risk: Optional[RiskScore] = None
    analysis_coverage: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    # The original M0 `summary` dict and the emitted legacy JSON, kept verbatim
    # so the compatibility adapter can reproduce legacy output exactly.
    legacy_summary: dict[str, Any] = field(default_factory=dict)
    legacy_report: Optional[dict[str, Any]] = None

    def __post_init__(self) -> None:
        self.format = _require_enum(self.format, BinaryFormat, "AnalysisResult.format")
        self.findings = list(self.findings)
        for finding in self.findings:
            if not isinstance(finding, Finding):
                raise ValidationError("AnalysisResult.findings items must be Finding instances")

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def add_warning(self, warning: WarningRecord) -> None:
        self.warnings.append(warning)

    def add_error(self, error: ErrorRecord) -> None:
        self.errors.append(error)

    def add_tool_result(self, tool_result: ToolIntegrationResult) -> None:
        self.tool_results.append(tool_result)

    def add_execution_record(self, record: ExecutionRecord) -> None:
        self.execution_records.append(record)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "binary_info": self.binary_info.to_dict(),
            "format": self.format.value,
            "findings": [f.to_dict() for f in self.findings],
            "warnings": [w.to_dict() for w in self.warnings],
            "errors": [e.to_dict() for e in self.errors],
            "tool_results": [t.to_dict() for t in self.tool_results],
            "execution_records": [r.to_dict() for r in self.execution_records],
            "risk": self.risk.to_dict() if self.risk else None,
            "analysis_coverage": list(self.analysis_coverage),
            "metadata": _jsonable(self.metadata),
            "legacy_summary": _jsonable(self.legacy_summary),
            "legacy_report": _jsonable(self.legacy_report),
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return to_json(self, indent=indent)
