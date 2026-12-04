"""Typed analysis report model (``battar.core``)."""

from __future__ import annotations

from battar import SCHEMA_VERSION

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
from .exceptions import (
    AnalysisError,
    BattaRError,
    DynamicExecutionRefusedError,
    IntegrationError,
    MalformedBinaryError,
    MissingDependencyError,
    SerializationError,
    UnsupportedFormatError,
    ValidationError,
)
from .models import (
    AnalysisResult,
    BinaryInfo,
    ErrorRecord,
    ExecutionRecord,
    Finding,
    RiskScore,
    ToolIntegrationResult,
    WarningRecord,
    to_json,
)

__all__ = [
    "SCHEMA_VERSION",
    "Severity",
    "Confidence",
    "Category",
    "AnalysisMethod",
    "BinaryFormat",
    "RiskVerdict",
    "EvidenceKind",
    "ExecutionStatus",
    "Evidence",
    "Location",
    "Finding",
    "BinaryInfo",
    "ToolIntegrationResult",
    "WarningRecord",
    "ErrorRecord",
    "ExecutionRecord",
    "AnalysisResult",
    "RiskScore",
    "to_json",
    "BattaRError",
    "ValidationError",
    "SerializationError",
    "UnsupportedFormatError",
    "MalformedBinaryError",
    "MissingDependencyError",
    "AnalysisError",
    "IntegrationError",
    "DynamicExecutionRefusedError",
]
