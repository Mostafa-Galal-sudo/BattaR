"""Consistent enumerations for the BattaR report model.

Every enum subclasses :class:`enum.Enum` with lowercase ``snake_case`` string
values so JSON output is stable and language-neutral. ``from_value`` raises
:class:`~battar.core.exceptions.ValidationError` on unknown values rather than
silently mapping them.
"""

from __future__ import annotations

from enum import Enum

from .exceptions import ValidationError


class _StrEnum(Enum):
    """String-valued enum with case-insensitive parsing and validation."""

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.value

    @classmethod
    def from_value(cls, value):
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            normalized = value.strip().lower()
            for member in cls:
                if member.value == normalized or member.name.lower() == normalized:
                    return member
        raise ValidationError(f"{cls.__name__}: invalid value {value!r}; "
                              f"expected one of {[m.value for m in cls]}")

    def to_json(self) -> str:
        return self.value


class Severity(_StrEnum):
    """How severe a finding is. ``UNKNOWN`` when severity cannot be determined."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"

    @property
    def rank(self) -> int:
        """Sort key: 0 is most severe. ``UNKNOWN`` sorts last."""
        order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
            Severity.UNKNOWN: 5,
        }
        return order[self]


class Confidence(_StrEnum):
    """How confident BattaR is in a conclusion, independent of severity.

    ``CONFIRMED`` = directly observed in bytes/structure or confirmed by a
    trusted parser. ``INFERRED`` = concluded by a documented heuristic.
    ``UNKNOWN`` = cannot be determined.
    """

    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFERRED = "inferred"
    UNKNOWN = "unknown"

    @property
    def rank(self) -> int:
        order = {
            Confidence.CONFIRMED: 0,
            Confidence.HIGH: 1,
            Confidence.MEDIUM: 2,
            Confidence.LOW: 3,
            Confidence.INFERRED: 4,
            Confidence.UNKNOWN: 5,
        }
        return order[self]


class Category(_StrEnum):
    """What kind of issue a finding describes."""

    FORMAT = "format"
    METADATA = "metadata"
    PROTECTION = "protection"
    DANGEROUS_API = "dangerous_api"
    ENTROPY = "entropy"
    STRING = "string"
    PACKER = "packer"
    GADGET = "gadget"
    INTEGRATION = "integration"
    WARNING = "warning"
    ERROR = "error"
    DYNAMIC_EXECUTION = "dynamic_execution"
    RISK = "risk"
    OTHER = "other"


class AnalysisMethod(_StrEnum):
    """How a conclusion was reached."""

    STATIC_BYTES = "static_bytes"          # raw byte inspection, no execution
    STATIC_STRUCTURE = "static_structure"  # parsed file structure (no execution)
    HEURISTIC = "heuristic"                # documented rule-based guess
    EXTERNAL_TOOL = "external_tool"        # third-party analyzer output
    DYNAMIC_EXECUTION = "dynamic_execution"  # target was executed (explicitly authorized)
    INFERRED = "inferred"                  # logical consequence of other findings


class BinaryFormat(_StrEnum):
    """Recognized binary container formats."""

    ELF = "elf"
    PE = "pe"
    UNKNOWN = "unknown"


class RiskVerdict(_StrEnum):
    """Final risk band."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @classmethod
    def from_score(cls, score: int) -> "RiskVerdict":
        """Map a v1 score to a band (``<=2 low``, ``<=5 medium``, else ``high``)."""
        if score <= 2:
            return cls.LOW
        if score <= 5:
            return cls.MEDIUM
        return cls.HIGH


class EvidenceKind(_StrEnum):
    """Whether a piece of evidence is an observation or an inference."""

    OBSERVED = "observed"   # directly read from bytes/structure/tool output
    INFERRED = "inferred"   # concluded from other evidence
    UNKNOWN = "unknown"


class ExecutionStatus(_StrEnum):
    """Outcome of a dynamic-execution attempt."""

    NOT_REQUESTED = "not_requested"
    REFUSED = "refused"
    AUTHORIZED = "authorized"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CLEANED_UP = "cleaned_up"
