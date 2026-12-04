"""Exception hierarchy for BattaR.

All BattaR-raised exceptions derive from :class:`BattaRError`. ``M1`` adds
:class:`ValidationError`, :class:`SerializationError`, :class:`UnsupportedFormatError`,
:class:`MalformedBinaryError`, :class:`MissingDependencyError`,
:class:`AnalysisError`, :class:`IntegrationError` and
:class:`DynamicExecutionRefusedError`; M2 fleshes out execution-specific
details.
"""

from __future__ import annotations


class BattaRError(Exception):
    """Base class for every error BattaR raises deliberately."""


class ValidationError(BattaRError, ValueError):
    """A model field or enum value is invalid."""


class SerializationError(BattaRError, TypeError):
    """A typed result cannot be converted to JSON."""


class UnsupportedFormatError(BattaRError):
    """The input is not an ELF/PE binary BattaR can analyze."""


class MalformedBinaryError(BattaRError):
    """The input claims a format but its structure is corrupt."""


class MissingDependencyError(BattaRError):
    """A required parser/library is not available (optional integrations degrade instead)."""


class AnalysisError(BattaRError):
    """A non-fatal analysis stage failed."""


class IntegrationError(BattaRError):
    """An external tool integration failed."""


class DynamicExecutionRefusedError(BattaRError):
    """Dynamic execution was requested but safety policy could not be satisfied."""
