"""Reporting: turn typed results into terminal/JSON output (added progressively).

M1 provides the **legacy JSON adapter**; richer rendering arrives in M4.
"""

from __future__ import annotations

from .legacy import (
    LEGACY_JSON_KEYS,
    build_legacy_json,
    build_legacy_json_from_result,
    compute_risk_verdict,
    summary_to_analysis_result,
)

__all__ = [
    "LEGACY_JSON_KEYS",
    "build_legacy_json",
    "build_legacy_json_from_result",
    "compute_risk_verdict",
    "summary_to_analysis_result",
]
