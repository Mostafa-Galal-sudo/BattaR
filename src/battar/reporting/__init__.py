"""M4: reporting. Consumes structured results; no analysis; no execution."""

from __future__ import annotations

from . import json, legacy, terminal  # noqa: F401
from .legacy import (  # noqa: F401
    LEGACY_JSON_KEYS,
    build_json_report,
    build_legacy_json,
    build_legacy_json_from_result,
    compute_risk_verdict,
    findings_from_summary,
    summary_to_analysis_result,
)
from .json import SerializationError, jsonable, to_json  # noqa: F401
from .terminal import (  # noqa: F401
    C,
    SEV_COLOR,
    _clear_screen,
    badge,
    banner,
    entropy_bar,
    kv,
    note,
    remaining_note,
)
