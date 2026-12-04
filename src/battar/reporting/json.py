"""M4: JSON serialization. No analysis, no subprocess, no execution.

Renders structured results to JSON; never runs the target. ``allow_nan=False``;
errors raise :class:`~battar.core.exceptions.SerializationError`.
"""

from __future__ import annotations

import json
from typing import Any

from battar.core.exceptions import SerializationError


def jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if hasattr(value, "value") and isinstance(getattr(value, "value"), str):
        return value.value
    return repr(value)


def to_json(model: Any, *, indent: int | None = 2, sort_keys: bool = True) -> str:
    try:
        return json.dumps(jsonable(model.to_dict() if hasattr(model, "to_dict") else model),
                          indent=indent, ensure_ascii=False, allow_nan=False, sort_keys=sort_keys)
    except (TypeError, ValueError) as exc:
        raise SerializationError(f"cannot serialize {type(model).__name__}: {exc}") from exc
