"""Local libc database lookup: leaked symbol address(es) -> matching libc build.

Offline only. No bundled ruleset/version database, no network, no target
execution, no probing of a live process. User-supplied JSON / JSONL files (or a
directory of JSON files) describe builds. No claim that a match proves runtime
libc version, exploit reliability, signature trust, or that local files match a
remote target unless independently verified.

Example JSON::

    [{
      "name": "libc6-2.35-amd64",
      "version": "2.35",
      "arch": "x86_64",
      "bits": 64,
      "symbols": {"puts": 0x80ed0, "system": 0x50d60, "printf": 0x64e10},
      "binsh_offset": 0x1d8698,
      "pop_rdi_offset": 0x2a3e5,
      "pop_rsi_offset": 0x2be51,
      "pop_rdx_offset": 0x11f2e7,
      "pop_rax_offset": 0x45180,
      "syscall_offset": 0x91316,
      "path": "./libc.so.6",       # optional local read-only ELF
      "sha256": "..."              # optional metadata; not checked unless caller does
    }]

`match_libc(leaks, db)` takes `{symbol_name: leaked_runtime_address}`. For
each build, `candidate_base = leaked_address - symbol_offset`. Builds are
ranked by how many independently leaked symbols yield the same base. A single
leak can produce a candidate but usually can't distinguish versions; `ambiguous`
and `score` expose that. Symbol names are case-insensitive; `__isoc99_` and
`_IO_` prefixes are normalized. `/bin/sh`, `binsh`, `bin_sh`, `system`, `puts`,
`printf`, `__libc_start_main`, `system_offset`, `binsh_offset`, etc. aren't
silently invented.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

GADGET_KEYS = {
    "pop_rdi_libc_offset": ("pop_rdi_offset", "pop_rdi_libc_offset", "pop_rdi", "pop_rdi_libc"),
    "pop_rsi_offset": ("pop_rsi_offset", "pop_rsi", "pop_rsi_libc_offset"),
    "pop_rdx_offset": ("pop_rdx_offset", "pop_rdx", "pop_rdx_libc_offset"),
    "pop_rax_offset": ("pop_rax_offset", "pop_rax", "pop_rax_libc_offset"),
    "syscall_offset": ("syscall_offset", "syscall", "syscall_libc_offset", "syscall_ret_offset"),
}
BINSH_KEYS = ("binsh_offset", "binsh", "bin_sh", "bin_sh_offset", "binsh_address_offset")
EXTRA_KEYS = tuple(key for keys in GADGET_KEYS.values() for key in keys) + BINSH_KEYS


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        try:
            parsed = int(value.strip(), 0)
        except ValueError:
            return None
        return parsed if parsed >= 0 else None
    return None


def _canon_symbol(name: Any) -> str:
    value = str(name or "").strip().lower().replace("@plt", "").replace("@got", "")
    if value.startswith("__isoc99_"):
        value = value[len("__isoc99_"):]
    if value.startswith("_io_"):
        value = value[len("_io_"):]
    return value


def _first(data: dict[str, Any], keys: Iterable[str], default=None):
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return default


def _build_from_mapping(row: dict[str, Any], *, source_dir: Path | None = None, source: str = "") -> dict[str, Any]:
    raw_symbols = row.get("symbols") or row.get("sym") or {}
    symbols = {}
    if isinstance(raw_symbols, dict):
        for name, address in raw_symbols.items():
            parsed = _as_int(address)
            if parsed is not None:
                symbols[_canon_symbol(name)] = parsed

    raw_extra = row.get("extra") or row.get("offsets") or {}
    extra = {}
    if isinstance(raw_extra, dict):
        for name, address in raw_extra.items():
            parsed = _as_int(address)
            if parsed is not None:
                extra[name] = parsed
    for key in EXTRA_KEYS:
        parsed = _as_int(row.get(key))
        if parsed is not None:
            extra[key] = parsed

    # Also accept `binsh`/`pop_rdi` shorthand in symbols.
    for key in BINSH_KEYS + tuple(GADGET_KEYS) + tuple(
        alias for aliases in GADGET_KEYS.values() for alias in aliases
    ):
        parsed = _as_int(raw_symbols.get(key)) if isinstance(raw_symbols, dict) else None
        if parsed is not None:
            extra.setdefault(key, parsed)

    path = row.get("path") or row.get("libc_path") or row.get("elffile") or row.get("file")
    path_text = str(path) if path else None
    if path_text and source_dir and not Path(path_text).is_absolute():
        path_text = str((source_dir / path_text).resolve())

    return {
        "name": str(row.get("name") or row.get("id") or row.get("version") or row.get("key") or "unnamed-libc"),
        "version": row.get("version") or row.get("libc_version"),
        "arch": row.get("arch") or row.get("architecture") or row.get("machine"),
        "bits": _as_int(row.get("bits") or row.get("word_size")),
        "sha256": row.get("sha256"),
        "symbols": symbols,
        "extra": extra,
        "path": path_text,
        "source": source,
        "raw": dict(row),
    }


def _json_rows(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, list):
        return [row for row in value if isinstance(row, dict)]
    if isinstance(value, dict):
        for key in ("builds", "libraries", "libcs", "database"):
            if isinstance(value.get(key), list):
                return [row for row in value[key] if isinstance(row, dict)]
        return [value]
    return []


def _load_json_file(path: Path) -> list[dict[str, Any]]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise ValueError(f"cannot read local libc database file {path}: {e}") from e
    if not text.strip():
        return []
    if path.suffix.lower() == ".jsonl":
        rows = []
        for line_number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as e:
                raise ValueError(f"invalid JSONL in {path} at line {line_number}: {e}") from e
            if isinstance(value, dict):
                rows.append(value)
        return rows
    try:
        return _json_rows(json.loads(text))
    except json.JSONDecodeError as e:
        raise ValueError(f"invalid JSON in {path}: {e}") from e


def load_libc_database(database) -> list[dict[str, Any]]:
    """Load a user-supplied local libc database; no network or auto-discovery."""
    if isinstance(database, (str, Path)):
        path = Path(database)
        if not path.exists():
            raise ValueError(f"local libc database not found: {path}")
        if path.is_dir():
            rows = []
            candidates = sorted([*path.glob("*.json"), *path.glob("*.jsonl")])
            if not candidates:
                return []
            for candidate in candidates:
                rows.extend(_load_json_file(candidate))
            return [_build_from_mapping(row, source_dir=path, source=str(path)) for row in rows]
        return [_build_from_mapping(row, source_dir=path.parent, source=str(path)) for row in _load_json_file(path)]

    rows = _json_rows(database)
    return [_build_from_mapping(row) for row in rows]


def match_libc(
    leaks: dict[str, int] | list[tuple[str, int]] | list[dict[str, int]],
    database,
    *,
    min_matches: int = 1,
    leaked_symbol: str | None = None,
    leaked_address: int | None = None,
) -> list[dict[str, Any]]:
    """Match one or more `{symbol: leaked_runtime_address}` leaks to local builds.

    `leaked_symbol` + `leaked_address` are accepted for the one-leak case.
    `min_matches=1` is honest but weak; results expose `score`, `ambiguous`,
    `matching_symbols`, `total_leaks`, and `candidate_count`.
    """
    leaked: dict[str, int] = {}
    if leaked_symbol is not None and leaked_address is not None:
        leaked[_canon_symbol(leaked_symbol)] = int(leaked_address)
    if isinstance(leaks, dict):
        items = list(leaks.items())
    elif leaks and isinstance(leaks[0], dict):
        items = []
        for row in leaks:
            for symbol, address in row.items():
                parsed = _as_int(address)
                if parsed is not None:
                    items.append((symbol, parsed))
    else:
        items = list(leaks or [])

    for symbol, address in items:
        parsed = _as_int(address)
        if parsed is None:
            continue
        canonical = _canon_symbol(symbol)
        if canonical:
            leaked[canonical] = parsed
    if not leaked:
        return []

    if isinstance(database, list) and database and isinstance(database[0], dict) and "extra" in database[0]:
        normalized = database
    else:
        normalized = load_libc_database(database)

    matches = []
    for build in normalized:
        symbols = build.get("symbols", {})
        votes: dict[int, list[str]] = {}
        unmatched = []
        for symbol, address in leaked.items():
            if symbol not in symbols:
                unmatched.append(symbol + ":symbol_not_in_build")
                continue
            offset = symbols[symbol]
            base = address - offset
            if base < 0:
                unmatched.append(symbol + ":negative_base")
                continue
            votes.setdefault(base, []).append(symbol)
        if not votes:
            continue
        ranked = sorted(votes.items(), key=lambda item: (-len(item[1]), item[0]))
        base, matching_symbols = ranked[0]
        score = len(matching_symbols)
        if score < min_matches:
            continue
        matches.append({
            **build,
            "base": base,
            "candidate_base": base,
            "matching_symbols": sorted(matching_symbols),
            "score": score,
            "total_leaks": len(leaked),
            "unmatched": sorted(unmatched + [
                symbol + ":different_candidate_base" for symbol in leaked
                if symbol in symbols and symbol not in matching_symbols
            ]),
            "confidence": "unique" if score == len(leaked) else "partial",
            "ambiguous": False,  # finalized across all matching builds
            "match_type": "multiple_independent_symbols" if score > 1 else "single_symbol_candidate",
        })

    matches.sort(key=lambda match: (-int(match["score"]), str(match["name"])))
    if matches:
        top = int(matches[0]["score"])
        top_count = sum(1 for match in matches if int(match["score"]) == top)
        for match in matches:
            match["ambiguous"] = len(matches) > 1
            match["ambiguous_top"] = top_count > 1
            match["candidate_count"] = len(matches)
        if top_count == 1 and top == len(leaked) and len(matches) == 1:
            matches[0]["confidence"] = "all_leaks_match_single_build"
    return matches


def resolve_libc_offsets(match: dict[str, Any], *, leak_func: str = "puts") -> dict[str, Any]:
    """Resolve offsets consumed by generated Strategy B/C without inventing any.

    Strategy B needs `pop_rdi_libc_offset`, `system`, `leak_func`, `binsh`, and
    (for base recovery) `leak_func`, plus `libc.address`; `/bin/sh`, `system`
    inside libc may already work with `libc.search`. Strategy C in this tree
    only needs `/bin/sh`, `pop_rdi`, `pop_rsi`, `pop_rdx`, `pop_rax`, `syscall`;
    `binsh_offset` can yield runtime `/bin/sh` once libc base is known.
    Extra aliases are returned separately, not silently substituted.
    """
    symbols = match.get("symbols", {}) or {}
    extra = match.get("extra", {}) or {}
    canonical_leak = _canon_symbol(leak_func or "puts")

    def extra_value(output_key: str, keys: tuple[str, ...]):
        value = _as_int(_first(extra, keys))
        if value is not None:
            return value
        value = _as_int(_first(symbols, keys))
        if value is not None:
            return value
        # `_build_from_mapping` stores shorthand extras under output key too.
        return _as_int(extra.get(output_key))

    result = {
        "build": match.get("name"),
        "version": match.get("version"),
        "libc_base": match.get("base", match.get("candidate_base")),
        "pop_rdi_libc_offset": extra_value("pop_rdi_libc_offset", GADGET_KEYS["pop_rdi_libc_offset"]),
        "pop_rdi_offset": extra_value("pop_rdi_libc_offset", GADGET_KEYS["pop_rdi_libc_offset"]),
        "pop_rsi_offset": extra_value("pop_rsi_offset", GADGET_KEYS["pop_rsi_offset"]),
        "pop_rdx_offset": extra_value("pop_rdx_offset", GADGET_KEYS["pop_rdx_offset"]),
        "pop_rax_offset": extra_value("pop_rax_offset", GADGET_KEYS["pop_rax_offset"]),
        "syscall_offset": extra_value("syscall_offset", GADGET_KEYS["syscall_offset"]),
        "binsh_offset": extra_value("binsh_offset", BINSH_KEYS + ("binsh_offset", "binsh")),
        "system_offset": _as_int(symbols.get("system")),
        "leak_symbol": canonical_leak,
        "leak_symbol_offset": _as_int(symbols.get(canonical_leak)),
        "source": match.get("source"),
        "path": match.get("path"),
    }
    result["pop_rdi_libc_offset"] = result["pop_rdi_libc_offset"] or result["pop_rdi_offset"]
    result["strategy_b_required"] = {
        "pop_rdi_libc_offset": result["pop_rdi_libc_offset"],
        "system_offset": result["system_offset"],
        "leak_symbol_offset": result["leak_symbol_offset"],
        "binsh_offset": result["binsh_offset"],
        "leak_func": canonical_leak,
        "libc_base": result["libc_base"],
    }
    result["strategy_c_required"] = {
        "pop_rdi_libc_offset": result["pop_rdi_libc_offset"],
        "pop_rsi_offset": result["pop_rsi_offset"],
        "pop_rdx_offset": result["pop_rdx_offset"],
        "pop_rax_offset": result["pop_rax_offset"],
        "syscall_offset": result["syscall_offset"],
        "binsh_offset": result["binsh_offset"],
    }
    return result


def parse_libc_leaks(values: list[str] | tuple[str, ...] | None) -> dict[str, int]:
    """Parse repeated CLI `symbol=address` / `symbol:address`; no secrets logged."""
    result = {}
    for raw in values or []:
        text = raw.strip()
        if not text:
            continue
        if "=" in text:
            name, address = text.split("=", 1)
        elif ":" in text:
            name, address = text.split(":", 1)
        else:
            raise ValueError(f"invalid --libc-leak {raw!r}; expected symbol=address")
        name = _canon_symbol(name.strip())
        if not name:
            raise ValueError("empty symbol name in --libc-leak")
        try:
            parsed = int(address.strip(), 0)
        except ValueError as e:
            raise ValueError(f"invalid address in --libc-leak {raw!r}; expected integer or hex") from e
        if parsed < 0:
            raise ValueError("leaked address must be >= 0")
        result[name] = parsed
    return result
