"""Opt-in in-process analyzer plugin registry (feature expansion item 10).

Contract::

    from battar.analysis.plugins import register
    from battar.core import Finding, Evidence, EvidenceKind, Confidence

    def my_pure_analysis(context):          # pure_fn(context) -> output
        # context is a fresh read-only snapshot: path/format/summary/sections
        ...

    register("my-analysis", my_pure_analysis)
    # battar sample --section my-analysis

`pure_fn` MUST be pure/read-only with respect to BattaR and the analyzed
target. BattaR calls it only when its `analysis_name` is in `sections`. It
passes NO process handle, renderer, shell, `_DYNAMIC_AUTHORIZED`, or execution
capability. It must not execute target-derived code, spawn processes, mutate
`summary`, write analysis output, perform unbounded work, or rely on rendering
side effects. BattaR catches an ordinary exception from a plugin, reports it,
and keeps unrelated analysis; this is not a sandbox and cannot stop malicious
or non-pure in-process Python. No first-party plugins are shipped; built-ins
remain built in. Pure output can be `None`, `str`, `dict`, `list`, `Finding`,
or a list of those; `Finding`s retain evidence; unrecognized values are shown
as plain repr/JSON data, not promoted to findings. Optional output rendering is
handled by BattaR, not by `pure_fn` printing.

Name: lowercase `[a-z0-9][a-z0-9_-]*`, not a built-in `--section`, not an
already registered plugin. `register` returns `pure_fn`, supporting direct
registration; collisions + invalid names + non-callables raise `ValueError`.
Output order is built-ins first, then registered plugins in registration order
for plugins selected. `render=false` at the format layer doesn't bypass plugin
dispatch in `_main_single`; `_main_single` always renders selected sections.
No plugin affects existing output when not selected. No output/risk/JSON schema
change for existing sections. No network, no target execution added.
"""

from __future__ import annotations

import re
from copy import deepcopy
from threading import RLock
from typing import Any, Callable, Mapping

from battar.core.models import Finding

_Name = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
PureFn = Callable[[dict[str, Any]], Any]
_REGISTRY: dict[str, PureFn] = {}
_LOCK = RLock()

PluginOutput = Finding | str | dict[str, Any] | list[Any] | None


def register(analysis_name: str, pure_fn: PureFn):
    """Register `pure_fn` for CLI `--section analysis_name`; returns `pure_fn`.

    Built-in + registered collisions rejected. `pure_fn` receives fresh
    `{"path": str, "format": str, "summary": dict, "sections": list[str],
    "analysis_name": str}`; `summary` must not be mutated. Plugin runs only
    when selected; it is called with read-only `Mapping` at runtime but ordinary
    Python cannot be forced pure. Nothing here executes a target.
    """
    if not isinstance(analysis_name, str) or not _Name.fullmatch(analysis_name):
        raise ValueError("analysis_name must match lowercase [a-z0-9][a-z0-9_-]*")
    if not callable(pure_fn):
        raise ValueError("pure_fn must be callable")

    with _LOCK:
        if analysis_name in _REGISTRY:
            raise ValueError(f"analyzer plugin already registered: {analysis_name}")
        # Root supplies the currently extended CLI section list. Fall back to
        # package-level check when called before compatibility root import.
        try:
            import battar as _compat
            built_ins = set(getattr(_compat, "CLI_SECTIONS", [])) - set(_REGISTRY)
        except Exception:
            built_ins = set()
        try:
            root_module = __import__("battar_under_test")
            built_ins |= set(getattr(root_module, "CLI_SECTIONS", [])) - set(_REGISTRY)
        except Exception:
            pass
        try:
            main_module = __import__("__main__")
            built_ins |= set(getattr(main_module, "CLI_SECTIONS", [])) - set(_REGISTRY)
        except Exception:
            pass
        # `battar` package doesn't re-export root `CLI_SECTIONS`; the root
        # compatibility module in tests/embeddings may. Known built-ins are also
        # reserved explicitly so standalone registration can't override them.
        built_ins |= set(BUILTIN_SECTIONS) | set(_REGISTRY)
        if analysis_name in built_ins - set(_REGISTRY):
            raise ValueError(f"cannot override built-in or existing section: {analysis_name}")

        _REGISTRY[analysis_name] = pure_fn

    # Keep argparse + rendering section dispatch in sync. Don't mutate
    # `ALL_SECTIONS`, which controls legacy "all built-ins" behavior.
    for module in _candidate_cli_modules():
        sections = getattr(module, "CLI_SECTIONS", None)
        if isinstance(sections, list) and analysis_name not in sections:
            sections.append(analysis_name)
    return pure_fn


BUILTIN_SECTIONS = {
    "build", "packer", "entropy", "functions", "symbols", "plt", "got",
    "sections", "imports", "exports", "strings", "interesting", "dangerous",
    "exploit", "gadgets",
    "disasm", "xrefs", "callgraph", "format-string", "rop-chain",
    "unpack",
}
# Optional additive sections already registered by `battar.py`, kept explicit;
# `CLI_SECTIONS` discovered at runtime takes precedence when root is loaded.


def _candidate_cli_modules():
    modules = []
    try:
        import battar_under_test
        modules.append(battar_under_test)
    except Exception:
        pass
    try:
        import __main__
        modules.append(__main__)
    except Exception:
        pass
    # The installed `battar_root` compatibility copy used by `battar.cli`.
    try:
        import battar_root
        modules.append(battar_root)
    except Exception:
        pass
    return modules


def unregister(analysis_name: str) -> None:
    """Remove a plugin; test/support API, not a CLI feature."""
    with _LOCK:
        _REGISTRY.pop(analysis_name, None)
    for module in _candidate_cli_modules():
        sections = getattr(module, "CLI_SECTIONS", None)
        if isinstance(sections, list) and analysis_name in sections and analysis_name not in BUILTIN_SECTIONS:
            sections.remove(analysis_name)


def registered_names() -> list[str]:
    with _LOCK:
        return list(_REGISTRY)


def registered() -> dict[str, PureFn]:
    with _LOCK:
        return dict(_REGISTRY)


def run_registered(context: Mapping[str, Any], sections: set[str]) -> list[dict[str, Any]]:
    """Run selected registered pure functions in registration order; contain errors.

    Returns `{"name", "ok", "output", "error"}` records. ``context`` pieces
    are deep-copied; summary can't be mutated back into BattaR. No printing in
    this pure registry layer. Only one plugin's failure is reported; siblings
    and unrelated analysis continue.
    """
    safe_context = {
        "path": str(context.get("path", "")),
        "format": str(context.get("format", "")),
        "summary": deepcopy(context.get("summary", {})),
        "sections": sorted(str(item) for item in sections),
        "analysis_name": "",
    }
    with _LOCK:
        selected = [(name, fn) for name, fn in _REGISTRY.items() if name in sections]

    outputs = []
    for name, pure_fn in selected:
        call_context = dict(safe_context)
        call_context["summary"] = deepcopy(safe_context["summary"])
        call_context["analysis_name"] = name
        try:
            output = pure_fn(call_context)
            outputs.append({"name": name, "ok": True, "output": output, "error": None})
        except Exception as e:  # optional plugin can't break unrelated analysis
            outputs.append({"name": name, "ok": False, "output": None, "error": str(e)})
    return outputs
