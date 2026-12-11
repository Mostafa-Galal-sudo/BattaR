# Analyzer plugin system (feature expansion item 10)

BattaR ships **no first-party plugins**. Registering doesn't replace, rename,
or wrap a built-in `--section`; all original output stays unchanged when the
plugin name isn't selected. Nothing new runs for ordinary single-file,
batch, diff, JSON, report, rendering, or legacy/risk invocations unless a
registered `analysis_name` is explicitly listed in `sections`.

## Entry-point contract

```python
register(analysis_name: str, pure_fn: PureFn) -> PureFn
```

```python
from battar.analysis.plugins import register
from battar.core import Confidence, Evidence, EvidenceKind, Finding
from battar.cli import main

def my_analysis(context):
    summary = context["summary"]           # fresh copy; don't mutate
    binary_path = context["path"]          # already-analyzed target path
    fmt = context["format"]                # "ELF" / "PE"
    selected = context["sections"]         # sorted selected section names
    name = context["analysis_name"]

    if summary.get("format") != fmt:
        return None
    if not summary.get("stripped", False):
        return Finding(
            id="my-plugin.symbols-present",
            title="Symbol information is present",
            conclusion="Named symbols are available in this read-only summary.",
            confidence=Confidence.CONFIRMED,
            evidence=[Evidence(
                description="summary.stripped is false",
                kind=EvidenceKind.OBSERVED,
                confidence=Confidence.CONFIRMED,
                source="my-plugin",
                value={"stripped": summary.get("stripped")},
            )],
            tags=["my-plugin"],
        )
    return {"summary_fields": sorted(summary)}   # dict output

register("my-analysis", my_analysis)
main(["sample.elf", "--section", "my-analysis"])
```

`context` contains only `path`, `format`, `summary`, `sections`,
`analysis_name`; `summary` and nested summary data are deep-copied. No target
file bytes, process handle, renderer, `_DYNAMIC_AUTHORIZED`, shell, subprocess
capability, or execution API is passed. The caller's original `summary` isn't
mutated; `pure_fn` must not mutate its context or BattaR state.

### Purity requirement

`pure_fn` **must be pure/read-only**. It must not execute target-derived code,
spawn a process or shell, invoke network/file output, call rendering helpers,
write logs/files, access or change `_DYNAMIC_AUTHORIZED`, request execution,
or mutate shared state. It should only derive output from `context`. It doesn't
receive rendering control; returned output is rendered by BattaR. No output
means `None`. Registration can't prove purity and isn't sandboxing; BattaR
contains ordinary plugin exceptions but can't stop malicious or non-pure
in-process Python. Nothing runs a target. Existing `_DYNAMIC_AUTHORIZED`,
`_require_execution`, and M2 gates aren't exposed or bypassed; `--auto-offset`
and `--allow-target-execution` don't grant plugins any additional authority.

### Output contract

Return one of:

- `None` — no output;
- `str` — rendered line(s);
- `dict` — pretty JSON-style output; no HTML/terminal escaping promise;
- `list` — recursively rendered items;
- `battar.core.Finding` — rendered title, id, category, severity, confidence,
  analysis method, conclusion, recommendation, tags, locations, and **all
  `Evidence`** (`kind`, `confidence`, `source`, description, `raw`, `value`,
  `location`, `analysis_method`);
- `list[Finding | str | dict | list | None]` — rendered in returned order.

Output can't be silently promoted to a finding. A `Finding`, if returned, must
itself satisfy `Finding` validation. Findings require evidence to support the
claimed finding; BattaR renders provided evidence but doesn't invent it or
verify plugin claims. Heuristics aren't confirmed vulnerabilities. Unrecognized
values are printed as plain repr, or JSON-rendered when serializable; no hidden
execution. `render_plugin_value`. 

**Errors.** An ordinary exception in `pure_fn` is caught per plugin; prints
`Plugin <name> failed safely; unrelated analysis continues`; sibling plugins
and existing analysis still run. Registration itself rejects non-callables,
invalid names, duplicate registration, built-in section collisions, and existing
plugin collisions. A failed rendering shape inside BattaR isn't converted into
a successful finding. 

**Ordering.** Built-ins print first in existing order; selected registered
plugins print in registration order, then risk summary. Plugin output order
within a returned list is preserved. Unselected registered plugins aren't
called. With no registered selected plugins, `render_plugins` produces no
output. No extra `Finding`s are added. Plugins don't alter summary used by
legacy JSON/risk; they can't affect already-rendered built-in output; any
summary mutation attempted on their copy has no effect.

**Names.** lowercase `[a-z0-9][a-z0-9_-]*`, unique, not reserved `ALL_SECTIONS`
+ `CLI_SECTIONS` built-ins (`entropy`, `gadgets`, `disasm`, `xrefs`,
`callgraph`, `format-string`, `rop-chain`, ...), not `diff`, not another
plugin. Registration returns `pure_fn` for direct registration; `@register`
cannot be used without its required `pure_fn` argument. `unregister(name)`
supports tests/embedding cleanup. `registered_names()` lists registered names.

## Embedding note

Call `register(...)` in the same process before `battar.cli:main` / root
`battar.main`. Console `battar` can't discover arbitrary plugin files unless
your wrapper script imports `register`s and then calls `main`. No plugin
directory scanning, package entry-point scanning, network loading, pickle,
`eval`, `exec`, or plugin download occurs. No first-party plugins are shipped.
