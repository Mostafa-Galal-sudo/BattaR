# Architecture

## Layers

```text
CLI / compatibility
  battar.py
  battar.cli -> battar_root.main (installed wheel)
      |
      v
format-specific analysis
  formats.elf.analyzer.analyze_elf
  formats.pe.analyzer.analyze_pe
      |
      v
shared pure analysis
  analysis.entropy
  analysis.strings
  analysis.dangerous_apis
  analysis.packers
  analysis.gadgets
      |
      v
reporting
  reporting.terminal
  reporting.legacy (risk v1 + legacy JSON)
  per-renderer analyze/render/show helpers
```

Typed `core` models are available, but existing analyzers still return the
original `summary`. There is no `AnalysisResult` migration, event bus, or silent
schema replacement. Existing CLI output, output ordering, truncation, error
handling, legacy JSON, and risk v1 remain authoritative.

## M1–M10 milestone map

1. **M1 typed model:** `core` dataclasses, enums, evidence, schema `2.0.0`.
2. **M2 dynamic execution:** explicit `_DYNAMIC_AUTHORIZED`; `_require_execution`;
   `_dynamic_permitted`; `_dynamic_environment_safe`; TTY confirmation; cleanup;
   `ExecutionRecord`; `sandboxed=false`; `--allow-target-execution`. No target
   execution on ordinary static analysis.
3. **M3 pure extraction:** format-independent pure analysis, injected data, no
   rendering/execution/subprocess in pure modules.
4. **M4 reporting:** terminal + JSON + legacy adapters; per-renderer splitting.
5. **M5 ELF:** `analyze_elf`; `render`; render=true output parity;
   render=false analysis + summary without rendering.
6. **M6 PE:** `analyze_pe`; PE sections/imports/exports; build info; `.NET`
   detection; protections; resources; overlay; TLS; malformed tolerance; PE
   limitations; shared rendering helpers.
7. **M7 integrations:** `probe_optional_tools`; hardened read-only external
   tools; no hard requirement; no target execution.
8. **M8 risk v2:** `risk_v2.compute_risk_v2`; v1 unchanged.
9. **M9 packaging:** `src` layout; `battar` console; `battar_root` wheel copy.
10. **M10 docs:** professional reference, architecture, safety, integrations,
    risk v2, packaging; original readme preserved.

## Rendering pipeline

`render=true` runs existing rendering + summary. `render=false` still runs
requested analysis + summary but does not call rendering. No output rendering
means no `print`, `kv`, `note`, `banner`, `addr_line`, `remaining_note`,
`print_verification_result`, or per-renderer render calls in `analyze_elf` or
`show_exploit_helper`. `render=false` output suppression is not target
execution protection. Dynamic authorization is independent.

## Errors + partial results

`BattaRError` base. `UnsupportedFormatError` unsupported format;
`MalformedBinaryError` invalid target/claimed malformed format;
`MissingDependencyError` absent required parser; `AnalysisError` other
analysis-stage failure. Existing `IntegrationError` optional integration
errors do not rewrite the common rendering path. `render=false` suppresses
rendering, not exception type, partial metadata retention, summary retention, or
external-analysis requirements.

## Baseline

`scripts/capture_baseline.py` freezes rendered CLI + legacy JSON output.
`render` `render=true` path remains byte-identical. `capture_baseline`
`--check` is non-destructive and restores generated snapshot files. Only
provenance changes in refactor commits; output drift requires explanation.
