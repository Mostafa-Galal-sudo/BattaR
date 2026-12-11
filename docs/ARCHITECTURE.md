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

## Compatibility-root structure + size budget

Repository-root `battar.py` remains a working compatibility re-export + thin
dispatch entry point; `battar.cli:main` + `setup.py` `BuildPy -> battar_root`
packaging are unchanged. `_SRC` package shadowing remains. New `--section`
features put pure analysis/rendering in `src/battar/`, not inline in `battar.py`.
**Any argument validation for a new `--section` belongs in
`src/battar/cli_parsing.py`, not inline in `battar.py`, going forward.** Shared
rendering registration still points at this root module; explicitly registered
root helpers are resolved at call time. Public names moved verbatim keep
`from battar import ...` + monkeypatch compatibility re-exports.

Exploit cluster extracted verbatim to `formats.elf.exploit`. Public
`show_exploit_helper`, `verify_strategy_a`, `verify_strategy_b`,
`verify_strategy_c`, `verify_strategy_d`, `verify_with_alignment_retry`,
`print_verification_result` re-exported. No dynamic safety check rewritten;
no output/rendering/schema changes. Extraction includes `_render_libc_db_status`
+ `_render_verification`.

Current measured size: `battar.py` **2824 lines** after removing **810 lines**
(`show_exploit_helper` + four `verify_strategy_*` + exploit rendering helpers)
from a measured **3634-line** starting point. (Earlier plan's `2578` figure is
historical, not reproducible in this tree.) CI-backed test
`test_battar_line_count_materially_reduced` ceiling **3000**, measured headroom
~176; revisit explicitly, never silently raise. Remaining current largest
blocks include `_main_single`, `_diff_snapshot`, `_build_elf_rop_chain`,
`_attempt_offset_once`, `show_summary`, `_main_batch`; no extraction required
now. Item4 of cleanup doesn't extract those blocks. Original remaining-block
notes (`cli_parsing` argument placement) reflected above.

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
