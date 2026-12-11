# BattaR Documentation

This directory contains the final professional documentation for BattaR's
**M1–M10** refactoring milestones. The repository-root [`Readme.md`](../Readme.md)
is the primary user reference; this page is the documentation index.

## Start here

```bash
python -m pip install .
python -m pip install '.[elf,pe,dev]'
battar /path/to/binary
```

Repository-root compatibility remains available:

```bash
python battar.py /path/to/binary
```

Requires Python 3.10+. Optional `elf`, `pe`, external read-only tools, safety,
and exact CLI sections are documented in the primary readme.

## Final reference

| Document | Contents |
|---|---|
| [Architecture](ARCHITECTURE.md) | Layering, typed model boundaries, M1–M10 map, rendering pipeline, errors, baseline. |
| [Safety](SAFETY.md) | No target execution on static analysis; optional read-only tools; dynamic gates; `_DYNAMIC_AUTHORIZED`; no sandboxing; operational checklist. |
| [Integrations](INTEGRATIONS.md) | `diec`/`die`, `capa`, `ROPgadget`, `ropper`, `file`; discovery; `run_diec`; `run_capa`; gadgets; output boundaries; `probe_optional_tools`. |
| [Risk v2](RISK_V2.md) | Additive `compute_risk_v2`; transparent contributions; severity/confidence; evidence; caps; limitations; risk v1 unchanged. |
| [Packaging](PACKAGING.md) | `src` layout; `setup.py`; `battar.cli`; `battar_root`; wheel building; optional extras; clean-wheel verification. |
| [Repository assets](ASSETS.md) | Binary/media `.gitattributes`; measured `assets/demo.gif`; no automatic history rewriting; explicit no-LFS migration decision. |
| [Analyzer plugins](PLUGINS.md) | `register(analysis_name, pure_fn)` contract; pure context; output types; evidence; ordering; failure; no first-party plugins; no execution/sandbox. |
| [Static unpacking](../unpacking-plan.md) | UPX-only copy-safe `unpack`; no execution; unsupported named refusal; risk/baseline unchanged. |
| [Execution-path inventory](execution-path-inventory.md) | Historical/updated inventory of ordinary static paths, read-only external tools, separately gated dynamic execution. |
| [Security](security.md) | Security policy + additional security notes. |
| [Legacy README](LEGACY_README.md) | Original pre-M10 `Readme.md`, preserved verbatim; historical claims are not current verification. |

## Milestones M1–M10

- **M1 typed model:** `core`, `Evidence`, `Finding`, `ExecutionRecord`,
  `RiskScore`, schema `2.0.0`; legacy output preserved.
- **M2 dynamic execution:** separately authorized, explicitly enabled, verified
  isolated dynamic execution; no sandboxing. Single policy:
  [Safety](SAFETY.md).
- **M3 pure extraction:** pure `analyze_*`, rendering `render_*`, shared
  `show_*`, no rendering/subprocess/target execution in pure modules.
- **M4 reporting:** terminal, JSON, legacy JSON, risk v1; output ordering +
  truncation; `render=true` / `render=false`.
- **M5 ELF:** `formats.elf.analyzer.analyze_elf`; `render=true` byte-identical
  rendering + summary; `render=false` analysis + summary without rendering;
  `show_exploit_helper` rendering separated.
- **M6 PE:** `formats.pe.analyzer.analyze_pe`; `pefile`; protections; PE
  sections/imports/exports; `match_entry_point_signature`; `pe_is_dotnet`;
  `pe_overlay_info`; `pe_tls_callback_count`; `pe_resource_scan`;
  `pe_entry_point_bytes`; `pe_section_perms`; structured limitations.
- **M7 integrations:** hardened read-only external analyzer calls + optional
  `ToolIntegrationResult`.
- **M8 risk v2:** `risk_v2.compute_risk_v2` `RiskScore` `RiskVerdict`
  additive v2; risk v1 + legacy JSON + rendering unchanged.
- **M9 packaging:** `pyproject.toml` `setup.py` `src/battar` `battar`.
  Console `battar.cli:main`.
- **M10 docs:** professional readme + this final docs index + accurate safety,
  usage, architecture, integrations, risk, packaging; original readme preserved.

## Accuracy + verification

Commands:

```bash
python -m pytest -q -p no:cacheprovider
python -m pytest -q -p no:cacheprovider tests/security
python scripts/capture_baseline.py --check
python -m pip wheel . --no-build-isolation --no-deps -w dist
```

**Do not claim a check passed unless it actually ran.** This repository's M1–M9
milestones were individually verified in session; M10 verifies documentation
accuracy + links + safety + rendering/risk/legacy compatibility tests. Final
full-suite result for this documentation change is recorded by the actual test
run, and baseline output preservation checks. `capture_baseline`.

Output-preservation invariant: ordinary CLI output, rendering ordering,
truncation, error/partial behavior, legacy JSON, risk v1, PE limitations, and
static-execution safeguards are not silently changed. `render=true` preserves
render=true output + render=false no output + summary parity

**Safety:** see [Safety](SAFETY.md), the single authoritative safety document.
Short pointers: [security.md](security.md); call-path inventory:
[execution-path-inventory.md](execution-path-inventory.md).
