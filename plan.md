# BattaR post-M10 hardening plan (15 items)

Status: **active**. This plan covers the 15 review items supplied after M1–M10.
M1–M10 delivered the typed core, renderer separation, PE extraction, optional
integrations, risk v2, packaging, and documentation. This plan does **not**
rewrite that work; it closes the remaining integration and operational gaps.

Work is executed in the supplied priority order. Each item lands as its own
commit with tests, and every commit must preserve the M0 compatibility surface.

## Non-negotiable invariants

- Root `battar.py` remains a working compatibility entry point; `battar.cli:main`
  remains the installed entry point.
- Terminal output, ordering, truncation, exit codes, legacy JSON, and risk v1
  stay byte/behaviour compatible. Golden baselines are the gate.
- Static analysis never executes target-derived code. Only the M2 authorisation
  path may execute a target, and nothing is sandboxed.
- Refactoring moves code without changing behaviour; new behaviour is additive
  and opt-in.
- Optional tools stay optional: absence, timeout, or malformed output degrades
  gracefully and never fails unrelated analysis.
- No optional dependency becomes mandatory at import time.
- No claim of a passing check without a recorded run.

## Item table

| # | Problem | Deliverable | Acceptance |
|---|---------|-------------|------------|
| 1 | `core/models.py` is unused by the real pipeline | Build `AnalysisResult` from the live `summary` in `main()`, populate typed findings/warnings/execution record, and derive legacy JSON from the typed result | CLI output and JSON unchanged; typed result test proves population |
| 2 | Risk v1 and v2 read the same summary keys from separate hand-written tables | One shared `risk_schema` registry + accessor; both scorers read through it | Renaming/removing a registered key fails a test instead of silently scoring zero; v1/v2 outputs unchanged |
| 3 | `_forward()` discovers rendering by scanning `sys.modules` | Explicit rendering registration + optional `renderer=` injection; remove the runtime module-name scan | Direct `battar.formats.elf` import works after registration; fake renderer is used; `render=` parity tests pass |
| 4 | Broad `except Exception` swallows real bugs with no diagnostics | Module logger on `battar.integrations`; every fail-soft branch logs at debug with `exc_info` | Silent-by-default output; optional debug log records the exception; no user-visible change |
| 5 | No CI | GitHub Actions workflow: lint-light (compile), full test suite, baseline check, wheel build | Workflow exists and runs the same gates used locally; status unverified until a real run is observed |
| 6 | `Proprietary` metadata conflicts with a public repo and no LICENSE file | Choose one explicit licence, add `LICENSE`, align `pyproject.toml` and docs | Metadata, file, and readme agree |
| 7 | `get_file_info()` splits `file` output on the first `:` | Strip the echoed path prefix using the actual path, then fall back safely | Filenames containing `:` still yield the correct type; absent `file` unchanged |
| 8 | No `--version` | Add `--version` using the single package version source | `battar --version` exits 0 and prints the same version as `battar.__version__` |
| 9 | `main()` redirects all stdout to a temp file; no streaming | Replace whole-run redirection with a streaming, lifecycle-safe capture strategy that keeps `--json` clean and preserves terminal output | Crash mid-run still emits captured output; JSON stays pure; golden CLI unchanged |
| 10 | `--auto-offset` outside `--section exploit` is accepted silently | Fail-fast argparse validation with a clear message | Invalid combination exits 2 before analysis; valid combinations unchanged |
| 11 | Three overlapping safety documents can drift | One authoritative safety document; the others become short pointers | No duplicated policy text; docs tests updated |
| 12 | `battar.py` is still ~2.5k lines | Extract cohesive non-hot-path clusters into `src/battar`, leaving a thin compatibility entry point that re-exports | All golden/rendering tests pass; `battar.py` line count materially reduced |
| 13 | Gadget byte-scan offsets may be mid-instruction; warning only in comments | Print a user-visible caveat for byte-scan-derived offsets, and mark external-tool results as disassembler-derived | Output diff is intentional and reviewed against golden baselines; no false validation claim |
| 14 | `detect_filetype()` uses only 4 magic bytes | Add bounded structural verification/fallback and an optional `python-magic` enhancement that never becomes required | Truncated/malformed MZ still routed correctly; optional library absent changes nothing |
| 15 | Large binary assets in normal Git history, no LFS | Add `.gitattributes` for demo/media assets and document the migration decision | New large assets are covered; existing history is not rewritten without explicit approval |

## Environment / verification per item

- Unit tests for the changed module.
- `python -m pytest -q -p no:cacheprovider` before each commit.
- `python scripts/capture_baseline.py --check` for any item touching output.
- `python -m compileall -q battar.py src` as a fast syntax gate.
- No target execution; no network call; no optional tool invocation in tests.

## Order and stop points

1. Items 1–5 (this batch).
2. Items 6–10.
3. Items 11–15.

Items 9, 12, 13, and 14 can affect observable output; they require an explicit
golden-baseline review rather than blind snapshot updates. Item 15 requires a
decision before any history rewrite.

## Risk log

- **Item 1** can accidentally change JSON if the typed adapter is not the same
  pure function as the legacy adapter. Mitigation: derive JSON from
  `build_legacy_json_from_result`, whose `legacy_report` is produced by the
  existing `build_legacy_json`.
- **Item 2** can change v1 scores while unifying access. Mitigation: keep v1
  arithmetic and weights untouched; only centralise key names and access.
- **Item 3** can break tests that monkeypatch rendering helpers. Mitigation:
  register the live compatibility module at import and keep `getattr` lookup at
  call time, so monkeypatching still wins.
- **Item 9** is the highest-risk change; it will be done last in that batch and
  guarded by the CLI golden suite.
