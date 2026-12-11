# BattaR `battar.py` cleanup plan

Status: **approved for implementation**; user selected continue. Pure refactor;
no behavior change; no new feature; no new `--section`. Source pasted proposal
recorded verbatim-adapted. **Measured actual starting point in this checkout:
`battar.py` 3634 lines**, not the pasted `2578`; user's historical
2574→2578→current notes aren't reproducible. `show_exploit_helper` measured
**568 lines** in this checkout, not 572; verify strategies separately measured;
no assumptions from pasted measurements.

## Invariants

Root `battar.py` working compatibility; `battar.cli:main`; `setup.py`
`build_py` + `battar_root`. Behavior output ordering truncation exit legacy
JSON risk v1 byte-identical; baseline gate. No output change. No `_DYNAMIC`
change `_require_execution`, anything dynamic; verbatim move incl checks. Public
names re-exported; `battar.*`, test monkeypatch; no rename. No `rendering`
changes. No CFG indirect-call resolution scope. No new tests except line budget.
No packaging change. 

## Items (approved order 1→2→3→4; actually independently verified 2→1→3→4)

1. Move `show_exploit_helper`, `verify_strategy_a`, `verify_strategy_b`,
   `verify_strategy_c`, `verify_strategy_d` verbatim to
   `src/battar/formats/elf/exploit.py`. Since helpers currently in `battar.py`,
   extract rendering + retry + print helpers too: `_render_libc_db_status`,
   `_render_verification`, `verify_with_alignment_retry`,
   `print_verification_result`. Preserve logic. Shared modules already in
   `src`. Registered rendering/compatibility root reached explicitly through
   `_render`, reads + writes + `getattr` at call time; no `sys.modules`. Re-export
   names. **Measured root reduction 810 lines; root 3634→2824; block 822;
   all 907 tests + baseline + golden outputs + risk/rendering + dynamic tests.**
2. `_exc`. Current source has root `BattaRError`, not `core` for legacy public;
   `core.exceptions` separate. No currently created fallback classes were found
   in running checkout because `_rendering_module` gets registered, but source
   fallback `type(...)` existed for standalone. Replace `sys.modules`
   (`battar_under_test`,`battar`,`__main__`) scan. `_exc` checks
   `get_rendering_module()`, then `_core_exceptions`, explicit raise. `_pick`
   retained as no-scan wrapper. No placeholder `type`. Module-level exception
   aliases resolve registered root first, then core; root public re-exports and
   object identity preserved for `_exc`. No dynamic exception. 
3. Line budget `tests.unit.test_extraction_rewiring`. Ceiling **3000**,
   currently measured **2824** + ~176. Replaces provisional stricter internal
   tests added by previous cleanup work, not any original repo ceiling; not
   relaxing to avoid this refactor. Require explicit revisit not silent raise;
   feature additions `src`. CI pytest + wheel. 
4. Architecture doc + policy. `docs/ARCHITECTURE` current actual size + root
   split + no `_render`. New `--section` argument validation `cli_parsing`, not
   `battar`. Remaining large blocks measured currently `_main_single`,
   `_diff_snapshot`, `_build_elf_rop_chain`, `_attempt_offset_once`,
   `show_summary`, `_main_batch`, not pasted 151/120; left. No extraction.
