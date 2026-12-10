# BattaR feature expansion plan (10 items)

Status: **approved for implementation**. User selected “implement all in suggested order.”
This plan is additive on top of the completed post-M10 hardening plan
(`plan.md`, items 1–15). It does not touch the hardening items; it adds new
static capability. Target audience: CTF pwn, bug bounty / pentest internship
work, and malware triage, on a public open-source tool used by others besides
the author.

## Non-negotiable invariants (unchanged from `plan.md`)

- Static analysis never executes target-derived code. Every feature below is
  pure static analysis (disassembly of bytes, string/signature matching,
  file diffing); nothing here spawns the target.
- `_DYNAMIC_AUTHORIZED` / `_require_execution()` gates stay the sole path to
  execution; no new feature creates a second path.
- Optional tools/libraries (capstone, binwalk, yara) stay optional: absent ->
  graceful degradation, never a hard failure of unrelated analysis.
- Terminal output, exit codes, legacy JSON, and risk v1 stay byte-compatible
  unless a section is explicitly opted into (new `--section` values only).
- No claim of a finding without the evidence that produced it (same honesty
  rule as `docs/SAFETY.md`).

## Item table

| # | Feature | Why (from user intent) | Core deliverable | Depends on |
|---|---------|------------------------|-------------------|------------|
| 1 | Static disassembly + xref + call-graph layer | Replace manual Ghidra/IDA lookups for “who calls this”, “who uses this string”, “how big is this buffer” | `analysis/disasm.py` (capstone wrapper, pure), `formats/{elf,pe}/cfg.py` (function boundaries, call graph, xrefs), new `--section disasm/xrefs/callgraph` | capstone (optional; streamed/listed dependency only if verified) |
| 2 | ROP chain auto-builder | `--section gadgets` only lists gadgets; CTF use wants a usable chain, not raw material | Given a goal (`system("/bin/sh")`, `execve`, `orw`) and the gadgets already found, emit an ordered chain + generated pwntools script | Item 1 for gadget reachability validation |
| 3 | Auto libc identification + local offset lookup | Exploit helper is used continuously; libc-version identification after a leak is the recurring manual step | Local libc-database-style lookup (bundled or user-supplied dataset, no network call) matching leaked symbol addresses to a libc build, then resolving the offsets strategy B/C already need | Independent; strengthens strategies B/C in `show_exploit_helper` |
| 4 | Format-string offset auto-detection | Current `printf` flag is a static severity label with no position data | From the disasm layer: walk the call site, resolve which stack slot holds the attacker buffer relative to the varargs position, report the `%N$p` offset | Item 1 |
| 5 | YARA rule matching | Confirmed interest; complements `capa` (capability-detection) with signature-based detection for malware triage | Optional `run_yara(path, rules_dir)` following `run_diec`/`run_capa` (argv, timeout, closed stdin, fail-soft, `None` on absence); bundles no third-party ruleset, accepts `--yara-rules PATH` | None |
| 6 | `binwalk` integration for embedded data extraction | `pe_overlay_info`/`pe_resource_scan` only report presence; extraction currently happens in a separate tool | Optional `run_binwalk(path)` (same fail-soft integration pattern), `--extract-embedded DIR` to materialize carved files for separate manual review | None |
| 7 | Diff mode between two binaries | Malware triage (packed vs. unpacked) and CTF (patched vs. original) | `battar diff A B` subcommand: structural diff (sections, imports, entropy, protections) plus byte-level diff restricted to matched sections | None; reuses existing per-format analyzers on each file independently |
| 8 | Batch mode over a directory/glob | Pentest/internship datasets with many samples | `--batch GLOB --json` streams one JSON object per file (or an aggregate array) with existing per-file analysis; no new analysis, only a driver over existing pipeline | None |
| 9 | Shareable HTML report | Output needs to go beyond terminal/raw JSON for reports and portfolio use | `--report html OUT.html` renders same `summary`/findings already computed into one self-contained page (no external asset fetch) | Benefits from item 1 xrefs but works without it |
| 10 | Analyzer plugin system | Public/open-source: community adds detectors without touching core | Documented entry-point contract (`register(analysis_name, pure_fn)`) hooking existing `--section`; no first-party plugins beyond built-ins | Items 1–9 first |

## Suggested execution order (approved)

1. Batch 1 (independent): 5, 6, 8.
2. Batch 2 (foundation): 1.
3. Batch 3 (built on item 1): 2, 4, 9.
4. Batch 4 (independent): 3, 7.
5. Batch 5 (last): 10.

## Verification per milestone

- Unit tests for changed module; full `python -m pytest -q -p no:cacheprovider`.
- `python scripts/capture_baseline.py --check`.
- `python -m compileall -q battar.py src`.
- `git diff --check`.
- No target execution; no network calls; no optional tool invocation in tests.
- Additive CLI only; existing single-file `battar <path>` and all existing
  outputs remain byte-compatible. Regenerate baseline only when an *existing*
  output changes; it doesn't. New `--section` outputs get their own
  characterization tests. Commit + push + watch CI for each milestone.
