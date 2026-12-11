# BattaR static unpacking support plan

Status: **approved for implementation**; user selected continue with this
proposed plan. Additive on top of `plan.md` (hardening) and `feature-plan.md`
(10-item expansion). Scope intentionally narrow: **static-only** unpacking for
packers genuinely reversible without running target; explicit not silent
refusal for every packer BattaR can't unpack.

## Scope

**Not generic unpacking.** Arbitrary unknown packers require runtime discovery
of Original Entry Point + memory dumping. External Scylla/PE-sieve/Moneta/
x64dbg workflows run target; not acceptable. No generated generic fallback.

Add static decompression where transform known/reversible/non-code-executing;
start **UPX only**; other packers only after separate cited review. Honest
structured refusal names detected packer + reason + safe separately authorized
isolated dynamic-unpacking workflow. No item3 `libc_db` interaction; no dynamic
execution touched.

## Invariants

- No target-derived code executed. No spawn/debug/inject/emulate target; no VM
  protectors; no emulation (Unicorn); no best-effort heuristic unpacking; no
  hidden corrupted "success". No packer stub execution.
- No changes `_DYNAMIC_AUTHORIZED`, `_require_execution`, M2 gates.
- Optional `upx` read-only external tool argv `["upx","-d",copy]`, `shell=False`,
  `check=False`, closed stdin, bounded timeout, fail-soft. Tool reads/writes
  copied target bytes; output trust untrusted. Absence doesn't break unrelated.
- Original input not modified; copy in private temp directory (`0700`); output
  copy only; original + output paths printed; no network.
- Success requires tool return code 0, not merely no exception. `stderr`, `stdout`,
  `returncode`, `success`, `attempted`, `reason`, `tool`, `unpacked_path`.
  Failure doesn't claim complete/correct dump. Underlying output untrusted.

## Items

| # | Item | Deliverable | Acceptance |
|---|------|-------------|------------|
| 1 | Statically unpackable allow-list | `analysis/unpacking.py`, `STATIC_UNPACKERS = {"UPX": ("upx", ["-d"])}`, plus `UNPACK_TIMEOUT`, `canonical_packer_name`; plain documented table; adding entries requires cited static transform + security review | UPX only; no invented other packers |
| 2 | `run_static_unpack(path, packer_name)` | Resolve `shutil.which`, copy input to private temp, run allow-listed command against copy, return `unpacked_path`, `tool`, `returncode`, `stderr`, `success`, `temp_dir` or `None` on unavailable/copy failure; `stdout`; `reason`. Unit tests absent/success/nonzero/timeout + no test reads/writes original | Completed invocation returns returncode/stderr; nonzero `unpacked_path=None`, `success=False`; original unchanged; timeout/absent `None` or explicit failed result; copy output cleaned only on early failure; caller can inspect successful output; no auto-delete on success; input extension preserved. |
| 3 | `--section unpack` | Additive `CLI_SECTIONS`, not `ALL_SECTIONS`. `_main_single` requests `packer` internally when `unpack`, renders. Run only if detected packer/protector name canonical-matches allow-list. Otherwise refusal. No unpack when no packer. Output temp original untouched. | UPX sample + `upx` -> copy passed to `upx -d`; non-allow-listed named packer refusal no action; original never in-place; `render=false`. |
| 4 | Structured refusal + JSON | `render_unpack`, `unpack_result`. Named `Protector detected: <name>. Static unpacking not supported for this packer — it requires running the sample to recover the original code. Use a dedicated dynamic-unpacking workflow (e.g. Scylla, PE-sieve) in an isolated, disposable VM.`; `attempted=false`, `reason`, `packer`, `name`. No name -> `No packer/protector detected; nothing to unpack`, `attempted=false`. Supported but unavailable/failed no false success. Both terminal + `--json` `unpack`. | `attempted=false` unsupported/no match; supported `attempted` accurately reflects `run_static_unpack` called + tool availability; never implies action; no matching protector silently skipped. |
| 5 | Legacy JSON / risk untouched | `unpack` additive metadata only with explicit section. Not read by risk v1. No risk v2 feeding (or only zero-weight informational if later, not required). Existing legacy `build_legacy_json_from_result`, keys + `rendering`; risk outputs unchanged. Baseline unaffected without `unpack`. | Full baseline + all tests; existing output byte-identical; no `risk_schema` new keys; no invented findings. |
| 6 | Docs | `docs/SAFETY.md` short static-unpacking paragraph; `docs/INTEGRATIONS` `upx`, command + safety + failure + output + refusal + not generic; `Readme`, `docs`, `docs/PACKAGING` optional `upx`, no installer bundled; `feature` plan link. | CSP/links/docs tests; safety says decompression only + never execution + out-of-scope + why. |

## Non-goals reiterated

No VMProtect, Themida, Enigma, custom crypter, VM-based protector, static or
dynamic. No process spawning/debugging/injection; no `process`, `gdb`, `strace`,
`ltrace`, `Scylla`, `PE-sieve`, `Moneta`, `upx` against original; no target
execution even time-boxed. No arbitrary unknown packer detection new logic;
reuse current packer verdict. No `render` output mutation. No change rendering
policy. 

## Verification

Unit + full suite + baseline + compile + diff check + CI. No real UPX in tests;
mock external `shutil.which`, `subprocess.run`, copy; verify argv exactly
`[exe,"-d",copied_path]`; no shell/closed stdin/timeout/check; original
unchanged; output copied path; returncode/stderr propagation; no execution
guard violations. Golden separate `unpack`.
