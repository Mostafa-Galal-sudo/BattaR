# Optional read-only integrations

## Static-only unpacking (`unpack`)

```bash
battar sample.elf --section unpack
battar sample.elf --section unpack --json
```

Additive; only explicit `unpack`. Reuses current packer/protector verdict;
internally requests `packer`. No output change without `unpack`. No target
execution, no emulation, no original modification. Current `STATIC_UNPACKERS`
only `UPX -> upx -d`. Optional `upx`; `shutil.which`. Copy in private temp dir
(`0700`); `upx -d COPY`, original untouched. Successful output `unpacked_path`
+ original + output + `returncode` + `stderr` + `stdout`; `success` only on
returncode0 + output exists; no claim complete/correct; no automatic cleanup on
success; `_cleanup_directory(temp_dir)` when inspection finished. Failed temp
cleaned; no output. Timeout `UNPACK_TIMEOUT=60`; argv no shell; closed stdin;
`check=false`; bounded; optional tool absent/failure doesn't affect other
analysis. No network; no package/binary install; no invented other packers.

Detected UPX + no `upx`: `attempted=false`, `success=false`, explicit reason;
UPX + tool + `run_static_unpack` called: `attempted=true`, `success=result`;
nonzero `returncode`, `stderr`, `stdout`, `success=false`, `unpacked_path=None`;
`None` from `run_static_unpack` `success=false`. Otherwise detected named
packer/protector `attempted=false`, `success=false`, `reason`. Structured
refusal named packer:
`Protector detected: <name>. Static unpacking not supported for this packer —
it requires running the sample to recover the original code. Use a dedicated
dynamic-unpacking workflow (e.g. Scylla, PE-sieve) in an isolated, disposable
VM.` No claim attempted; no name `No packer/protector detected; nothing to
unpack`. `unpack` JSON additive `attempted`, `success`, `name`, `packer`,
`format`, `unpacked_path`, `reason`, optional `returncode`, `stderr`, `stdout`,
`tool`, `temp_dir`. Terminal + `--json`. Risk v1 + legacy output + rendering +
schema unchanged; no risk v2 feed. Suggested dynamic tools not run.
Out of scope: generic unpacking, unknown packers, VMProtect, Themida, Enigma,
custom crypter, VM-based protector, emulation, OEP scanning, process injection,
debugging, runtime key recovery.

## Offline local libc identification + offset lookup (feature item 3)

Opt-in for `battar sample --section exploit`. No network, no target execution,
no bundled ruleset/version dataset, no probing of a live process. Supply a local
user dataset + at least one actual leaked runtime symbol address:

```bash
battar sample.elf --section exploit \
  --libc-db ./libc-db.json \
  --libc-leak puts=0x7f... \
  --libc-leak printf=0x7f...       # repeat; optional extra leaks improve match
```

`symbol=address` / `symbol:address`; addresses `int(..., 0)` incl hex; symbol
names case-insensitive; `__isoc99_`/`_IO_` prefixes normalized. Local JSON,
JSONL, or directory of `.json`/`.jsonl`. Schema per build: `name`, `version`,
`arch`, `bits`, `sha256`, `symbols` `{name: file_offset}`, optional `path`
(local read-only libc; relative paths resolve beside DB file), `extra` or
top-level `binsh_offset`, `pop_rdi_offset`, `pop_rsi_offset`, `pop_rdx_offset`,
`pop_rax_offset`, `syscall_offset`. `pop_rdi_libc_offset` alias accepted;
`binsh`, `bin_sh`, `binsh_address_offset`, `system`-style shorthand only read
when present, never invented. Directory JSON `builds`/`libraries` lists accepted.

Matching `match_libc`: `candidate_base = leaked_runtime_address -
symbol_file_offset`. Candidates require `candidate_base >= 0`. Multiple leaked
symbols vote; builds ranked by `score`, matching symbols listed; `unmatched`,
`total_leaks`, `ambiguous`, `ambiguous_top`, `candidate_count`, `match_type`,
`confidence`. One leak creates candidates but usually doesn't distinguish
versions; even shared relative symbol layout can remain `ambiguous`; no match
returns nothing; no offsets invented; missing optional fields render `not in
matching local dataset`. Single symbol matching doesn't confirm version.
Matching runtime base `libc_base` inferred from leaked addresses; all leaks must
come from the same libc instance/version; actual runtime version + exploit
reliability still need independent verification. A matching local build doesn't
prove target libc version; `sha256`/`arch`/`bits` are metadata unless separately
checked.

`resolve_libc_offsets`. **Strategy B** actual requirements + outputs:
`pop_rdi_libc_offset`, `system` offset, `leak_func` (`puts` if PLT `puts`, else
`printf`) offset, `binsh` inside matching libc (`binsh_offset`; fallback
`libc.search('/bin/sh')` remains when absent; `binsh_offset` can provide
runtime `/bin/sh` address when `libc_base` known); `libc_base`. Outputs
`system_offset`, `leak_symbol_offset`, `pop_rdi_libc_offset`, `binsh_offset`,
`POP_RDI_LIBC_OFFSET`, `SYSTEM_OFFSET`, `LEAK_SYMBOL_OFFSET`,
`BINSH_LIBC_OFFSET`. Built-in `_first_gadget_with_fallback` scan of target is
tried first; local match only fills `pop_rdi_libc_offset` when not found;
no claim external `ROPgadget`/ropper output verified. If match has
`pop_rdi_offset`, it's used. PIE/ASLR runtime base + measured `OFFSET` still
required; separate leak required if no `/bin/sh` in target. Strategy B generated
conditional rendering uses local matching offsets `SYSTEM_OFFSET`,
`LEAK_SYMBOL_OFFSET`, `BINSH_LIBC_OFFSET` when present; otherwise existing
`libc.symbols[...]`, `libc.search('/bin/sh')`, `libc.symbols['system']`.
**Strategy C** currently requires only `/bin/sh`, `pop_rax`, `pop_rdi`, `pop_rsi`,
`pop_rdx`, `syscall`, not libc `system`. Existing Strategy C uses `/bin/sh`
inside target; local match can supply `/bin/sh` in matching libc +
`binsh_offset`, `binsh_addr`, with runtime libc base inferred; `pop_rdi_offset`
aliases resolved; `pop_rax_offset`, `pop_rsi_offset`, `pop_rdx_offset`,
`syscall_offset`, `binsh_offset` reported when dataset supplies them. No extra
C-only generated chain is invented; match doesn't satisfy safety checks.
Without `--libc-db`, output and rendering are unchanged. Optional local-DB
absence/invalid data/no match logs + skips, doesn't fail unrelated analysis.
`render=false` silent.

## Diff mode between two binaries (feature item 7)

```bash
battar diff A B [--json]
```

Separate additive subcommand; single-file `battar <path>` unchanged. `A`/`B`
read independently read-only; no target execution, no shell, no optional tool;
no mutation. ELF + PE; unknown/malformed/truncated errors + `--json` error
shape + exit 1; missing two args argparse exit2; `file not found`. Output:
format old/new + changed; sections added/removed/matched; per-section metadata
`size`, `address`, `raw_size`, `raw_offset`, `virtual_size`, `characteristics`,
`entropy` when known + `content_changed`; imports added/removed/unchanged;
whole-file entropy old/new/delta; protections changed. Current protections:
ELF `nx`, `pie`, `canary`, `relro`, `stripped`, `fortify`; PE `aslr`, `dep`,
`cfg`, `high_entropy`, `no_seh`, `machine`. Existing per-format
`analyze_elf(render=false)` is reused; PE's `analyze_pe` rendering output is
captured + discarded because PE has no `render=false` kwarg. Both reuse
existing protections + overall entropy; no new detector.

**Byte-level diff restricted to name-matched sections.** Complete ordered
`changes` `{offset, old, new}` for every differing byte, plus insertion/removal
as `null`, `old_size`, `new_size`, `changed_count`, `unchanged_prefix`, old/new
section size; no output truncation; no claiming unchanged renamed section or
renamed-section match; added/removed section contents aren't diffed against a
guessed match; no section rename/move/content relocation inference; no diff
outside named sections; shifts within matching content are reported at actual
offsets. Both sides are independently collected; matching section name, not
similarity, is key. No whole-file binary diff outside sections; no claim patch
semantic equivalence, safety, vulnerability, signature trust, or exploitation.
Rendering prints same fields; terminal output isn't truncated by renderer.
`--json` prints complete result.

## Shareable HTML report (feature item 9)

```bash
battar sample.elf --report html report.html
```

Renders the **same `AnalysisResult` / `summary` + findings already computed**
for that invocation; it doesn't rerun analysis or target anything. One
self-contained `.html` file; embedded CSS only; no external scripts, styles,
fonts, images, links, network fetch; dynamic content HTML-escaped; sections
cover binary, risk, selected summary, findings + evidence + locations, coverage,
warnings, errors, execution record. Source printable secrets can appear in
findings; share carefully. Existing output/JSON/risk unaffected when not
requested. `--report html OUT.html`; `html` only; cannot combine with `--batch`;
no hidden upload. Honesty: heuristics aren't confirmed vulnerabilities; no
exploitation claims; no sandboxing claim. Python `render_html_report(result)`.

## Format-string offset auto-detection (feature item 4)

`battar sample --section format-string`. Finds observed `printf`, `fprintf`,
`sprintf`, `snprintf`, `vprintf`, `vfprintf`, `vsnprintf`, `printf_chk`,
`fprintf_chk`, `sprintf_chk`, `snprintf_chk`, `__*_chk` calls in scanned
instructions; reports call address + symbol + which argument supplies `format`
(`printf`:1/`rdi`, `fprintf`:2/`rsi`, `snprintf`:3/`rdx`, ...); `%N$p` vs
`%1$p`,`%2$p`,...; `format` isn't counted toward N; `%N$p` reads vararg N;
format argument precedes varargs. It checks preceding simple `lea` source in
the current block, including `[rbp-N]`, `[rsp±N]`, `[rip±N]`, absolute; output
marks stack disp NOT `%N$p` N. No numeric N claim without runtime marker
evidence. No attacker-control proof, no payload injection, no `%n`, no runtime
leak verification; indirect/wrapped/aliased calls can be missed. PE + ELF where
Capstone + format analyzer are available.

## Disassembly + xrefs + call graph (feature item 1)

New `--section disasm`, `--section xrefs`, `--section callgraph`. Optional
`python -m pip install '.[capstone]'` provides Capstone; without it, existing
analysis still works and these sections print `Unavailable`. x86-32/x86-64 only;
malformed/truncated/stripped binaries degrade; nothing here runs target code.
Evidence is observed Capstone instruction references, not proof of intent;
function boundaries are symbol-backed where shown or marked heuristic; indirect
calls, relocations, obfuscation, runtime targets, shared-library internals can
be missed. Stack reservations are frame adjustments, not proof of buffer size.

## Built-in analysis first

BattaR does not require external tools. Built-in parsers, entropy, strings,
packer, gadget, rendering, legacy JSON, risk v1, and risk v2 analysis continue
when every optional integration is absent. Required format-parser dependencies
are separate from best-effort add-ons.

## Discovery

```python
from battar.integrations import probe_optional_tools

for result in probe_optional_tools():
    print(result.tool, result.available, result.metadata.get("executable"))
```

Accepted optional tools:

| Tool | Purpose | Discovery names |
|---|---|---|
| Detect It Easy | format/linker/compiler/library/protector/packer hints | `diec`, `die` |
| capa | capability rules + ATT&CK/namespaces | `capa` |
| ROPgadget | ROP/JOP gadget discovery fallback | `ROPgadget` |
| ropper | ROP gadget discovery fallback | `ropper` |
| file | file type + ELF BuildID fallback | `file` |
| YARA | optional signature matching on read-only target bytes | `yara` |
| binwalk | embedded-data discovery + explicitly requested extraction | `binwalk` |
| UPX | allow-listed static unpacking on a private copy (not read-only against copy; original read-only) | `upx` |

Discovery uses `shutil.which`. It does not invoke a tool, check its version,
verify output schema, run target-derived code, or guarantee later success.
Each `ToolIntegrationResult` includes availability, discovered executable,
accepted names, capabilities, limitations, `version=None`, and
`version_checked=false`. Later invocations can time out, fail, or return
unparseable output. Tool availability is not proof of a finding. `render`
controls only rendering.

## `run_diec`

```python
from battar import run_diec

result = run_diec("sample.elf", timeout=20)
```

This invokes `diec -i <path>` or `die -i <path>`. Returns `None` when the tool
is absent, invocation fails, times out, output is empty, or output is unusable.
On output it returns `format`, `linker`, `compiler`, `libraries`, `protector`,
`packer`, `raw`, with `None`/empty fields where not reported. Recognized lines
include library, linker, protector, packer, and compiler entries according to
BattaR's parser. Third-party output is not proof of packer identity or safety.

## `run_yara` (feature item 5)

```python
from battar import run_yara

matches = run_yara("sample.exe", "rules/")
# None: yara absent, no local rules, scan failure
# []:  rules ran, no match
# [{"rule": ..., "rule_file": ..., "target": ...}, ...]
```

Recursively reads local `.yar` / `.yara` files under `rules_dir`; a single rule
file is accepted. No third-party ruleset is bundled, no network access occurs.
CLI `battar sample --yara-rules rules/`; when `yara` is installed it scans and
renders matching rule names/source files. Signature match presence is not proof
of safety, vulnerability, correctness, family attribution, or exploitation.

## `run_binwalk` (feature item 6)

```python
from battar import run_binwalk

entries = run_binwalk("firmware.bin")
# None: binwalk absent/failure; []: no findings; list[str]: raw output lines
```

CLI `battar firmware.bin --extract-embedded out/` passes `--extract` plus an
explicit output directory to `binwalk`; `run_binwalk(path, extract_dir=...)` has
the same shape. Carved files are created only for separate manual review; none
is executed by BattaR. No shell string; argv + closed stdin + bounded timeout;
failure/absence degrades without failing unrelated analysis.

## `run_capa`

```python
from battar import run_capa

result = run_capa("sample.elf", timeout=180)
```

This invokes `capa -j <path>`. It accepts a `rules` dictionary or discoverable
top-level rule dictionaries with `meta`. Returns `None` for absent tool,
invocation failure, timeout, empty output, invalid JSON, or unusable structure.
Returns a sorted list otherwise; empty match lists differ from `None`. Each
match contains `name`, `namespace`, `attack`, and values may be incomplete.
Schema drift is tolerated, not invented. `show_capa(render=...)` controls only
rendering. Recognized matches are not confirmed vulnerabilities.

## Gadgets

The external gadget dump runs, at most once per cached binary path,
`ROPgadget --binary <path> --depth 6` if available, or otherwise
`ropper --file <path> --nocolor`. It parses emitted lines, normalizes instruction
separators, sorts/deduplicates addresses, caches results, and returns an empty
dictionary on failure. Local byte-scan results take precedence; external
fallback runs only when local results lack a requested gadget. ROPgadget and
ropper do not execute target code. `ropper` is not called with `--emulate`.
Fallback is limited to requested gadgets, not a universal exploit generator.
Rendering is skipped when `render=false`.

## `file`

- `get_file_info` uses `file <path>`; missing tool, OS error, timeout, empty
  output, or malformed output do not prevent local size/path output. Type output
  degrades with an explanatory value. Format analysis uses magic + parser, not
  `file` `Type` may vary by `file` version/platform in rendering.
- `analyze_build_info_elf` uses `file <path>` best-effort to recover ELF
  BuildID; absent output means `build_id=None`, other `.comment` compiler
  info remains. Requested analysis runs when rendering is disabled.
- `pe_is_dotnet` has CLR-directory + `file` fallback + malformed
  tolerance. It is not full CLR validation.

## Diagnostics

Every fail-soft branch above degrades instead of failing the run, and each one
now logs at `DEBUG` on the `battar` logger with the original traceback
(`exc_info`). Logging is never configured by the toolkit itself, so a normal run
is completely silent. To see why an optional integration degraded:

```bash
BATTAR_DEBUG=1 python battar.py sample.elf
```

On PowerShell:

```powershell
$env:BATTAR_DEBUG = "1"; python battar.py sample.elf; Remove-Item Env:BATTAR_DEBUG
```

`BATTAR_DEBUG` configures `DEBUG` logging on **stderr** only, so `--json` on
stdout stays a pure document. A tool being absent (`shutil.which` returns
nothing) is a normal fallback, not an error, and is not logged.

## Execution + output boundaries

All external analyzer calls use argument vectors, not shell strings; target
paths are single arguments; `stdin` is closed; `check=false`; `shell=false`;
timeouts are bounded; output handling is safe; decoding replacement is used
where applicable. `capture_output=true` is used. External
stdout/stderr are data, never instructions. No external output can authorize
target execution. `_DYNAMIC_AUTHORIZED` no.

No `os.system`, `os.exec`, `os.spawn`, `os.posix_spawn`, `os.fork`, `os.forkpty`,
`subprocess.Popen` target runs, shell invocation, or target-derived code
execution are added. Separately gated M2 dynamic analysis is unrelated to
optional read-only analysis tools.
