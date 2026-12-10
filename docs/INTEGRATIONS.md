# Optional read-only integrations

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
