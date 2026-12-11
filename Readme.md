# BattaR — Binary Reconnaissance Toolkit

**BattaR** is a static-first ELF and PE analysis toolkit. It reports observed
structure, imports/exports, sections, strings, entropy, protection flags,
packer/protector heuristics, gadgets, capability matches, and exploitation
*possibilities*. Heuristics are not confirmed vulnerabilities. No external tool
or optional parser is required for the core package.

The original long-form README is preserved verbatim at
[`docs/LEGACY_README.md`](docs/LEGACY_README.md); historical claims there do not
override this reference, current code, or test evidence.

## Requirements

- Python **3.10+**.
- Optional `elf` extra: `pwntools`.
- Optional `pe` extra: `pefile`.
- Optional read-only external tools, discovered on `PATH` when present:
  `diec`/`die`, `capa`, `ROPgadget`, `ropper`, and `file`.
- Development extra: `pytest`, `pytest-cov`, `pytest-timeout`, `jsonschema`.

Missing optional tools produce a clear `MissingDependencyError` where a requested
format parser is required, or are skipped/fail soft where an integration is
explicitly best-effort. Analysis stages that are not requested do not run.

## Installation

```bash
python -m pip install .
python -m pip install '.[elf]' '.[pe]'
python -m pip install '.[dev]'
python -m pip install '.[elf,pe,dev]'
```

Installed console command:

```bash
battar /path/to/binary
```

Repository-root compatibility entry point:

```bash
python battar.py /path/to/binary
```

Only ELF and PE inputs are supported. `detect_filetype` recognizes ELF magic
and `MZ`, but `pefile` still rejects malformed PE data. Unsupported input,
malformed input, missing dependencies, permission errors, and partial per-stage
failures retain their existing error/partial-output behavior. Error types include
`UnsupportedFormatError`, `MalformedBinaryError`, `MissingDependencyError`, and
`AnalysisError`.

## CLI

```bash
battar binary
battar binary --section entropy packer dangerous interesting
battar binary --section functions symbols plt got --limit 20
battar binary --all --min-len 8
battar binary --json
battar binary --json --section entropy packer
battar binary --yara-rules rules/                  # optional YARA matching
battar firmware.bin --extract-embedded out/        # optional binwalk extraction
battar binary --report html report.html            # self-contained HTML from same summary + findings
battar sample.elf --section exploit --libc-db libc.json --libc-leak puts=0x7f...  # offline local libc match
battar binary --section unpack                     # optional UPX on a copy; unsupported packers refused
battar diff original.elf patched.elf --json          # structural + name-matched byte diff
battar --batch "samples/*.bin" --json              # one JSON object per file
battar --batch samples/ --json                     # recursive directory scan
```

Sections: `build`, `packer`, `entropy`, `functions`, `symbols`, `plt`, `got`,
`sections`, `imports`, `exports`, `strings`, `interesting`, `dangerous`,
`exploit`, `gadgets`. With no `--section`, all sections run. `--all` disables
truncation; `--limit` controls per-listing output. `--min-len` affects strings.
Additive pure-static sections: `disasm`, `xrefs`, `callgraph`. `format-string`
additive printf-family call-site analysis + varargs-position output (`%N$p`,
`%1$p`, `%2$p`, ...; which argument supplies `format`; observed `lea` source
incl. `[rbp-N]`, RIP-relative, absolute, unknown); numeric `N` isn't invented
without runtime marker evidence. `rop-chain`. `unpack` optional allow-listed
UPX-on-copy + named refusal for unsupported packers; originals untouched; no
target execution; see `docs/SAFETY`. `disasm` uses
optional Capstone x86-32/x86-64 disassembly; `xrefs` reports observed call,
jump, memory, string, and data references matched to scanned address-mapped
strings; `callgraph` reports statically observed caller→callee edges plus known
internal/external targets. `xrefs`/`callgraph` are incomplete (indirect calls,
relocations, obfuscation, shared-library internals, malformed/truncated bytes,
stripped symbol gaps); stripped/malformed binaries mark function boundaries as
heuristic, not from symbols. No claim of full disassembly, runtime reachability,
or exploitation. Selecting these sections doesn't affect existing output when
not selected.

No rendering flag is added to the CLI. Existing rendering remains the default.
There is no silent flag rename or output reformat.

## Safety: static analysis vs authorized dynamic analysis

**Ordinary analysis never executes the analyzed target.** This includes ELF,
PE, rendering, JSON output, `render=true`, `render=false`, packer analysis,
gadget scans, string extraction, and read-only `file`, `diec`, `capa`,
`ROPgadget`, and `ropper` integrations. External analyzer programs inspect
bytes; they are not target execution. Arguments are passed as an argv array,
not through a shell. External calls are optional, bounded by timeouts, and
fail soft where integration behavior permits.

Dynamic execution is **not** enabled by `render`, `--all`, `--json`, generated
exploit output, or `--auto-offset` alone. The dynamic path requires all of:

1. `--section exploit`;
2. `--auto-offset`;
3. `--allow-target-execution`;
4. an explicitly authorized **isolated** target;
5. interactive TTY confirmation;
6. `_dynamic_environment_safe() == (True, [])`, including verified safe host
   preconditions; and
7. target-independent safety checks and cleanup.

Only then may `find_offset_dynamic` run target-derived code in a controlled
process. **Nothing is sandboxed.** A temporary directory is not a sandbox. The
caller remains responsible for isolation and authorization. `_DYNAMIC_AUTHORIZED`
is internal policy state, not authorization supplied by generated output or a
model. Never run this mode against untrusted targets, production systems, or
machines/accounts holding secrets.

Relevant invariants:

- `_DYNAMIC_AUTHORIZED` defaults to `False`.
- `_require_execution()` is checked immediately before target-derived spawn.
- No environment variable or legacy flag grants execution.
- `ExecutionRecord.sandboxed` remains `False`.
- `M2` authorization is not silently inherited by `render`, M5, M6, M7, M8,
  M9, or M10.

## Python API

### ELF

```python
from battar.formats.elf.analyzer import analyze_elf

summary = {}
analyze_elf("sample.elf", {"entropy", "packer"}, args, summary, render=True)
```

### PE

```python
from battar.formats.pe.analyzer import analyze_pe

summary = {}
analyze_pe("sample.exe", {"entropy", "packer"}, args, summary)
```

Compatibility re-exports remain available as `battar.analyze_elf` and
`battar.analyze_pe`. There is no `AnalysisResult` migration and no event bus.
Required `args` attributes for these APIs mirror CLI options (`all`, `limit`,
`min_len`, `auto_offset`, `auto_offset_timeout`, `allow_target_execution`, and
`json` where used); construct a simple namespace or CLI `args` object.

### Rendering checkpoint (M5)

`analyze_elf(..., render=True)` is the default. `render=true` byte-identical
legacy rendering + summary parity for extracted rendering paths.
`render=false` produces no output, skips rendering calls, and preserves
analysis + `summary`. `render=false` does not skip requested analysis, external
analysis, or dynamic-execution checks; it only skips rendering. Ordering,
truncation, generated output when `render=true`, malformed/partial-metadata
behavior, legacy JSON, and risk v1 remain unchanged.

The split rendering API remains per renderer (`analyze_X`, `render_X`, `show_X`
where extracted); `render=` is propagated. No full `AnalysisResult` rendering
rewrite occurred. PE rendering extraction is M6 format extraction, not an
implied rendering rewrite.

### Legacy JSON + risk v1

```python
from battar.reporting.legacy import (
    build_json_report,
    build_legacy_json,
    compute_risk_verdict,
)

report = build_json_report("sample.elf", summary)
score, verdict = compute_risk_verdict(summary)
```

`battar.build_json_report`, `battar.build_legacy_json`, and
`battar.compute_risk_verdict` compatibility re-exports remain. `--json` emits
the original legacy JSON shape. **Risk v1 scoring and output are not retuned.**
Schema versioning (`AnalysisResult.schema_version == "2.0.0"`) is separate from
legacy JSON output.

### Risk v2 (M8)

```python
from battar.risk_v2 import compute_risk_v2

risk = compute_risk_v2(summary, findings=[])
print(risk.to_json())
```

`compute_risk_v2` returns `RiskScore(engine="v2")`. Contributions are
transparent integer weights over supplied protection, packer, entropy, overlay,
TLS, signature-presence, capability, dangerous-API, exploitation, and typed
`Finding` evidence. Severity and confidence scale finding points; observed
evidence adds a small bonus. Scores are deterministic, non-mutating, capped at
100, and serializable. `UNKNOWN` / `INFO` add no invented risk. Limitations
include incomplete section coverage, heuristic-not-confirmed-vulnerability, and
signature-presence-not-validation. `compute_risk_verdict_v2` returns a
`(score, verdict)` tuple.

Risk v1 remains independently available. No CLI output is switched to v2.

### Integrations (M7)

```python
from battar.integrations import probe_optional_tools

results = probe_optional_tools()
for result in results:
    print(result.tool, result.available, result.metadata.get("executable"))
```

Each result is `ToolIntegrationResult`. `probe_optional_tools` uses executable
discovery only; it does not invoke tools, query versions, run targets, or prove
later invocation success. `run_diec`, `run_capa`, gadget fallbacks, and `file`
use read-only argv calls with closed stdin, bounded timeout, explicit
non-shell/non-check flags, safe empty output, and fail-soft/fail-closed behavior.
`run_diec` + `run_capa` return `None` when unavailable/unparseable.
`show_diec_result` + `show_capa` rendering is separately testable with
`render=true` / `render=false`. Optional tool output can be incomplete or schema-drifted; built-in
analysis remains.

### Format extraction (M5/M6)

ELF analysis is in `src/battar/formats/elf/analyzer.py`. PE analysis is in
`src/battar/formats/pe/analyzer.py`. Shared pure analysis remains in
`src/battar/analysis`. Rendering remains in the compatibility renderer module
and per-renderer extractions. Shared helpers are forwarded at call time;
rendering helpers are not called when `render=false`. Format-independent
analysis does not execute targets. ELF `_patch_elf_and_read_maps`,
`elf.libc`, and `elf.libs` are not accessed. PE `.NET` detection is
malformed-tolerant but not full CLR validation or CLR/metadata validation.

PE limitations: Authenticode `has_signature` means **presence only**, not
validity, chain-of-trust, signer identity, timestamp validity, or trust.
`pe_overlay_info` excludes documented known certificate/metadata cases but
has documented limitations; it does not prove no extra data. `pe_resource_scan`
excludes known benign compressed-image types; it does not prove completeness.
PE `exploit` does not apply Linux ret2system/ret2libc; PE `gadgets` does
not provide a universal Windows ROP scanner. PE-specific exploit/gadget output
is a structured limitation. PE resource/versioninfo/overlay/TLS/.NET findings
are heuristics, not confirmed exploitation.

## Package layout

```text
battar.py                         repository-root compatibility CLI + rendering
src/battar/cli.py                 installed console entry point
battar_root.py (wheel build output; not in source checkout)
src/battar/formats/elf/analyzer.py
src/battar/formats/pe/analyzer.py
src/battar/analysis/
src/battar/reporting/
src/battar/core/
src/battar/integrations.py
src/battar/risk_v2.py
scripts/capture_baseline.py
tests/
docs/
```

Packaging uses `setuptools` + `pyproject.toml`. The custom `build_py` hook
packages repository-root `battar.py` as `battar_root` inside wheels; the
installed `battar` console calls `battar_root.main(argv)`. Root
`battar.py` remains the compatibility entry point in source. `setup.py`
contains only packaging hooks. Built artifacts are generated, not source.

See [Architecture](docs/ARCHITECTURE.md),
[Integrations](docs/INTEGRATIONS.md), [Risk v2](docs/RISK_V2.md),
[Packaging](docs/PACKAGING.md), [Safety](docs/SAFETY.md), and
[Execution-path inventory](docs/execution-path-inventory.md).

## Tests + reproducible baseline

```bash
python -m pytest -q -p no:cacheprovider
python -m pytest -q -p no:cacheprovider tests/security
python scripts/capture_baseline.py
python scripts/capture_baseline.py --check
```

`capture_baseline` writes regenerated outputs; `--check` snapshots,
regenerates, restores working files, compares, and reports drift without
silently accepting output changes. Run `git diff` after recapture. Only
`provenance` may change for refactor commits; output drift must be explained.
Recapture must not be used to silence regressions. `capture_baseline`
regenerated baseline output must match on the verified platform; platform-only
drift is reported, not hidden. Fixtures are hash-protected.

`--check` is environment-aware: the JSON reports, risk scores, error paths and
CLI anchors are compared on every platform, while the byte-exact `cli/*.txt`
snapshots are compared only when the capture environment is identical
(Python/pwntools/pefile versions and `file` availability). A different
interpreter therefore prints `baseline matches (content); CLI snapshots not
compared, environment differs: ...` instead of failing; content drift still
exits 1. Floats in the compared content use a 1e-12 relative tolerance, because
whole-file entropy comes from the platform libm and differs in the last bits;
every other value is exact. Some interpreter-generated noise is collapsed on
both sides (argparse's `invalid choice` list quoting, which file placeholder
`normalize()` recorded, pwntools' terminal-setup preamble in checks).

When the capture environment differs, per-fixture `exploit` + `risk` (and the
top-level risk mirror) are compared by the test suite instead of verbatim here:
which concrete exploit is found, and which risk points follow, vary with libc
and gadget discovery per platform. `tests/integration/test_golden.py` strips
`exploit` + `risk`, checks exploit shape and `strategy`, checks risk with
exploit-strategy compensation, and compares everything else exactly; on the
capture host `--check` keeps nothing back.

Packaging check:

```bash
python -m pip wheel . --no-build-isolation --no-deps -w dist
```

Clean-wheel checks should install into a fresh virtual environment with
`pip install --no-deps`, run `battar --help`, and import `battar.integrations`
and `battar.risk_v2`. Build artifacts must be removed before committing.

Continuous integration: [`.github/workflows/ci.yml`](.github/workflows/ci.yml)
runs the same gates (compile, full suite, baseline `--check`) on Linux and
Windows plus a wheel build with a clean-venv smoke test. No CI run is claimed as
passing until it has actually been observed in the Actions tab.

Diagnostics: fail-soft optional integrations log at `DEBUG` on the `battar`
logger and are silent by default. Set `BATTAR_DEBUG=1` to write those messages
to stderr (stdout stays clean for `--json`); see
[`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md#diagnostics).

## Original readme

No original content was removed. The complete previous 672-line readme is
preserved at [`docs/LEGACY_README.md`](docs/LEGACY_README.md); any historical
claims in it are not assertions of current tested behavior.

## License

BattaR is released under the [MIT License](LICENSE). The verbatim license text
is in [`LICENSE`](LICENSE); `pyproject.toml` `license = "MIT"`.
Historical materials under `docs/LEGACY_README.md` are preserved verbatim and
don't alter the current licence choice.
