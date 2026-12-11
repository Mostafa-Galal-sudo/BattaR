<div align="center">

<img src="assets/banner.svg" alt="BattaR" width="760">

<h3>Static-first recon and exploit-assist for ELF and PE binaries.</h3>
<p><em>One tool, one pipeline — a decompiler is the only thing you should still need to open.</em></p>

<a href="https://github.com/Mostafa-Galal-sudo/BattaR/actions"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Mostafa-Galal-sudo/BattaR/ci.yml?branch=main&style=for-the-badge&label=CI&labelColor=050202&color=8b0000"></a>
<img alt="Python" src="https://img.shields.io/badge/PYTHON-3.10+-050202?style=for-the-badge&labelColor=050202&color=8b0000&logo=python&logoColor=ff2b2b">
<img alt="License" src="https://img.shields.io/badge/LICENSE-MIT-050202?style=for-the-badge&labelColor=050202&color=8b0000">
<img alt="Execution" src="https://img.shields.io/badge/TARGET%20EXECUTION-NEVER%20BY%20DEFAULT-050202?style=for-the-badge&labelColor=050202&color=ff2b2b">

<br><br>

<img src="assets/demo.gif" alt="BattaR demo" width="860">

</div>

<br>

<img src="assets/divider.svg" width="100%" alt="">

## Why BattaR

Most CTF/pwn recon means opening five tools and copying results by hand:
`checksec` for protections, `diec` for the packer, `ROPgadget` for gadgets,
`pwninit`/`libc-database` for the libc offsets, and a decompiler just to see
who calls what. BattaR runs all of that as **one pipeline** and adds its own
static disassembly layer — function boundaries, call graph, cross-references —
so the decompiler is the one thing left to open.

<p align="center"><img src="assets/pipeline.svg" width="900" alt="BattaR pipeline: protections, packer, strings, disasm, gadgets, rop chain"></p>

It is built around one rule, enforced in code and in tests, not just in
prose:

> **Ordinary analysis never executes the binary it's looking at.**

Everything above — including gadget scanning and the ROP-chain builder —
reads bytes; it does not run them. The one exception (`--auto-offset`) is
opt-in, gated behind seven explicit checks, documented in full in
[`docs/SAFETY.md`](docs/SAFETY.md).

<img src="assets/divider.svg" width="100%" alt="">

## What it does

<table>
<tr><td width="30%"><b>🛡️ Protections</b></td><td>NX, PIE, canary, RELRO (ELF) · ASLR, DEP, CFG (PE)</td></tr>
<tr><td><b>📦 Packer / protector</b></td><td>Heuristic detection + optional <code>diec</code>/<code>capa</code>; <code>--section unpack</code> statically decompresses UPX on a copy — anything else is named and refused, never faked</td></tr>
<tr><td><b>🔎 Strings & dangerous APIs</b></td><td>Classified strings (keys, URLs, SQL, JWT…) and dangerous-call findings (<code>gets</code>, <code>strcpy</code>, <code>system</code>…) with severity</td></tr>
<tr><td><b>🧩 Static disassembly</b></td><td>Function boundaries, call graph, cross-references (<code>--section disasm xrefs callgraph</code>) via Capstone — no decompiler needed just to see "who calls what"</td></tr>
<tr><td><b>⚔️ Exploitation assist</b></td><td>Gadget search, an auto-built ROP chain for a stated goal, format-string offset detection, offline libc identification from a leaked address</td></tr>
<tr><td><b>🦠 Malware triage</b></td><td>Optional YARA matching, <code>binwalk</code> embedded-data extraction, entropy/packer analysis</td></tr>
<tr><td><b>🗂️ Workflow</b></td><td><code>diff</code> between two binaries, <code>--batch</code> over a directory/glob, a self-contained HTML report</td></tr>
<tr><td><b>📊 Risk scoring</b></td><td>A transparent, additive score (v2) built from inspectable evidence, alongside the original v1 score for compatibility</td></tr>
</table>

Every finding above is either confirmed from the bytes or labeled as a
heuristic — BattaR never upgrades a guess to a fact to make the output look
more complete.

<img src="assets/divider.svg" width="100%" alt="">

## Install

```bash
pip install '.[elf,pe]'          # pwntools + pefile
battar /path/to/binary
```

Optional, auto-detected on `PATH` if present — nothing required to run the
core tool: `diec`/`die`, `capa`, `ROPgadget`/`ropper`, `yara`, `binwalk`, `upx`.
Missing tools degrade gracefully; they never break unrelated analysis.

## Quick tour

```text
$ battar sample.elf                                    # full static recon
$ battar sample.elf --section disasm xrefs callgraph    # who calls what, no decompiler
$ battar sample.elf --section gadgets rop-chain          # gadgets, then a built chain
$ battar sample.elf --section exploit --libc-db libc.json --libc-leak puts=0x7f...
$ battar sample.exe --section unpack                     # UPX only; anything else named + refused
$ battar diff old.elf new.elf --json                     # what changed between two builds
$ battar --batch "samples/*.bin" --json                  # one JSON object per file
$ battar sample.elf --report html report.html            # a page you can actually send someone
```

<details>
<summary><b>Full flag reference, Python API, and documented limitations</b></summary>

<br>

Everything this page doesn't cover lives in [`docs/`](docs/README.md):
every `--section`, the Python API (`analyze_elf`/`analyze_pe`), legacy JSON,
risk v1/v2 internals, and every known limitation of each analyzer.

</details>

<img src="assets/divider.svg" width="100%" alt="">

## Where this sits next to other tools

BattaR doesn't replace `checksec`, `diec`, `ROPgadget`, or a decompiler — it
pipelines the first three and reduces how often you need the fourth, because
the disassembly layer already answers "who calls this" and "how big is that
buffer." Next to similar all-in-one tools —
[binsider](https://github.com/orhun/binsider) (ELF-only, exploration-focused)
and [binsec](https://github.com/ex0dus-0x/binsec) (ELF/PE/Mach-O, stops at
mitigation detection) — BattaR's focus is the exploit-dev side: gadgets → a
real chain → the libc offsets that chain needs, in one run.

## Safety, briefly

Static analysis — gadget scanning and ROP-chain building included — never
runs the target. The one path that does (`--auto-offset`) requires
`--section exploit`, `--allow-target-execution`, an interactive confirmation,
and a passing environment check, every time. There is no sandbox: you are
responsible for running it against an isolated, disposable target only.
Full details and the exact gate list: [`docs/SAFETY.md`](docs/SAFETY.md).

<img src="assets/divider.svg" width="100%" alt="">

## Development

```bash
pip install '.[elf,pe,dev]'
python -m pytest -q
python scripts/capture_baseline.py --check   # output-compatibility gate
```

CI runs the same checks on Linux and Windows:
[`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## Docs

| | |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | Layering, typed models, rendering pipeline |
| [Safety](docs/SAFETY.md) | The authoritative execution-safety policy |
| [Integrations](docs/INTEGRATIONS.md) | Every optional external tool and how it's called |
| [Risk v2](docs/RISK_V2.md) | The transparent scoring model |
| [Packaging](docs/PACKAGING.md) | How the wheel and compatibility entry point work |
| [Analyzer plugins](docs/PLUGINS.md) | Extending BattaR without touching core |
| [Full documentation index](docs/README.md) | Everything else |

<div align="center">

<img src="assets/divider.svg" width="100%" alt="">

**[MIT License](LICENSE)**

</div>
