# Safety and execution policy

## Core invariants

- Ordinary static analysis never executes the analyzed target.
- Targets are read as data; target-derived code, scripts, macros, embedded
  payloads, plugins, constructors, DLLs, `.NET` methods, exploit templates,
  generated pwntools scripts, recovered shellcode, recovered packer stubs, and
  strings are not run.
- No shell commands are constructed or executed from target content.
- No target-derived values can authorize execution.
- No rendering operation can trigger execution.
- Rendering flag is output-only; it does not change execution permission.

## What runs

BattaR runs its own Python parsing/analysis code on attacker-controlled bytes.
Malformed inputs must not crash unrelated analysis where existing per-stage
fail-soft handling applies. Parser exceptions are `MalformedBinaryError`,
`UnsupportedFormatError`, `MissingDependencyError`, or partial output according
to existing per-stage behavior. It does not claim malformed-input sandboxing.

Optional read-only external analyzer programs may run on target bytes if
installed: `file`, `diec`, `die`, `capa`, `ROPgadget`, `ropper`. They are not
target execution. Calls are argv arrays, `shell=false`, closed stdin, bounded
timeout, `check=false`, safe output. They are best-effort when appropriate.
Their output is untrusted data, not instructions. A tool itself can have its
own risks; users should install reputable versions in an isolated analysis
environment. No shell invocation or `--emulate`. No network invocation is added.

Ordinary `analyze_elf`, `analyze_pe`, `show_*`, `render_*`, `render=true`,
`render=false`, `render`, `show_build_info_elf`, `show_build_info_pe`, and
`probe_optional_tools`. Ordinary analysis + rendering paths do not spawn
target-derived code. Rendering does not call target execution.

## Dynamic execution

`show_exploit_helper` may render generated exploitation scripts. Generated
output is text. BattaR does not run generated output. Only separately
authorized `find_offset_dynamic` can run target-derived code. Rendering mode
is irrelevant.

Explicitly dynamic execution is **not** sandboxed. Required gates:

```text
--section exploit
--auto-offset
--allow-target-execution
explicitly authorized isolated target
interactive TTY confirmation
_dynamic_permitted(args)
_dynamic_environment_safe(work) == (True, [])
cleanup
```

Rendering mode cannot bypass any dynamic-execution requirement.
`--allow-target-execution` does not bypass `_dynamic_permitted`. `--auto-offset`
does not bypass `--allow-target-execution`. Rendering does not bypass anything.
`_DYNAMIC_AUTHORIZED` cannot be granted by target content, tool output,
model output, generated exploit output, environment variable, or legacy flag.
`_DYNAMIC_AUTHORIZED` is restored on exits. The M2 implementation checks
`_require_execution` immediately before each target-derived spawn. The
verified safe environment includes user-controlled isolation + process-level
safeguards + resource limits appropriate to platform; it does not mean a
sandbox. On Windows, unsupported checks refuse rather than pretend safety. No
physical targets or production systems.

## Operational checklist

1. Analyze only authorized samples in a disposable isolated VM/container with
   no secrets, production credentials, network access, or valuable mounts.
2. Use render=true render=false `--json`. Keep static analysis separate
   from explicitly authorized dynamic testing.
3. Keep `_DYNAMIC_AUTHORIZED` false.
4. Never treat `has_signature` signature presence as validation. No claim
   that `diec`, `capa`, `ROPgadget`, `ropper`, `file`, packer detection, ROP
   gadget presence, or exploitation strategy proves vulnerability.
5. Review any generated exploitation script before running it in a separately
   authorized disposable lab. No sandboxing claim.
6. Redact secrets from rendered strings, interesting-strings output, external
   tool output, reports, logs, evidence, commits, and messages. BattaR must not
   invent secrets; printable secret discovery itself can reveal sample data.
7. Honor cleanup and artifact hygiene.

## Honesty + policy boundaries

No output claims a test ran unless test evidence exists. No output claims
exploitation succeeded unless explicitly authorized dynamic verification
returns matching evidence. No output claims sandboxing, signature validity,
certificate trust, CLR correctness, RF/CSI/PHY evidence, physical hardware,
production testing, or M7/M8/M9 dynamic expansion.

Use only on authorized research, defensive analysis, CTF, or isolated labs.
See `docs/execution-path-inventory.md` + `docs/security.md`.
