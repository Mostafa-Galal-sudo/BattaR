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

### Static unpacking (opt-in `unpack`)

Only allow-listed packers with known reversible, non-code-executing transforms.
Currently `UPX` only, using optional `upx`; `STATIC_UNPACKERS`. `upx -d` runs
against a private copy in a private temp directory (`0700`); original input is
never modified, in place, or named to `upx`. Argv array, `shell=false`, closed
stdin, bounded timeout, `check=false`; absence/failure degrades; original +
output paths shown on success. Success means `upx` returned 0 + output exists,
not semantic proof the dump is complete/correct; verify independently. `stderr`,
`stdout`, `returncode`, `success`, `attempted`, `reason`, `unpacked_path`; no
false `attempted`. Generated output isn't run. No network. No other packer.

Unsupported detected packer/protector gets named refusal, not silence:
`Protector detected: <name>. Static unpacking not supported for this packer —
it requires running the sample to recover the original code. Use a dedicated
dynamic-unpacking workflow (e.g. Scylla, PE-sieve) in an isolated, disposable
VM.` The suggested external dynamic workflow is informational only and was not
run; it must remain separately authorized in a disposable lab. No matching
packer -> `No packer/protector detected; nothing to unpack.`

**Generic unpacking remains out of scope.** Arbitrary unknown packers can't be
statically recovered; original-entry-point + memory dumping requires running
target. VMProtect, Themida, Enigma, custom crypters, VM-based protectors,
every VM protector, emulation (Unicorn), packer-stub execution, best-effort
unknown-packer fallback aren't supported statically or dynamically by this
feature. Suggested Scylla/PE-sieve tools are not invoked or added. External
`upx` itself may have its own risks; use reputable versions in an isolated
analysis environment. No change to any dynamic-execution gate; `unpack` doesn't
grant `_DYNAMIC_AUTHORIZED`. Static unpacking is decompression-only, never
execution.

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
interactive TTY confirmation when interactive (non-interactive runs rely on the explicit flag)
_dynamic_permitted(args)
_dynamic_environment_safe(work) == (True, [])
_dynamic_policy_version / _DYNAMIC_POLICY_VERSION recorded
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
physical targets or production systems. `_DYNAMIC_AUTHORIZED` is granted only
inside `find_offset_dynamic`, after all gates; `_confirm_dynamic_tty()` returns
true immediately for non-interactive runs because `--allow-target-execution`
was already checked; interactive runs require a TTY `y`/`yes`.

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
See `docs/execution-path-inventory.md` + `docs/security.md` (pointer).

## Verified enforcement

`tests/security/test_zero_execution.py` + `tests/conftest.py` +
`tests/guards/sitecustomize.py`. The child-process guard **detects execution
attempts**, not only successful execution, across
`subprocess.{Popen,run,call,check_output,check_call}`,
`os.{system,exec*,spawn*,posix_spawn,fork,forkpty}`, pwntools `process`,
`pwnlib.elf.elf.process`, `_patch_elf_and_read_maps`. No real target is
executed in tests. `_DYNAMIC_AUTHORIZED` stays `False` outside separately
gated dynamic tests. Child processes are `close()`d; temporary working dirs +
core files are removed best-effort; `_DYNAMIC_AUTHORIZED` is restored.

## Platform checks

### Linux (`_dynamic_environment_safe`, `os.name != 'nt'`)

Reads `/proc/sys/kernel/core_pattern`. Refuses if: unreadable; **piped to a
handler** (`|...`, e.g. `systemd-coredump`, `apport`, `abrtd`); absolute
pattern whose directory doesn't exist / isn't writable / isn't traversable;
relative pattern without a verified private working dir; working dir not
private `0700`/not writable; POSIX `resource` unavailable. Reads `RLIMIT_*`
and applies `RLIMIT_CORE/FSIZE/CPU/AS/NOFILE`. **Not verified as a sandbox.**
Unit tests use mocked `core_pattern`/paths/rlimits; real Linux kernel
verification is separately recorded only when a real kernel run exists.

### Windows

`_dynamic_environment_safe()` returns `(False, [...Windows...])`. BattaR
**refuses dynamic execution on Windows** because it cannot establish POSIX
resource limits + core-pattern handling. No claim of equivalent isolation.
On Windows `--auto-offset` is checked by argparse but dynamic execution is
refused by policy; Windows-native dynamic execution was never proven.

### Structured errors

`UnsupportedFormatError`, `MalformedBinaryError`, `MissingDependencyError`,
`AnalysisError`, `IntegrationError`, `DynamicExecutionRefused`,
`BattaRFileNotFound`, `BattaRPermissionError`, `BattaRError`.

JSON error shape is `{"error": <string>, "error_type": ..., "error_code": ...}`;
no terminal noise on the JSON path; legacy `error` key is kept. Valid JSON
only. Exit `0` success; `1` analysis/format/missing/permission/dependency
failure; `2` argparse. Unrelated `SystemExit` is not re-labelled
"unsupported format"; `UnsupportedFormatError` only for a genuinely unsupported
container; `MalformedBinaryError` for a corrupt supported one. Risk v1 and
legacy JSON are unchanged; ordinary output/rendering, PE limitations,
signature presence vs validity, and static-execution safeguards are not
silently changed.
