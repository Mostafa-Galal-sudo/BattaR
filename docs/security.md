# BattaR — security model (M2)

## Static analysis is static

Ordinary BattaR analysis **never executes the analyzed target**, directly or
indirectly. Every section, `--json`, `--all`, exploit, gadgets, ELF, PE.
**M0 finding fixed in M2:** `elf.libc`/`elf.libs` (pwntools) could execute a
patched copy of the target; those calls are removed. Pwntools library-resolved
data (`pop_rdi_libc_offset`, local-libc gadgets) is reported unavailable
rather than obtained unsafely.

Targets are treated as untrusted data; parsers read bytes; optional external
tools are invoked read-only via argv arrays, no shell; timeouts; failure is
structured and never silently downgrades security checks.

## Proving it (not just inspecting code)

`tests/security/test_zero_execution.py` + `tests/conftest.py` +
`tests/guards/sitecustomize.py`. The guard **detects execution attempts**, not
only successful execution, across `subprocess.{Popen,run,call,check_output,
check_call}`, `os.{system,exec*,spawn*,posix_spawn,fork,forkpty}`, pwntools
`process`, `pwnlib.elf.elf.process`, `_patch_elf_and_read_maps`. No real
target is executed in tests. `_DYNAMIC_AUTHORIZED` stays `False`. 

## Dynamic execution

Only `--auto-offset` combined with `--allow-target-execution`. Not
`--auto-offset` alone. Not any env var. Not any legacy flag.

Requirements before `_DYNAMIC_AUTHORIZED=True`:

1. explicit `--allow-target-execution`.
2. `args.auto_offset` (the requested dynamic analysis).
3. `_dynamic_environment_safe()` returns `(True, [])`.
4. `_confirm_dynamic_tty()` returns `True`: **interactive runs require a TTY
   `y/yes`**; non-interactive runs rely on the explicit flag.
5. `_DYNAMIC_POLICY_VERSION` recorded.

**No sandbox.** A temporary working directory is not isolation. `sandboxed`
is always `False`. `_DYNAMIC_AUTHORIZED` is restored. Child processes are
`close()`d; temp working dir + core files are removed best-effort. 

### Linux (`_dynamic_environment_safe`, `os.name != 'nt'`)

Reads `/proc/sys/kernel/core_pattern`. Refuses if: unreadable; **piped to a
handler** (`|...`, e.g. `systemd-coredump`, `apport`, `abrtd`); absolute
pattern whose directory doesn't exist / isn't writable / isn't traversable;
relative pattern without a verified private working dir; working dir not
private `0700`/not writable; POSIX `resource` unavailable. Reads `RLIMIT_*`
and applies `RLIMIT_CORE/FSIZE/CPU/AS/NOFILE`. **Not verified as a sandbox.**
**NOTE:** this milestone implements + unit-tests the Linux checks (including
mocked `core_pattern`/paths/rlimits); **real Linux kernel verification was
NOT performed in this session (Windows host; no WSL/Linux VM reachable).**

### Windows

`_dynamic_environment_safe()` returns `(False, [...Windows...])`. BattaR
**refuses dynamic execution on Windows** because it cannot establish POSIX
resource limits + core-pattern handling. No claim of equivalent isolation.
(Windows-native `--auto-offset` was never proven; on Windows the flag is
still honored *formally* but dynamic execution is refused by policy.) 

## Limitations

- No real isolation boundary (no namespace/seccomp/chroot/container). 
  `--allow-target-execution` means *you* accept that running a malicious
  target can do anything the OS user can do, plus read `/proc`, leave
  artifacts, etc. `sandboxed=false`.
- `_dynamic_environment_safe` checks are best-effort heuristics; absence of a
  reason doesn't prove safety on a given kernel.
- TTY confirmation is a speed bump, not a boundary.
- Signature presence (`has_signature`) ≠ signature validity (M6).
- `sandboxed=false` in all `ExecutionRecord`s. 
- Only `_DYNAMIC_AUTHORIZED` ordinary-analysis backstop; no syscall filtering.
- Linux dynamic execution not verified on a real Linux kernel in this session.

## Structured errors (M2)

`UnsupportedFormatError`, `MalformedBinaryError`, `MissingDependencyError`,
`AnalysisError`, `IntegrationError`, `DynamicExecutionRefused`,
`BattaRFileNotFound`, `BattaRPermissionError`, `BattaRError`. 

JSON error: `{"error": <string>, "error_type": ..., "error_code": ...}`.
Valid JSON only; no terminal noise on the JSON path. Legacy `error` key kept.
Exit `0` success; `1` analysis/format/missing/permission/dependency failure;
`2` argparse. **M0 defect fixed:** unrelated `SystemExit` no longer re-labels
everything "unsupported format". `UnsupportedFormatError` only for a genuinely
unsupported container; `MalformedBinaryError` for a corrupt supported one.

Risk v1 unchanged. Legacy JSON unchanged. See `docs/execution-path-inventory.md`.
