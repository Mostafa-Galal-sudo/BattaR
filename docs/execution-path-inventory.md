# BattaR — execution-path inventory (M2)

**Scope:** `battar.py` (current compatibility entry point, unmodified *structure*; M2 adds
policy + removes implicit execution). **Conclusion:** ordinary static analysis
has **zero target-execution attempts**; proven by `tests/security/`. Nothing in
this inventory is called on the static path.

## Hard invariant

- `_DYNAMIC_AUTHORIZED` defaults `False`.
- `_require_execution()` is called **immediately before** every spawn of
  target-derived code; it raises `DynamicExecutionRefused` unless
  `_DYNAMIC_AUTHORIZED` is `True`.
- `_DYNAMIC_AUTHORIZED` becomes `True` **only** inside
  `find_offset_dynamic(...)`/`show_exploit_helper`, after **all** of:
  `--allow-target-execution` (explicit), `_dynamic_environment_safe()==(True,[])`,
  `_confirm_dynamic_tty()==True`, and `args.auto_offset`. Restored on exit.
- No environment variable or legacy flag grants authorization.
- `sandboxed` is always `False`; a temp dir is not a sandbox.

## A. Spawns of the analyzed target (DYNAMIC only; gated)

| # | Entry point | API | Triggering CLI/section | Can execute target-derived code? | Mitigation |
|---|---|---|---|---|---|
| A1 | `_attempt_offset_once` (`_attempt_offset_once`, ~1173) | pwntools `process(elf.path, stderr=STDOUT)` | `show_exploit_helper` → `find_offset_dynamic`, only if `args.auto_offset` **and** `_dynamic_permitted_now` | **Yes** (target run with cyclic pattern; on a matching host, target-derived code/constructors can run) | `_require_execution()`; called only inside `find_offset_dynamic`; `_dynamic_permitted(...)`; `_dynamic_environment_safe()`; `_confirm_dynamic_tty`; controlled temp `cwd`; `_cleanup_dir`; `_DYNAMIC_AUTHORIZED` reset; `_record_execution`. **Not** a sandbox. |
| A2 | `find_offset_dynamic` | sets `_DYNAMIC_AUTHORIZED`, calls A1 | as A1 | via A1 | `dynamic_authorized=True`; `_dynamic_environment_safe()`; private temp dir; `os.chdir` + restore; `_cleanup_dir`. |
| A3 | `verify_strategy_a` | pwntools `process(elf.path, aslr=...)` | `show_exploit_helper`, only if `can_verify` | **Yes** (target run, attempt exploit) | `_require_execution()`; `can_verify = _dynamic_permitted_now and offset_value`; PIE/x86-64 checks; `_DYNAMIC_AUTHORIZED`. |
| A4 | `verify_strategy_b` | pwntools `process(elf.path)` | only if `can_verify` | **Yes** | as A3 |
| A5 | `verify_strategy_c` | pwntools `process(elf.path)` | only if `can_verify` | **Yes** | as A3 |
| A6 | `verify_strategy_d` | pwntools `process(elf.path, cwd=target_dir)` | only if `can_verify` | **Yes** | as A3 |

## B. Removed: implicit pwntools execution

| Path | Before | M2 |
|---|---|---|
| `show_exploit_helper` `libc = elf.libc` | pwntools `ELF.libc` → `ELF.libs` → `_patch_elf_and_read_maps()` patches shellcode into a **copy** of the target, `os.chmod(+x)`, `process(...)`. Target-derived code can run (`DT_NEEDED`, `.init_array`, `LD_PRELOAD`, relocations; see pwntools docstring). Triggered on `exploit` section + every `--json`. | **Removed.** `libc = None`; `pop_rdi_libc_offset=None`; "Local libc resolved" = No; never accessed. `exploit_strategy` does **not** depend on `elf.libc` (uses static `elf.plt`, `elf.symbols`, `elf.search`, byte gadgets) so strategy selection is unchanged. |
| `show_gadgets` `libc_for_gadgets = elf.libc` | same pwntools path on `gadgets` section + `--json` | **Removed.** `libc=None`. |
| `pwnlib.elf.elf.ELF._populate_libraries` / `_patch_elf_and_read_maps` / `ELF.libs` / `ELF.libc` | transitively spawns `process(temp_patched_copy)` | battar no longer calls these. (The test guard still blocks pwnlib `process` + `subprocess`.) |
| `_attempt_offset_once` corefile `p.corefile` | reads a corefile produced by the target run | only reached under A1; `pid` matching; `os.remove(core_path)`; `p.close()`. |

## C. External analyzer subprocesses (NOT target execution)

These run a **third-party analyzer program** on the target's bytes. The
target itself is not executed; arguments are passed as an argv array (no
shell); `shutil.which` gated; `timeout`; `try/except` (never fatal). Masked
in tests.

| # | API | Program | Trigger |
|---|---|---|---|
| C1 | `subprocess.run([exe,"-i",path])` `run_diec` | `diec`/`die` | `packer` + `entropy` |
| C2 | `subprocess.run([exe,"-j",path])` `run_capa` | `capa` | `packer` |
| C3 | `subprocess.run([rop_exe,"--binary",p,"--depth","6"])` `_external_gadget_dump` | `ROPgadget` | gadget/exploit fallback (local byte-scan first) |
| C4 | `subprocess.run([ropper_exe,"--file",p,"--nocolor"])` `_external_gadget_dump` | `ropper` | gadget/exploit fallback |
| C5 | `subprocess.run(["file",path])` `get_file_info` / `show_build_info_elf` / `pe_is_dotnet` | `file` | always / `build` / PE `.NET` fallback |
| C6 | (test-only) `tests/guards/sitecustomize.py` spawns nothing; it only *observes+blocks*. | | |

C3/C4: `ropper` is *not* invoked with `--emulate`; `ROPgadget` uses capstone.
M7 will harden integration. ROPgadget/ropper don't execute the target but are
themselves executables; M2 keeps them optional + test-masked.

## D. NOT execution (generated text / pure reads)

- `process(elf.path)`, `p=process(...)`, `ROPgadget`, `pwntools template`
  strings **printed** in exploit output for the user — never run.
- `elf.search`, `elf.symbols`, `elf.plt`, `elf.got`, `elf.iter_sections`,
  `sec.data()`, `pe.get_data`, `pe.sections`, `extract_strings`, `find_gadgets`
  — pure reads.
- `os.path.*`, `os.stat`, `os.chmod` (on a pwntools temp copy under A1/A2;
  not on the target in static analysis), `os.remove`/`shutil.rmtree`
  (cleanup), `tempfile`.
- No `os.system`, `os.exec*`, `os.spawn*`, `os.posix_spawn`, `os.fork`, or
  `os.forkpty` in `battar.py`.
- `subprocess.STDOUT` is a constant, not a spawn.

## E. `_EXECUTION_ENABLED` note

The M2 backstop is `_DYNAMIC_AUTHORIZED`. There is no `BATTAR_LEGACY_DYNAMIC`
or `BATTAR_ALLOW_TARGET_EXECUTION` env bypass; no legacy flag. 

## F. `--auto-offset` flow (dynamic only)

`args.auto_offset` **alone** → `_dynamic_permitted()==False` → prints refusal
+ `_record_execution(status="refused",...)`; **no spawn**. With
`--allow-target-execution` + `_dynamic_environment_safe()` + TTY confirm →
`_DYNAMIC_AUTHORIZED=True` for the `find_offset_dynamic` scope only. See
`docs/security.md`.
