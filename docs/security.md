# BattaR — security model

The single authoritative safety and execution policy is
[**Safety and execution policy**](SAFETY.md).

- **Static analysis is static.** Ordinary analysis never executes the analyzed
  target; optional external tools are read-only on bytes; nothing target-derived
  is run. No claim of sandboxing.
- **Dynamic execution.** Only separately authorized, explicitly enabled,
  TTY-confirmed-when-interactive, verified-safe isolated `--section exploit`
  `--auto-offset` `--allow-target-execution` analysis can run target-derived
  code. **Nothing is sandboxed.** See the required gates, platform checks,
  verified enforcement, operational checklist, and cleanup notes in
  [SAFETY.md](SAFETY.md).
- **Verification.** `tests/security/test_zero_execution.py`,
  `tests/conftest.py`, `tests/guards/sitecustomize.py`; proof details in
  SAFETY.md.
- **Call-path inventory.** [execution-path-inventory.md](execution-path-inventory.md).

Use only on authorized research, defensive analysis, CTF, or isolated labs.
