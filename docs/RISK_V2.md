# Risk v2

## Contract

```python
from battar.risk_v2 import compute_risk_v2

result = compute_risk_v2(summary, findings=None)
```

- Pure, deterministic, non-mutating scoring.
- Additive `RiskScore(engine="v2")`.
- Integer score `0..100`; lower is safer.
- `RiskVerdict.LOW`, `MEDIUM`, `HIGH`. Thresholds: `<=24` low, `<=54` medium,
  otherwise high.
- `contributing_findings`, `explanation`, `limitations`, `to_dict`, `to_json`.
- Optional `findings` must be `Finding`; invalid entries raise `TypeError`.
- Risk v1 remains unchanged and independently callable.
- No rendering, I/O, subprocess, target execution, or CLI output switch.

Summary contributions are considered only when supplied; no analysis section is
invented. Unknown format/protection is a limitation, not positive evidence.
`UNKNOWN` / `INFO` severity add no points; unknown finding severity contributes
zero. Confidence and severity scale finding points. An observed-evidence bonus
applies only when `Finding.has_observed_evidence`. Excess raw contributions are
capped at 100 with a limitation. Contributions preserve insertion order.

## Protections

### ELF

- `nx=false`: +18
- `pie=false`: +8
- `canary=false`: +14
- `relro="Partial"`: +5
- `relro="None"`: +8
- `stripped=true`: +2

Only explicitly false boolean protections count; missing protection is not
converted to disabled. `relro=None` adds nothing; `relro="None"` contributes
+8. Values other than `"Partial"` or `"None"` add no v2 contribution. No
rendering effects.

### PE

- `aslr=false`: +8
- `dep=false`: +14
- `cfg=false`: +8

### Shared

- `entropy >= 7.2`: +5. High entropy is possible packing/encryption, not proof.
- `packer_band="HIGH"`: +20
- `packer_band="MEDIUM"`: +12
- `packer_band="LOW"`: +5
  Bands are case-insensitive. `"NONE"` adds nothing. Without a recognized band,
  truthy `packer_findings` adds +5. Zero findings add nothing.
- `overlay_size > 4096`: +3. Non-integer values are ignored. Overlay presence
  alone is not malicious.
- `tls_callbacks > 0`: +4. Non-integer values are ignored. TLS callbacks are a
  triage signal, not confirmed anti-analysis or exploitation.
- `has_signature=false` adds +4 only when `packer_band` is `HIGH` or
  `MEDIUM`. Signature presence means presence only, never validation; absence
  alone does not imply maliciousness.
- `capa_count` truthy adds +4. Capability match is not a confirmed
  vulnerability.
- `dangerous_count` integer `>0` contributes +30/+22/+12/+4 according to
  `dangerous_top` `CRITICAL` `HIGH` `MEDIUM` `LOW`; unknown or
  missing top severity uses +3. Name-based signals are not data-flow proof.
- `interesting_count` truthy adds +3.
- `exploit_strategy="A"` adds +8; `"B"`/`"C"`/`"D"` adds +5. Identified
  strategy is not confirmed exploitation. Unknown or `None` adds nothing.

## Typed findings

Base integer points before confidence scaling:

| Severity | Base |
|---|---:|
| `critical` | 32 |
| `high` | 24 |
| `medium` | 12 |
| `low` | 4 |
| `info` | 0 |
| `unknown` | 0 |

Confidence numerator:

| Confidence | Percent |
|---|---:|
| `confirmed` | 100 |
| `high` | 90 |
| `medium` | 65 |
| `low` | 40 |
| `inferred` | 55 |
| `unknown` | 30 |

`points = (base * confidence + 50) // 100`; add 1 if observed evidence exists;
retain positive contributions. Confidence scaling applies to findings, not
baseline protection contributions. Findings are not synthesized from summary
fields. IDs are retained. Explanations include title, severity, confidence, and
observed evidence when present. Finding input is not mutated or rendered.

## Limitations

Every result includes:

- Score reflects only sections that were run.
- Heuristics are not confirmed vulnerabilities.
- Authenticode/PE signature presence is not signature validation.
- Risk v1 remains available unchanged.

Conditional limitations include cap applied and unknown format/protections.
High entropy, packer match, dangerous API, capa match, TLS, overlay, exploit
strategy, and finding contributions do not prove exploitation or vulnerability.
Coverage must not be overstated. Risk v2 does not run targets or tools itself.
