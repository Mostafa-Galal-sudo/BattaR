"""Risk scoring v2 — additive, deterministic, evidence-aware; risk v1 is unchanged.

This module has no rendering, I/O, subprocess, target execution, or mutation.
It scores only facts already present in a summary and optional typed findings.
The original :func:`battar.reporting.legacy.compute_risk_verdict` remains the
v1 scorer used by existing CLI/JSON output.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from battar.core import Confidence, Finding, RiskScore, RiskVerdict, Severity
from battar.risk_schema import SummaryKey as K, get_summary_value as value

RISK_V2_ENGINE = "v2"
RISK_V2_VERSION = "2.0"
MAX_SCORE = 100

# Transparent weights. Values are integer points; unknowns are not treated as
# confirmed vulnerabilities. Confidence scales finding points, not protections.
_SEVERITY_POINTS: dict[Severity, int] = {
    Severity.CRITICAL: 32,
    Severity.HIGH: 24,
    Severity.MEDIUM: 12,
    Severity.LOW: 4,
    Severity.INFO: 0,
    Severity.UNKNOWN: 0,
}

_CONFIDENCE_NUMERATOR: dict[Confidence, int] = {
    Confidence.CONFIRMED: 100,
    Confidence.HIGH: 90,
    Confidence.MEDIUM: 65,
    Confidence.LOW: 40,
    Confidence.INFERRED: 55,
    Confidence.UNKNOWN: 30,
}

_PACKER_POINTS = {"HIGH": 20, "MEDIUM": 12, "LOW": 5}
_DANGEROUS_POINTS = {"CRITICAL": 30, "HIGH": 22, "MEDIUM": 12, "LOW": 4}


@dataclass(frozen=True)
class RiskContribution:
    id: str
    points: int
    explanation: str


def _explicitly_false(summary: Mapping[str, Any], key: str) -> bool:
    return key in summary and value(summary, key) is False


def _contributions(summary: Mapping[str, Any], findings: Iterable[Finding]) -> list[RiskContribution]:
    contributions: list[RiskContribution] = []

    def add(points: int, id: str, explanation: str) -> None:
        if points > 0:
            contributions.append(RiskContribution(id=id, points=points, explanation=explanation))

    fmt = value(summary, K.FORMAT, "?")
    if fmt == "ELF":
        if _explicitly_false(summary, K.NX):
            add(18, "elf.nx_disabled", "NX disabled: writable memory may be executable.")
        if _explicitly_false(summary, K.PIE):
            add(8, "elf.pie_disabled", "PIE disabled: fixed image base.")
        if _explicitly_false(summary, K.CANARY):
            add(14, "elf.canary_disabled", "Stack canary disabled.")
        relro = value(summary, K.RELRO)
        if relro == "Partial":
            add(5, "elf.relro_partial", "RELRO is partial.")
        if relro == "None":
            add(8, "elf.relro_none", "RELRO is absent.")
        if value(summary, K.STRIPPED) is True:
            add(2, "elf.stripped", "Symbols are stripped; analysis confidence is reduced.")
    elif fmt == "PE":
        if _explicitly_false(summary, K.ASLR):
            add(8, "pe.aslr_disabled", "ASLR disabled.")
        if _explicitly_false(summary, K.DEP):
            add(14, "pe.dep_disabled", "DEP/NX disabled.")
        if _explicitly_false(summary, K.CFG):
            add(8, "pe.cfg_disabled", "Control Flow Guard disabled.")

    entropy = value(summary, K.ENTROPY)
    if isinstance(entropy, (int, float)) and not isinstance(entropy, bool) and entropy >= 7.2:
        add(5, "entropy.high", "Overall entropy is high; packing/encryption is possible, not confirmed.")

    packer_band = value(summary, K.PACKER_BAND)
    if isinstance(packer_band, str):
        packer_band = packer_band.upper()
    if packer_band in _PACKER_POINTS:
        add(
            _PACKER_POINTS[packer_band],
            f"packer.{str(packer_band).lower()}",
            f"Packer/protector verdict band is {packer_band}.",
        )
    elif value(summary, K.PACKER_FINDINGS):
        add(5, "packer.findings", "Packer/protector heuristic findings are present.")

    overlay_size = value(summary, K.OVERLAY_SIZE, 0)
    if isinstance(overlay_size, int) and overlay_size > 4096:
        add(3, "pe.overlay" if fmt == "PE" else "overlay.large", "A large overlay is present.")
    tls_callbacks = value(summary, K.TLS_CALLBACKS, 0)
    if isinstance(tls_callbacks, int) and tls_callbacks > 0:
        add(4, "pe.tls_callbacks", "TLS callbacks are registered.")
    if value(summary, K.HAS_SIGNATURE) is False and packer_band in ("HIGH", "MEDIUM"):
        add(4, "signature.absent", "Authenticode signature is absent; presence only, never validity.")
    if value(summary, K.CAPA_COUNT, 0):
        add(4, "capa.findings", "Additional capability matches were reported.")

    dangerous_count = value(summary, K.DANGEROUS_COUNT, 0)
    if isinstance(dangerous_count, int) and dangerous_count > 0:
        top = value(summary, K.DANGEROUS_TOP)
        top_key = top.upper() if isinstance(top, str) else ""
        add(_DANGEROUS_POINTS.get(top_key, 3), "dangerous_functions", "Dangerous API names are present.")
    if value(summary, K.INTERESTING_COUNT):
        add(3, "interesting_strings", "Interesting strings are present.")

    strategy = value(summary, K.EXPLOIT_STRATEGY)
    if strategy == "A":
        add(8, "exploit.strategy_a", "A direct exploitation strategy was identified; not confirmation.")
    elif strategy in ("B", "C", "D"):
        add(5, "exploit.strategy_other", "An exploitation strategy was identified; not confirmation.")

    for finding in findings:
        if not isinstance(finding, Finding):
            raise TypeError("findings must contain Finding instances")
        base = _SEVERITY_POINTS.get(finding.severity, _SEVERITY_POINTS[Severity.UNKNOWN])
        if base <= 0:
            continue
        confidence = _CONFIDENCE_NUMERATOR.get(finding.confidence, 30)
        points = (base * confidence + 50) // 100
        if finding.has_observed_evidence:
            points += 1
        if points <= 0:
            continue
        contributions.append(RiskContribution(
            id=finding.id,
            points=points,
            explanation=(
                finding.title
                + f" [{finding.severity.value}; {finding.confidence.value}"
                + ("; observed evidence" if finding.has_observed_evidence else "")
                + "]"
            ),
        ))

    return contributions


def _verdict(score: int) -> RiskVerdict:
    if score <= 24:
        return RiskVerdict.LOW
    if score <= 54:
        return RiskVerdict.MEDIUM
    return RiskVerdict.HIGH


def compute_risk_v2(
    summary: Mapping[str, Any],
    findings: Iterable[Finding] | None = None,
) -> RiskScore:
    """Return a deterministic evidence-aware v2 score without changing v1.

    Scores are capped at ``MAX_SCORE``. Contributions are retained in insertion
    order; no mutation of ``summary`` or ``findings`` occurs. Findings are not
    inferred from rendering, external-tool presence, or target execution.
    """
    contributions = _contributions(summary, findings if findings is not None else ())
    raw_score = sum(item.points for item in contributions)
    score = min(MAX_SCORE, raw_score)
    limitations = [
        "Score reflects only sections that were run.",
        "Heuristics are not confirmed vulnerabilities.",
        "Authenticode/PE signature presence is not signature validation.",
        "Risk v1 remains available unchanged.",
    ]
    if raw_score > MAX_SCORE:
        limitations.append(f"Raw contributions ({raw_score}) were capped at {MAX_SCORE}.")
    if not value(summary, K.FORMAT) or value(summary, K.FORMAT) == "?":
        limitations.append("Binary format/protections are unknown.")

    return RiskScore(
        score=score,
        verdict=_verdict(score),
        engine=RISK_V2_ENGINE,
        contributing_findings=[item.id for item in contributions],
        explanation=[f"+{item.points}: {item.explanation}" for item in contributions],
        limitations=limitations,
    )


def compute_risk_verdict_v2(
    summary: Mapping[str, Any],
    findings: Iterable[Finding] | None = None,
) -> tuple[int, str]:
    """Convenience tuple API matching v1 shape but using the v2 engine."""
    result = compute_risk_v2(summary, findings=findings)
    return result.score, result.verdict.value.upper()


def assess_risk_v2(
    summary: Mapping[str, Any],
    findings: Iterable[Finding] | None = None,
) -> RiskScore:
    """Alias for :func:`compute_risk_v2`."""
    return compute_risk_v2(summary, findings=findings)
