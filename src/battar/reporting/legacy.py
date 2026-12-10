"""Legacy JSON adapter.

Preserves BattaR's pre-M1 ``--json`` contract exactly while the internal
model is typed. ``build_legacy_json`` is a pure function over the M0
``summary`` dict and must produce byte-for-byte-equivalent JSON values to the
original ``build_json_report`` + ``compute_risk_verdict``. It deliberately
*reimplements* those rules here (it does not import the monolithic
``battar.py``) so the package has no circular dependency on the compatibility
entry point.

Risk **v1** is preserved unchanged. Schema versioning is separate:
``AnalysisResult.schema_version == "2.0.0"``; this legacy JSON keeps its
existing root keys.
"""

from __future__ import annotations

import os
from typing import Any

from battar.core import (
    AnalysisMethod,
    AnalysisResult,
    BinaryFormat,
    BinaryInfo,
    Category,
    Confidence,
    Evidence,
    EvidenceKind,
    ExecutionRecord,
    ExecutionStatus,
    Finding,
    RiskScore,
    RiskVerdict,
    Severity,
    WarningRecord,
)
from battar.risk_schema import SummaryKey as K, get_summary_value as value

# Observed legacy key inventory (M0 golden baseline).
LEGACY_REQUIRED_KEYS = ("file", "format", "protections", "risk")
LEGACY_RISK_KEYS = ("score", "verdict")
ELF_PROTECTION_KEYS = ("nx", "pie", "canary", "relro", "stripped")
PE_PROTECTION_KEYS = ("aslr", "dep", "cfg")
PE_EXTRA_KEYS = ("dotnet", "overlay_size", "has_signature", "tls_callbacks", "has_versioninfo")
LEGACY_OPTIONAL_KEYS = (
    "entropy",
    "packer_findings",
    "capa_capability_count",
    "packer_verdict",
    "dangerous_functions",
    "interesting_strings",
    "gadgets_found",
    "exploit",
)
LEGACY_JSON_KEYS = {
    "required": LEGACY_REQUIRED_KEYS,
    "risk": LEGACY_RISK_KEYS,
    "ELF_protections": ELF_PROTECTION_KEYS,
    "PE_protections": PE_PROTECTION_KEYS,
    "PE_extra": PE_EXTRA_KEYS,
    "optional": LEGACY_OPTIONAL_KEYS,
}

_EXPLOIT_LABELS = {
    "A": "ret2system (direct, no leak)",
    "B": "ret2libc (leak needed)",
    "C": "execve syscall chain (no libc needed)",
    "D": "open/read/write flag chain (no libc needed)",
    None: None,
}


def compute_risk_verdict(summary: dict[str, Any]) -> tuple[int, str]:
    """Exact copy of BattaR's v1 risk arithmetic (unchanged).

    Kept identical to ``battar.py:compute_risk_verdict``; tested against it
    on the full M0 fixture corpus.
    """
    fmt = value(summary, K.FORMAT, "?")
    score = 0

    if fmt == "ELF":
        if not value(summary, K.NX):
            score += 2
        if not value(summary, K.PIE):
            score += 1
        if not value(summary, K.CANARY):
            score += 2
        relro = value(summary, K.RELRO)
        if relro is not None and relro != "Full":
            score += 1
    elif fmt == "PE":
        if not value(summary, K.ASLR):
            score += 1
        if not value(summary, K.DEP):
            score += 2
        if not value(summary, K.CFG):
            score += 1

    if K.ENTROPY in summary and value(summary, K.ENTROPY) >= 7.2:
        score += 1

    band = value(summary, K.PACKER_BAND)
    if band == "HIGH":
        score += 3
    elif band == "MEDIUM":
        score += 2
    elif band == "LOW":
        score += 1
    elif value(summary, K.PACKER_FINDINGS):
        score += 2

    if value(summary, K.OVERLAY_SIZE, 0) > 4096:
        score += 1
    if value(summary, K.TLS_CALLBACKS, 0) > 0:
        score += 1
    if value(summary, K.HAS_SIGNATURE) is False and band in ("HIGH", "MEDIUM"):
        score += 1
    if value(summary, K.CAPA_COUNT, 0) > 0:
        score += 1

    if K.DANGEROUS_COUNT in summary:
        sev_points = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
        score += sev_points.get(value(summary, K.DANGEROUS_TOP), 0)
    if value(summary, K.INTERESTING_COUNT):
        score += 1
    strat = value(summary, K.EXPLOIT_STRATEGY)
    if strat == "A":
        score += 2
    elif strat in ("B", "C", "D"):
        score += 1

    if score <= 2:
        verdict = "LOW"
    elif score <= 5:
        verdict = "MEDIUM"
    else:
        verdict = "HIGH"
    return score, verdict


def build_legacy_json(path: str, summary: dict[str, Any]) -> dict[str, Any]:
    """Reimplementation of ``battar.build_json_report`` (no behavior change)."""
    score, verdict = compute_risk_verdict(summary)
    report: dict[str, Any] = {
        "file": os.path.abspath(path),
        "format": value(summary, K.FORMAT),
        "protections": {},
        "risk": {"score": score, "verdict": verdict},
    }

    if value(summary, K.FORMAT) == "ELF":
        report["protections"] = {
            "nx": value(summary, K.NX),
            "pie": value(summary, K.PIE),
            "canary": value(summary, K.CANARY),
            "relro": value(summary, K.RELRO),
            "stripped": value(summary, K.STRIPPED),
        }
    elif value(summary, K.FORMAT) == "PE":
        report["protections"] = {
            "aslr": value(summary, K.ASLR),
            "dep": value(summary, K.DEP),
            "cfg": value(summary, K.CFG),
        }
        report["dotnet"] = value(summary, K.IS_DOTNET)
        report["overlay_size"] = value(summary, K.OVERLAY_SIZE)
        report["has_signature"] = value(summary, K.HAS_SIGNATURE)
        report["tls_callbacks"] = value(summary, K.TLS_CALLBACKS)
        report["has_versioninfo"] = value(summary, K.HAS_VERSIONINFO)

    if K.ENTROPY in summary:
        report["entropy"] = value(summary, K.ENTROPY)
    if K.PACKER_FINDINGS in summary:
        report["packer_findings"] = value(summary, K.PACKER_FINDINGS)
    if K.CAPA_COUNT in summary:
        report["capa_capability_count"] = value(summary, K.CAPA_COUNT)
    if K.PACKER_NAME in summary:
        report["packer_verdict"] = {
            "name": value(summary, K.PACKER_NAME),
            "confidence": value(summary, K.PACKER_CONFIDENCE),
            "band": value(summary, K.PACKER_BAND),
        }
    if K.DANGEROUS_COUNT in summary:
        report["dangerous_functions"] = {
            "count": value(summary, K.DANGEROUS_COUNT),
            "highest_severity": value(summary, K.DANGEROUS_TOP),
        }
    if K.INTERESTING_COUNT in summary:
        report["interesting_strings"] = value(summary, K.INTERESTING_COUNT)
    if K.GADGETS_FOUND in summary:
        report["gadgets_found"] = value(summary, K.GADGETS_FOUND)
    if K.EXPLOIT_STRATEGY in summary:
        strat = value(summary, K.EXPLOIT_STRATEGY)
        report["exploit"] = {
            "strategy": strat,
            "description": _EXPLOIT_LABELS.get(strat),
        }

    return report


def _format_of(summary: dict[str, Any]) -> BinaryFormat:
    fmt = value(summary, K.FORMAT)
    if fmt == "ELF":
        return BinaryFormat.ELF
    if fmt == "PE":
        return BinaryFormat.PE
    return BinaryFormat.UNKNOWN


def _finding(
    identifier: str,
    title: str,
    category: Category,
    severity: Severity,
    *,
    confidence: Confidence = Confidence.CONFIRMED,
    method: AnalysisMethod = AnalysisMethod.STATIC_STRUCTURE,
    conclusion: str | None = None,
    evidence_description: str = "",
    evidence_kind: EvidenceKind = EvidenceKind.OBSERVED,
    tags: list[str] | None = None,
) -> Finding:
    return Finding(
        id=identifier,
        title=title,
        category=category,
        severity=severity,
        confidence=confidence,
        analysis_method=method,
        conclusion=conclusion,
        evidence=[Evidence(
            description=evidence_description or title,
            kind=evidence_kind,
            confidence=confidence,
            source="summary",
        )],
        tags=list(tags or []),
    )


def findings_from_summary(summary: dict[str, Any]) -> list[Finding]:
    """Translate the flat summary into typed, evidence-backed findings.

    This is a lossless *view*: it never changes the summary or the legacy
    report. Deterministic order is intentional so tests and diffs stay stable.
    Every finding states whether it is observed or inferred; heuristics are
    never presented as confirmed vulnerabilities.
    """
    findings: list[Finding] = []
    fmt = value(summary, K.FORMAT)

    if fmt == "ELF":
        if value(summary, K.NX) is False:
            findings.append(_finding(
                "elf.nx_disabled", "NX disabled", Category.PROTECTION, Severity.HIGH,
                conclusion="Writable memory may be executable; this is an observed header fact.",
                evidence_description="ELF NX header reports no non-executable stack.",
                tags=["elf", "nx"],
            ))
        if value(summary, K.PIE) is False:
            findings.append(_finding(
                "elf.pie_disabled", "PIE disabled", Category.PROTECTION, Severity.MEDIUM,
                conclusion="The image uses a fixed base address.",
                evidence_description="ELF PIE header reports a non-PIE image.",
                tags=["elf", "pie"],
            ))
        if value(summary, K.CANARY) is False:
            findings.append(_finding(
                "elf.canary_disabled", "Stack canary disabled", Category.PROTECTION, Severity.MEDIUM,
                conclusion="The binary does not report stack-canary instrumentation.",
                evidence_description="ELF canary header reports absent protection.",
                tags=["elf", "canary"],
            ))
        if value(summary, K.STRIPPED) is True:
            findings.append(_finding(
                "elf.stripped", "Symbols stripped", Category.METADATA, Severity.INFO,
                conclusion="Named symbols are unavailable, reducing static analysis confidence.",
                evidence_description="ELF section/symbol tables report a stripped image.",
                tags=["elf", "stripped"],
            ))
    elif fmt == "PE":
        if value(summary, K.ASLR) is False:
            findings.append(_finding(
                "pe.aslr_disabled", "ASLR disabled", Category.PROTECTION, Severity.MEDIUM,
                conclusion="The PE image does not opt into address-space randomisation.",
                evidence_description="PE DllCharacteristics reports ASLR disabled.",
                tags=["pe", "aslr"],
            ))
        if value(summary, K.DEP) is False:
            findings.append(_finding(
                "pe.dep_disabled", "DEP/NX disabled", Category.PROTECTION, Severity.HIGH,
                conclusion="The PE image does not opt into data-execution prevention.",
                evidence_description="PE DllCharacteristics reports DEP/NX disabled.",
                tags=["pe", "dep"],
            ))
        if value(summary, K.CFG) is False:
            findings.append(_finding(
                "pe.cfg_disabled", "Control Flow Guard disabled", Category.PROTECTION, Severity.MEDIUM,
                conclusion="The PE image does not opt into Control Flow Guard.",
                evidence_description="PE DllCharacteristics reports CFG disabled.",
                tags=["pe", "cfg"],
            ))
        overlay = value(summary, K.OVERLAY_SIZE, 0)
        if isinstance(overlay, int) and overlay > 4096:
            findings.append(_finding(
                "pe.large_overlay", "Large PE overlay", Category.METADATA, Severity.LOW,
                confidence=Confidence.INFERRED,
                method=AnalysisMethod.HEURISTIC,
                conclusion="Data beyond the last mapped section can indicate a dropper payload, but can also be benign.",
                evidence_description=f"Overlay size is {overlay} bytes after known tables.",
                evidence_kind=EvidenceKind.OBSERVED,
                tags=["pe", "overlay"],
            ))
        tls_count = value(summary, K.TLS_CALLBACKS, 0)
        if isinstance(tls_count, int) and tls_count > 0:
            findings.append(_finding(
                "pe.tls_callbacks", "TLS callbacks registered", Category.METADATA, Severity.MEDIUM,
                conclusion="TLS callbacks run before the entry point and are common in packers.",
                evidence_description=f"{tls_count} TLS callback(s) are registered.",
                tags=["pe", "tls"],
            ))
        if value(summary, K.HAS_SIGNATURE) is False:
            findings.append(_finding(
                "pe.signature_absent", "Authenticode signature absent", Category.METADATA, Severity.INFO,
                conclusion="Presence only: this does not validate any signature or its trust chain.",
                evidence_description="No Authenticode certificate table was found.",
                tags=["pe", "signature"],
            ))

    relro = value(summary, K.RELRO)
    if relro == "Partial":
        findings.append(_finding(
            "elf.relro_partial", "Partial RELRO", Category.PROTECTION, Severity.LOW,
            conclusion="Part of the GOT remains writable.",
            evidence_description="ELF RELRO reports Partial.",
            tags=["elf", "relro"],
        ))
    elif relro == "None":
        findings.append(_finding(
            "elf.relro_none", "RELRO absent", Category.PROTECTION, Severity.MEDIUM,
            conclusion="The GOT is writable, enabling GOT-overwrite paths.",
            evidence_description="ELF RELRO reports None.",
            tags=["elf", "relro"],
        ))

    entropy = value(summary, K.ENTROPY)
    if isinstance(entropy, (int, float)) and not isinstance(entropy, bool) and entropy >= 7.2:
        findings.append(_finding(
            "entropy.high", "High overall entropy", Category.ENTROPY, Severity.LOW,
            confidence=Confidence.INFERRED,
            method=AnalysisMethod.HEURISTIC,
            conclusion="Packing or encryption is possible; this is not confirmation.",
            evidence_description=f"Overall Shannon entropy is {entropy:.2f}.",
            evidence_kind=EvidenceKind.INFERRED,
            tags=["entropy"],
        ))

    band = value(summary, K.PACKER_BAND)
    if isinstance(band, str) and band.upper() in ("HIGH", "MEDIUM"):
        findings.append(_finding(
            "packer.likely", "Packer/protector signals", Category.PACKER, Severity.MEDIUM,
            confidence=Confidence.INFERRED,
            method=AnalysisMethod.HEURISTIC,
            conclusion="Packer/protector heuristics fired; identity is not proven.",
            evidence_description=f"Packer verdict band is {band.upper()}.",
            evidence_kind=EvidenceKind.INFERRED,
            tags=["packer"],
        ))
    elif value(summary, K.PACKER_FINDINGS):
        findings.append(_finding(
            "packer.findings", "Packer heuristic findings", Category.PACKER, Severity.LOW,
            confidence=Confidence.INFERRED,
            method=AnalysisMethod.HEURISTIC,
            conclusion="Packer heuristics produced findings; this is not confirmation.",
            evidence_description="Packer/protector heuristic findings are present.",
            evidence_kind=EvidenceKind.INFERRED,
            tags=["packer"],
        ))

    dangerous_count = value(summary, K.DANGEROUS_COUNT, 0)
    if isinstance(dangerous_count, int) and dangerous_count > 0:
        top = value(summary, K.DANGEROUS_TOP)
        severity = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW,
        }.get(top if isinstance(top, str) else "", Severity.UNKNOWN)
        findings.append(_finding(
            "dangerous.functions", "Dangerous API names present", Category.DANGEROUS_API, severity,
            conclusion="Imported names indicate capability, not a confirmed vulnerability.",
            evidence_description=f"{dangerous_count} dangerous API name(s); highest severity {top or 'unknown'}.",
            tags=["dangerous"],
        ))

    if value(summary, K.INTERESTING_COUNT):
        findings.append(_finding(
            "strings.interesting", "Interesting strings present", Category.STRING, Severity.INFO,
            conclusion="Flag/path/URL-like strings are leads for manual review.",
            evidence_description=f"{value(summary, K.INTERESTING_COUNT)} interesting string(s) flagged.",
            tags=["strings"],
        ))

    strategy = value(summary, K.EXPLOIT_STRATEGY)
    if strategy in ("A", "B", "C", "D"):
        findings.append(_finding(
            "exploit.strategy", "Exploitation strategy identified", Category.OTHER,
            Severity.HIGH if strategy == "A" else Severity.MEDIUM,
            confidence=Confidence.INFERRED,
            method=AnalysisMethod.INFERRED,
            conclusion="A plausible strategy was inferred from imports/gadgets; it is not a confirmed exploit.",
            evidence_description=f"Exploit strategy heuristic returned {strategy!r}.",
            evidence_kind=EvidenceKind.INFERRED,
            tags=["exploit"],
        ))

    gadgets = value(summary, K.GADGETS_FOUND)
    if isinstance(gadgets, int) and gadgets > 0:
        findings.append(_finding(
            "gadgets.found", "ROP/JOP gadgets found", Category.GADGET, Severity.INFO,
            conclusion="Gadget count is informational; offsets may be mid-instruction byte scans.",
            evidence_description=f"{gadgets} gadget candidate(s) found.",
            tags=["gadgets"],
        ))

    if value(summary, K.CAPA_COUNT):
        findings.append(_finding(
            "capa.matches", "capa capability matches", Category.INTEGRATION, Severity.INFO,
            method=AnalysisMethod.EXTERNAL_TOOL,
            conclusion="capa output describes capabilities, not confirmed maliciousness.",
            evidence_description=f"{value(summary, K.CAPA_COUNT)} capa capability match(es).",
            tags=["capa"],
        ))

    return findings


def _stat_size(path: str) -> int | None:
    """Return the on-disk size, or ``None`` when the path is not readable."""
    try:
        return os.path.getsize(path)
    except OSError:
        return None


def summary_to_analysis_result(
    path: str,
    summary: dict[str, Any],
    *,
    sections: Any = None,
) -> AnalysisResult:
    """Build a typed :class:`AnalysisResult` from an M0 ``summary`` dict.

    The raw summary is retained verbatim on ``legacy_summary`` and the emitted
    legacy JSON on ``legacy_report`` so :func:`build_legacy_json_from_result`
    reproduces the pre-M1 contract exactly. Typed findings are a derived view.
    """
    legacy_report = build_legacy_json(path, summary)
    score, verdict = compute_risk_verdict(summary)
    fmt = _format_of(summary)

    binary_info = BinaryInfo(
        format=fmt,
        path=os.path.abspath(path),
        size=summary.get("size") if summary.get("size") is not None else _stat_size(path),
        sha256=summary.get("sha256"),
        architecture=summary.get("architecture") or summary.get("arch"),
        bits=summary.get("bits"),
        endianness=summary.get("endianness") or summary.get("endian"),
        entry_point=summary.get("entry_point"),
    )

    risk = RiskScore(
        score=score,
        verdict=RiskVerdict.from_value(verdict),
        engine="v1",
        explanation=[],
        limitations=[
            "Score reflects only the sections that were run.",
            "Heuristic signals are not confirmed vulnerabilities.",
        ],
    )

    warnings: list[WarningRecord] = []
    if fmt is BinaryFormat.UNKNOWN:
        warnings.append(WarningRecord(
            code="UNKNOWN_FORMAT",
            message="The analyzer summary does not identify a supported binary format.",
            source="summary_to_analysis_result",
            severity=Severity.MEDIUM,
        ))

    execution = ExecutionRecord(
        requested=False,
        allowed=False,
        performed=False,
        status=ExecutionStatus.NOT_REQUESTED,
        reason="static analysis only; no target execution was requested",
        sandboxed=False,
        policy_version="M2",
    )

    coverage = sorted({str(item) for item in sections}) if sections is not None else []
    findings = findings_from_summary(summary)

    return AnalysisResult(
        format=fmt,
        binary_info=binary_info,
        findings=findings,
        warnings=warnings,
        execution_records=[execution],
        risk=risk,
        analysis_coverage=coverage,
        metadata={"adapter": "m0-summary", "finding_count": len(findings)},
        legacy_summary=dict(summary),
        legacy_report=legacy_report,
    )


def build_legacy_json_from_result(result: AnalysisResult) -> dict[str, Any]:
    """Recover legacy JSON from a typed result (inverse of :func:`summary_to_analysis_result`)."""
    if result.legacy_report is not None:
        return dict(result.legacy_report)
    path = result.binary_info.path or ""
    return build_legacy_json(path, result.legacy_summary)


def build_json_report(path, summary):
    return build_legacy_json(path, summary)
