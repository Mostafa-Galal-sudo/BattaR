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
    AnalysisResult,
    BinaryFormat,
    BinaryInfo,
    RiskScore,
    RiskVerdict,
)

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
    fmt = summary.get("format", "?")
    score = 0

    if fmt == "ELF":
        if not summary.get("nx"):
            score += 2
        if not summary.get("pie"):
            score += 1
        if not summary.get("canary"):
            score += 2
        relro = summary.get("relro")
        if relro is not None and relro != "Full":
            score += 1
    elif fmt == "PE":
        if not summary.get("aslr"):
            score += 1
        if not summary.get("dep"):
            score += 2
        if not summary.get("cfg"):
            score += 1

    if "entropy" in summary and summary["entropy"] >= 7.2:
        score += 1

    band = summary.get("packer_band")
    if band == "HIGH":
        score += 3
    elif band == "MEDIUM":
        score += 2
    elif band == "LOW":
        score += 1
    elif summary.get("packer_findings"):
        score += 2

    if summary.get("overlay_size", 0) > 4096:
        score += 1
    if summary.get("tls_callbacks", 0) > 0:
        score += 1
    if summary.get("has_signature") is False and band in ("HIGH", "MEDIUM"):
        score += 1
    if summary.get("capa_count", 0) > 0:
        score += 1

    if "dangerous_count" in summary:
        sev_points = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
        score += sev_points.get(summary.get("dangerous_top"), 0)
    if summary.get("interesting_count"):
        score += 1
    strat = summary.get("exploit_strategy")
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
        "format": summary.get("format"),
        "protections": {},
        "risk": {"score": score, "verdict": verdict},
    }

    if summary.get("format") == "ELF":
        report["protections"] = {
            "nx": summary.get("nx"),
            "pie": summary.get("pie"),
            "canary": summary.get("canary"),
            "relro": summary.get("relro"),
            "stripped": summary.get("stripped"),
        }
    elif summary.get("format") == "PE":
        report["protections"] = {
            "aslr": summary.get("aslr"),
            "dep": summary.get("dep"),
            "cfg": summary.get("cfg"),
        }
        report["dotnet"] = summary.get("is_dotnet")
        report["overlay_size"] = summary.get("overlay_size")
        report["has_signature"] = summary.get("has_signature")
        report["tls_callbacks"] = summary.get("tls_callbacks")
        report["has_versioninfo"] = summary.get("has_versioninfo")

    if "entropy" in summary:
        report["entropy"] = summary["entropy"]
    if "packer_findings" in summary:
        report["packer_findings"] = summary["packer_findings"]
    if "capa_count" in summary:
        report["capa_capability_count"] = summary["capa_count"]
    if "packer_name" in summary:
        report["packer_verdict"] = {
            "name": summary.get("packer_name"),
            "confidence": summary.get("packer_confidence"),
            "band": summary.get("packer_band"),
        }
    if "dangerous_count" in summary:
        report["dangerous_functions"] = {
            "count": summary["dangerous_count"],
            "highest_severity": summary.get("dangerous_top"),
        }
    if "interesting_count" in summary:
        report["interesting_strings"] = summary["interesting_count"]
    if "gadgets_found" in summary:
        report["gadgets_found"] = summary["gadgets_found"]
    if "exploit_strategy" in summary:
        strat = summary["exploit_strategy"]
        report["exploit"] = {
            "strategy": strat,
            "description": _EXPLOIT_LABELS.get(strat),
        }

    return report


def _format_of(summary: dict[str, Any]) -> BinaryFormat:
    fmt = summary.get("format")
    if fmt == "ELF":
        return BinaryFormat.ELF
    if fmt == "PE":
        return BinaryFormat.PE
    return BinaryFormat.UNKNOWN


def summary_to_analysis_result(path: str, summary: dict[str, Any]) -> AnalysisResult:
    """Build a typed :class:`AnalysisResult` from an M0 ``summary`` dict.

    M1 does no analyzer extraction; the raw summary is retained verbatim on
    ``legacy_summary`` and the emitted legacy JSON on ``legacy_report``.
    """
    legacy_report = build_legacy_json(path, summary)
    score, verdict = compute_risk_verdict(summary)
    fmt = _format_of(summary)

    binary_info = BinaryInfo(
        format=fmt,
        path=os.path.abspath(path),
        size=summary.get("size"),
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

    return AnalysisResult(
        format=fmt,
        binary_info=binary_info,
        risk=risk,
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
