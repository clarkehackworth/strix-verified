"""Structured finding axes: classify, score, and band every finding.

Each finding is placed on four axes derived from its recorded fields (never
from prose). The priority score is a single sortable number so consumers can
rank findings without reimplementing the weighting.

    score = severity * 40 + exploitability * 30 + confidence * 20 + scope * 10

Each weight is 0.0-1.0, so the score ranges from 0 to 100.
"""

from __future__ import annotations

from typing import Any

from strix.report import evidence


# --- axis values (best → worst within each) ----------------------------------

SEVERITY_LEVELS = ("critical", "high", "medium", "low", "info")
CONFIDENCE_LEVELS = ("high", "medium", "low")
EXPLOITABILITY_LEVELS = ("proven", "demonstrated", "theoretical", "unknown")
SCOPE_LEVELS = (
    "remote_unauthenticated",
    "remote_authenticated",
    "local",
    "physical",
)

_SEVERITY_W: dict[str, float] = {
    v: 1.0 - i / (len(SEVERITY_LEVELS) - 1) for i, v in enumerate(SEVERITY_LEVELS)
}
_CONFIDENCE_W: dict[str, float] = {
    v: 1.0 - i / (len(CONFIDENCE_LEVELS) - 1) for i, v in enumerate(CONFIDENCE_LEVELS)
}
_EXPLOITABILITY_W: dict[str, float] = {
    v: 1.0 - i / (len(EXPLOITABILITY_LEVELS) - 1) for i, v in enumerate(EXPLOITABILITY_LEVELS)
}
_SCOPE_W: dict[str, float] = {
    v: 1.0 - i / (len(SCOPE_LEVELS) - 1) for i, v in enumerate(SCOPE_LEVELS)
}


# --- classify ----------------------------------------------------------------


def _severity(report: dict[str, Any]) -> str:
    raw = str(report.get("severity") or "").strip().lower()
    return raw if raw in _SEVERITY_W else "medium"


def _confidence(report: dict[str, Any]) -> str:
    raw = str(report.get("confidence") or "").strip().lower()
    return raw if raw in _CONFIDENCE_W else "low"


def _exploitability(report: dict[str, Any]) -> str:
    poc = (report.get("poc_verification") or {}).get("status")
    # Proven means from an attacker's position against current code, as the kind reads it.
    if evidence.positive_environments(report):
        return "proven"
    # Any status that means the script ran (even if precondition unmet / timed
    # out) is better than nothing.  "not_executable" and None mean no PoC ran.
    if poc and poc not in ("not_executable", None):
        return "demonstrated"
    if report.get("poc_script_code"):
        return "theoretical"
    return "unknown"


_EXPOSURE_SCOPE = {
    "unauthenticated": "remote_unauthenticated",
    "authenticated": "remote_authenticated",
    "internal_network": "local",
    "not_exposed": "local",
}


def _scope(report: dict[str, Any]) -> str:
    # The recorded exposure decides; words in the title are only a guess for when it is unknown.
    recorded = _EXPOSURE_SCOPE.get(str(evidence.facets_of(report).get("exposure")))
    if recorded:
        return recorded
    if report.get("reachability") == "not_demonstrated":
        return "local"
    endpoint = str(report.get("endpoint") or "")
    method = str(report.get("method") or "").upper()
    # HTTP-ish → remote
    if endpoint.startswith(("http://", "https://", "/")):
        # If auth is mentioned in the method/endpoint or finding class,
        # treat as authenticated; otherwise unauthenticated.
        auth_hints = ("auth", "session", "cookie", "token", "bearer")
        text = f"{endpoint} {method} {report.get('title', '')}".lower()
        if any(h in text for h in auth_hints):
            return "remote_authenticated"
        return "remote_unauthenticated"
    if report.get("finding_class") == "dependency_cve":
        return "local"  # conservative default for deps
    return "remote_unauthenticated"  # default for network findings


def classify(report: dict[str, Any]) -> dict[str, str]:
    """Derive each axis value from recorded fields. Pure, no side effects."""
    return {
        "severity": _severity(report),
        "confidence": _confidence(report),
        "exploitability": _exploitability(report),
        "scope": _scope(report),
    }


# --- score and band ----------------------------------------------------------


def priority_score(axes: dict[str, str]) -> float:
    """0-100 priority from axis values. Higher = more urgent."""
    s = _SEVERITY_W.get(axes.get("severity", ""), 0.5)
    e = _EXPLOITABILITY_W.get(axes.get("exploitability", ""), 0.0)
    c = _CONFIDENCE_W.get(axes.get("confidence", ""), 0.0)
    sc = _SCOPE_W.get(axes.get("scope", ""), 0.5)
    return round(s * 40 + e * 30 + c * 20 + sc * 10, 2)


def band(score: float) -> str:
    """Human-readable priority band from a score."""
    if score >= 80:
        return "critical_action"
    if score >= 60:
        return "high_priority"
    if score >= 40:
        return "medium_priority"
    if score >= 20:
        return "low_priority"
    return "informational"


def current_severity(report: dict[str, Any]) -> str:
    """Severity as things stand today: a practice cannot be exploited now, so ``info``."""
    return "info" if evidence.kind(report) == "practice" else _severity(report)


def classify_and_score(report: dict[str, Any]) -> dict[str, Any]:
    """Convenience: axes + score + band in one dict.

    A filed severity (CVSS Base) fuses the weakness's impact with an assumed
    reach. The CVSS layers keep them apart: Base describes the weakness, which
    is ``latent_severity``; Environmental adjusts it for where the thing is
    deployed, which the facets record, giving ``current_severity``. Priority
    uses the current one, so a proven vulnerability outranks a practice filed
    at the same severity, and the practice still shows what it would be worth
    if its precondition stopped holding.
    """
    axes = classify(report)
    current = current_severity(report)
    score = priority_score({**axes, "severity": current})
    return {
        "axes": axes,
        "priority_score": score,
        "priority_band": band(score),
        "latent_severity": axes["severity"],
        "current_severity": current,
    }
