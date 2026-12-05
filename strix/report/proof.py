"""Proof fidelity: how well a finding is proven, as a single ranked level.

Orthogonal to disposition (what happened) — fidelity says how much evidence
the system actually collected. A ``confirmed`` finding with reach is
``full_exploit``; without reach it is ``verified_poc``. A ``needs_review``
is ``disputed``. Pure functions, no state.
"""

from __future__ import annotations

from typing import Any

from strix.report import evidence
from strix.report.poc_verify import UNPROVEN_STATUSES
from strix.report.verification import aggregate_verdicts


# Highest to lowest.  Order matters for ranking.
FIDELITY_LEVELS: tuple[str, ...] = (
    "full_exploit",
    "verified_poc",
    "validated_claim",
    "demonstrated",
    "theoretical",
    "disputed",
)

FIDELITY_DESCRIPTIONS: dict[str, str] = {
    "full_exploit": "PoC verified, validator confirmed, attacker-reachable",
    "verified_poc": "PoC verified by the system; reach or validator not confirmed",
    "validated_claim": "Validator confirmed; PoC not machine-verified",
    "demonstrated": "PoC ran but was not fully verified (unproven status)",
    "theoretical": "No working proof; based on analysis or pattern matching",
    "disputed": "Validator refuted the finding; human review needed",
}


def proof_fidelity(report: dict[str, Any]) -> str:  # noqa: PLR0911
    """Derive a fidelity level from existing report fields."""
    if report.get("finding_class") == "dependency_cve":
        return "validated_claim"  # CVE databases are the validator

    poc_status = (report.get("poc_verification") or {}).get("status")
    # A stale proof ran against code that has since changed: it shows the PoC ran, not
    # that today's code is weak. A privileged one proves the weakness, not attacker reach.
    proven = evidence.weakness_proven(report)
    attacker_proven = bool(evidence.positive_environments(report))
    agg = aggregate_verdicts(report.get("validation") or {})
    verdict = agg["verdict"]
    claim = agg["claim_correct"]
    reached = agg["reached"]
    # Reach is the finding's kind: a vulnerability is one an attacker can reach now.
    # The legacy fields still veto, so a report filed before facets grades as it did.
    reachable = (
        report.get("reachability") != "not_demonstrated"
        and reached != "no"
        and evidence.kind(report) == "vulnerability"
    )

    # Disputed: validator says it's wrong
    if verdict == "refuted" and claim != "yes":
        return "disputed"

    # Full exploit: PoC proven + validator confirmed + reachable
    if attacker_proven and verdict == "confirmed" and reachable:
        return "full_exploit"

    # Verified PoC: system ran it successfully but missing validator or reach
    if proven:
        return "verified_poc"

    # Validated claim: validator says yes but no machine-verified PoC
    if verdict == "confirmed":
        return "validated_claim"

    # Demonstrated: PoC ran but landed in an unproven status, or fired only against
    # code that has since changed
    if poc_status in UNPROVEN_STATUSES or poc_status == "verified":
        return "demonstrated"

    return "theoretical"


def fidelity_rank(level: str) -> int:
    """0 = strongest proof, 5 = weakest. Unknown levels sort last."""
    try:
        return FIDELITY_LEVELS.index(level)
    except ValueError:
        return len(FIDELITY_LEVELS)


def fidelity_summary(reports: list[dict[str, Any]]) -> dict[str, int]:
    """Count findings per fidelity level."""
    counts: dict[str, int] = {}
    for r in reports:
        level = proof_fidelity(r)
        counts[level] = counts.get(level, 0) + 1
    return counts
