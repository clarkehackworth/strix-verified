"""Proof fidelity levels: structured classification of how well a finding is proven."""

from __future__ import annotations

import pytest

from strix.report.proof import (
    FIDELITY_LEVELS,
    fidelity_rank,
    fidelity_summary,
    proof_fidelity,
)


@pytest.mark.parametrize(
    "report, expected",
    [
        # Full exploit: PoC verified + validator confirmed + reachable
        (
            {
                "poc_verification": {"status": "verified"},
                "validation": {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
            },
            "full_exploit",
        ),
        # Verified PoC but validator not confirmed
        (
            {
                "poc_verification": {"status": "verified"},
                "validation": {"verdict": "inconclusive"},
            },
            "verified_poc",
        ),
        # Verified PoC but not reachable
        (
            {
                "poc_verification": {"status": "verified"},
                "validation": {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
                "reachability": "not_demonstrated",
            },
            "verified_poc",
        ),
        # Validated claim: validator confirmed but no verified PoC
        (
            {
                "poc_verification": {"status": "not_executable"},
                "validation": {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
            },
            "validated_claim",
        ),
        # Demonstrated: PoC ran but unproven status
        (
            {"poc_verification": {"status": "timeout"}},
            "demonstrated",
        ),
        (
            {"poc_verification": {"status": "not_rerun"}},
            "demonstrated",
        ),
        # Theoretical: no PoC at all
        ({}, "theoretical"),
        ({"poc_verification": {"status": "not_reproduced"}}, "theoretical"),
        # Disputed: validator refuted
        (
            {
                "validation": {"verdict": "refuted", "claim_correct": "no"},
            },
            "disputed",
        ),
        # Dependency CVE → validated_claim
        ({"finding_class": "dependency_cve"}, "validated_claim"),
        # Refuted but claim_correct=yes → dormant disposition but not disputed fidelity
        # This is the "weakness is real but unreachable" case
        (
            {
                "validation": {"verdict": "refuted", "claim_correct": "yes", "reached": "no"},
            },
            "theoretical",  # no PoC, validator says unreachable
        ),
    ],
    ids=[
        "full_exploit",
        "verified_poc_no_validator",
        "verified_poc_not_reachable",
        "validated_claim",
        "demonstrated_timeout",
        "demonstrated_not_rerun",
        "theoretical_empty",
        "theoretical_not_reproduced",
        "disputed",
        "dependency_cve",
        "refuted_claim_yes",
    ],
)
def test_proof_fidelity(report: dict, expected: str) -> None:
    assert proof_fidelity(report) == expected


def test_fidelity_rank_order() -> None:
    for i, level in enumerate(FIDELITY_LEVELS):
        assert fidelity_rank(level) == i
    assert fidelity_rank("unknown_level") == len(FIDELITY_LEVELS)


def test_fidelity_summary() -> None:
    reports = [
        {
            "poc_verification": {"status": "verified"},
            "validation": {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
        },
        {"poc_verification": {"status": "verified"}},
        {},
    ]
    counts = fidelity_summary(reports)
    assert counts == {"full_exploit": 1, "verified_poc": 1, "theoretical": 1}


def test_ranking_sorts_correctly() -> None:
    reports = [
        {},  # theoretical
        {
            "poc_verification": {"status": "verified"},
            "validation": {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
        },  # full_exploit
        {"poc_verification": {"status": "timeout"}},  # demonstrated
    ]
    ranked = sorted(reports, key=lambda r: fidelity_rank(proof_fidelity(r)))
    assert [proof_fidelity(r) for r in ranked] == ["full_exploit", "demonstrated", "theoretical"]
