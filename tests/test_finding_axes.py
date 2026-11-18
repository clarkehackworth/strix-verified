"""Structured finding axes: classification, scoring, and band assignment."""

from __future__ import annotations

from strix.report.axes import band, classify, classify_and_score, priority_score


def test_classify_full_report() -> None:
    report = {
        "severity": "HIGH",
        "confidence": "medium",
        "poc_verification": {"status": "verified"},
        "endpoint": "https://example.com/api",
    }
    axes = classify(report)
    assert axes == {
        "severity": "high",
        "confidence": "medium",
        "exploitability": "proven",
        "scope": "remote_unauthenticated",
    }


def test_classify_missing_fields() -> None:
    axes = classify({})
    assert axes["severity"] == "medium"
    assert axes["confidence"] == "low"
    assert axes["exploitability"] == "unknown"


def test_classify_exploitability_levels() -> None:
    assert classify({"poc_verification": {"status": "verified"}})["exploitability"] == "proven"
    assert (
        classify({"poc_verification": {"status": "not_reproduced"}})["exploitability"]
        == "demonstrated"
    )
    assert classify({"poc_verification": {"status": "timeout"}})["exploitability"] == "demonstrated"
    assert classify({"poc_script_code": "echo test"})["exploitability"] == "theoretical"
    assert classify({})["exploitability"] == "unknown"


def test_classify_scope_auth_hints() -> None:
    assert classify({"endpoint": "/api/data"})["scope"] == "remote_unauthenticated"
    assert classify({"endpoint": "/api/auth/login"})["scope"] == "remote_authenticated"
    assert classify({"reachability": "not_demonstrated"})["scope"] == "local"
    assert classify({"finding_class": "dependency_cve"})["scope"] == "local"


def test_priority_ordering() -> None:
    critical_proven = priority_score(
        {
            "severity": "critical",
            "exploitability": "proven",
            "confidence": "high",
            "scope": "remote_unauthenticated",
        }
    )
    high_theoretical = priority_score(
        {
            "severity": "high",
            "exploitability": "theoretical",
            "confidence": "medium",
            "scope": "remote_authenticated",
        }
    )
    medium_proven = priority_score(
        {
            "severity": "medium",
            "exploitability": "proven",
            "confidence": "high",
            "scope": "remote_unauthenticated",
        }
    )
    # medium+proven outranks high+theoretical because exploitability weighs 30%
    assert critical_proven > medium_proven > high_theoretical


def test_band_assignments() -> None:
    assert band(90) == "critical_action"
    assert band(70) == "high_priority"
    assert band(50) == "medium_priority"
    assert band(25) == "low_priority"
    assert band(10) == "informational"


def test_scores_deterministic() -> None:
    report = {
        "severity": "high",
        "confidence": "medium",
        "poc_verification": {"status": "verified"},
    }
    a = classify_and_score(report)
    b = classify_and_score(report)
    assert a == b
    assert "axes" in a and "priority_score" in a and "priority_band" in a


def test_classify_and_score_integration() -> None:
    result = classify_and_score(
        {
            "severity": "critical",
            "confidence": "high",
            "poc_verification": {"status": "verified"},
            "endpoint": "https://example.com/api",
        }
    )
    assert result["priority_score"] == 100.0
    assert result["priority_band"] == "critical_action"
