"""Every consumer reads kind and proof the same way (docs/advanced/validation-levels.mdx)."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

from strix.interface.main import findings_fail_build
from strix.report import axes, evidence, funnel, proof, sarif
from strix.report import state as state_module
from strix.report.state import ReportState
from strix.report.verification import disposition
from strix.report.writer import render_vulnerability_md, write_vulnerabilities
from strix.tools.reporting import tool


def _privileged_poc(**extra: Any) -> dict[str, Any]:
    return {
        "severity": "high",
        "poc_verification": {"status": "verified"},
        "proofs": [
            {"environment": "code", "result": "positive", "status": "verified", "privileged": True}
        ],
        **extra,
    }


def test_unclassified_environment_outranks_practice_for_fail_on() -> None:
    report = {
        "severity": "high",
        "facets": {
            "gates": [{"kind": "env", "state": "unknown", "environment": "staging"}],
            "environments": {"production": {"precondition": "config"}},
        },
    }
    assert evidence.kind_matrix(report) == {"staging": "unclassified", "production": "practice"}
    assert evidence.kind(report) == "unclassified"
    assert findings_fail_build([report], "high")


def test_stale_proof_is_not_proof_anywhere() -> None:
    stale = {
        "severity": "high",
        "poc_verification": {"status": "verified"},
        "proofs": [{"environment": "code", "result": "positive", "stale": True}],
    }
    assert proof.proof_fidelity(stale) == "demonstrated"
    assert disposition(stale) == "unverified"
    assert not findings_fail_build([stale], "high", verified_only=True)


def test_privileged_proof_proves_the_weakness_not_attacker_reach() -> None:
    report = _privileged_poc()
    assert proof.proof_fidelity(report) == "verified_poc"
    assert disposition(report) == "poc_verified"
    assert evidence.kind(report) == "unclassified"


def test_privileged_or_stale_proof_does_not_show_attacker_reach() -> None:
    stale = {
        "severity": "high",
        "poc_verification": {"status": "verified"},
        "proofs": [{"environment": "code", "result": "positive", "stale": True}],
    }
    for report in (_privileged_poc(), stale):
        assert axes.classify(report)["exploitability"] == "demonstrated"
        dep = {**report, "finding_class": "dependency_cve"}
        assert evidence.component_tier(dep) != "proven"
        assert evidence.kind(dep) != "vulnerability"
    confirmed = _privileged_poc(validation={"verdict": "confirmed", "claim_correct": "yes"})
    assert funnel.stage_reached(confirmed) < len(funnel.STAGES) - 1


def test_attacker_proof_still_counts() -> None:
    report = {
        "severity": "high",
        "poc_verification": {"status": "verified"},
        "validation": {"verdict": "confirmed", "claim_correct": "yes"},
        "facets": {"precondition": "perimeter"},
    }
    assert proof.proof_fidelity(report) == "full_exploit"
    assert axes.classify(report)["exploitability"] == "proven"
    assert disposition(report) == "confirmed"


def test_fail_on_verified_follows_kind() -> None:
    # Legacy "not demonstrated", but proven from an attacker's position: a vulnerability.
    proven = {
        "severity": "high",
        "reachability": "not_demonstrated",
        "facets": {"precondition": "perimeter"},
        "poc_verification": {"status": "verified"},
        "validation": {"verdict": "confirmed", "claim_correct": "yes"},
    }
    assert evidence.kind(proven) == "vulnerability"
    assert disposition(proven) == "confirmed"
    assert findings_fail_build([proven], "high", verified_only=True)

    dep = {
        "severity": "critical",
        "finding_class": "dependency_cve",
        "dependency_metadata": {"component_reach": "attacker_reachable"},
    }
    assert findings_fail_build([dep], "high", verified_only=True)
    dep_unreached = {**dep, "dependency_metadata": {"component_reach": "imported"}}
    assert not findings_fail_build([dep_unreached], "high", verified_only=True)


def test_dormant_status_is_exactly_a_practice() -> None:
    practice = {"severity": "high", "facets": {"precondition": "config"}}
    assert evidence.kind(practice) == "practice"
    assert disposition(practice) == "dormant"
    vuln = {
        "severity": "high",
        "reachability": "not_demonstrated",
        "facets": {"precondition": "perimeter"},
    }
    assert disposition(vuln) != "dormant"


def test_validation_note_skips_unreached() -> None:
    reports = [
        {"id": "a", "validation": {"verdict": "refuted", "claim_correct": "yes"}},
        {"id": "b", "validation": {"verdict": "refuted", "claim_correct": "no"}},
        {
            "id": "c",
            "validation": {
                "validators": [{"verdict": "refuted"}],
                "aggregate": {"verdict": "refuted", "claim_correct": "no"},
            },
        },
    ]
    note = ReportState._validation_note(SimpleNamespace(vulnerability_reports=reports))  # type: ignore[arg-type]
    assert "2 of 3" in note
    assert "b, c" in note


def test_sarif_practice_scores_as_info() -> None:
    practice = {"severity": "critical", "cvss": 9.8, "facets": {"precondition": "config"}}
    assert sarif._security_severity(practice) == "1.0"
    assert sarif._security_severity({"severity": "critical", "cvss": 9.8}) == "9.8"


def test_code_finding_poc_naming_restricted_target_is_gated(monkeypatch: Any) -> None:
    fake = SimpleNamespace(
        run_record={
            "environments": [
                {"target": "https://app.example.com", "restricted": True, "tier": "production"}
            ]
        }
    )
    monkeypatch.setattr(state_module, "get_global_report_state", lambda: fake)
    poc = "import requests\nrequests.post('https://app.example.com/api/x')\n"
    assert tool.poc_rerun_block("./repo", "src/app.py", poc) is not None
    assert tool.poc_rerun_block("./repo", "src/app.py", "print('local only')") is None
    safe = "# STRIX_POC_SAFETY: read_only\n" + poc
    assert tool.poc_rerun_block("./repo", "src/app.py", safe) is None


def test_reports_record_kind_fidelity_and_environment(tmp_path: Any) -> None:
    report = {
        "id": "vuln-0001",
        "title": "SQLi in login",
        "severity": "high",
        "timestamp": "2026-12-05T10:00:00Z",
        "target": "https://staging.example.com",
        "description": "d",
        "facets": {"precondition": "perimeter", "input_control": "attacker"},
        "poc_verification": {"status": "verified"},
        "validation": {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
        "proofs": [{"environment": "staging", "result": "positive", "commit": "a1b2c3d"}],
    }
    md = render_vulnerability_md(report)
    assert "**Kind:** vulnerability" in md
    assert "**Fidelity:** full_exploit" in md
    assert "**Proven in:** staging" in md

    write_vulnerabilities(tmp_path, [report], set())
    (stored,) = json.loads((tmp_path / "vulnerabilities.json").read_text())
    derived = stored["derived"]
    assert derived["kind"] == "vulnerability"
    assert derived["proof_fidelity"] == "full_exploit"
    assert derived["proven_in"] == ["staging"]
    assert derived["proof"]["achieved"] == "staging"
    assert "derived" not in report  # the in-memory record holds only facts

    disputed = {**report, "validation": {"verdict": "refuted", "claim_correct": "no"}}
    assert "**Kind:** disputed" in render_vulnerability_md(disputed)


def test_derived_grades_are_dropped_on_load(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="derived")
    finding = {"id": "vuln-0001", "title": "t", "severity": "high", "timestamp": "x"}
    run_dir = state.get_run_dir()
    (run_dir / "vulnerabilities.json").write_text(json.dumps([{**finding, "derived": {}}]))
    resumed = ReportState(run_name="derived")
    resumed.hydrate_from_run_dir()
    assert resumed.vulnerability_reports
    assert "derived" not in resumed.vulnerability_reports[0]


def _dep(**extra: Any) -> dict[str, Any]:
    return {
        "severity": "critical",
        "finding_class": "dependency_cve",
        "dependency_metadata": {"component_reach": "attacker_reachable"},
        **extra,
    }


def test_closed_gate_caps_a_dependency_at_practice() -> None:
    gate = {"kind": "feature_flag", "name": "IMPORT", "state": "closed", "source": "f.py:1"}
    assert evidence.kind(_dep()) == "vulnerability"
    assert evidence.kind(_dep(facets={"gates": [gate]})) == "practice"
    assert not findings_fail_build([_dep(facets={"gates": [gate]})], "high")
    # Closed only in production: open elsewhere, so overall is the worst of the two.
    prod_only = _dep(
        facets={
            "gates": [{**gate, "environment": "production"}],
            "environments": {"staging": {}},
        }
    )
    assert evidence.kind_matrix(prod_only) == {"staging": "vulnerability", "production": "practice"}
    assert evidence.kind(prod_only) == "vulnerability"
    # A proof from an attacker's position wins where it was made.
    proven = _dep(
        facets={"gates": [gate]},
        proofs=[{"environment": "staging", "result": "positive"}],
    )
    assert evidence.kind(proven, "staging") == "vulnerability"
    assert evidence.kind(proven, "production") == "practice"
