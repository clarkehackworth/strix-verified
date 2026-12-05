"""The evidence model at the points it is recorded: filing, PoC re-run, validation."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from strix.config import run_config
from strix.interface.run_tools import check_run
from strix.report.state import ReportState, get_global_report_state, set_global_report_state
from strix.tools.reporting.tool import (
    _do_create,
    _do_create_dependency,
    _do_update,
    _verify_revised_poc,
    build_proof,
    poc_rerun_block,
)
from strix.tools.resources import registry
from strix.tools.validation.tools import _do_record, validator_task


READ_ONLY_POC = (
    "```python\nprint('STRIX_POC_START')\nprint('STRIX_POC_SAFETY: read_only')\n"
    "print('STRIX_POC_POSITION: identity:alice')\nprint('STRIX_POC_EVIDENCE: x')\n```"
)
MUTATING_POC = "```python\nprint('STRIX_POC_START')\nprint('STRIX_POC_EVIDENCE: x')\n```"
CLOSED_GATE = {"name": "ENABLE_EXPORT", "state": "closed", "source": "config/prod.yaml:41"}
RUN_CONFIG = {
    "assets": [
        {
            "name": "shop",
            "environments": {
                "staging": {"url": "https://staging.shop.example.com", "deployed_ref": "a1b2c3d"},
                "dev": {"url": "https://dev.shop.example.com", "safety": {"poc_rerun": "none"}},
            },
        }
    ],
    "identities": [
        {"name": "alice", "role": "user", "auth": {"method": "none"}},
        {"name": "Root", "role": "Admin", "auth": {"method": "none"}},
    ],
}


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.chdir(tmp_path)
    previous = get_global_report_state()
    state = ReportState("evidence-filing-test")
    set_global_report_state(state)
    run_config.configure(RUN_CONFIG)
    registry.configure(RUN_CONFIG)
    yield state
    run_config.configure(None)
    registry.configure(None)
    set_global_report_state(previous)


def _kwargs(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "title": "SQL injection in the export job",
        "description": "d",
        "impact": "i",
        "target": "https://staging.shop.example.com",
        "technical_analysis": "t",
        "poc_description": "1. run it",
        "poc_script_code": READ_ONLY_POC,
        "remediation_steps": "r",
        "evidence": "e",
        "assumptions": "a",
        "counterevidence": "checked for a WAF and parameterization; none on this path",
        "confidence": "medium",
        "confidence_rationale": "the system has not re-run the PoC",
        "severity_change_conditions": "s",
        "fix_effort": "low",
        "cvss_breakdown": {
            "attack_vector": "N",
            "attack_complexity": "L",
            "privileges_required": "N",
            "user_interaction": "N",
            "scope": "U",
            "confidentiality": "H",
            "integrity": "N",
            "availability": "N",
        },
        "endpoint": None,
        "method": None,
        "cve": None,
        "cwe": None,
        "code_locations": None,
    }
    base.update(overrides)
    return base


def _runner(calls: list[str]) -> Any:
    async def run(code: str) -> dict[str, Any]:
        calls.append(code)
        return {"status": "verified", "reason": "exit 0 with evidence", "position": None}

    return run


def _file(state: ReportState, **overrides: Any) -> dict[str, Any]:
    result = asyncio.run(_do_create(**_kwargs(**overrides)))
    assert result["success"] is True, result
    return next(r for r in state.vulnerability_reports if r["id"] == result["report_id"])


# --- facets ---------------------------------------------------------------------


def test_practice_facets_are_stored_and_reachability_is_derived(report_state: ReportState) -> None:
    report = _file(
        report_state,
        facets={"precondition": "deploy", "exposure": "not_exposed", "gates": [CLOSED_GATE]},
    )
    assert report["facets"]["precondition"] == "deploy"
    assert report["facets"]["gates"][0]["verified_by"] == "static_trace"
    assert report["reachability"] == "not_demonstrated"
    assert "ENABLE_EXPORT" in report["reachability_gap"]
    assert "config/prod.yaml:41" in report["reachability_gap"]
    assert check_run_problems(report) == []


def check_run_problems(report: dict[str, Any]) -> list[str]:
    Path("run").mkdir(exist_ok=True)
    Path("run/vulnerabilities.json").write_text(json.dumps([report], default=str))
    return [p for p in check_run(Path("run")) if "facets" in p or "reachability" in p]


def test_perimeter_facets_derive_demonstrated(report_state: ReportState) -> None:
    report = _file(report_state, facets={"precondition": "perimeter", "input_control": "attacker"})
    assert report["reachability"] == "demonstrated"
    assert "reachability_gap" not in report


def test_explicit_reachability_is_kept_beside_facets(report_state: ReportState) -> None:
    report = _file(
        report_state,
        facets={"precondition": "config", "input_source": "settings.py:12 reads DB_URL"},
        reachability="not_demonstrated",
        reachability_gap="my own words",
    )
    assert report["reachability_gap"] == "my own words"


def test_filing_without_facets_is_unchanged(report_state: ReportState) -> None:
    report = _file(report_state)
    assert "facets" not in report
    assert report["reachability"] == "demonstrated"


@pytest.mark.parametrize(
    ("facets", "needle"),
    [
        ({"precondition": "deploy"}, "needs evidence"),
        ({"precondition": "sometimes"}, "facets.precondition"),
        ({"precondition": "perimeter", "input_control": "operator"}, "contradicts"),
        ("perimeter", "must be an object"),
    ],
)
def test_bad_facets_refuse_the_filing(report_state: ReportState, facets: Any, needle: str) -> None:
    result = asyncio.run(_do_create(**_kwargs(facets=facets)))
    assert result["success"] is False
    assert any(needle in e for e in result["errors"]), result["errors"]
    assert report_state.vulnerability_reports == []


def test_update_sets_facets_and_refuses_bad_ones(report_state: ReportState) -> None:
    report = _file(report_state)
    bad = _do_update(
        report_id=report["id"],
        update_reason="found the gate",
        fields={"facets": {"precondition": "deploy"}},
        agent_id=None,
        agent_name=None,
    )
    assert bad["success"] is False
    ok = _do_update(
        report_id=report["id"],
        update_reason="found the gate",
        fields={"facets": {"precondition": "deploy", "gates": [CLOSED_GATE]}},
        agent_id=None,
        agent_name=None,
    )
    assert ok["success"] is True, ok
    assert report["facets"]["precondition"] == "deploy"
    assert report["reachability"] == "not_demonstrated"


def test_check_run_flags_an_unsupported_practice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    report = {"id": "vuln-0001", "facets": {"precondition": "config"}}
    assert any("facets.precondition config" in p for p in check_run_problems(report))
    report["facets"]["input_source"] = "settings.py:12"
    assert check_run_problems(report) == []
    assert check_run_problems({"id": "vuln-0002"}) == []  # a run from before facets


# --- proofs ---------------------------------------------------------------------


def test_filing_records_a_signed_proof(report_state: ReportState) -> None:
    calls: list[str] = []
    report = _file(report_state, poc_runner=_runner(calls), poc_mode="warn")
    assert len(calls) == 1
    assert report["poc_verification"]["status"] == "verified"
    (proof,) = report["proofs"]
    assert proof["environment"] == "staging"
    assert proof["environment_source"] == "declared"
    assert proof["target"] == "https://staging.shop.example.com"
    assert (proof["result"], proof["status"]) == ("positive", "verified")
    assert proof["commit"] == "a1b2c3d"
    assert (proof["position"], proof["safety"]) == ("identity:alice", "read_only")
    assert proof["privileged"] is False
    assert proof["at"].endswith("Z")
    assert report["proven_in"] == ["staging"]


def test_code_finding_proof_uses_the_runs_commit(report_state: ReportState) -> None:
    report_state.run_record["source_refs"] = [{"sha": "feedbeef", "source_path": "."}]
    report = _file(report_state, target="shop-api", poc_runner=_runner([]), poc_mode="warn")
    (proof,) = report["proofs"]
    assert (proof["environment"], proof["environment_source"]) == ("code", None)
    assert proof["commit"] == "feedbeef"


def test_admin_only_poc_is_privileged_and_proves_nothing_about_reach() -> None:
    registry.configure(RUN_CONFIG)
    try:
        proof = build_proof(
            {
                "target": "http://localhost:3000",
                "poc_script_code": "print('STRIX_POC_POSITION: identity:Root')",
                "poc_verification": {"status": "verified"},
            },
            [],
        )
    finally:
        registry.configure(None)
    assert proof is not None
    assert proof["environment"] == "local"
    assert proof["position"] == "identity:root"
    assert proof["safety"] == "mutating"  # no safety line
    assert proof["privileged"] is True
    assert build_proof({"target": "x"}, []) is None


def test_inferred_environment_commit_is_unknown_off_local(report_state: ReportState) -> None:
    report_state.run_record["source_refs"] = [{"sha": "feedbeef", "source_path": "."}]
    verdict = {"poc_verification": {"status": "not_reproduced"}, "poc_script_code": ""}
    remote = build_proof({"target": "https://shop.example.com", **verdict}, [{"sha": "feedbeef"}])
    local = build_proof({"target": "http://127.0.0.1:8080", **verdict}, [{"sha": "feedbeef"}])
    assert remote is not None
    assert local is not None
    assert (remote["environment"], remote["environment_source"]) == ("production", "inferred")
    assert remote["commit"] is None
    assert remote["result"] == "negative"
    assert local["commit"] == "feedbeef"


# --- production safety ----------------------------------------------------------


def test_restricted_tier_does_not_rerun_a_mutating_poc(report_state: ReportState) -> None:
    calls: list[str] = []
    report = _file(
        report_state, poc_script_code=MUTATING_POC, poc_runner=_runner(calls), poc_mode="enforce"
    )
    assert calls == []
    verdict = report["poc_verification"]
    assert verdict["status"] == "not_rerun"
    assert "staging (declared)" in verdict["reason"]
    assert "mutating" in verdict["reason"]
    assert report["proofs"][0]["result"] == "not_attempted"
    assert "proven_in" not in report or report["proven_in"] == []


@pytest.mark.usefixtures("report_state")
def test_poc_rerun_modes() -> None:
    assert poc_rerun_block("https://staging.shop.example.com", None, READ_ONLY_POC) is None
    assert poc_rerun_block("http://localhost:3000", None, MUTATING_POC) is None
    assert poc_rerun_block("shop-api", None, MUTATING_POC) is None  # code-only: the sandbox
    none = poc_rerun_block("https://dev.shop.example.com", None, READ_ONLY_POC)
    assert none is not None
    assert "dev (declared)" in none
    inferred = poc_rerun_block("repo", "https://shop.example.com/api", MUTATING_POC)
    assert inferred is not None
    assert "production (inferred)" in inferred


def test_revised_poc_obeys_the_same_restriction(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _file(report_state)
    calls: list[str] = []
    monkeypatch.setattr(
        "strix.tools.reporting.tool._poc_check", lambda _ctx: (_runner(calls), "warn")
    )
    fields: dict[str, Any] = {"poc_script_code": MUTATING_POC}
    assert asyncio.run(_verify_revised_poc(None, report["id"], fields)) is None  # type: ignore[arg-type]
    assert calls == []
    assert fields["poc_verification"]["status"] == "not_rerun"
    fields = {"poc_script_code": READ_ONLY_POC}
    asyncio.run(_verify_revised_poc(None, report["id"], fields))  # type: ignore[arg-type]
    assert len(calls) == 1


# --- validator ------------------------------------------------------------------


def _record(rid: str, **overrides: Any) -> dict[str, Any]:
    args: dict[str, Any] = {
        "assigned_report_id": rid,
        "agent_id": "v1",
        "report_id": rid,
        "reasoning": "r",
        "evidence": "e",
        **overrides,
    }
    return _do_record(**args)


def test_refuted_means_the_weakness_is_not_real(report_state: ReportState) -> None:
    rid = _file(report_state)["id"]
    wrong = _record(rid, verdict="refuted", claim_correct="yes", reached="no")
    assert wrong["success"] is False
    assert any("unreached" in e for e in wrong["errors"])
    assert (
        _record(rid, verdict="refuted", claim_correct="unclear", reached="no")["success"] is False
    )
    assert _record(rid, verdict="unreached", claim_correct="yes", reached="yes")["success"] is False
    assert _record(rid, verdict="unreached", claim_correct="no", reached="no")["success"] is False
    ok = _record(rid, verdict="unreached", claim_correct="yes", reached="no")
    assert ok["success"] is True
    assert report_state.vulnerability_reports[0]["validation"]["verdict"] == "unreached"
    assert _record(rid, verdict="refuted", claim_correct="no", reached="no")["success"] is True


def test_validator_facets_are_stored_beside_the_filers(report_state: ReportState) -> None:
    filed = {"precondition": "perimeter", "input_control": "attacker"}
    report = _file(report_state, facets=filed)
    assert '"precondition": "perimeter"' in validator_task(report)
    bad = _record(
        report["id"],
        verdict="unreached",
        claim_correct="yes",
        reached="no",
        facets={"precondition": "deploy"},
    )
    assert bad["success"] is False
    assert "validation" not in report
    observed = {"precondition": "deploy", "gates": [CLOSED_GATE]}
    ok = _record(
        report["id"], verdict="unreached", claim_correct="yes", reached="no", facets=observed
    )
    assert ok["success"] is True
    assert report["facets"] == filed
    assert report["facets_validator"]["precondition"] == "deploy"
    assert report["validation"]["facets"] == report["facets_validator"]


# --- dependency components ------------------------------------------------------


def _dependency(**overrides: Any) -> dict[str, Any]:
    args: dict[str, Any] = {
        "title": "CVE-2021-23337 in lodash 4.17.20",
        "description": "Command injection via template.",
        "target": "repo/package.json",
        "cve": "CVE-2021-23337",
        "package_name": "lodash",
        "installed_version": "4.17.20",
        "impact": "Arbitrary command execution.",
        "remediation_steps": "Upgrade to 4.17.21.",
        "assumptions": "Assumes the template sink is reachable.",
        "package_ecosystem": "npm",
        "manifest_path": "package-lock.json",
        "fixed_version": "4.17.21",
        "cwe": None,
        "advisory_cvss": 7.2,
        "technical_analysis": None,
        "fix_effort": "low",
        "reachability": "reachable",
        "reachability_evidence": "src/render.js:14 calls _.template with req.body.tpl",
        "contextual_cvss_breakdown": _kwargs()["cvss_breakdown"],
        "contextual_cvss_reasoning": (
            "POST /render (src/routes.js:8) passes req.body.tpl to _.template at "
            "src/render.js:14 with no authentication, so the published rating holds."
        ),
        **overrides,
    }
    return asyncio.run(_do_create_dependency(**args))


def test_component_reach_is_validated_and_stored(report_state: ReportState) -> None:
    bad = _dependency(component_reach="very")
    assert bad["success"] is False
    assert any("component_reach" in e for e in bad["errors"])
    ok = _dependency(component_reach="Symbol_Called")
    assert ok["success"] is True, ok
    metadata = report_state.vulnerability_reports[0]["dependency_metadata"]
    assert metadata["component_reach"] == "symbol_called"


def test_a_practice_claim_must_be_checked_by_the_validator(report_state: ReportState) -> None:
    claimed = {"precondition": "deploy", "gates": [CLOSED_GATE]}
    rid = _file(report_state, facets=claimed)["id"]
    # Agreeing the weakness exists says nothing about "nobody reaches it".
    bare = _record(rid, verdict="confirmed", claim_correct="yes", reached="yes")
    assert bare["success"] is False
    assert "practice" in bare["errors"][0]
    reached = _record(
        rid,
        verdict="confirmed",
        claim_correct="yes",
        reached="yes",
        facets={"precondition": "perimeter", "input_control": "attacker"},
    )
    assert reached["success"] is True
    # Saying the weakness itself is wrong needs no facets.
    other = _file(report_state, facets=claimed, title="Second gated weakness in export")["id"]
    assert _record(other, verdict="refuted", claim_correct="no", reached="no")["success"] is True
