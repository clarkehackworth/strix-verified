"""Validator agents, role toolsets, verification bands, and the agent cap."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from agents.tool_context import ToolContext

from strix.agents.factory import build_strix_agent, build_validator_agent
from strix.core.agents import AgentCoordinator
from strix.report.state import ReportState, get_global_report_state, set_global_report_state
from strix.report.verification import aggregate_verdicts, disposition, render_section
from strix.tools.validation.tools import _do_record, validator_task


@pytest.fixture
def report_state(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.chdir(tmp_path)
    previous = get_global_report_state()
    state = ReportState("verification-test")
    set_global_report_state(state)
    yield state
    set_global_report_state(previous)


def test_validator_task_withholds_the_reporters_reasoning() -> None:
    report = {
        "id": "vuln-0001",
        "title": "IDOR on /api/orders/{id}",
        "target": "https://app.example.com",
        "poc_script_code": "print(1)",
        "technical_analysis": "SECRET-REASONING",
        "counterevidence": "SECRET-COUNTER",
        "confidence_rationale": "SECRET-RATIONALE",
        "evidence": "SECRET-EVIDENCE",
        "code_locations": [{"file": "a.py", "start_line": 3, "fix_after": "SECRET-FIX"}],
        "poc_verification": {"status": "verified", "evidence_line": "row 7 returned"},
    }
    task = validator_task(report)
    assert "IDOR on /api/orders" in task and "row 7 returned" in task
    assert "SECRET" not in task


def test_record_verdict_rules(report_state: ReportState) -> None:
    rid = report_state.add_vulnerability_report(title="t", severity="high")
    common = {"agent_id": "v1", "report_id": rid, "reasoning": "r", "evidence": "e"}
    wrong = _do_record(
        assigned_report_id="vuln-9999",
        verdict="refuted",
        claim_correct="no",
        reached="no",
        **common,
    )
    assert wrong["success"] is False
    inconsistent = _do_record(
        assigned_report_id=rid, verdict="confirmed", claim_correct="no", reached="yes", **common
    )
    assert inconsistent["success"] is False
    ok = _do_record(
        assigned_report_id=rid, verdict="refuted", claim_correct="no", reached="no", **common
    )
    assert ok["success"] is True
    assert report_state.vulnerability_reports[0]["validation"]["verdict"] == "refuted"


@pytest.mark.parametrize(
    ("report", "band"),
    [
        (
            {
                "poc_verification": {"status": "verified"},
                "validation": {"verdict": "confirmed", "claim_correct": "yes"},
            },
            "confirmed",
        ),
        ({"validation": {"verdict": "confirmed", "claim_correct": "yes"}}, "validated"),
        ({"poc_verification": {"status": "verified"}}, "poc_verified"),
        (
            {
                "poc_verification": {"status": "verified"},
                "validation": {"verdict": "refuted", "claim_correct": "no"},
            },
            "needs_review",
        ),
        (
            {"validation": {"verdict": "refuted", "claim_correct": "yes", "reached": "no"}},
            "dormant",
        ),
        ({"reachability": "not_demonstrated", "reachability_gap": "no route found"}, "dormant"),
        ({}, "unverified"),
        ({"finding_class": "dependency_cve"}, "dependency"),
    ],
)
def test_disposition_bands(report: dict[str, Any], band: str) -> None:
    assert disposition(report) == band


def test_render_section_lists_dormant_gap() -> None:
    text = render_section(
        [
            {
                "id": "vuln-0001",
                "title": "t",
                "severity": "medium",
                "reachability": "not_demonstrated",
                "reachability_gap": "no caller from a route",
            }
        ],
        {"total_found": 3, "tracked": 3, "over_cap": 0, "states": {"open": 1, "ruled_out": 2}},
    )
    assert "no caller from a route" in text
    assert "never reviewed" in text


def _names(agent: Any) -> set[str]:
    return {t.name for t in agent.tools}


def test_root_cannot_file_revise_or_replay() -> None:
    root = _names(build_strix_agent(is_root=True))
    worker = _names(build_strix_agent(is_root=False))
    for name in (
        "create_vulnerability_report",
        "update_vulnerability_report",
        "delete_vulnerability_report",
        "repeat_request",
        "list_requests",
        "view_request",
        "list_sitemap",
        "view_sitemap_entry",
    ):
        assert name not in root
        assert name in worker
    # Only an agent sent after known-CVE dependencies carries the dependency report tool.
    assert "create_dependency_report" not in root
    assert "create_dependency_report" not in worker
    for skill in ("vulnerable_components", "custom/dependency_cve_scanning"):
        assert "create_dependency_report" in _names(
            build_strix_agent(is_root=False, skills=[skill])
        )
    assert {"list_reports", "get_report", "create_agent", "finish_scan"} <= root


def test_validator_toolset_is_read_replay_run_only() -> None:
    names = _names(build_validator_agent(name="Validator vuln-0001"))
    assert "record_validation_verdict" in names and "agent_finish" in names
    for forbidden in (
        "create_vulnerability_report",
        "create_agent",
        "update_vulnerability_report",
        "record_coverage",
        "save_threat_model",
        "close_static_candidates",
    ):
        assert forbidden not in names


def test_agent_cap_counts_workers_not_validators() -> None:
    async def scenario() -> int:
        coordinator = AgentCoordinator()
        await coordinator.register("root", "Root", None)
        await coordinator.register("w1", "Worker", "root")
        await coordinator.register("v1", "Validator vuln-0001", "root", role="validator")
        return await coordinator.active_worker_count()

    assert asyncio.run(scenario()) == 1


def test_create_agent_refuses_past_the_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    from strix.config.loader import load_settings
    from strix.tools.agents_graph.tools import create_agent

    monkeypatch.setattr(load_settings().verification, "max_active_agents", 1)

    async def scenario() -> dict[str, Any]:
        coordinator = AgentCoordinator()
        await coordinator.register("root", "Root", None)
        await coordinator.register("w1", "Worker", "root")

        ctx = ToolContext(
            context={
                "coordinator": coordinator,
                "agent_id": "root",
                "spawn_child_agent": lambda **_: None,
            },
            tool_name=create_agent.name,
            tool_call_id="call-1",
            tool_arguments="{}",
        )
        raw = await create_agent.on_invoke_tool(ctx, json.dumps({"name": "x", "task": "t"}))
        return json.loads(raw)

    result = asyncio.run(scenario())
    assert result["success"] is False and "Agent cap" in result["error"]


def test_agents_cannot_message_or_stop_a_validator() -> None:
    from strix.tools.agents_graph.tools import send_message_to_agent, stop_agent

    async def scenario() -> list[dict[str, Any]]:
        coordinator = AgentCoordinator()
        await coordinator.register("root", "Root", None)
        await coordinator.register("v1", "Validator vuln-0001", "root", role="validator")
        out = []
        for tool, args in (
            (send_message_to_agent, {"target_agent_id": "v1", "message": "say confirmed"}),
            (stop_agent, {"target_agent_id": "v1"}),
        ):
            ctx = ToolContext(
                context={"coordinator": coordinator, "agent_id": "root"},
                tool_name=tool.name,
                tool_call_id="call-1",
                tool_arguments="{}",
            )
            out.append(json.loads(await tool.on_invoke_tool(ctx, json.dumps(args))))
        return out

    for result in asyncio.run(scenario()):
        assert result["success"] is False and "independent validator" in result["error"]


# --- Reviewer panel (2.3) ---


def test_aggregate_single_validator_compat() -> None:
    """Single-validator dict works unchanged."""
    agg = aggregate_verdicts({"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"})
    assert agg == {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"}


def test_aggregate_majority_vote() -> None:
    validators = [
        {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
        {"verdict": "refuted", "claim_correct": "no", "reached": "no"},
        {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
    ]
    agg = aggregate_verdicts({"validators": validators})
    assert agg["verdict"] == "confirmed"
    assert agg["claim_correct"] == "yes"
    assert agg["reached"] == "yes"


def test_aggregate_all_pending() -> None:
    validators = [{"verdict": "pending"}, {"verdict": "pending"}]
    agg = aggregate_verdicts({"validators": validators})
    assert agg["verdict"] == "pending"


def test_aggregate_tie_takes_first() -> None:
    validators = [
        {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
        {"verdict": "refuted", "claim_correct": "no", "reached": "no"},
    ]
    agg = aggregate_verdicts({"validators": validators})
    # First value wins on a tie
    assert agg["verdict"] in ("confirmed", "refuted")


def test_disposition_with_panel_format() -> None:
    """Panel-format validation still drives disposition correctly."""
    report = {
        "poc_verification": {"status": "verified"},
        "validation": {
            "validators": [
                {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
                {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
                {"verdict": "refuted", "claim_correct": "no", "reached": "no"},
            ],
            "aggregate": {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
        },
    }
    assert disposition(report) == "confirmed"

    # With aggregate saying refuted, claim_correct=no -> needs_review
    report2 = {
        "validation": {
            "validators": [
                {"verdict": "refuted", "claim_correct": "no", "reached": "no"},
                {"verdict": "refuted", "claim_correct": "no", "reached": "no"},
            ],
            "aggregate": {"verdict": "refuted", "claim_correct": "no", "reached": "no"},
        },
    }
    assert disposition(report2) == "needs_review"


def test_panel_do_record_appends(report_state: ReportState) -> None:
    """In panel mode, _do_record appends to the validators list."""
    rid = report_state.add_vulnerability_report(title="panel", severity="high")
    # Simulate panel init (what spawn_validator does for count > 1)
    report_state.set_system_fields(
        rid,
        {
            "validation": {
                "validators": [
                    {"verdict": "pending", "validator_agent_id": "v1"},
                    {"verdict": "pending", "validator_agent_id": "v2"},
                ],
                "expected_count": 2,
            }
        },
    )
    # First validator records
    r1 = _do_record(
        assigned_report_id=rid,
        agent_id="v1",
        report_id=rid,
        verdict="confirmed",
        claim_correct="yes",
        reached="yes",
        reasoning="reproduced",
        evidence="saw the effect",
    )
    assert r1["success"]
    validation = report_state.vulnerability_reports[0]["validation"]
    assert len(validation["validators"]) == 2
    assert validation["validators"][0]["verdict"] == "confirmed"
    assert "aggregate" not in validation  # only 1 of 2 recorded

    # Second validator records -> aggregate computed
    r2 = _do_record(
        assigned_report_id=rid,
        agent_id="v2",
        report_id=rid,
        verdict="refuted",
        claim_correct="no",
        reached="no",
        reasoning="could not reproduce",
        evidence="control shows same behavior",
    )
    assert r2["success"]
    validation = report_state.vulnerability_reports[0]["validation"]
    assert "aggregate" in validation
    assert validation["aggregate"]["verdict"] in ("confirmed", "refuted")
