from __future__ import annotations

import asyncio
from types import SimpleNamespace

from strix.core import execution, phases
from strix.core.agents import AgentCoordinator
from strix.report.state import ReportState


def test_usage_saves_are_throttled(monkeypatch, tmp_path) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="throttle")
    saves = []
    monkeypatch.setattr(state, "save_run_data", lambda *_a, **_k: saves.append(1))
    usage = SimpleNamespace(
        requests=1,
        input_tokens=1,
        output_tokens=1,
        total_tokens=2,
        input_tokens_details=None,
        output_tokens_details=None,
        request_usage_entries=[],
    )
    for _ in range(5):
        state.record_sdk_usage(agent_id="a", usage=usage)
    assert len(saves) == 1  # the rest ride the next save


def test_idle_auto_resume_wait_doubles() -> None:
    async def run() -> list[float | None]:
        coordinator = AgentCoordinator()
        await coordinator.register("root", "strix", parent_id=None)
        await coordinator.park_waiting("root", wait_kind="agents")
        waits = []
        for _ in range(3):
            waits.append(await execution._plain_waiting_timeout(coordinator, "root"))
            await coordinator.record_idle_resume("root")
        return waits

    base = execution._WAITING_AUTO_RESUME_TIMEOUT_S
    assert asyncio.run(run()) == [base, base * 2, base * 4]


def test_gate_says_to_fan_out_only_when_slots_are_free() -> None:
    facts = {"untested_endpoints": ["GET /a", "GET /b", "GET /c"], "free_worker_slots": 3}
    assert any("worker slot" in f for f in phases.coverage_failures(facts))
    assert not any(
        "worker slot" in f for f in phases.coverage_failures({**facts, "free_worker_slots": 0})
    )


def test_probe_paths_do_not_seed_the_inventory() -> None:
    from strix.report import endpoints  # noqa: PLC0415

    for probe in (
        "/assets/i18n/..%2f..%2fetc/hosts",
        "/assets/public/images/products/../../etc/shadow",
        "/ftp/%2e%2e/x",
    ):
        assert endpoints.is_probe_path(probe)
    assert not endpoints.is_probe_path("/rest/user/login?next=a%2Fb")
    assert not endpoints.is_probe_path("/api/Products/1")
    assert endpoints.normalize_observed_path("/api/BasketItems/1e3") == "/api/BasketItems/:id"
    assert endpoints.normalize_observed_path("/api/Recycles/1.5") == "/api/Recycles/:id"


def test_finishing_root_is_not_an_unfinished_agent() -> None:
    from strix.report import coverage  # noqa: PLC0415

    agents = [
        {"agent_name": "Root", "status": "running", "is_root": True},
        {"agent_name": "W", "status": "crashed", "is_root": False},
    ]
    done = coverage._completeness({"status": "completed"}, agents, "finished_by_tool")
    assert "Root" not in done["caveats"][0] and "W" in done["caveats"][0]
    cut = coverage._completeness({"status": "completed"}, agents, "budget")
    assert "Root" in cut["caveats"][0]


def test_refuted_finding_is_suppressed_in_sarif_and_noted_in_the_report(
    monkeypatch, tmp_path
) -> None:
    from strix.report import sarif  # noqa: PLC0415

    refuted = {
        "id": "vuln-0001",
        "title": "x",
        "severity": "medium",
        "validation": {"verdict": "refuted", "claim_correct": "no"},
    }
    result = sarif._build_result("CWE-1", 0, refuted, [])
    assert result["suppressions"][0]["status"] == "underReview"
    assert "suppressions" not in sarif._build_result("CWE-1", 0, {**refuted, "validation": {}}, [])

    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="note")
    state.vulnerability_reports = [refuted]
    assert "vuln-0001" in state._validation_note()
    state.vulnerability_reports = []
    assert state._validation_note() == ""


def test_finished_scan_reports_its_plan_done() -> None:
    from strix.core import progress  # noqa: PLC0415

    todos = [{"title": "t", "status": "pending", "priority": "normal", "seconds": 0.0}]
    doc = progress.Tracker().update(
        {"finished": True}, todos, run_seconds=1.0, cost=0.0, max_budget=None
    )
    assert doc["percent"] == 100 and doc["todos"][0]["status"] == "done"
