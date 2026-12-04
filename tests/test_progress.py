"""The progress estimate: pure arithmetic over recorded facts, and the run/agent timers."""

from __future__ import annotations

import asyncio
import contextlib
from typing import Any

from strix.core import progress
from strix.core.agents import RUN_TIMER, AgentCoordinator
from strix.report import endpoints as inventory


def _percent(**facts: Any) -> float:
    return float(progress.estimate(facts)["percent"])


def test_nothing_recorded_is_indeterminate() -> None:
    doc = progress.estimate({})
    assert doc["percent"] == 0
    assert doc["indeterminate"]


def test_finished_is_one_hundred() -> None:
    assert _percent(finished=True) == 100


def test_half_tested_endpoint_earns_partial_credit() -> None:
    base = {"workers_total": 1, "checks_total": 30}
    untested = _percent(**base, checks_open=30)
    half = _percent(**base, checks_open=15)
    done = _percent(**base, checks_open=0)
    assert untested < half < done < 100


def test_running_agent_holds_testing_below_done() -> None:
    idle = progress.stage_fractions({"workers_total": 4, "checks_total": 500})
    busy = progress.stage_fractions({"workers_total": 4, "workers_active": 1, "checks_total": 500})
    assert idle["testing"] == 1.0
    assert busy["testing"] <= 0.95


def test_new_work_moves_the_estimate_back_and_says_why() -> None:
    tracker = progress.Tracker()
    before = {"workers_total": 2, "endpoints_total": 10, "checks_total": 20, "checks_open": 2}
    after = {"workers_total": 2, "endpoints_total": 24, "checks_total": 48, "checks_open": 30}
    high = tracker.update(before, [], run_seconds=600)
    low = tracker.update(after, [], run_seconds=605)
    assert low["percent"] < high["percent"]
    assert "14 new endpoint(s)" in low["notice"]["text"]


def test_unfiled_findings_do_not_stall_validation() -> None:
    fractions = progress.stage_fractions({"workers_total": 1, "checks_total": 10})
    assert fractions["validation"] == 1.0
    pending = progress.stage_fractions(
        {"workers_total": 1, "checks_total": 10, "findings": 4, "verdicts": 1}
    )
    assert pending["validation"] == 0.25


def test_phases_left_behind_are_complete_and_skipped_ones_carry_no_weight() -> None:
    fractions = progress.stage_fractions({"phase": "testing"})
    assert fractions["recon"] == fractions["threat_model"] == 1.0
    doc = progress.estimate({"phase": "testing", "skipped_phases": ["validation"]})
    assert [s["name"] for s in doc["stages"]] == ["recon", "threat_model", "testing", "report"]
    assert doc["label"] == "testing"


def test_todos_measure_a_scan_with_nothing_else_to_count() -> None:
    assert progress.stage_fractions({"todos_total": 4, "todos_done": 1})["testing"] == 0.25


def test_eta_uses_the_recent_rate_and_the_budget_caps_it() -> None:
    assert progress.eta_seconds([(60.0, 5.0)]) is None  # too early to extrapolate
    samples = [(0.0, 0.0), (600.0, 40.0), (900.0, 50.0)]
    # 10 points in the last 300s -> 50 points left takes 1500s.
    assert progress.eta_seconds(samples) == 1500
    # Half the budget gone in 900s: at most 900s more.
    assert progress.eta_seconds(samples, cost=5.0, max_budget=10.0) == 900
    # No movement in the window: fall back to the whole-run rate.
    assert progress.eta_seconds([(1000.0, 50.0), (1200.0, 50.0)]) == 1200


def test_timers_only_run_while_working_and_carry_over_a_resume(monkeypatch: Any) -> None:
    clock = [1000.0]
    monkeypatch.setattr("strix.core.agents.time.time", lambda: clock[0])

    async def scenario() -> None:
        first = AgentCoordinator()
        first.start_clock()
        first.statuses["root"] = "running"
        first.statuses["child"] = "running"
        first._sync_timers()
        clock[0] += 100
        first._set_status_locked("child", "completed")
        clock[0] += 50
        snap = await first.snapshot()
        assert snap["timers"] == {"root": 150.0, "child": 100.0, RUN_TIMER: 150.0}

        clock[0] += 5000  # the scan is down: nothing counts
        resumed = AgentCoordinator()
        resumed.start_clock()
        await resumed.restore(snap)
        clock[0] += 10
        await resumed.pause_budget()  # an operator pause stops the run timer
        resumed._set_status_locked("root", "budget_paused")
        clock[0] += 300
        assert (await resumed.snapshot())["timers"] == {
            "root": 160.0,
            "child": 100.0,
            RUN_TIMER: 160.0,
        }
        assert AgentCoordinator().timers() == {}  # a new run starts from zero

    asyncio.run(scenario())


def test_inventory_facts_are_reused_until_the_ledger_changes(monkeypatch) -> None:
    calls = []
    real = inventory.endpoint_gaps
    monkeypatch.setattr(
        inventory, "endpoint_gaps", lambda *a, **k: calls.append(1) or real(*a, **k)
    )
    endpoints = [{"id": "e1", "method": "GET", "path": "/a", "verified": True}]
    first = progress._inventory_facts(endpoints, [], 5, 0.0)
    assert progress._inventory_facts(endpoints, [], 5, 0.0) == first
    assert len(calls) == 1
    row = {"entry_id": "c1", "surface": "GET /a", "risk_area": "xss", "outcome": "ruled_out"}
    progress._inventory_facts(endpoints, [row], 5, 0.0)
    assert len(calls) == 2


def test_linked_todo_follows_its_agents() -> None:
    from strix.tools.todo import tools as todos  # noqa: PLC0415

    todos._todos_storage.clear()
    todos._todos_storage["root"] = {"t1": {"title": "XSS", "status": "pending"}}
    assert todos.link_agent("root", "t1", "a1") is None
    assert todos.link_agent("root", "nope", "a1")
    todo = todos._todos_storage["root"]["t1"]
    assert todo["status"] == "in_progress"
    todos.link_agent("root", "t1", "a2")

    assert not todos.sync_with_agents({"a1": "completed", "a2": "running"})
    assert todo["status"] == "in_progress"
    assert todos.sync_with_agents({"a1": "completed", "a2": "stopped"})
    assert todo["status"] == "done"
    # The owner reopening it is respected until a new agent takes it up.
    todo["status"] = "pending"
    assert not todos.sync_with_agents({"a1": "completed", "a2": "stopped"})
    todos.link_agent("root", "t1", "a3")
    assert todos.sync_with_agents({"a1": "completed", "a2": "stopped", "a3": "completed"})
    assert todo["status"] == "done"
    # Agents that only failed leave the todo to its owner.
    todos._todos_storage["root"]["t2"] = {"title": "SSRF", "status": "in_progress", "agents": ["b"]}
    assert not todos.sync_with_agents({"b": "failed"})
    todos._todos_storage.clear()


def test_recon_climbs_with_verified_endpoints_even_once_workers_run() -> None:
    facts = {"workers_total": 2, "endpoints_total": 16, "endpoints_verified": 9, "phase": "testing"}
    assert progress.stage_fractions(facts)["recon"] == 9 / 16
    assert progress.stage_fractions({**facts, "finished": True})["recon"] == 1.0


async def test_watch_targets_flags_a_dead_target_and_says_when_it_is_back() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.mark_running("root")
    tracker = progress.Tracker()
    answers = iter([True, False, False, False, False, True])
    seen: list[str | None] = []

    async def scripted(_client: object, _url: str) -> bool:
        seen.append(tracker.target_notice)
        try:
            return next(answers)
        except StopIteration:
            raise asyncio.CancelledError from None

    with contextlib.suppress(asyncio.CancelledError):
        await progress.watch_targets(
            tracker, coordinator, ["http://t:1/", "./src"], interval=0, probe=scripted
        )
    # Up, then three misses before it is called down, still down, then back.
    assert seen[:4] == [None] * 4
    assert seen[4] is not None and "http://t:1/ unreachable since" in seen[4]
    assert tracker.target_notice is None
    tracker.target_notice = "Target down: http://t:1/ unreachable since 04:57 UTC"
    assert tracker.update({}, [], run_seconds=0)["notice"]["text"] == tracker.target_notice
    mailbox = coordinator.runtimes["root"].mailbox
    assert [m["type"] for m in mailbox] == ["target_back"]
