"""needs_follow_up is open work; blocked is the reviewable way to close it."""

from __future__ import annotations

from typing import TYPE_CHECKING

from strix.core import phases
from strix.report import endpoints as inventory
from strix.report import state as report_state
from strix.tools.coverage import tools as coverage
from strix.tools.phases.tools import _open_work, note_refusal


if TYPE_CHECKING:
    import pytest


def _fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(coverage, "_coverage_storage", {})
    monkeypatch.setattr(coverage, "_coverage_path", None)


def test_blocked_needs_a_reason_a_reviewer_can_check(monkeypatch: pytest.MonkeyPatch) -> None:
    _fresh(monkeypatch)
    common = {
        "surface": "POST /rest/chat",
        "risk_area": "LLM prompt injection",
        "agent_id": "a",
        "agent_name": "LLM-Hunter",
    }
    short = coverage._record_impl(**common, outcome="blocked", evidence="n/a")
    assert short["success"] is False
    ok = coverage._record_impl(
        **common,
        outcome="blocked",
        evidence="The Ollama backend at localhost:11434 refuses connections; every call 503s.",
    )
    assert ok["success"] is True


def test_a_follow_up_row_does_not_test_an_endpoint() -> None:
    endpoints = [{"id": "EP-1", "method": "GET", "path": "/reset", "verified": True}]
    parked = {
        "surface": "GET /reset",
        "risk_area": "authorization",
        "outcome": "needs_follow_up",
        "evidence": "not probed; covered by siblings",
    }
    assert [g["kind"] for g in inventory.endpoint_gaps(endpoints, [parked])] == [
        "endpoint_untested"
    ]
    blocked = {**parked, "outcome": "blocked", "evidence": "the route 404s in this build"}
    assert inventory.endpoint_gaps(endpoints, [blocked]) == []


def test_unread_salvage_blocks_breadth_scans_and_follow_ups_block_deep() -> None:
    entries = [
        {"entry_id": "a1", "surface": "Recon (agent 1)", "outcome": "needs_follow_up",
         "risk_area": coverage.SALVAGE_RISK_AREA, "salvage_of": "Recon"},
        {"entry_id": "b2", "surface": "GET /x", "outcome": "needs_follow_up",
         "risk_area": "authorization"},
        {"entry_id": "c3", "surface": "GET /y", "outcome": "blocked", "risk_area": "xxe"},
    ]  # fmt: skip
    standard = _open_work(entries, "standard")
    assert len(standard["open_salvage_rows"]) == 1 and "open_follow_ups" not in standard
    deep = _open_work(entries, "deep")
    assert deep["open_follow_ups"] == ["GET /x / authorization [b2]"]
    failures = phases.coverage_failures(deep)
    assert any("unfiled evidence" in f for f in failures)
    assert any("still needs_follow_up" in f for f in failures)
    # The budget running out still ends the scan.
    assert phases.coverage_failures({**deep, "budget_ended": True}) == []


class _State:
    def __init__(self) -> None:
        self.run_record: dict[str, object] = {}
        self.requests = 0

    def get_total_llm_requests(self) -> int:
        return self.requests

    def save_run_data(self) -> None:
        pass


def test_a_deep_scan_stalled_on_follow_ups_may_finish_after_the_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = _State()
    monkeypatch.setattr(report_state, "get_global_report_state", lambda: state)
    monkeypatch.setenv("STRIX_DEEP_FOLLOW_UP_REFUSALS", "3")
    monkeypatch.setenv("STRIX_DEEP_FOLLOW_UP_MIN_TURNS", "10")
    entries = [
        {"entry_id": f"e{i}", "surface": f"GET /{i}", "outcome": "needs_follow_up",
         "risk_area": "authorization"}
        for i in range(3)
    ]  # fmt: skip
    unmet = ["testing phase: 3 coverage entr(y/ies) are still needs_follow_up"]

    def refuse(open_rows: list[dict[str, object]], work: int) -> None:
        state.requests += work
        note_refusal(_open_work(open_rows, "deep", state.run_record), unmet)

    refuse(entries, 0)
    assert state.run_record["follow_up_refusals"] == 1
    # Calling finish_scan again without working the rows does not count.
    refuse(entries, 1)
    refuse(entries, 1)
    assert state.run_record["follow_up_refusals"] == 1
    # Progress (fewer open than last time) does not count toward the cap.
    refuse(entries[:2], 10)
    assert state.run_record["follow_up_refusals"] == 1
    refuse(entries[:2], 10)
    assert "follow_up_cap_reached" not in state.run_record
    refuse(entries[:2], 10)
    assert state.run_record["follow_up_cap_reached"] == {"refusals": 3, "open": 2}
    # The gate no longer holds the scan; unread salvage still would.
    assert "open_follow_ups" not in _open_work(entries, "deep", state.run_record)
