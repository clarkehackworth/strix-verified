"""A stalled or stopped worker's unfiled prose reaches its parent and blocks false closures."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from agents.memory import SQLiteSession

from strix.core.agents import AgentCoordinator
from strix.core.execution import _notify_parent_on_stall
from strix.tools.coverage import tools as coverage


if TYPE_CHECKING:
    import pytest


async def test_salvaged_evidence_reaches_parent_and_blocks_ruled_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(coverage, "_coverage_storage", {})
    monkeypatch.setattr(coverage, "_coverage_path", None)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("w1", "SSH Command-Rule Bypass", parent_id="root")
    session = SQLiteSession("w1")
    await session.add_items(
        [
            {"role": "user", "content": "test the gate"},
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "bash -c hostname ran unapproved"}],
            },
        ]
    )
    await coordinator.attach_runtime("w1", session=session)

    await _notify_parent_on_stall(coordinator, "w1")

    notice = coordinator.runtimes["root"].mailbox[-1]["content"]
    assert "bash -c hostname ran unapproved" in notice
    assert "test the gate" not in notice
    (salvage_id,) = coverage._coverage_storage

    def clear(surface: str, agent: str, risk: str = "command approval") -> dict[str, Any]:
        return coverage._record_impl(
            surface=surface,
            risk_area=risk,
            outcome="ruled_out",
            evidence="policy is ask",
            agent_id="w2",
            agent_name=agent,
        )

    blocked = clear("approval rules list", "SSH Policy Check")
    assert blocked["blocking_entry_id"] == salvage_id
    assert clear("GET /api/users", "IDOR Hunter", "object-level authz")["success"]

    resolved = coverage._update_impl(
        entry_id=salvage_id,
        outcome="reported",
        evidence="filed",
        agent_id="w2",
        agent_name="SSH Policy Check",
    )
    assert resolved["success"]
    assert clear("approval rules list", "SSH Policy Check")["success"]


async def test_two_salvage_rows_do_not_deadlock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sibling stopped-agent rows sharing a word must not block each other's ruled_out."""
    monkeypatch.setattr(coverage, "_coverage_storage", {})
    monkeypatch.setattr(coverage, "_coverage_path", None)
    a = coverage.record_salvage("f83a9c63", "Authz-Hunter", "GET /api/Feedbacks/:id authz untested")
    b = coverage.record_salvage(
        "0ee48e85", "Authz Sweep", "PATCH /rest/products/:id authz untested"
    )
    assert a and b

    # Each resolves to ruled_out despite the other open sibling sharing "authz".
    for sid, name in ((a, "Authz-Hunter"), (b, "Authz Sweep")):
        r = coverage._update_impl(
            entry_id=sid,
            outcome="ruled_out",
            evidence="re-tested, gated",
            agent_id="w9",
            agent_name=name,
        )
        assert r["success"], r
