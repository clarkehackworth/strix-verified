"""A parked worker within the cap must not look like it occupies the slot.

Regression: on an interactive resume the first parked worker was counted against
STRIX_MAX_ACTIVE_AGENTS and left out of the parked-workers notice, so the root
waited forever on a child that nothing would ever start.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from strix.config import loader
from strix.core import execution
from strix.core.agents import AgentCoordinator


if TYPE_CHECKING:
    import pytest
    from agents import RunConfig


async def test_parked_worker_is_reported_and_not_counted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_MAX_ACTIVE_AGENTS", "1")
    loader._cached = None

    starts: list[dict[str, Any]] = []

    async def fake_start(**kw: Any) -> None:
        starts.append(kw)

    monkeypatch.setattr(execution, "_start_child_runner", fake_start)

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", None)
    await coordinator.register("w1", "MCP Proxy", "root")
    await coordinator.register("w2", "Git Plugin", "root")
    # Both had already yielded before the interruption.
    await coordinator.set_status("w1", "waiting")
    await coordinator.set_status("w2", "waiting")

    await execution.respawn_subagents(
        coordinator=coordinator,
        factory=lambda **_kw: object(),
        agents_db_path=Path("/nonexistent"),
        sessions_to_close=[],
        run_config=None,  # type: ignore[arg-type]
        max_turns=5,
        interactive=True,
        parent_ctx={},
        root_id="root",
    )

    # Every parked worker is both respawned parked and named to the root.
    assert all(kw["start_parked"] for kw in starts)
    notice = coordinator.runtimes["root"].mailbox[-1]["content"]
    assert "w1" in notice and "w2" in notice
    assert "PARKED" in notice


async def test_finished_agents_keep_their_status_on_resume(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A completed worker or validator must not turn into waiting/stopped on resume."""
    starts: list[dict[str, Any]] = []

    async def fake_start(**kw: Any) -> None:
        starts.append(kw)

    monkeypatch.setattr(execution, "_start_child_runner", fake_start)

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", None)
    await coordinator.register("w1", "Done Worker", "root")
    await coordinator.register("v1", "Validator", "root", role="validator")
    await coordinator.register("v2", "Busy Validator", "root", role="validator")
    await coordinator.set_status("w1", "completed")
    await coordinator.set_status("v1", "completed")

    await execution.respawn_subagents(
        coordinator=coordinator,
        factory=lambda **_kw: object(),
        agents_db_path=Path("/nonexistent"),
        sessions_to_close=[],
        run_config=None,  # type: ignore[arg-type]
        max_turns=5,
        interactive=True,
        parent_ctx={},
        root_id="root",
    )

    assert coordinator.statuses["w1"] == "completed"
    assert coordinator.statuses["v1"] == "completed"
    assert coordinator.statuses["v2"] == "stopped"
    # The finished worker is still respawned parked so a message can resume it,
    # but the root is not told to wake it.
    assert [kw["child_id"] for kw in starts] == ["w1"]
    assert starts[0]["start_parked"] is True
    assert not coordinator.runtimes["root"].mailbox


async def test_finished_worker_stopped_after_a_late_message_still_shows_completed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A parent stopping a finished worker to free its slot must not relabel it 'stopped'."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("w1", "SQLi Specialist", parent_id="root")
    await coordinator.set_status("w1", "completed")

    async def _parent_stops_it(*_args: object, **_kwargs: object) -> None:
        await coordinator.request_stop("w1")

    monkeypatch.setattr(execution, "_run_until_lifecycle", _parent_stops_it)
    task = asyncio.create_task(
        execution._run_agent_loop(
            agent=object(),
            initial_input=[],
            run_config=cast("RunConfig", object()),
            context={"agent_id": "w1", "parent_id": "root"},
            max_turns=1,
            coordinator=coordinator,
            agent_id="w1",
            interactive=True,
            session=None,
            start_parked=True,
            event_sink=None,
            hooks=None,
        )
    )
    await asyncio.sleep(0)
    await coordinator.send("w1", {"from": "root", "content": "anything left?"})
    for _ in range(50):
        await asyncio.sleep(0.01)
        if coordinator.statuses["w1"] == "completed":
            break
    task.cancel()
    assert coordinator.statuses["w1"] == "completed"
