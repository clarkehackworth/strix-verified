"""A parked worker within the cap must not look like it occupies the slot.

Regression: on an interactive resume the first parked worker was counted against
STRIX_MAX_ACTIVE_AGENTS and left out of the parked-workers notice, so the root
waited forever on a child that nothing would ever start.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.config import loader
from strix.core import execution
from strix.core.agents import AgentCoordinator


if TYPE_CHECKING:
    import pytest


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
