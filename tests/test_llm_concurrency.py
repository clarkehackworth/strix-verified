"""Global LLM-turn throttle: root exempt, workers + validators share one pool."""

from __future__ import annotations

import asyncio
import contextlib
from typing import TYPE_CHECKING

from agents import ModelSettings

import strix.core.agents as agents_mod
from strix.config.models import _TurnGuardModel
from strix.core.agents import AgentCoordinator
from strix.llm import request_log


if TYPE_CHECKING:
    import pytest


async def test_llm_slot_caps_non_root_and_exempts_root() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("w1", "worker", parent_id="root")
    await coordinator.register("v1", "validator", parent_id="root")
    coordinator.set_llm_concurrency(1)

    # Root is exempt: its slot never blocks, even while a worker holds the pool.
    async with coordinator.llm_slot("w1"):
        assert isinstance(coordinator.llm_slot("root"), contextlib.nullcontext)
        got_v1 = asyncio.Event()

        async def v1_turn() -> None:
            async with coordinator.llm_slot("v1"):
                got_v1.set()

        task = asyncio.create_task(v1_turn())
        await asyncio.sleep(0.02)
        assert not got_v1.is_set()  # validator queues behind the worker
        # While queued it is flagged blocked (TUI renders this as waiting).
        assert coordinator.llm_blocked_snapshot() == {"v1"}

    await asyncio.wait_for(task, timeout=1)
    assert got_v1.is_set()
    assert coordinator.llm_blocked_snapshot() == set()  # cleared once it ran


async def test_disabled_throttle_never_blocks() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("w1", "worker", parent_id="root")
    coordinator.set_llm_concurrency(0)
    async with coordinator.llm_slot("w1"), coordinator.llm_slot("w1"):
        pass  # no cap installed -> re-entrant no-op


async def test_slot_is_held_per_model_call_not_per_run() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("w1", "worker", parent_id="root")
    coordinator.set_llm_concurrency(1)
    sem = coordinator._llm_semaphore
    assert sem is not None
    held: list[bool] = []

    class _Inner:
        async def stream_response(self, *_a: object, **_k: object):  # type: ignore[no-untyped-def]
            held.append(sem.locked())
            return
            yield

    model = _TurnGuardModel(_Inner())  # type: ignore[arg-type]
    token = request_log.bind_model_call_gate(lambda: coordinator.llm_slot("w1"))
    try:
        for _ in range(2):  # two model calls with a "tool call" in between
            async for _event in model.stream_response(
                None,
                [],
                ModelSettings(),
                [],
                None,
                [],
                None,  # type: ignore[arg-type]
                previous_response_id=None,
                conversation_id=None,
                prompt=None,
            ):
                pass
            assert not sem.locked()  # released while tools would run
    finally:
        request_log.reset_model_call_gate(token)
    assert held == [True, True]


async def test_active_agent_cap_keeps_the_same_agents_until_one_stops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(agents_mod, "_ADMIT_POLL_SECONDS", 0.01)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    for aid in ("w1", "v1", "w2"):
        await coordinator.register(
            aid, aid, parent_id="root", role="validator" if aid == "v1" else "worker"
        )
    coordinator.set_active_agent_cap(2)

    async with coordinator.llm_slot("w1"):
        pass
    async with coordinator.llm_slot("v1"):  # validators count toward the cap
        pass
    turn = asyncio.create_task(coordinator.llm_slot("w2").__aenter__())
    await asyncio.sleep(0.05)
    assert not turn.done()  # w2 queues while w1 and v1 hold both places
    assert coordinator.llm_blocked_snapshot() == {"w2"}
    async with coordinator.llm_slot("w1"):  # admitted agents keep taking turns
        pass
    await coordinator.set_status("v1", "completed")
    await asyncio.wait_for(turn, timeout=1)  # v1's place goes to w2
    assert coordinator.llm_blocked_snapshot() == set()
    assert isinstance(coordinator.llm_slot("root"), contextlib.nullcontext)


async def test_a_wait_cut_short_by_a_message_keeps_its_place_in_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(agents_mod, "_ADMIT_POLL_SECONDS", 0.01)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    for aid in ("w1", "w2", "w3"):
        await coordinator.register(aid, aid, parent_id="root")
        await coordinator.mark_running(aid)
    coordinator.set_active_agent_cap(1)
    async with coordinator.llm_slot("w1"):
        pass

    first = asyncio.create_task(coordinator.llm_slot("w2").__aenter__())
    await asyncio.sleep(0.03)
    first.cancel()  # a message interrupts w2 while it is queued
    with contextlib.suppress(asyncio.CancelledError):
        await first
    later = asyncio.create_task(coordinator.llm_slot("w3").__aenter__())
    await asyncio.sleep(0.03)
    again = asyncio.create_task(coordinator.llm_slot("w2").__aenter__())

    await coordinator.set_status("w1", "completed")
    await asyncio.wait_for(again, timeout=1)  # w2 was first in line, and still is
    assert not later.done()
    later.cancel()
