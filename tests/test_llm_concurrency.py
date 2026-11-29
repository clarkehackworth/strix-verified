"""Global LLM-turn throttle: root exempt, workers + validators share one pool."""

from __future__ import annotations

import asyncio
import contextlib

from agents import ModelSettings

from strix.config.models import _TurnGuardModel
from strix.core.agents import AgentCoordinator
from strix.llm import request_log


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
