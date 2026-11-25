import asyncio

from strix.core.agents import AgentCoordinator


def test_silent_worker_notifies_parent_once_and_rearms_on_touch():
    async def run():
        c = AgentCoordinator()
        c.statuses.update({"root": "waiting", "w": "running"})
        c.parent_of.update({"root": None, "w": "root"})
        c.names["w"] = "Worker"
        c.touch("w")
        assert await c.notify_silent_workers(60) == []  # just active
        c.last_activity["w"] -= 120
        assert await c.notify_silent_workers(60) == ["w"]
        assert await c.notify_silent_workers(60) == []  # once per silence
        assert len(c.runtimes["root"].mailbox) == 1
        c.touch("w")  # progress re-arms it
        c.last_activity["w"] -= 120
        assert await c.notify_silent_workers(60) == ["w"]

    asyncio.run(run())
