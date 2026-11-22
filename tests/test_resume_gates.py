"""Resume re-runs whatever an interrupt left unfinished."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from agents.memory import SQLiteSession

from strix.core.execution import _seed_and_prepare_first_input
from strix.core.validation import pending_validation_ids
from strix.report.state import set_global_report_state


async def test_resume_seeds_the_task_only_into_an_empty_session() -> None:
    task = [{"role": "user", "content": "task"}]
    empty = SQLiteSession("empty")
    # Interrupted between registration and the first seed: the task goes in, even parked.
    assert await _seed_and_prepare_first_input(empty, task, start_parked=True) == []
    assert len(await empty.get_items()) == 1

    started = SQLiteSession("started")
    await started.add_items([{"role": "user", "content": "earlier"}])
    assert await _seed_and_prepare_first_input(started, task, start_parked=False) == []
    assert [i["content"] for i in await started.get_items()] == ["earlier"]


def test_a_report_filed_before_its_validator_started_is_pending() -> None:
    reports: list[dict[str, Any]] = [
        {"id": "a"},
        {"id": "b", "validation": {"verdict": "pending"}},
        {"id": "c", "validation": {"verdict": "confirmed"}},
        {
            "id": "d",
            "validation": {"validators": [{"verdict": "confirmed"}, {"verdict": "pending"}]},
        },
    ]
    set_global_report_state(SimpleNamespace(vulnerability_reports=reports))  # type: ignore[arg-type]
    try:
        assert pending_validation_ids() == ["a", "b", "d"]
    finally:
        set_global_report_state(None)  # type: ignore[arg-type]
