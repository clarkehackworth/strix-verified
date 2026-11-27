from types import SimpleNamespace
from typing import Any

from strix.interface.tui.live_view import TuiLiveView
from strix.report import state


def _event(agent_id: str | None, tokens: int | None, outcome: str = "success") -> Any:
    return SimpleNamespace(agent_id=agent_id, input_tokens=tokens, outcome=outcome, model="gpt-4o")


def test_agent_context_keeps_latest_successful_prompt_and_feeds_the_view(monkeypatch) -> None:
    report = SimpleNamespace(run_record={})
    monkeypatch.setattr(state, "get_global_report_state", lambda: report)
    for event in (
        _event("a", 1000),
        _event("a", 5000),
        _event("a", None, "error"),
        _event(None, 7),
    ):
        state.record_agent_context(event)
    state.record_compaction("a")
    state.record_compaction("a")
    state.record_compaction(None)
    assert report.run_record["agent_context"] == {
        "a": {"tokens": 5000, "model": "gpt-4o", "compactions": 2}
    }

    view = TuiLiveView()
    view.upsert_agent("a", name="root")
    assert view.apply_context_usage(report.run_record["agent_context"]) is True
    assert view.agents["a"]["context_tokens"] == 5000
    assert view.agents["a"]["context_window"] > 5000
    assert view.agents["a"]["compactions"] == 2
    assert view.apply_context_usage(report.run_record["agent_context"]) is False


def test_compacting_flag_is_set_and_cleared(monkeypatch) -> None:
    report = SimpleNamespace(run_record={})
    monkeypatch.setattr(state, "get_global_report_state", lambda: report)
    view = TuiLiveView()
    view.upsert_agent("a", name="root")

    state.set_compacting("a", active=True)
    assert view.apply_context_usage(report.run_record["agent_context"]) is True
    assert view.agents["a"]["compacting"] is True

    state.set_compacting("a", active=False)
    state.set_compacting("never-seen", active=False)
    assert view.apply_context_usage(report.run_record["agent_context"]) is True
    assert view.agents["a"]["compacting"] is False
    assert "never-seen" not in report.run_record["agent_context"]
