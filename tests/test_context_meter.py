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


def test_tokens_per_second_uses_decode_time_per_agent_and_model(monkeypatch) -> None:
    report = SimpleNamespace(run_record={})
    monkeypatch.setattr(state, "get_global_report_state", lambda: report)
    for output, duration, ttft in ((100, 3000, 1000), (300, 2000, None), (0, 500, 100)):
        event = _event("a", 1000)
        event.output_tokens, event.duration_ms = output, duration
        event.time_to_first_token_ms = ttft
        state.record_agent_context(event)
    # 400 tokens over 2s + 2s of decode; the empty response adds nothing.
    assert state.tokens_per_second(report.run_record["agent_context"]["a"]) == 100.0
    assert state.tokens_per_second(report.run_record["model_speed"]["gpt-4o"]) == 100.0
    assert state.tokens_per_second(None) == 0.0

    view = TuiLiveView()
    view.upsert_agent("a", name="root")
    view.apply_context_usage(report.run_record["agent_context"])
    assert view.agents["a"]["tokens_per_second"] == 100.0
