from strix.interface.tui.live_view import TuiLiveView


def test_context_usage_takes_each_agents_latest_successful_prompt() -> None:
    view = TuiLiveView()
    view.upsert_agent("a", name="root")
    requests = [
        {"agent_id": "a", "outcome": "success", "input_tokens": 1000, "model": "gpt-4o"},
        {"agent_id": "a", "outcome": "success", "input_tokens": 5000, "model": "gpt-4o"},
        {"agent_id": "a", "outcome": "error", "input_tokens": None, "model": "gpt-4o"},
        {"agent_id": "ghost", "outcome": "success", "input_tokens": 9, "model": "gpt-4o"},
    ]
    assert view.apply_context_usage(requests) is True
    assert view.agents["a"]["context_tokens"] == 5000
    assert view.agents["a"]["context_window"] > 5000
    assert "ghost" not in view.agents
    assert view.apply_context_usage(requests) is False
