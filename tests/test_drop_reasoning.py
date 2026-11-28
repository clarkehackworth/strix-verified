import asyncio
from types import SimpleNamespace

from agents.run import CallModelData, ModelInputData, RunConfig

from strix.core import execution


def test_reasoning_items_dropped_only_when_enabled(monkeypatch):
    items = [{"type": "reasoning"}, {"type": "function_call", "name": "x"}, {"role": "user"}]

    def run(*, enabled: bool):
        ctx = SimpleNamespace(
            drop_reasoning_history=enabled, stub_repeated_reads=False, auto_compact=False
        )
        monkeypatch.setattr(execution, "load_settings", lambda: SimpleNamespace(context=ctx))
        cfg = execution._with_image_scrub(RunConfig(), {})
        if cfg.call_model_input_filter is None:
            return items
        data = CallModelData(
            model_data=ModelInputData(input=list(items), instructions=None),
            agent=None,
            context=None,
        )
        return asyncio.run(cfg.call_model_input_filter(data)).input

    assert run(enabled=False) == items
    assert [i.get("type") for i in run(enabled=True)] == ["function_call", None]
