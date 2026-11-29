"""Synthesis streams its one long model call, so a proxy timeout cannot cut it off."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from strix.report import synthesis


if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    import pytest


class _Model:
    def __init__(self, events: list[Any]) -> None:
        self.events = events

    async def stream_response(self, *_args: Any, **_kwargs: Any) -> AsyncIterator[Any]:
        for event in self.events:
            yield event

    async def get_response(self, *_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("synthesis must stream")


def _use(monkeypatch: pytest.MonkeyPatch, events: list[Any]) -> None:
    monkeypatch.setenv("STRIX_LLM", "default")
    monkeypatch.setattr(synthesis, "configure_sdk_model_defaults", lambda _settings: None)
    provider = SimpleNamespace(get_model=lambda _name: _Model(events))
    monkeypatch.setattr(synthesis, "StrixProvider", lambda: provider)


async def test_synthesis_collects_the_streamed_text(monkeypatch: pytest.MonkeyPatch) -> None:
    deltas = [SimpleNamespace(type="response.output_text.delta", delta=d) for d in ("# A", "rch")]
    _use(monkeypatch, deltas)
    assert await synthesis._complete("write it", "records") == "# Arch"
