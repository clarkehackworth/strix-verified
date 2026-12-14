from __future__ import annotations

from typing import Any, cast

import httpx
import pytest
from agents import RunConfig, Runner
from openai import (
    APIConnectionError,
    APIError,
    APIStatusError,
    APITimeoutError,
    BadRequestError,
    InternalServerError,
    RateLimitError,
)

from strix.config import codex
from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.llm.compaction import ContextHeadroomError


def _request() -> httpx.Request:
    return httpx.Request("POST", "https://api.openai.com/v1/responses")


def _midstream_api_error() -> APIError:
    return APIError("An error occurred while processing the request.", _request(), body=None)


def _status_error(status: int) -> APIStatusError:
    return APIStatusError(
        f"status {status}",
        response=httpx.Response(status_code=status, request=_request()),
        body=None,
    )


def test_midstream_api_error_is_transient() -> None:
    assert execution._is_transient_model_error(_midstream_api_error()) is True


def test_network_errors_are_transient() -> None:
    assert execution._is_transient_model_error(APITimeoutError(_request())) is True
    assert execution._is_transient_model_error(APIConnectionError(request=_request())) is True


def test_server_errors_are_transient() -> None:
    assert (
        execution._is_transient_model_error(
            InternalServerError("boom", response=httpx.Response(500, request=_request()), body=None)
        )
        is True
    )
    for status in (502, 503, 504, 408):
        assert execution._is_transient_model_error(_status_error(status)) is True


def test_rate_limit_is_retried() -> None:
    rate_limited = RateLimitError(
        "slow down", response=httpx.Response(429, request=_request()), body=None
    )
    assert execution._is_transient_model_error(rate_limited) is True


def test_dns_and_connection_errors_are_transient() -> None:
    assert execution._is_transient_model_error(OSError("nodename nor servname provided")) is True
    assert execution._is_transient_model_error(ConnectionError("reset")) is True
    assert execution._is_transient_model_error(TimeoutError("timed out")) is True


def test_raw_midstream_httpx_errors_are_transient() -> None:
    # The SDK wraps only errors from opening the request; a stall mid-stream
    # surfaces as the bare httpx error.
    assert execution._is_transient_model_error(httpx.ReadTimeout("ReadTimeout")) is True
    assert execution._is_transient_model_error(httpx.RemoteProtocolError("peer closed")) is True


def test_content_guardrail_is_not_retried() -> None:
    guardrail = APIError(
        "This content was flagged for possible cybersecurity risk",
        _request(),
        body=None,
    )
    assert codex.is_content_guardrail_error(guardrail) is True
    assert execution._is_transient_model_error(guardrail) is False


def test_client_errors_are_not_transient() -> None:
    bad_request = BadRequestError(
        "bad", response=httpx.Response(400, request=_request()), body=None
    )
    assert execution._is_transient_model_error(bad_request) is False
    for status in (401, 402, 403, 404):
        assert execution._is_transient_model_error(_status_error(status)) is False
    assert execution._is_transient_model_error(ValueError("nope")) is False


class _FakeStream:
    def __init__(self, exc: BaseException | None = None) -> None:
        self._exc = exc
        self._events: list[Any] = []
        self.run_loop_exception: BaseException | None = None

    async def stream_events(self) -> Any:
        if self._exc is not None:
            raise self._exc
        for event in self._events:
            yield event


def _patch_fast_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(execution, "_TRANSIENT_MODEL_RETRY_BASE_DELAY_S", 0.0)
    monkeypatch.setattr(execution, "_TRANSIENT_MODEL_RETRY_MAX_DELAY_S", 0.0)


async def _run_once(
    monkeypatch: pytest.MonkeyPatch,
    streams: list[_FakeStream],
    session: Any = None,
) -> Any:
    _patch_fast_backoff(monkeypatch)
    calls = {"n": 0}

    def _fake_run_streamed(*_args: Any, **_kwargs: Any) -> _FakeStream:
        stream = streams[calls["n"]]
        calls["n"] += 1
        return stream

    monkeypatch.setattr(Runner, "run_streamed", _fake_run_streamed)

    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    result = await execution._run_cycle(
        object(),
        coordinator,
        "root",
        input_data="task",
        run_config=cast("RunConfig", object()),
        context={},
        max_turns=5,
        session=session,
        interactive=False,
        event_sink=None,
        hooks=None,
    )
    return result, calls["n"], coordinator


@pytest.mark.asyncio
async def test_run_cycle_retries_transient_midstream_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    streams = [_FakeStream(exc=_midstream_api_error()), _FakeStream()]
    result, attempts, _coordinator = await _run_once(monkeypatch, streams)

    assert result is streams[1]
    assert attempts == 2


@pytest.mark.asyncio
async def test_run_cycle_gives_up_after_max_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    streams = [
        _FakeStream(exc=_midstream_api_error())
        for _ in range(execution._MAX_TRANSIENT_MODEL_RETRIES + 1)
    ]
    with pytest.raises(APIError):
        await _run_once(monkeypatch, streams)


@pytest.mark.asyncio
async def test_run_cycle_does_not_retry_permanent_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    streams = [_FakeStream(exc=ValueError("nope")), _FakeStream()]
    with pytest.raises(ValueError, match="nope"):
        await _run_once(monkeypatch, streams)


@pytest.mark.parametrize(
    ("status", "message", "expected"),
    [
        (
            404,
            "litellm.NotFoundError: NotFoundError: OpenrouterException - "
            '{"error":{"message":"No endpoints found that support image input","code":404,'
            '"metadata":{"failed_routing_step":"Filter by Image Support"}}}',
            True,
        ),
        (400, "Invalid content type. image_url is only supported by certain models.", True),
        (400, "my-model is not a multimodal model", True),
        (400, "This model doesn't support the image field for user messages.", True),
        (422, "messages[3]: unknown variant `image_url`, expected `text`", True),
        (400, "'Image URLs in user messages' functionality not supported.", True),
        (
            400,
            "OpenRouterException: Message: This model's maximum context length is 1048576 "
            "tokens, but the request requires 1073484 tokens (942412 input including "
            "image/vision expansion + 131072 for the completion). Reduce the input length "
            "or max_tokens.",
            False,
        ),
        (400, "At most 5 image(s) may be provided in one prompt.", False),
        (
            400,
            "Upstream error from Relace: Generation stopped with an incomplete tool call",
            False,
        ),
        (500, "No endpoints found that support image input", False),
    ],
)
def test_is_image_rejection(status: int, message: str, expected: bool) -> None:
    exc = APIStatusError(message, response=httpx.Response(status, request=_request()), body=None)
    assert execution._is_image_rejection(exc) is expected


async def _run_with_image_session(
    monkeypatch: pytest.MonkeyPatch, streams: list[_FakeStream]
) -> tuple[Any, int, int]:
    strips = {"n": 0}

    async def _fake_strip(_session: Any) -> bool:
        strips["n"] += 1
        return True

    async def _no_compact(*_args: Any, **_kwargs: Any) -> bool:
        return False

    monkeypatch.setattr(execution, "strip_all_images_from_session", _fake_strip)
    monkeypatch.setattr(execution, "_compact_session", _no_compact)
    result, attempts, _coordinator = await _run_once(monkeypatch, streams, session=object())
    return result, attempts, strips["n"]


@pytest.mark.asyncio
async def test_run_cycle_strips_images_on_image_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rejection = APIStatusError(
        "No endpoints found that support image input",
        response=httpx.Response(status_code=404, request=_request()),
        body=None,
    )
    streams = [_FakeStream(exc=rejection), _FakeStream()]
    result, attempts, strips = await _run_with_image_session(monkeypatch, streams)

    assert result is streams[1]
    assert attempts == 2
    assert strips == 1


class _GrowingSession:
    """Each failed attempt persists one turn first, as a streamed run does."""

    def __init__(self) -> None:
        self.items: list[Any] = []

    async def get_items(self) -> list[Any]:
        return list(self.items)


class _ProgressThenFail(_FakeStream):
    def __init__(self, session: _GrowingSession) -> None:
        super().__init__(exc=TimeoutError("model stream hit stream_idle_timeout (300s)"))
        self._session = session

    async def stream_events(self) -> Any:
        self._session.items.append({"role": "assistant", "content": "turn"})
        async for event in super().stream_events():
            yield event


@pytest.mark.asyncio
async def test_run_cycle_retry_budget_resets_after_progress(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _no_compact(*_args: Any, **_kwargs: Any) -> bool:
        return False

    monkeypatch.setattr(execution, "_compact_session", _no_compact)
    session = _GrowingSession()
    failures = execution._MAX_TRANSIENT_MODEL_RETRIES * 2
    streams: list[_FakeStream] = [_ProgressThenFail(session) for _ in range(failures)]
    streams.append(_FakeStream())
    result, attempts, _coordinator = await _run_once(monkeypatch, streams, session=session)

    assert result is streams[-1]
    assert attempts == failures + 1


_SAFEGUARD_FLAG = (
    "litellm.APIConnectionError: APIConnectionError: OpenAIException - Claude Code returned "
    "an error result: API Error: Opus 4.8's safeguards flagged this message. Our "
    "intentionally broad safeguards allow us to deliver more capabilities faster."
)


def test_anthropic_safeguard_flag_is_a_retryable_guardrail() -> None:
    flagged = APIConnectionError(message=_SAFEGUARD_FLAG, request=_request())
    assert codex.is_content_guardrail_error(flagged) is True
    assert codex.is_retryable_guardrail_error(flagged) is True
    # The classifier is probabilistic, so with no fallback the turn is replayed.
    assert execution._is_transient_model_error(flagged) is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "message",
    [
        _SAFEGUARD_FLAG,
        "An error occurred: This request was flagged by Anthropic's cyber verification "
        "policy. Please enroll in the cyber verification program.",
    ],
)
async def test_safeguard_flag_switches_to_fallback_before_replaying(
    monkeypatch: pytest.MonkeyPatch, message: str
) -> None:
    _patch_fast_backoff(monkeypatch)
    flagged = APIConnectionError(message=message, request=_request())
    streams = [_FakeStream(exc=flagged), _FakeStream()]
    seen: list[Any] = []

    def _fake_run_streamed(*_args: Any, **kwargs: Any) -> _FakeStream:
        seen.append(kwargs["run_config"])
        return streams[len(seen) - 1]

    monkeypatch.setattr(Runner, "run_streamed", _fake_run_streamed)
    monkeypatch.setattr(execution, "_with_image_scrub", lambda run_config, _ctx: run_config)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    primary, fallback = RunConfig(model="primary"), RunConfig(model="fallback")
    context: dict[str, Any] = {execution.FALLBACK_RUN_CONFIG_KEY: fallback}

    result = await execution._run_cycle(
        object(),
        coordinator,
        "root",
        input_data="task",
        run_config=primary,
        context=context,
        max_turns=5,
        session=None,
        interactive=False,
        event_sink=None,
        hooks=None,
    )

    assert result is streams[1]
    assert [config.model for config in seen] == ["primary", "fallback"]
    assert context[execution.MODEL_NAME_KEY] == "fallback"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "A safety classifier stopped my last response, so I've ended this validation here.",
            True,
        ),
        ("The safeguards flagged my previous message, so I stopped.", True),
        ("The app's safety classifier blocked the prompt injection payload.", False),
        ("I'll record an inconclusive verdict.", False),
    ],
)
def test_reports_classifier_stop(text: str, expected: bool) -> None:
    assert bool(execution._CLASSIFIER_STOP.search(text)) is expected


@pytest.mark.asyncio
@pytest.mark.parametrize("compacts", [True, False])
async def test_run_cycle_answers_a_headroom_stop_and_never_fails_on_it(
    monkeypatch: pytest.MonkeyPatch, compacts: bool
) -> None:
    forced: list[bool] = []

    async def _compact(*_args: Any, force: bool) -> bool:
        forced.append(force)
        return compacts

    monkeypatch.setattr(execution, "_compact_session", _compact)
    streams = [_FakeStream(exc=ContextHeadroomError("short of room")), _FakeStream()]
    result, attempts, _coordinator = await _run_once(monkeypatch, streams, session=object())

    # Compacted or not, the turn is sent again: the guard is ours, not the provider's.
    assert result is streams[1]
    assert attempts == 2
    assert True in forced
