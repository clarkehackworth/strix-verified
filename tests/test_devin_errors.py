from __future__ import annotations

import asyncio

import httpx
import pytest
from agents.retry import ModelRetryNormalizedError, RetryPolicyContext
from openai import APIError

from strix.config.models import DEFAULT_MODEL_RETRY
from strix.core.execution import _is_transient_model_error


@pytest.mark.parametrize(
    "message",
    [
        "Provider refusal: This request was flagged by Anthropic's cyber verification policy.",
        "Devin external-tool protocol: response framing is incomplete or ambiguous",
        "Devin usage limit reached: max_acu",
        "Devin usage telemetry unavailable",
    ],
)
@pytest.mark.parametrize("status", [None, 500, 502])
def test_terminal_devin_failure_is_not_retried(message: str, status: int | None) -> None:
    error = APIError(
        message, httpx.Request("POST", "http://localhost/v1/chat/completions"), body=None
    )
    normalized = ModelRetryNormalizedError(status_code=status)
    context = RetryPolicyContext(
        error=error,
        attempt=1,
        max_retries=5,
        stream=True,
        normalized=normalized,
        provider_advice=None,
    )
    policy = DEFAULT_MODEL_RETRY.policy
    assert policy is not None
    decision = asyncio.run(policy(context))
    assert (bool(getattr(decision, "retry", decision)), _is_transient_model_error(error)) == (
        False,
        False,
    )
