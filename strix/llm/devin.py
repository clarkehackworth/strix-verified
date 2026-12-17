"""Devin gateway adapter: the request protocol and usage wire format.

Run limits, limit windows and saved-usage checks are provider-neutral and live in
``strix.llm.governance``; another gateway needs only its own module with these
three functions and an entry in ``governance._adapters``.
"""

from __future__ import annotations

import json
from typing import Any, cast


# Gateway camelCase usage fields -> the neutral names governance stores.
_FIELDS = {
    "requests": "requests",
    "nativeRequests": "native_requests",
    "acuCost": "cost",
    "inputTokens": "input_tokens",
    "outputTokens": "output_tokens",
    "cachedReadTokens": "cached_read_tokens",
    "cacheWriteTokens": "cache_write_tokens",
}


def matches(model: str) -> bool:
    return "devin" in model.split("/")[:2]


def apply(body: dict[str, Any], scope: str, agent_id: str | None, limits: dict[str, Any]) -> None:
    if limits.get("max_cost") is None:
        raise RuntimeError("Governed Devin calls require STRIX_MAX_COST (STRIX_DEVIN_MAX_ACU)")
    if body.get("devin_external_tools") is not True:
        raise RuntimeError("Governed Devin calls require external-tool mode")
    body["devin_external_tools"] = "governed-v1"
    body["devin_external_session"] = {"run": scope, "agent": agent_id or "auxiliary"}
    budget = {k: v for k, v in limits.items() if k != "max_cost"}
    body["devin_budget"] = {**budget, "max_acu": limits["max_cost"]}


def extract_usage(record: dict[str, Any]) -> dict[str, Any] | None:
    """Pull the gateway's usage snapshot out of one response/stream payload, neutral names."""
    response_usage: dict[str, Any] = record.get("usage") or {}
    usage: Any = response_usage.get("devin")
    if not isinstance(usage, dict):
        for choice in record.get("choices") or []:
            message = choice.get("delta") or choice.get("message") or {}
            usage = (message.get("provider_specific_fields") or {}).get("devin_usage")
            if isinstance(usage, dict):
                break
    error: dict[str, Any] = record.get("error") or {}
    if not isinstance(usage, dict) and error:
        text = str(error.get("message", "")).partition("devin_usage=")[2]
        if text:
            try:
                usage = json.JSONDecoder().raw_decode(text)[0]
            except ValueError:
                return None
    if not isinstance(usage, dict):
        return None
    snapshot = cast("dict[str, Any]", usage)
    out = {_FIELDS[k]: v for k, v in snapshot.items() if k in _FIELDS}
    out["incomplete"] = bool(snapshot.get("incomplete"))
    return out
