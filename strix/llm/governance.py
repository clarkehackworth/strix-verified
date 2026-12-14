from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import os
import uuid
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast

import httpx

from strix.config.loader import load_settings


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable
    from pathlib import Path

    from agents import ModelSettings


@dataclass
class GovernedRun:
    scope: str
    name: str
    on_usage: Callable[[str, dict[str, Any]], None] | None = None
    usage: dict[str, Any] = field(default_factory=dict[str, Any])
    continuation: dict[str, Any] | None = None


_run: ContextVar[GovernedRun | None] = ContextVar("strix_governed_run", default=None)


def _adapters() -> list[Any]:
    from strix.llm import devin  # noqa: PLC0415 - ponytail: one gateway today, add adapters here

    return [devin]


def governs(model: str) -> bool:
    """True when ``model`` goes through a governed gateway and limits are configured."""
    return configured_limits() is not None and any(a.matches(model) for a in _adapters())


def configured_limits() -> dict[str, Any] | None:
    llm = load_settings().llm
    required = {
        "max_requests": llm.max_requests,
        "max_input_tokens": llm.max_input_tokens,
        "max_prompt_bytes": llm.max_prompt_bytes,
    }
    cost = llm.max_cost
    if cost is None and all(value is None for value in required.values()):
        return None
    if any(value is None for value in required.values()):
        raise RuntimeError(
            "STRIX_MAX_REQUESTS, STRIX_MAX_INPUT_TOKENS and STRIX_MAX_PROMPT_BYTES "
            "must be configured together"
        )
    return {**required, **({"max_cost": cost} if cost is not None else {})}


def _run_scope(run_dir: Path) -> str:
    return hashlib.sha256(str(run_dir.resolve()).encode()).hexdigest()


def _continuation(run_dir: Path) -> dict[str, Any] | None:
    path = run_dir / "governance-continuation.json"
    if not path.exists():
        return None
    window = json.loads(path.read_text())
    if (
        not isinstance(window, dict)
        or window.get("version") != 1
        or window.get("run_scope") != _run_scope(run_dir)
        or not isinstance(window.get("id"), str)
        or len(window["id"]) != 32
        or any(char not in "0123456789abcdef" for char in window["id"])
    ):
        raise RuntimeError("Invalid continuation authorization")
    if window.get("limits") != configured_limits():
        raise RuntimeError("Continuation limits must remain enabled and match the authorization")
    baseline = window.get("baseline_llm_usage")
    if not isinstance(baseline, dict) or any(
        type(baseline.get(key)) is not int or baseline[key] < 0
        for key in ("requests", "input_tokens")
    ):
        raise RuntimeError("Invalid continuation usage baseline")
    return cast("dict[str, Any]", window)


def authorize_continuation(run_dir: Path) -> dict[str, Any]:
    limits = configured_limits()
    if limits is None:
        raise RuntimeError("Continuation requires the run limits to be configured")
    record = json.loads((run_dir / "run.json").read_text())
    if record.get("status") not in {"stopped", "paused", "interrupted", "failed", "completed"}:
        raise RuntimeError("Continuation requires a stopped scan")
    previous = record.get("governed_usage")
    if previous and previous.get("incomplete"):
        raise RuntimeError("Unsettled usage must be reconciled before authorizing continuation")
    baseline = {
        key: (record.get("llm_usage") or {}).get(key, 0) for key in ("requests", "input_tokens")
    }
    if any(type(value) is not int or value < 0 for value in baseline.values()):
        raise RuntimeError("Invalid saved usage for continuation")
    window = {
        "version": 1,
        "id": uuid.uuid4().hex,
        "created_at": datetime.now(UTC).isoformat(),
        "run_scope": _run_scope(run_dir),
        "limits": limits,
        "baseline_llm_usage": baseline,
        "previous_usage": previous,
    }
    fd = os.open(
        run_dir / "governance-continuation.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
    )
    with os.fdopen(fd, "w") as stream:
        json.dump(window, stream, indent=2)
        stream.write("\n")
    return window


def validate_run(run_dir: Path) -> bool:
    window = _continuation(run_dir)
    limits = configured_limits()
    if limits is None:
        return False
    path = run_dir / "run.json"
    record = json.loads(path.read_text()) if path.exists() else {}
    usage = record.get("llm_usage") or {}
    for metric, limit in (("requests", "max_requests"), ("input_tokens", "max_input_tokens")):
        used = usage.get(metric, 0)
        if window:
            used -= window["baseline_llm_usage"][metric]
            if used < 0:
                raise RuntimeError("Saved usage is below the authorized continuation baseline")
        if used >= limits[limit]:
            raise RuntimeError(
                f"Governed usage limit reached: saved run has {used:,} {metric} "
                f"({limit}={limits[limit]:,}). Saved usage was not reset."
            )
    if window:
        native = record.get("governed_usage") or {}
        if (native.get("continuation") or {}).get("id") == window["id"]:
            if native.get("incomplete"):
                raise RuntimeError("Continuation has unsettled usage; reconciliation required")
            for metric, limit in (
                ("requests", "max_requests"),
                ("input_tokens", "max_input_tokens"),
                ("cost", "max_cost"),
            ):
                if limit in limits and native.get(metric, 0) >= limits[limit]:
                    raise RuntimeError(f"Governed usage limit reached: continuation {limit}")
        elif native != (window.get("previous_usage") or {}):
            raise RuntimeError("Saved native usage does not match the authorized continuation")
    return True


def configure_run(
    run_dir: Path, on_usage: Callable[[str, dict[str, Any]], None] | None = None
) -> None:
    if not validate_run(run_dir):
        _run.set(None)
        return
    window = _continuation(run_dir)
    scope = _run_scope(run_dir)
    usage: dict[str, Any] = {}
    if window:
        scope = hashlib.sha256(f"{scope}:{window['id']}".encode()).hexdigest()
        saved = json.loads((run_dir / "run.json").read_text()).get("governed_usage") or {}
        if (saved.get("continuation") or {}).get("id") == window["id"]:
            usage = {key: value for key, value in saved.items() if key != "continuation"}
    _run.set(GovernedRun(scope, run_dir.name, on_usage, usage, window))


def prepare_settings(
    model: str, settings: ModelSettings, *, agent_id: str | None = None
) -> ModelSettings:
    adapter = next((a for a in _adapters() if a.matches(model)), None)
    if adapter is None:
        return settings
    limits = configured_limits()
    run = _run.get()
    if run and run.continuation and limits != run.continuation["limits"]:
        raise RuntimeError("Continuation limits must match the authorization on every call")
    if limits is None:
        return settings
    if run is None:
        raise RuntimeError("Governed calls require an active scan scope")
    extra = settings.extra_body
    if extra is not None and not isinstance(extra, dict):
        raise RuntimeError("Governed extra_body must be an object")
    body = dict(cast("dict[str, Any]", extra)) if extra else {}
    adapter.apply(body, run.scope, agent_id, limits)
    return dataclasses.replace(settings, extra_body=body)


def _observe_payload(payload: Any) -> None:
    run = _run.get()
    if run is None or not isinstance(payload, dict):
        return
    record = cast("dict[str, Any]", payload)
    snapshot = next((u for a in _adapters() if (u := a.extract_usage(record)) is not None), None)
    if snapshot is None:
        return
    previous_requests = run.usage.get("requests", 0)
    for key, value in snapshot.items():
        if (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(value)
            and value >= 0
        ):
            run.usage[key] = max(run.usage.get(key, 0), value)
    if snapshot.get("requests", 0) >= previous_requests:
        run.usage["incomplete"] = bool(snapshot.get("incomplete"))
    if run.on_usage:
        reported = {**run.usage, **({"continuation": run.continuation} if run.continuation else {})}
        run.on_usage(run.name, reported)


class _UsageStream(httpx.AsyncByteStream):
    def __init__(self, inner: httpx.AsyncByteStream, *, streaming: bool):
        self.inner, self.streaming = inner, streaming

    async def __aiter__(self) -> AsyncIterator[bytes]:
        pending = b""
        async for chunk in self.inner:
            pending += chunk
            if self.streaming:
                while b"\n" in pending:
                    line, _, pending = pending.partition(b"\n")
                    if line.startswith(b"data:"):
                        self._observe(line[5:].strip())
            if len(pending) > 2_000_000:
                pending = b""
            yield chunk
        if pending:
            self._observe(pending)

    @staticmethod
    def _observe(raw: bytes) -> None:
        try:
            _observe_payload(json.loads(raw))
        except (ValueError, UnicodeDecodeError):
            return

    async def aclose(self) -> None:
        await self.inner.aclose()


def observe_response(response: httpx.Response) -> None:
    if (
        _run.get() is not None
        and not response.is_stream_consumed
        and isinstance(response.stream, httpx.AsyncByteStream)
    ):
        response.stream = _UsageStream(
            response.stream,
            streaming="text/event-stream" in response.headers.get("content-type", ""),
        )
