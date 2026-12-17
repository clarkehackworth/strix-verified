from __future__ import annotations

import dataclasses
import hashlib
import json
import math
from contextvars import ContextVar
from dataclasses import dataclass, field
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
    budget: dict[str, Any]
    on_usage: Callable[[str, dict[str, Any]], None] | None = None
    usage: dict[str, Any] = field(default_factory=dict[str, Any])
    native_baseline: dict[str, Any] = field(default_factory=dict[str, Any])


_run: ContextVar[GovernedRun | None] = ContextVar("strix_governed_run", default=None)

# Limits that are run totals: limit name -> (usage metric, env var, CLI flag).
# max_prompt_bytes is per request and is not in here.
_CUMULATIVE = {
    "max_requests": ("requests", "STRIX_MAX_REQUESTS", "--max-requests"),
    "max_input_tokens": ("input_tokens", "STRIX_MAX_INPUT_TOKENS", "--max-input-tokens"),
    "max_cost": ("cost", "STRIX_MAX_COST", "--max-cost"),
}


def _adapters() -> list[Any]:
    from strix.llm import devin  # noqa: PLC0415 - ponytail: one gateway today, add adapters here

    return [devin]


def governs(model: str) -> bool:
    """True when ``model`` goes through a governed gateway and limits are configured."""
    return configured_limits() is not None and any(a.matches(model) for a in _adapters())


def configured_limits() -> dict[str, Any] | None:
    """The limits that are set, each independent of the others; None when none is."""
    llm = load_settings().llm
    limits = {
        name: value
        for name in ("max_requests", "max_input_tokens", "max_prompt_bytes", "max_cost")
        if (value := getattr(llm, name)) is not None
    }
    return limits or None


def _run_scope(run_dir: Path) -> str:
    return hashlib.sha256(str(run_dir.resolve()).encode()).hexdigest()


def _numbers(record: Any) -> dict[str, Any]:
    if not isinstance(record, dict):
        return {}
    return {
        key: value
        for key, value in cast("dict[str, Any]", record).items()
        if isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    }


def _saved(run_dir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Cumulative usage of the saved run, and the gateway's own cumulative counters."""
    path = run_dir / "run.json"
    record = json.loads(path.read_text()) if path.exists() else {}
    local, native = _numbers(record.get("llm_usage")), _numbers(record.get("governed_usage"))
    used = {
        "requests": max(local.get("requests", 0), native.get("requests", 0)),
        "input_tokens": max(local.get("input_tokens", 0), native.get("input_tokens", 0)),
        "cost": native.get("cost", 0),
    }
    return used, native


def _window(run_dir: Path) -> dict[str, Any] | None:
    """The limits last sent to the gateway for this run, with the usage they started from."""
    try:
        window = json.loads((run_dir / "limit-window.json").read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(window, dict) or not all(
        isinstance(window.get(key), dict) for key in ("limits", "baseline", "native_baseline")
    ):
        return None
    return cast("dict[str, Any]", window)


def _check(run_dir: Path, limits: dict[str, Any], used: dict[str, Any]) -> None:
    for limit, (metric, env, flag) in _CUMULATIVE.items():
        if limit in limits and used[metric] >= limits[limit]:
            raise RuntimeError(
                f"Governed usage limit reached: saved run has {used[metric]:,} {metric} "
                f"({limit}={limits[limit]:,}). Saved usage was not reset. To continue, set "
                f"{env} (or pass {flag}) above {used[metric]:,} and run: "
                f"strix --resume {run_dir.name}"
            )


def validate_run(run_dir: Path) -> bool:
    """Refuse a run whose saved usage has reached a configured limit. False when ungoverned."""
    limits = configured_limits()
    if limits is None:
        return False
    _check(run_dir, limits, _saved(run_dir)[0])
    return True


def limit_change(run_dir: Path) -> str | None:
    """One line for the user when the next resume will run under different limits."""
    window, limits = _window(run_dir), configured_limits()
    if window is None or limits is None or window["limits"] == limits:
        return None
    used = _saved(run_dir)[0]
    left = ", ".join(
        f"{metric} {limits[limit] - used[metric]:,}"
        for limit, (metric, _env, _flag) in _CUMULATIVE.items()
        if limit in limits
    )
    return f"Run limits changed: {window['limits']} -> {limits}. Remaining: {left or 'n/a'}."


def configure_run(
    run_dir: Path, on_usage: Callable[[str, dict[str, Any]], None] | None = None
) -> None:
    """Bind the run's limits and gateway scope for this process.

    Limits are run totals. A gateway pins the first budget it sees for a scope,
    so each distinct set of limits gets its own scope ("window") and is sent
    the limit minus what the run had used when the window opened. The window is
    kept in ``limit-window.json``: unchanged limits reuse it across resumes,
    changed limits open a new one. It is bookkeeping, not an authorization.
    """
    limits = configured_limits()
    if limits is None:
        _run.set(None)
        return
    used, native = _saved(run_dir)
    _check(run_dir, limits, used)
    window = _window(run_dir)
    if window is None or window["limits"] != limits:
        window = {"limits": limits, "baseline": used, "native_baseline": native}
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "limit-window.json").write_text(json.dumps(window, indent=2) + "\n")
    baseline, native_baseline = window["baseline"], window["native_baseline"]
    budget = dict(limits)
    for limit, (metric, _env, _flag) in _CUMULATIVE.items():
        if limit in budget:
            budget[limit] -= baseline.get(metric, 0)
    scope = hashlib.sha256(
        f"{_run_scope(run_dir)}:{json.dumps(window, sort_keys=True)}".encode()
    ).hexdigest()
    usage = {key: max(0, value - native_baseline.get(key, 0)) for key, value in native.items()}
    _run.set(GovernedRun(scope, run_dir.name, budget, on_usage, usage, native_baseline))


def prepare_settings(
    model: str, settings: ModelSettings, *, agent_id: str | None = None
) -> ModelSettings:
    adapter = next((a for a in _adapters() if a.matches(model)), None)
    if adapter is None or configured_limits() is None:
        return settings
    run = _run.get()
    if run is None:
        raise RuntimeError("Governed calls require an active scan scope")
    extra = settings.extra_body
    if extra is not None and not isinstance(extra, dict):
        raise RuntimeError("Governed extra_body must be an object")
    body = dict(cast("dict[str, Any]", extra)) if extra else {}
    adapter.apply(body, run.scope, agent_id, run.budget)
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
    for key, value in _numbers(snapshot).items():
        run.usage[key] = max(run.usage.get(key, 0), value)
    if snapshot.get("requests", 0) >= previous_requests:
        run.usage["incomplete"] = bool(snapshot.get("incomplete"))
    if run.on_usage:
        # The gateway counts per scope; saved usage stays a run total.
        reported = {
            key: value if isinstance(value, bool) else value + run.native_baseline.get(key, 0)
            for key, value in run.usage.items()
        }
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
