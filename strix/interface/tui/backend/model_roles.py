"""Which models a scan runs on: each configured role, and what each model has used so far.

A scan is no longer one model. The main model tests; a light model runs recon and
tooling agents; per-agent-type models (``STRIX_AGENT_MODELS``) and the validator
model take their agents; dedupe has its own; and a fallback takes over an agent
the provider refuses. The TUI shows the main model with a count of the rest, and
the whole picture on request.
"""

from __future__ import annotations

from typing import Any

from strix.interface.tui.backend.projection import terminal_projection
from strix.report.state import tokens_per_second


_MAX_ROWS = 16


def _clean(value: Any) -> str:
    return str(terminal_projection(str(value or "").strip(), max_string=128))


def model_roles(settings: Any) -> list[dict[str, str]]:
    """``[{role, model, note}]`` for each configured role, main model first."""
    main = _clean(settings.llm.model)
    tiers, verification = settings.tiers, settings.verification
    light = _clean(tiers.light_model)
    overrides = {str(k): _clean(v) for k, v in (tiers.agent_models or {}).items() if v}
    rows = [{"role": "Main", "model": main, "note": "testing and the root agent"}]
    if light:
        rows.append({"role": "Light", "model": light, "note": "recon and tooling agents"})
    validator = _clean(verification.validator_model) or overrides.pop("validator", "")
    overrides.pop("validator", None)
    if verification.validate_reports:
        rows.append(
            {
                "role": "Validator",
                "model": validator or main,
                "note": f"{verification.validator_count} per finding",
            }
        )
    rows.append(
        {
            "role": "Dedupe",
            "model": _clean(settings.dedupe.model) or light or main,
            "note": "duplicate checks",
        }
    )
    rows.extend(
        {"role": f"Agent: {name}", "model": model, "note": "STRIX_AGENT_MODELS"}
        for name, model in sorted(overrides.items())
    )
    fallback = _clean(tiers.fallback_model)
    rows.append(
        {
            "role": "Fallback",
            "model": fallback or "none",
            "note": "takes over an agent the provider refuses"
            if fallback
            else "set STRIX_FALLBACK_MODEL to recover from refusals",
        }
    )
    return rows[:_MAX_ROWS]


def _count(value: Any) -> int:
    return int(value) if isinstance(value, int | float) and not isinstance(value, bool) else 0


def _cached_tokens(agent: dict[str, Any]) -> int:
    details = agent.get("input_tokens_details")
    return sum(
        _count(d.get("cached_tokens"))
        for d in (details if isinstance(details, list) else [details])
        if isinstance(d, dict)
    )


def model_usage(usage: dict[str, Any]) -> list[dict[str, Any]]:
    """Per model: agents that ran on it, their token split and cost. Busiest first."""
    totals: dict[str, dict[str, Any]] = {}
    for agent in usage.get("agents") or []:
        if not isinstance(agent, dict):
            continue
        model = _clean(agent.get("model")) or "unknown"
        row = totals.setdefault(
            model,
            {
                "model": model,
                "agents": 0,
                "tokens": 0,
                "input_tokens": 0,
                "cached_tokens": 0,
                "output_tokens": 0,
                "cost": 0.0,
            },
        )
        row["agents"] += 1
        row["tokens"] += _count(agent.get("total_tokens"))
        row["input_tokens"] += _count(agent.get("input_tokens"))
        row["cached_tokens"] += _cached_tokens(agent)
        row["output_tokens"] += _count(agent.get("output_tokens"))
        cost = agent.get("cost")
        row["cost"] = round(row["cost"] + (float(cost) if isinstance(cost, int | float) else 0), 4)
    return sorted(totals.values(), key=lambda row: row["tokens"], reverse=True)[:_MAX_ROWS]


def models_snapshot(
    settings: Any, usage: dict[str, Any], speed: dict[str, Any] | None = None
) -> dict[str, Any]:
    """The TUI's ``models`` state: configured roles and per-model usage.

    ``speed`` is run.json's ``model_speed``: model -> output tokens and decode time.
    """
    try:
        roles = model_roles(settings)
    except AttributeError:
        roles = []
    rows = model_usage(usage)
    for row in rows:
        row["tokens_per_second"] = tokens_per_second((speed or {}).get(row["model"]))
    return {"roles": roles, "usage": rows}
