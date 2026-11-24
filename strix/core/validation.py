"""Runner-side spawning of validator agents.

The report tool asks for validation through ``ctx.context["spawn_validator"]``;
this builds that callable. It lives in code, not in a prompt, so every filed
finding gets its second opinion whether or not an agent thought to ask.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from strix.agents.factory import build_validator_agent
from strix.config.models import (
    model_supports_images,
    supports_strict_tool_schemas,
    uses_chat_completions_tool_schema,
)
from strix.core.execution import spawn_child_agent
from strix.core.tiers import MODEL_NAME_KEY, derive_run_config
from strix.report.state import get_global_report_state
from strix.tools.validation.tools import VALIDATION_REPORT_KEY, validator_task


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable
    from pathlib import Path

    from agents import RunConfig, RunHooks
    from agents.memory import SQLiteSession

    from strix.config.settings import Settings
    from strix.core.agents import AgentCoordinator


logger = logging.getLogger(__name__)


def make_validator_spawner(
    *,
    settings: Settings,
    main_model: str,
    run_config: RunConfig,
    coordinator: AgentCoordinator,
    agents_db_path: Path,
    sessions_to_close: list[SQLiteSession],
    interactive: bool,
    scope_context: dict[str, Any],
    is_whitebox: bool,
    root_context: Callable[[], dict[str, Any]],
    event_sink: Any = None,
    hooks: RunHooks[dict[str, Any]] | None = None,
) -> Callable[..., Awaitable[str | None]] | None:
    """Return ``spawn_validator(report_id)``, or ``None`` when validation is off.

    ``root_context`` returns the root agent's tool context; validators are its
    children, so their verdicts land in the root's inbox, not the reporter's.
    """
    verification = settings.verification
    if not verification.validate_reports:
        return None

    model = (
        verification.validator_model or settings.tiers.agent_models.get("validator") or ""
    ).strip() or main_model
    # A different model is the strongest decorrelation available: its mistakes
    # are not the reporter's mistakes.
    validator_run_config = derive_run_config(run_config, settings, model)
    if model != main_model:
        logger.info("Validator agents use %s (main model %s)", model, main_model)

    chat_completions = uses_chat_completions_tool_schema(model, settings)
    strict = supports_strict_tool_schemas(model)
    images = model_supports_images(model)

    def _factory(*, name: str, skills: list[str]) -> Any:
        del skills  # a validator's toolset and prompt are fixed
        return build_validator_agent(
            name=name,
            chat_completions_tools=chat_completions,
            strict_tool_schemas=strict,
            system_prompt_context=scope_context,
            supports_images=images,
            is_whitebox=is_whitebox,
        )

    count = verification.validator_count

    async def _spawn_one(report_id: str, report: dict[str, Any], suffix: str) -> dict[str, Any]:
        result = await spawn_child_agent(
            coordinator=coordinator,
            factory=_factory,
            agents_db_path=agents_db_path,
            sessions_to_close=sessions_to_close,
            run_config=validator_run_config,
            max_turns=verification.validator_max_turns,
            interactive=interactive,
            parent_ctx={
                **root_context(),
                VALIDATION_REPORT_KEY: report_id,
                MODEL_NAME_KEY: model,
            },
            name=f"Validator {report_id}{suffix}",
            task=validator_task(report),
            skills=[],
            parent_history=[],
            event_sink=event_sink,
            hooks=hooks,
            role="validator",
        )
        return result  # noqa: RET504

    async def spawn_validator(report_id: str, *, resume: bool = False) -> str | None:
        state = get_global_report_state()
        report = next(
            (r for r in (state.vulnerability_reports if state else []) if r.get("id") == report_id),
            None,
        )
        if state is None or report is None or report.get("finding_class") == "dependency_cve":
            return None
        if coordinator.budget_stopped or coordinator.reserve_stopped:
            state.set_system_fields(
                report_id,
                {"validation": {"verdict": "skipped", "reasoning": "scan budget reserve reached"}},
            )
            return "independent validation skipped: the scan budget reserve was reached"

        if count == 1:
            # Single-validator: backwards-compatible flat dict
            state.set_system_fields(report_id, {"validation": {"verdict": "pending"}})
            result = await _spawn_one(report_id, report, "")
            agent_id = result.get("agent_id")
            current = report.get("validation") or {}
            if current.get("verdict") == "pending":
                state.set_system_fields(
                    report_id, {"validation": {**current, "validator_agent_id": agent_id}}
                )
            return (
                f"independent validator {agent_id} started; it re-checks this finding without "
                "your reasoning and records its verdict on the report"
            )

        # Panel mode: spawn N validators
        pending_slots = [{"verdict": "pending", "validator_agent_id": None} for _ in range(count)]
        prior = (report.get("validation") or {}).get("validators")
        if resume and isinstance(prior, list) and len(prior) == count:
            # A resume re-runs only the validators that never recorded.
            pending_slots = [
                slot
                if isinstance(slot, dict) and slot.get("verdict") not in (None, "pending")
                else {"verdict": "pending", "validator_agent_id": None}
                for slot in prior
            ]
        state.set_system_fields(
            report_id,
            {"validation": {"validators": pending_slots, "expected_count": count}},
        )
        agent_ids = []
        for i in range(count):
            if pending_slots[i]["verdict"] != "pending":
                continue
            result = await _spawn_one(report_id, report, f" #{i + 1}")
            aid = result.get("agent_id")
            agent_ids.append(aid)
            pending_slots[i]["validator_agent_id"] = aid
        state.set_system_fields(
            report_id,
            {"validation": {"validators": pending_slots, "expected_count": count}},
        )
        return (
            f"{len(agent_ids)} independent validators "
            f"({', '.join(str(a) for a in agent_ids)}) started; "
            "their majority verdict is recorded when all finish"
        )

    return spawn_validator


def _is_pending(validation: dict[str, Any]) -> bool:
    """True when at least one validator has not recorded."""
    validators = validation.get("validators")
    if isinstance(validators, list):
        return any(v.get("verdict") == "pending" for v in validators)
    return validation.get("verdict") == "pending"


def pending_validation_ids() -> list[str]:
    """Report ids whose validation never recorded (resume).

    A report with no validation record at all counts too: the run was
    interrupted after the report was filed but before its validator started.
    """
    state = get_global_report_state()
    return [
        str(r["id"])
        for r in (state.vulnerability_reports if state else [])
        if not r.get("validation") or _is_pending(r["validation"])
    ]
