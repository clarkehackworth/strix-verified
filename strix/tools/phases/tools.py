"""``advance_phase`` and the facts its completion checks run on."""

from __future__ import annotations

import json
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.core import phases
from strix.core.agents import ACTIVE_STATUSES, coordinator_from_context


def _validation_pending(validation: dict[str, Any]) -> bool:
    validators = validation.get("validators")
    if isinstance(validators, list):
        return any(v.get("verdict") == "pending" for v in validators)
    return validation.get("verdict") == "pending"


async def gather_facts(inner: dict[str, Any]) -> tuple[dict[str, Any], float]:
    """Recorded facts the phase checks read, plus the scan's spend so far."""
    from strix.report.state import get_global_report_state
    from strix.tools.coverage.tools import get_coverage_entries
    from strix.tools.notes.tools import _notes_storage
    from strix.tools.static_candidates.tools import open_candidate_ids
    from strix.tools.threat_model.tools import _get_impl

    coordinator = coordinator_from_context(inner)
    workers = validators = 0
    budget_ended = False
    if coordinator is not None:
        budget_ended = bool(coordinator.reserve_stopped or coordinator.budget_stopped)
        async with coordinator._lock:
            for agent_id, status in coordinator.statuses.items():
                if status not in ACTIVE_STATUSES or coordinator.parent_of.get(agent_id) is None:
                    continue
                if coordinator.is_validator(agent_id):
                    validators += 1
                else:
                    workers += 1
    targets = [t for t in inner.get("scan_targets") or [] if isinstance(t, str)]
    state = get_global_report_state()
    reports = state.vulnerability_reports if state is not None else []
    facts = {
        "notes": len(_notes_storage),
        "coverage_entries": len(get_coverage_entries()),
        "threat_models": sum(1 for t in targets if _get_impl(t, targets).get("found")),
        "active_workers": workers,
        "active_validators": validators,
        "open_static": len(open_candidate_ids()),
        "pending_validations": sum(
            1 for r in reports if _validation_pending(r.get("validation") or {})
        ),
        "budget_ended": budget_ended,
        "unattempted_core_classes": await _unattempted_core_classes(inner, coordinator, state),
    }
    return facts, (state.get_total_llm_cost() if state is not None else 0.0)


async def _unattempted_core_classes(
    inner: dict[str, Any], coordinator: Any, state: Any
) -> list[str]:
    """Core web risk classes with neither an agent nor a coverage row.

    Only enforced for breadth-oriented modes (``standard`` / ``deep``). Quick
    and diff scans are deliberately narrow, so forcing a disposition on every
    OWASP category there would be wrong — they still get the advisory warning
    at ``finish_scan``, just not a phase block.
    """
    scan_mode = ""
    if state is not None:
        scan_mode = str(getattr(state, "run_record", {}).get("scan_mode") or "").lower()
    if scan_mode not in {"standard", "deep"}:
        return []
    from strix.report.coverage import agents_from_graph, core_classes_for, dispatch_coverage_gaps
    from strix.tools.coverage.tools import get_coverage_entries

    graph = await coordinator.snapshot() if coordinator is not None else {}
    gaps = dispatch_coverage_gaps(
        get_coverage_entries(),
        agents_from_graph(graph),
        core_classes_for(getattr(state, "run_record", None)),
    )
    return [str(gap["risk_area"]) for gap in gaps]


@function_tool(timeout=30)
async def advance_phase(ctx: RunContextWrapper, summary: str) -> str:
    """Close the current scan phase and enter the next one. Root agent only.

    The scan runs as recon -> threat_model -> testing -> validation -> report
    (minus any phases this run skips). Each phase has a completion check the
    system runs on recorded facts; when it fails, the response lists what is
    unmet. ``finish_scan`` is accepted only once every remaining check passes.

    - recon: something mapped is on record (a note or a coverage entry).
    - threat_model: a threat model is saved.
    - testing: no agents still running; every static candidate closed; and
      (standard/deep scans) every core web risk class either tested or
      recorded not_applicable — dispatch is still possible here, so a class
      that never got an agent blocks the advance until you cover it.
      After this, no new agents can be spawned.
    - validation: every finding's validator has recorded its verdict.

    Args:
        summary: Two or three sentences on what the phase you are closing
            established. Recorded in the run record.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    if inner.get("parent_id") is not None:
        return json.dumps({"success": False, "error": "Only the root agent advances phases."})
    if not (summary or "").strip():
        return json.dumps({"success": False, "error": "summary cannot be empty"})
    facts, cost = await gather_facts(inner)
    return json.dumps(phases.advance(facts, summary.strip(), cost), ensure_ascii=False)
