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
        **await _coverage_facts(inner, coordinator, state),
    }
    return facts, (state.get_total_llm_cost() if state is not None else 0.0)


async def _coverage_facts(inner: dict[str, Any], coordinator: Any, state: Any) -> dict[str, Any]:
    """What the coverage gate checks: risk classes and endpoints with no disposition.

    Only enforced for breadth-oriented modes (``standard`` / ``deep``). Quick
    scans are deliberately narrow, so forcing a disposition on every OWASP
    category and every endpoint there would be wrong — they still get the
    advisory warning at ``finish_scan``, just not a block. A diff-scoped scan
    answers for the risk classes but not for endpoints the change did not touch.
    """
    from strix.config import load_settings

    record = getattr(state, "run_record", None) or {}
    scan_mode = str(record.get("scan_mode") or "").lower()
    if scan_mode not in {"standard", "deep"} or not load_settings().verification.coverage_gate:
        return {}
    if not inner.get("coverage_tools", True):
        return {}  # no ledger tools in this run: nothing an agent could do about a gap
    from strix.report import class_seeds
    from strix.report import endpoints as inventory
    from strix.report.coverage import (
        agents_from_graph,
        core_classes_for,
        dispatch_coverage_gaps,
        skill_coverage_gaps,
    )
    from strix.tools.coverage.tools import get_coverage_entries
    from strix.tools.endpoints.tools import get_endpoints

    graph = await coordinator.snapshot() if coordinator is not None else {}
    entries = get_coverage_entries()
    agents = agents_from_graph(graph)
    facts: dict[str, Any] = {
        "unattempted_core_classes": [
            str(gap["risk_area"])
            for gap in dispatch_coverage_gaps(entries, agents, core_classes_for(record))
        ],
        "unrecorded_risk_classes": [
            str(gap["risk_area"]) for gap in skill_coverage_gaps(entries, agents)
        ],
    }
    diff_scope = record.get("diff_scope")
    if isinstance(diff_scope, dict) and diff_scope.get("active"):
        return facts
    await _reconcile_observed_endpoints(inner)
    endpoints = get_endpoints()
    gaps = inventory.endpoint_gaps(endpoints, entries)
    live = inventory.live(endpoints)
    settings = load_settings().verification
    facts.update(
        endpoints_required=True,
        endpoint_count=len(live),
        unverified_endpoints=sum(1 for e in live if not e.get("verified")),
        inventory_waived=inventory.inventory_waived(entries),
        untested_endpoints=[g["surface"] for g in gaps if g["kind"] == "endpoint_untested"],
        access_unchecked_endpoints=[
            g["surface"] for g in gaps if g["kind"] == "endpoint_access_control_unchecked"
        ],
        input_unchecked_endpoints=[
            g["surface"] for g in gaps if g["kind"] == "endpoint_input_unchecked"
        ],
        negative_rechecks=[
            # Not g["detail"]: it repeats the same instruction for every row,
            # and the gate message says it once.
            f"{g['surface']} / {g['risk_area']} [{g['entry_id']}]"
            for g in inventory.negative_recheck_gaps(
                endpoints,
                entries,
                sample=settings.negative_recheck_sample,
                fraction=settings.negative_recheck_fraction,
            )
        ],
        unresolved_class_seeds=class_seeds.unresolved_seeds(entries),
    )
    return facts


async def _reconcile_observed_endpoints(inner: dict[str, Any]) -> None:
    """Fold endpoints the scan actually hit (per the proxy) into the inventory.

    Completeness of the inventory must not rest on an agent remembering to
    record what it touched. Observed traffic is self-confirming (it got a
    response), so each new one is seeded verified; it still needs a coverage
    entry, so it shows up under the untested gate until tested.
    """
    from strix.report.endpoints import INVENTORY_WAIVER_SURFACE
    from strix.tools.coverage.tools import get_coverage_entries
    from strix.tools.endpoints.tools import observed_source_seed
    from strix.tools.proxy.tools import observed_endpoints

    # A scan that waived the inventory ("no network interface") gets no proxy seed.
    if any(
        e.get("outcome") == "not_applicable"
        and INVENTORY_WAIVER_SURFACE in str(e.get("surface") or "").lower()
        for e in get_coverage_entries()
    ):
        return
    observed = await observed_endpoints(inner)
    if observed:
        observed_source_seed(observed)


@function_tool(timeout=30)
async def advance_phase(ctx: RunContextWrapper, summary: str) -> str:
    """Close the current scan phase and enter the next one. Root agent only.

    The scan runs as recon -> threat_model -> testing -> validation -> report
    (minus any phases this run skips). Each phase has a completion check the
    system runs on recorded facts; when it fails, the response lists what is
    unmet. ``finish_scan`` is accepted only once every remaining check passes.

    - recon: something mapped is on record (a note or a coverage entry) and
      (standard/deep scans) the endpoint inventory is built: every endpoint
      recorded with ``record_endpoints``, every seeded one verified or removed.
    - threat_model: a threat model is saved.
    - testing: no agents still running; every static candidate closed; and
      (standard/deep scans) every core web risk class either tested or
      recorded not_applicable — dispatch is still possible here, so a class
      that never got an agent blocks the advance until you cover it; and
      every inventoried endpoint named by a coverage entry, including one
      for authentication/authorization on that exact method and path.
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
