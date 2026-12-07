"""``advance_phase`` and the facts its completion checks run on."""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.core import phases
from strix.core.agents import ACTIVE_STATUSES, coordinator_from_context


logger = logging.getLogger(__name__)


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
        "free_worker_slots": _free_worker_slots(workers),
        **_preflight_facts(state),
        **await _coverage_facts(inner, coordinator, state),
    }
    return facts, (state.get_total_llm_cost() if state is not None else 0.0)


def _preflight_facts(state: Any) -> dict[str, Any]:
    """Declared identities and resources not yet checked, and a failed required one.

    Every scan mode: a signed-out browser wastes a quick scan as surely as a deep one.
    """
    from strix.config import load_settings
    from strix.tools.resources import registry

    if not registry.configured() or not load_settings().verification.coverage_gate:
        return {}
    record = getattr(state, "run_record", None) or {}
    return {
        "first_phase": phases.in_first_phase(),
        "preflight_unchecked": registry.unchecked(),
        # Set by report_resource_health during the first phase of a headless run.
        "preflight_failed": list(record.get("preflight_failed") or []),
    }


def _identity_facts(entries: list[dict[str, Any]], scan_mode: str) -> dict[str, Any]:
    """The state-change row a run with identity pairs to test must close (opened here once)."""
    from strix.report import class_seeds
    from strix.tools.coverage.tools import _record_impl, get_coverage_entries
    from strix.tools.resources import registry

    pairs = registry.required_pairs(scan_mode)
    if not pairs:
        return {}
    if not any(e.get("surface") == class_seeds.STATE_CHANGE_SURFACE for e in entries):
        names = list(dict.fromkeys(n for pair in pairs for n in pair["identities"]))
        row = class_seeds.state_change_row(names)
        _record_impl(
            surface=row["surface"],
            risk_area=row["risk_area"],
            outcome=row["outcome"],
            evidence=row["evidence"],
            agent_id=None,
            agent_name="system (identity pairs)",
        )
        entries = get_coverage_entries()
    return {"open_state_change": class_seeds.open_state_change(entries)}


def _free_worker_slots(workers: int) -> int:
    from strix.config import load_settings

    cap = load_settings().verification.max_active_agents
    return max(0, cap - workers) if cap else 0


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
        graphql_technique_gaps,
        practice_recheck_gaps,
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
        "graphql_techniques_unrecorded": [
            str(gap["risk_area"]) for gap in graphql_technique_gaps(entries)
        ],
        "disputed_findings": [
            f"{r.get('id')} (coverage {r['premise_disputed'].get('entry_id')})"
            for r in getattr(state, "vulnerability_reports", None) or []
            if isinstance(r.get("premise_disputed"), dict)
        ],
        **_open_work(entries, scan_mode, record),
        **_identity_facts(entries, scan_mode),
        "practice_rechecks": [
            str(g["surface"])
            for g in practice_recheck_gaps(
                getattr(state, "vulnerability_reports", None) or [],
                entries,
                scan_mode=scan_mode,
                sample=load_settings().verification.practice_recheck_sample,
            )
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
        access_missing_pairs=list(
            dict.fromkeys(pair for g in gaps for pair in g.get("missing_pairs") or [])
        ),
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


_INTENT_DISMISSAL = re.compile(
    r"public by design|\bby design\b|intended behaviou?r"
    r"|intentionally (?:public|unauthenticated|exposed|served)"
    r"|seeded (?:training )?content|training content|the product'?s own|challenge target",
    re.IGNORECASE,
)
_DISCLOSURE_SURFACE = re.compile(
    r"disclos|expos|listing|backup|metrics|logs?\b|keys?\b|config|secret|leak|\.well-known|/ftp",
    re.IGNORECASE,
)


def _dismissed_exposures(entries: list[dict[str, Any]]) -> list[str]:
    """Disclosure rows cleared on the ground that the exposure is intended."""
    return [
        f"{e.get('surface')} / {e.get('risk_area')} [{e.get('entry_id')}]"
        for e in entries
        if e.get("outcome") in {"no_issue_found", "ruled_out"}
        and _INTENT_DISMISSAL.search(str(e.get("evidence") or ""))
        and _DISCLOSURE_SURFACE.search(f"{e.get('surface')} {e.get('risk_area')}")
    ]


def _open_work(
    entries: list[dict[str, Any]], scan_mode: str, record: dict[str, Any] | None = None
) -> dict[str, list[str]]:
    """Open rows the gate refuses to finish over.

    A stopped agent's unread evidence, in every breadth scan; every other
    ``needs_follow_up`` too in a deep one. ``blocked`` is the way out for work
    that cannot be done here, and the budget running out still ends the scan.
    A deep scan stalled on them (:func:`note_refusal`) may finish over them.
    """
    open_rows = [e for e in entries if e.get("outcome") == "needs_follow_up"]
    label = [f"{e.get('surface')} / {e.get('risk_area')} [{e.get('entry_id')}]" for e in open_rows]
    salvage = [text for e, text in zip(open_rows, label, strict=True) if e.get("salvage_of")]
    facts = {"open_salvage_rows": salvage}
    if not (record or {}).get("follow_up_cap_reached"):
        facts["dismissed_exposures"] = _dismissed_exposures(entries)
    if scan_mode == "deep" and not (record or {}).get("follow_up_cap_reached"):
        facts["open_follow_ups"] = [
            text for e, text in zip(open_rows, label, strict=True) if not e.get("salvage_of")
        ]
    return facts


def note_refusal(facts: dict[str, Any], unmet: list[str]) -> None:
    """Count a refused finish or phase advance that open follow-ups held up.

    Only a refusal with no fewer of them open than at the one before counts
    (a scan still closing them keeps being held), and only once the scan has
    made ``STRIX_DEEP_FOLLOW_UP_MIN_TURNS`` model requests since the last one
    that counted (calling finish_scan again without working them does not run
    the count up). Once the count reaches
    ``STRIX_DEEP_FOLLOW_UP_REFUSALS`` the run is marked, the gate stops holding
    it, and the report says it finished over open work.
    """
    from strix.config import load_settings
    from strix.report.state import get_global_report_state

    open_now = len(facts.get("open_follow_ups") or []) + len(facts.get("dismissed_exposures") or [])
    settings = load_settings().verification
    cap = settings.deep_follow_up_refusals
    state = get_global_report_state()
    if not open_now or not unmet or not cap or state is None:
        return
    record = state.run_record
    requests = state.get_total_llm_requests()
    previous = record.get("follow_up_open_at_refusal")
    last = record.get("follow_up_requests_at_refusal")
    if last is not None and requests - int(last) < settings.deep_follow_up_min_turns:
        return  # too soon after the last counted refusal: no work in between
    stalled = previous is None or open_now >= int(previous)
    count = int(record.get("follow_up_refusals") or 0) + (1 if stalled else 0)
    record["follow_up_refusals"] = count
    record["follow_up_open_at_refusal"] = open_now
    record["follow_up_requests_at_refusal"] = requests
    if count >= cap:
        record["follow_up_cap_reached"] = {"refusals": count, "open": open_now}
        logger.warning(
            "deep scan refused %d time(s) over %d open follow-up(s) without progress; "
            "it may now finish over them",
            count,
            open_now,
        )
    state.save_run_data()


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

    When the run declares identities or resources, the first advance is also
    refused until each one has been leased, checked and reported with
    ``report_resource_health``.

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
    result = phases.advance(facts, summary.strip(), cost)
    note_refusal(facts, list(result.get("unmet") or []))
    return json.dumps(result, ensure_ascii=False)
