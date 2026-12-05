"""``finish_scan`` — root-agent termination + executive report persistence."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.core import phases
from strix.core.agents import coordinator_from_context
from strix.tools.phases.tools import gather_facts, note_refusal


logger = logging.getLogger(__name__)


def _do_finish(
    *,
    parent_id: str | None,
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
    agent_graph: dict[str, Any],
) -> dict[str, Any]:
    if parent_id is not None:
        return {
            "success": False,
            "error": (
                "This tool can only be used by the root/main agent. "
                "If you are a subagent, use agent_finish instead"
            ),
        }

    errors: list[str] = []
    if not executive_summary.strip():
        errors.append("Executive summary cannot be empty")
    if not methodology.strip():
        errors.append("Methodology cannot be empty")
    if not technical_analysis.strip():
        errors.append("Technical analysis cannot be empty")
    if not recommendations.strip():
        errors.append("Recommendations cannot be empty")
    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    try:
        from strix.report.state import get_global_report_state

        report_state = get_global_report_state()
        if report_state is None:
            logger.warning("No global report state; scan results not persisted")
            return {
                "success": True,
                "scan_completed": True,
                "message": "Scan completed (not persisted)",
                "warning": "Results could not be persisted - report state unavailable",
            }
        report_state.update_scan_final_fields(
            executive_summary=executive_summary.strip(),
            methodology=methodology.strip(),
            technical_analysis=technical_analysis.strip(),
            recommendations=recommendations.strip(),
        )
        vuln_count = len(report_state.vulnerability_reports)
        coverage_summary = _coverage_summary(agent_graph)
    except (ImportError, AttributeError) as e:
        logger.exception("finish_scan persistence failed")
        return {"success": False, "error": f"Failed to complete scan: {e!s}"}
    else:
        logger.info(
            "finish_scan: completed scan with %d vulnerability report(s)",
            vuln_count,
        )
        result: dict[str, Any] = {
            "success": True,
            "scan_completed": True,
            "message": "Scan completed successfully",
            "vulnerabilities_found": vuln_count,
        }
        result.update(coverage_summary)
        return result


def _preflight_failed() -> bool:
    from strix.report.state import get_global_report_state

    state = get_global_report_state()
    return bool(state and state.run_record.get("preflight_failed"))


def _open_static_candidates_refusal(coordinator: Any) -> dict[str, Any] | None:
    """Refuse to finish while static candidates are open, unless the budget forced the end."""
    from strix.tools.static_candidates.tools import open_candidate_ids

    open_ids = open_candidate_ids()
    if not open_ids:
        return None
    if coordinator is not None and (coordinator.reserve_stopped or coordinator.budget_stopped):
        return None  # out of budget: they are reported as unreviewed instead
    return {
        "success": False,
        "scan_completed": False,
        "error": (
            f"{len(open_ids)} static candidate(s) are still open. Close each with "
            "close_static_candidates (confirmed / ruled_out / open_proof_gap / not_applicable) "
            "before finishing. open_proof_gap is an honest answer when you ran out of ways "
            "to test one."
        ),
        "open_static_candidates": open_ids[:25],
    }


def _left_on_target_refusal(coordinator: Any) -> dict[str, Any] | None:
    """On production, refuse to finish while a created object is neither removed nor acknowledged.

    Off with ``STRIX_COVERAGE_GATE=0``, like the other finish checks, and when
    the budget forced the end: the report then lists what was left.
    """
    from strix.config import load_settings
    from strix.report.state import get_global_report_state
    from strix.tools.test_objects.tools import left_on_target

    state = get_global_report_state()
    environments = (getattr(state, "run_record", None) or {}).get("environments") or []
    production = [
        env
        for env in environments
        if isinstance(env, dict) and env.get("restricted") and env.get("tier") == "production"
    ]
    if not production or not load_settings().verification.coverage_gate:
        return None
    if coordinator is not None and (coordinator.reserve_stopped or coordinator.budget_stopped):
        return None
    left = left_on_target()
    if not left:
        return None
    return {
        "success": False,
        "scan_completed": False,
        "error": (
            f"{len(left)} object(s) this scan created are still on a production target "
            f"({production[0].get('target')}). Remove each one and record it with "
            "mark_test_object_removed (with the evidence), or, when it cannot be removed, "
            "record why with acknowledge_test_object_left."
        ),
        "left_on_target": left[:25],
    }


def _record_left_on_target() -> None:
    """Put what the scan left behind in ``run.json``, for the report's "Left on target" list."""
    from strix.report.state import get_global_report_state
    from strix.tools.test_objects.tools import left_on_target

    state = get_global_report_state()
    left = left_on_target(include_acknowledged=True)
    if state is not None and (left or "left_on_target" in state.run_record):
        state.run_record["left_on_target"] = left
        state.save_run_data()


_RECHECK_HINT = (
    " Re-check with check_finish, which takes no arguments, and send the report again "
    "only once it passes."
)


async def _blockers(inner: dict[str, Any], *, advance: bool) -> dict[str, Any] | None:
    """Why the scan cannot finish yet, as a refusal payload, or ``None``.

    ``advance`` enters each phase whose check passes, as ``finish_scan`` does;
    ``check_finish`` passes ``False`` and changes nothing.
    """
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    parent_id = inner.get("parent_id")
    active_agents: list[Any] = []
    if coordinator is not None and parent_id is None and me is not None:
        active_agents = await coordinator.active_agents_except(me)
        if active_agents and coordinator.reserve_stopped:
            active_agents = []
    if active_agents:
        return {
            "success": False,
            "scan_completed": False,
            "error": (
                "Cannot finish scan while child agents are still active. "
                "Wait for completion, send them finish instructions, or stop them first"
            ),
            "active_agents": active_agents,
        }

    # A scan ended by a failed preflight tested nothing, so it owes no review of the
    # static candidates: holding it open would only spend the budget it is trying to save.
    static_refusal = None if _preflight_failed() else _open_static_candidates_refusal(coordinator)
    if static_refusal is not None:
        return static_refusal
    if parent_id is not None:
        return None
    left_refusal = _left_on_target_refusal(coordinator)
    if left_refusal is not None:
        return left_refusal

    facts, cost = await gather_facts(inner)
    if phases.active():
        unmet = phases.advance_to_report(facts, cost) if advance else phases.report_blockers(facts)
        error = "The scan cannot finish: an earlier phase is not complete."
    else:
        # An interactive scan has no phases, so nothing has checked coverage
        # yet, and it must not finish over untested risk classes or endpoints.
        unmet = [*phases.inventory_failures(facts), *phases.coverage_failures(facts)]
        error = "The scan cannot finish: coverage is incomplete. Resolve each item below."
    if not unmet:
        return None
    if advance:  # a refused finish_scan; check_finish changes nothing
        note_refusal(facts, unmet)
    return {"success": False, "scan_completed": False, "error": error, "unmet": unmet}


@function_tool(timeout=60)
async def check_finish(ctx: RunContextWrapper) -> str:
    """Check whether ``finish_scan`` would be accepted, without writing the report.

    **Root-agent only.** Runs the system checks ``finish_scan`` runs (agents
    still active, open static candidates, objects left on a production target,
    phase checks, risk classes and endpoints without a disposition) and changes
    nothing. Call it before you
    write the report and again after each round of fixes; call ``finish_scan``
    only once this returns ``ready``. A refused ``finish_scan`` costs the whole
    report text; this costs nothing.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    if inner.get("parent_id") is not None:
        return json.dumps({"success": False, "error": "Only the root agent finishes the scan."})
    blocked = await _blockers(inner, advance=False)
    if blocked is not None:
        return json.dumps({**blocked, "ready": False}, ensure_ascii=False, default=str)
    return json.dumps({"success": True, "ready": True})


def _record_scope_audit(out_of_scope: list[str]) -> None:
    from strix.report.state import get_global_report_state

    state = get_global_report_state()
    if state is not None:
        state.run_record["out_of_scope_hosts"] = out_of_scope
        state.save_run_data()


def _coverage_summary(agent_graph: dict[str, Any]) -> dict[str, Any]:
    """Coverage counts, unresolved surfaces, and gaps the runtime can see.

    The gap list is derived from the agent graph rather than from the ledger,
    so it catches the failure the ledger cannot: a risk class an agent was
    equipped for and never accounted for. Surfacing it here — in the response
    to the call that ends the scan — is the last point at which the root agent
    can still dispatch work or record the class as unresolved instead of
    letting the report imply it was clean.
    """
    from strix.report.coverage import (
        agents_from_graph,
        core_classes_for,
        dispatch_coverage_gaps,
        skill_coverage_gaps,
    )
    from strix.report.state import get_global_report_state
    from strix.tools.coverage.tools import get_coverage_entries, outcome_counts

    entries = get_coverage_entries()
    if not entries:
        return {
            "coverage_recorded": 0,
            "coverage_warning": (
                "No coverage was recorded for this scan. The report cannot show which "
                "surfaces were reviewed and cleared — only what was found. Use "
                "record_coverage during testing so future scans can report negative space."
            ),
        }

    counts = outcome_counts()
    summary: dict[str, Any] = {
        "coverage_recorded": len(entries),
        "coverage_outcomes": counts,
    }
    unresolved = [e for e in entries if e.get("outcome") == "needs_follow_up"]
    if unresolved:
        summary["coverage_warning"] = (
            f"{len(unresolved)} surface(s) closed as 'needs_follow_up' and remain "
            "unresolved. These should be represented in the report as areas requiring "
            "further review rather than omitted."
        )
        summary["unresolved_surfaces"] = [
            {"surface": e.get("surface", ""), "risk_area": e.get("risk_area", "")}
            for e in unresolved
        ]
    state_now = get_global_report_state()
    capped = (getattr(state_now, "run_record", None) or {}).get("follow_up_cap_reached")
    if unresolved and capped:
        summary["follow_up_cap_warning"] = (
            "The scan finished over these open follow-ups after repeated refusals without "
            "progress. The report must say plainly that they were not resolved."
        )
    blocked = [e for e in entries if e.get("outcome") == "blocked"]
    if blocked:
        summary["blocked_warning"] = (
            f"{len(blocked)} surface(s) were closed as 'blocked' (could not be tested in this "
            "environment). The report must list each with its reason, as coverage the scan "
            "does not vouch for."
        )

    agents = agents_from_graph(agent_graph)

    state = get_global_report_state()
    dispatch_gaps = dispatch_coverage_gaps(
        entries, agents, core_classes_for(getattr(state, "run_record", None))
    )
    if dispatch_gaps:
        summary["dispatch_gaps"] = [gap["risk_area"] for gap in dispatch_gaps]
        summary["dispatch_gap_warning"] = (
            f"{len(dispatch_gaps)} core risk class(es) were never attempted — no agent "
            "was equipped for them and no coverage entry records them: "
            f"{', '.join(gap['risk_area'] for gap in dispatch_gaps)}. They will publish as "
            "unexamined. Dispatch a hunter for each, or record it not_applicable with a reason."
        )

    from strix.report import endpoints as inventory
    from strix.tools.endpoints.tools import get_endpoints

    found = get_endpoints()
    if found:
        counts = inventory.summary(found, entries)
        summary["endpoint_inventory"] = counts
        if counts["untested"] or counts["access_control_unchecked"] or counts["input_unchecked"]:
            summary["endpoint_warning"] = (
                f"{counts['untested']} of {counts['total']} inventoried endpoint(s) have no "
                f"coverage entry, {counts['access_control_unchecked']} were never checked for "
                f"access control, and {counts['input_unchecked']} state-changing one(s) had "
                "their input unchecked. They will publish as untested."
            )

    gaps = skill_coverage_gaps(entries, agents)
    if gaps:
        summary["coverage_gaps"] = [gap["detail"] for gap in gaps]
        summary["coverage_gap_warning"] = (
            f"{len(gaps)} risk class(es) assigned to agents have no coverage entry and "
            "will be published as unexamined. Record them (or a needs_follow_up row) "
            "before the report goes out."
        )
    return summary


@function_tool(timeout=60)
async def finish_scan(
    ctx: RunContextWrapper,
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
) -> str:
    """Finalize the scan — persist the customer-facing report.

    **Root-agent only.** Subagents must call ``agent_finish`` from the
    multi-agent graph tools instead. Calling this finalizes everything:

    1. Verifies you are the root agent.
    2. Writes the four narrative sections to the scan record.
    3. Marks the scan completed and stops execution.

    **This is a terminal action, not a status probe.** Whatever you pass
    is persisted VERBATIM as the final, customer-facing report and then
    execution stops. There is no draft mode and no second chance: never
    submit placeholder, provisional, or "checking if done" text in any
    field, and never call ``finish_scan`` to poll whether subagents are
    done (use ``view_agent_graph`` / ``wait_for_agents`` for that).
    Call it exactly ONCE, only when every field holds genuine, finished
    assessment prose.

    **Pre-flight checklist (mandatory — do not skip):**

    1. **Call ``view_agent_graph`` first.** Inspect every entry in the
       summary. If ANY agent is in ``running`` / ``waiting`` state,
       you MUST NOT call ``finish_scan`` yet —
       wrap them up first via ``send_message_to_agent`` (ask them to
       finish), ``wait_for_agents`` (block until their report
       arrives), or ``stop_agent`` (graceful cancel). Only ``completed``
       / ``crashed`` / ``stopped`` agents are safe to leave behind.
       Calling ``finish_scan`` while children are alive orphans their
       work and produces an incomplete report.
    2. It's a good idea to call ``list_reports`` before finishing to
       review every finding filed in this scan (use ``get_report`` for
       full detail on any of them) so your ``executive_summary`` /
       ``technical_analysis`` are grounded in what was actually reported
       — don't invent or omit findings. You cannot file findings yourself: every
       vulnerability was filed by a subagent via ``create_vulnerability_report`` — or, for known-CVE
       dependency findings, ``create_dependency_report`` (un-reported
       findings are not tracked and not credited). A dependency CVE
       already filed via ``create_dependency_report`` counts as reported;
       it does NOT need re-filing here and does NOT block finishing.
    3. Don't double-report — one report per distinct vulnerability.
    4. **Attack-chaining gate.** Do NOT finish until you have genuinely
       considered chaining the confirmed findings into higher-impact,
       end-to-end attack paths and tested every plausibly-related
       combination. You may rule out combinations you can confidently
       call unrelated — note why instead of padding chains. Any
       validated chain must already be filed via
       ``create_vulnerability_report`` — a demonstrated end-to-end chain
       is a PoC-backed vulnerability, so it uses that tool even when one
       link is a dependency CVE (the standalone CVE stays in its own
       ``create_dependency_report``) — and surfaced prominently in
       ``executive_summary`` / ``technical_analysis``. Finding no real
       chain after a serious attempt is acceptable; skipping the
       chaining reasoning, or ignoring a plausibly-related combination,
       is not.
    5. **Coverage reconciliation.** Call ``list_coverage`` and check
       what was actually assessed against the surfaces you enumerated
       during reconnaissance. Every surface you dispatched work on
       should have a coverage entry; anything still open should be a
       ``needs_follow_up`` row, not a silent omission. If a significant
       surface has no entry at all, dispatch an agent to cover it or
       record it as ``needs_follow_up`` before finishing. The response
       from this tool reports coverage counts and any unresolved rows.
    6. **System checks.** In headless scans this call is refused while a
       phase check fails: static candidates still open, agents still
       running, or validators that have not recorded their verdicts. In
       every standard or deep scan, interactive ones included, it is also
       refused while a core risk class has no disposition or an endpoint
       in the inventory has no coverage entry (``list_endpoints(show=
       "untested")``). Call ``check_finish`` first: it runs these checks
       without the report, so a refusal does not cost you the report
       text. Resolve what it lists, re-check, and only then call this.

    **Final step before this call (mandatory): review the threat
    model.** Call ``get_threat_model`` for every target of the scan and
    read the body together with its amendments against what the scan
    actually established. People read the saved body after the scan and
    never see the amendments, so it must be the final, corrected
    account. If any amendment exists, or anything in the body is now
    wrong, incomplete, or still marked as inferred after it was
    confirmed or disproved, rewrite it and call ``save_threat_model``
    with the full corrected document, diagrams included. If the body is
    already accurate, leave it. Do this last, after every agent has
    stopped, so no later amendment is lost, and only then call
    ``finish_scan``.

    **Calling this multiple times overwrites the previous report.**
    Make the single call comprehensive.

    **Report output rules** (this content may be rendered into generated
    reports):

    - Never mention internal infrastructure: no local/absolute paths
      (``/workspace/...``), no agent names, no sandbox/orchestrator/
      tooling references, no system prompts, no model-internal errors.
      Never leak internal identifiers (proxy request IDs, internal
      vulnerability report IDs, or any system-generated IDs) into any
      field.
    - Tone: formal, third-person, objective, concise. This is a
      consultant deliverable, not an engineering log.
    - Each section has a specific role:

        - ``executive_summary`` — for non-technical leadership. Risk
          posture, business impact (data exposure / compliance /
          reputation), notable criticals, overarching remediation
          theme.
        - ``methodology`` — frameworks followed (OWASP WSTG, PTES,
          OSSTMM, NIST), engagement type (black/gray/white box), scope
          and constraints, categories of testing performed. **No**
          internal execution detail.
        - ``technical_analysis`` — consolidated findings overview with
          severity model and systemic root causes. Reference individual
          vuln reports for repro steps; don't duplicate raw evidence.
        - ``recommendations`` — prioritized actions grouped by urgency
          (Immediate / Short-term / Medium-term), each with concrete
          remediation steps. End with retest/validation guidance.

    - **Formatting — use markdown in every field.** These fields may be
      rendered into generated reports, so structure them clearly: use
      ``**bold**`` for labels/emphasis, ``inline code`` for
      identifiers/paths/parameters, bullet or numbered lists for
      enumerations, and fenced code blocks (```` ```language ````) for
      any code/payload excerpts. Never emit one flat wall of prose or
      leave code unformatted.
    - **Each field is a section body, not a document.** The report adds
      the section title ("Executive Summary", "Methodology", ...) itself,
      so do NOT start a field with a heading such as ``# Executive
      Summary`` — it would print twice. Sub-headings (``##``) inside a
      field are fine.
    - If **zero** vulnerabilities were found, say so plainly and
      characterize the posture positively; ``technical_analysis`` should
      summarize the areas tested and confirm no issues, and
      ``recommendations`` should focus on general hardening.

    Example (abbreviated to one field; mirror the structure, not the wording)::

        executive_summary:
            An external assessment of the **Acme Customer Portal**
            identified weaknesses that could expose customer data.

            **Overall risk posture:** Elevated.

            **Key findings**
            - Confirmed SSRF in a URL-preview feature reaching internal
              network ranges.
            - Broken tenant isolation enabling cross-tenant data access.

    Args:
        executive_summary: Business-level summary for leadership.
        methodology: Frameworks, scope, and approach.
        technical_analysis: Consolidated findings + systemic themes.
        recommendations: Prioritized, actionable remediation.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    parent_id = inner.get("parent_id")
    blocked = await _blockers(inner, advance=True)
    if blocked is not None:
        blocked["error"] += _RECHECK_HINT
        return json.dumps(blocked, ensure_ascii=False, default=str)

    out_of_scope: list[str] | None = None
    if parent_id is None:
        from strix.tools.proxy.tools import out_of_scope_proxy_hosts

        out_of_scope = await out_of_scope_proxy_hosts(ctx)
    result = await asyncio.to_thread(
        _do_finish,
        parent_id=parent_id,
        executive_summary=executive_summary,
        methodology=methodology,
        technical_analysis=technical_analysis,
        recommendations=recommendations,
        agent_graph=await coordinator.snapshot() if coordinator is not None else {},
    )
    if result.get("success") and parent_id is None:
        _record_left_on_target()
    if result.get("success") and out_of_scope is not None:
        _record_scope_audit(out_of_scope)
        if out_of_scope:
            result["out_of_scope_hosts"] = out_of_scope
            result["scope_warning"] = (
                f"Proxy traffic reached {len(out_of_scope)} host(s) outside the authorized "
                "targets. They are recorded in run.json; say so in the methodology."
            )
    if (
        result.get("success")
        and result.get("scan_completed")
        and coordinator is not None
        and isinstance(me, str)
    ):
        await coordinator.set_status(me, "completed")
    return json.dumps(result, ensure_ascii=False, default=str)
