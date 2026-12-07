"""The scan as explicit phases, tracked in code instead of described in a prompt.

    recon -> threat_model -> testing -> validation -> report

Each phase has a completion check over recorded facts and a share of the
budget. The root agent moves forward with ``advance_phase``; ``finish_scan``
is only accepted once every remaining check passes. ``--skip-phases`` and
``--only-phases`` remove phases from a run. State is persisted, so a resumed
scan continues in the phase it stopped in.

Headless runs only: interactively the user decides what happens next.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.report.writer import atomic_write_text


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

PHASES: tuple[str, ...] = ("recon", "threat_model", "testing", "validation", "report")
# The report phase cannot be removed: it is how a scan ends.
SKIPPABLE = frozenset(PHASES) - {"report"}
BUDGET_SHARE: dict[str, float] = {
    "recon": 0.15,
    "threat_model": 0.05,
    "testing": 0.60,
    "validation": 0.10,
    "report": 0.10,
}
# No new worker agents once testing is closed.
_NO_NEW_WORKERS = frozenset({"validation", "report"})

_lock = threading.RLock()
_state: dict[str, Any] = {}
_path: Path | None = None


def resolve_skipped(skip: list[str] | None, only: list[str] | None) -> list[str]:
    """Validate the CLI selection and return the phases to skip."""
    skip = [p.strip().lower() for p in skip or [] if p.strip()]
    only = [p.strip().lower() for p in only or [] if p.strip()]
    unknown = sorted((set(skip) | set(only)) - set(PHASES))
    if unknown:
        raise ValueError(f"unknown phase(s): {', '.join(unknown)}. Phases: {', '.join(PHASES)}")
    if skip and only:
        raise ValueError("use --skip-phases or --only-phases, not both")
    if "report" in skip:
        raise ValueError("the report phase cannot be skipped")
    if only:
        return [p for p in PHASES if p in SKIPPABLE and p not in only]
    return [p for p in PHASES if p in skip]


def hydrate_phases_from_disk(state_dir: Path) -> None:
    global _path  # noqa: PLW0603
    _path = state_dir / "phases.json"
    with _lock:
        _state.clear()
        try:
            data = json.loads(_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if isinstance(data, dict):
            _state.update(data)


def _persist_locked() -> None:
    if _path is None:
        return
    try:
        atomic_write_text(_path, json.dumps(_state, ensure_ascii=False, indent=1))
    except OSError:
        logger.exception("phase state persist to %s failed", _path)


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def init_phases(skipped: list[str], cost: float) -> None:
    """Start phase tracking for a fresh scan."""
    with _lock:
        _state.clear()
        first = next(p for p in PHASES if p not in skipped)
        _state.update(
            active=True,
            skipped=list(skipped),
            current=first,
            history=[{"phase": first, "entered_at": _now(), "cost_at_entry": cost}],
            notified=[],
        )
        _persist_locked()


def active() -> bool:
    return bool(_state.get("active"))


def current() -> str | None:
    return _state.get("current") if active() else None


def in_first_phase() -> bool:
    """True until the first ``advance_phase`` is accepted: the preflight window."""
    return active() and len(_state.get("history") or []) == 1


def skipped(phase: str) -> bool:
    return phase in (_state.get("skipped") or [])


def snapshot() -> dict[str, Any] | None:
    """Phase state for run.json, or ``None`` when phases are off."""
    with _lock:
        if not active():
            return None
        return {k: _state[k] for k in ("current", "skipped", "history")}


def blocks_new_workers() -> str | None:
    """Why a worker agent cannot be spawned in the current phase, or ``None``."""
    phase = current()
    if phase in _NO_NEW_WORKERS:
        return (
            f"The scan is in its {phase} phase: testing is closed and no new agents can be "
            "spawned. Finish with the findings on file."
        )
    return None


_MAX_LISTED = 40
# Endpoint gaps can run to hundreds and list_endpoints pages through all of
# them, so a refusal only samples: it stays in the agent's context for good.
_MAX_ENDPOINTS_LISTED = 10


def _listed(items: list[str], limit: int = _MAX_LISTED) -> str:
    shown = ", ".join(items[:limit])
    return shown + (f" ... (+{len(items) - limit} more)" if len(items) > limit else "")


def inventory_failures(facts: dict[str, Any]) -> list[str]:
    """What is missing from the endpoint inventory recon has to produce. Pure."""
    if not facts.get("endpoints_required") or facts.get("budget_ended"):
        return []
    if facts.get("inventory_waived"):
        return []
    failures: list[str] = []
    if not facts.get("endpoint_count"):
        failures.append(
            "the endpoint inventory is empty: record every endpoint the target exposes with "
            "record_endpoints (method, path, auth, inputs, outputs), from source, the sitemap, "
            "proxy history and API descriptions. Testing is measured against it. If the target "
            "truly has no network, command or message interface, record_coverage(surface="
            "'endpoint inventory', outcome='not_applicable') with the reason"
        )
    unverified = int(facts.get("unverified_endpoints") or 0)
    if unverified:
        failures.append(
            f"{unverified} endpoint(s) in the inventory are unverified seeds (static analysis or "
            "an earlier run): list_endpoints(show='unverified'), then record_endpoints each "
            "real one with its auth, inputs and outputs, and remove_endpoints the mistaken ones"
        )
    return failures


def preflight_failures(facts: dict[str, Any]) -> list[str]:
    """Declared identities and resources nobody has checked before the first phase closes. Pure."""
    unchecked = facts.get("preflight_unchecked") or []
    if not unchecked or not facts.get("first_phase") or facts.get("budget_ended"):
        return []
    return [
        f"{len(unchecked)} declared identit(y/ies) or resource(s) have not been checked: "
        f"{_listed(unchecked)}. Before any testing, have each one leased "
        "(acquire_resources), checked (it answers; it is signed in as the declared identity, "
        "shown by a request only that signed-in user gets; the browser tool's own URL policy "
        "allows the target hosts) and reported with report_resource_health(name, status, "
        "evidence) as ready, signed_out or unreachable, then released. Credentialed work "
        "planned on a browser that turns out to be signed out is budget spent on nothing."
    ]


def preflight_fatal(facts: dict[str, Any]) -> str | None:
    """Why the scan must end now: a required identity or resource is not usable. Pure."""
    failed = facts.get("preflight_failed") or []
    if not failed:
        return None
    return (
        f"Preflight failed: required for this run and not ready: {'; '.join(failed)}. A "
        "headless run cannot sign in again, so its credentialed work cannot be done and the "
        "scan must not spend its budget. Do not start or continue testing: stop any running "
        "agents and call finish_scan now, reporting the scan as blocked on this (the phase "
        "checks are waived for it). If the identity has since been restored, report it ready "
        "with report_resource_health and call advance_phase again."
    )


def coverage_failures(facts: dict[str, Any]) -> list[str]:  # noqa: PLR0912, PLR0915
    """Risk classes and endpoints the ledger does not account for. Pure.

    Checked when testing closes, and again by ``finish_scan`` in a scan that
    runs without phases, so an interactive scan cannot finish over them either.
    """
    if facts.get("budget_ended"):
        return []
    failures: list[str] = []
    unattempted = facts.get("unattempted_core_classes") or []
    if unattempted:
        failures.append(
            f"{len(unattempted)} core web risk class(es) were never attempted: "
            f"{', '.join(unattempted)}. Testing is still open, so dispatch a hunter for "
            "each (create_agent with the class's skill) — or, if one truly cannot apply to "
            "this target, record it with record_coverage(outcome='not_applicable') and a "
            "reason, naming the class in risk_area. A breadth scan must disposition every "
            "core class, not skip whole OWASP categories silently."
        )
    unrecorded = facts.get("unrecorded_risk_classes") or []
    if unrecorded:
        failures.append(
            f"{len(unrecorded)} risk class(es) were assigned to an agent that recorded nothing "
            f"about them: {', '.join(unrecorded)}. An entry counts when the agent holding the "
            "skill records it with the class named in risk_area. Have that agent record what "
            "it tested, dispatch another, or record the class not_applicable with a reason."
        )
    graphql_techniques = facts.get("graphql_techniques_unrecorded") or []
    if graphql_techniques:
        failures.append(
            f"{len(graphql_techniques)} GraphQL abuse technique(s) have no disposition: "
            f"{', '.join(graphql_techniques)}. A GraphQL surface is in scope, and the "
            "denial-of-service/graphql class gate is satisfied by a single row — it does not "
            "prove each variant was tried. For each, test it and record the result naming the "
            "technique in risk_area, or record it not_applicable/ruled_out with the reason this "
            "engine neutralizes it (duplicate fields merged, fragment cycles rejected by "
            "validation)."
        )
    untested = facts.get("untested_endpoints") or []
    if untested:
        failures.append(
            f"{len(untested)} endpoint(s) in the inventory were never tested (no coverage "
            f"entry names them): {_listed(untested, _MAX_ENDPOINTS_LISTED)}. "
            "Assign them (list_endpoints(show="
            "'untested')). An entry counts for an endpoint when its surface or operations "
            "names the method and path, and a needs_follow_up entry does not count: it is "
            "work still to do. One that cannot be tested here gets a blocked entry saying "
            "what stops it; one that is not an endpoint of the target is removed with "
            "remove_endpoints."
        )
    unchecked = facts.get("access_unchecked_endpoints") or []
    if unchecked:
        failures.append(
            f"{len(unchecked)} endpoint(s) were tested but never for authentication or "
            f"authorization: {_listed(unchecked, _MAX_ENDPOINTS_LISTED)}. "
            "For each, call it as anonymous, as an "
            "ordinary user and as another user's object owner, on that exact method, and "
            "record the result with an access-control risk_area (list_endpoints(show="
            "'no_access_control')). A public endpoint is recorded as checked and public."
        )
        pairs = facts.get("access_missing_pairs") or []
        if pairs:
            failures.append(
                "This run declares several identities, so access control on an endpoint that "
                "requires sign-in is tested per identity pair, not once: one identity's "
                f"object or function requested as the other. Pairs still missing: "
                f"{_listed(pairs)}. Lease both identities in one acquire_resources call, run "
                "the test, and name them on the endpoint's access-control entry: "
                'record_coverage(..., identities=["a", "b"]) or update_coverage. An entry '
                "naming fewer than two declared identities does not count; a pair that cannot "
                "be used here is closed with a blocked access-control entry saying why."
            )
    state_change = facts.get("open_state_change") or []
    if state_change:
        failures.append(
            f"The identity state-change check is still open: {_listed(state_change)}. Test "
            "whether access persists after a member is removed or a role is downgraded, with "
            "every identity involved leased and the restore step registered, then move the "
            "row with update_coverage (a result, not_applicable with the reason, or blocked "
            "saying what stops it)."
        )
    practices = facts.get("practice_rechecks") or []
    if practices:
        failures.append(
            f"{len(practices)} finding(s) classed as a practice have not been independently "
            f"re-checked: {_listed(practices)}. Calling a weakness a practice is a claim that "
            "no attacker reaches it, and that is the costly direction to be wrong in. Have a "
            "different agent than filed each one try to reach it (is the code path served, "
            "is the precondition really out of an attacker's hands), then record_coverage "
            "naming the finding id in the surface with what it established, or correct the "
            "finding's facets if it is reachable."
        )
    input_unchecked = facts.get("input_unchecked_endpoints") or []
    if input_unchecked:
        failures.append(
            f"{len(input_unchecked)} state-changing endpoint(s) had their access control "
            f"checked but never their input: {_listed(input_unchecked, _MAX_ENDPOINTS_LISTED)}. "
            "A write is where injection, mass assignment, missing validation and business-logic "
            "abuse live, and an authz check does not find them. Exercise each one's body and "
            "parameters (malformed, boundary, negative, injection, extra fields) and record it "
            "with a payload-class risk_area (list_endpoints(show='no_input_check'))."
        )
    rechecks = facts.get("negative_rechecks") or []
    if rechecks:
        failures.append(
            f"{len(rechecks)} cleared result(s) have not been independently re-tested: "
            f"{_listed(rechecks)}. A validator re-checks every filed finding, but nothing "
            "re-checks a 'no issue found', where a wrong clean verdict is final. Have a "
            "different agent than recorded each one re-test it, then move the row with "
            "update_coverage (it holds) or file the finding (it does not)."
        )
    open_endpoints = sum(
        len(facts.get(key) or [])
        for key in (
            "untested_endpoints",
            "access_unchecked_endpoints",
            "input_unchecked_endpoints",
            "negative_rechecks",
        )
    )
    slots = int(facts.get("free_worker_slots") or 0)
    if open_endpoints > 1 and slots > 1:
        failures.append(
            f"{slots} worker slot(s) are free and {open_endpoints} endpoint check(s) are open. "
            f"Split them into {min(slots, open_endpoints)} slices and create_agent one hunter "
            "per slice in the same turn, passing todo_id: one agent working a long list "
            "alone is the slowest way to close it."
        )
    disputed = facts.get("disputed_findings") or []
    if disputed:
        failures.append(
            f"{len(disputed)} finding(s) carry a mechanism a later coverage row says is wrong: "
            f"{_listed(disputed)}. Revise each with update_vulnerability_report so it states what "
            "was actually observed (or withdraw it); the report must not carry the wrong claim."
        )
    seeds = facts.get("unresolved_class_seeds") or []
    if seeds:
        failures.append(
            f"{len(seeds)} seeded review target(s) are still open: {_listed(seeds)}. The system "
            "opened one coverage row per dependency manifest, weak-crypto sink, CI workflow, "
            "technique sink and security mode it found, so these classes are accounted for per "
            "artifact, not cleared by one row. "
            "Review each and move it with update_coverage (reported / ruled_out / "
            "not_applicable with the reason)."
        )
    salvage = facts.get("open_salvage_rows") or []
    if salvage:
        failures.append(
            f"{len(salvage)} stopped agent(s) left unfiled evidence that nobody has read: "
            f"{_listed(salvage)}. Read each with list_coverage, re-run the tests it "
            "describes, then resolve it with update_coverage: reported once you file the "
            "finding, ruled_out naming why the evidence does not hold, or blocked naming "
            "what stops the test here."
        )
    follow_ups = facts.get("open_follow_ups") or []
    if follow_ups:
        failures.append(
            f"{len(follow_ups)} coverage entr(y/ies) are still needs_follow_up: "
            f"{_listed(follow_ups)}. A deep scan resolves its open work before it finishes "
            "(list_coverage(outcome='needs_follow_up')). Test each and move it with "
            "update_coverage. One that cannot be tested in this environment is closed "
            "blocked, with evidence saying what you tried and what stops it; a reviewer "
            "reads every blocked entry."
        )
    dismissed = facts.get("dismissed_exposures") or []
    if dismissed:
        failures.append(
            f"{len(dismissed)} exposure(s) were cleared as intended or by design: "
            f"{_listed(dismissed)}. Intent is not a defense: a listing, backup, key, log, "
            "metrics or configuration endpoint exposes what it serves whoever meant it to. "
            "For each, file the finding at its real severity (low or medium is fine for "
            "harmless content) and update_coverage the row to reported. If the operator's "
            "scan brief says the exposure is intended, close the row not_applicable quoting it."
        )
    return failures


def gate_failures(phase: str, facts: dict[str, Any]) -> list[str]:
    """What still stands between ``phase`` and the next one. Pure."""
    budget_ended = bool(facts.get("budget_ended"))
    if facts.get("preflight_failed"):
        # The scan is ending on a failed preflight (advance() refuses with the reason),
        # so finish_scan must not be held by work that can no longer be done.
        return []
    failures: list[str] = preflight_failures(facts)
    if phase == "recon":
        if not facts.get("notes") and not facts.get("coverage_entries"):
            failures.append(
                "recon recorded nothing: save what was mapped (create_note or record_coverage) "
                "so later agents build on it instead of rediscovering it"
            )
        failures.extend(inventory_failures(facts))
    elif phase == "threat_model":
        if not facts.get("threat_models"):
            failures.append("no threat model is saved for any target (save_threat_model)")
    elif phase == "testing":
        if facts.get("active_workers"):
            failures.append(
                f"{facts['active_workers']} agent(s) are still running; wait for or stop them"
            )
        if facts.get("open_static") and not budget_ended:
            failures.append(
                f"{facts['open_static']} static candidate(s) are still open "
                "(close_static_candidates)"
            )
        # Recon may have been skipped, and endpoints keep turning up during testing.
        failures.extend(inventory_failures(facts))
        failures.extend(coverage_failures(facts))
    elif phase == "validation" and not budget_ended:
        waiting = int(facts.get("pending_validations") or 0)
        if waiting or facts.get("active_validators"):
            failures.append(
                f"{waiting} finding(s) still await their validator's verdict; wait_for_agents"
            )
    return failures


def _enter_locked(phase: str, cost: float, summary: str, advanced_by: str) -> None:
    history = _state["history"]
    history[-1].update(left_at=_now(), summary=summary[:1000], advanced_by=advanced_by)
    history.append({"phase": phase, "entered_at": _now(), "cost_at_entry": cost})
    _state["current"] = phase
    _persist_locked()


def _next_phase(phase: str) -> str | None:
    later = PHASES[PHASES.index(phase) + 1 :]
    return next((p for p in later if not skipped(p)), None)


def advance(facts: dict[str, Any], summary: str, cost: float) -> dict[str, Any]:
    """Move to the next phase when the current one's check passes."""
    with _lock:
        phase = current()
        if phase is None:
            return {"success": False, "error": "Phases are not tracked for this scan."}
        following = _next_phase(phase)
        if following is None:
            return {
                "success": False,
                "error": "Already in the report phase: write the report with finish_scan.",
            }
        if fatal := preflight_fatal(facts):
            return {"success": False, "phase": phase, "error": fatal, "preflight_failed": True}
        failures = gate_failures(phase, facts)
        if failures:
            return {
                "success": False,
                "phase": phase,
                "error": f"The {phase} phase is not complete.",
                "unmet": failures,
            }
        _enter_locked(following, cost, summary, "agent")
        return {"success": True, "left": phase, "phase": following, "next": _next_phase(following)}


def advance_to_report(facts: dict[str, Any], cost: float) -> list[str]:
    """Walk every remaining phase for ``finish_scan``; return what blocks it, if anything."""
    with _lock:
        while (phase := current()) is not None and phase != "report":
            failures = gate_failures(phase, facts)
            if failures:
                return [f"{phase} phase: {failure}" for failure in failures]
            following = _next_phase(phase)
            if following is None:
                break
            _enter_locked(following, cost, "", "auto")
        return []


def report_blockers(facts: dict[str, Any]) -> list[str]:
    """What ``advance_to_report`` would return, without entering any phase. Pure."""
    with _lock:
        phase = current()
        while phase is not None and phase != "report":
            failures = gate_failures(phase, facts)
            if failures:
                return [f"{phase} phase: {failure}" for failure in failures]
            phase = _next_phase(phase)
        return []


def budget_notice(cost: float, max_budget: float | None) -> str | None:
    """A one-time notice when the current phase has spent its share of the budget."""
    with _lock:
        phase = current()
        if phase is None or not max_budget or phase in _state["notified"]:
            return None
        spent = cost - float(_state["history"][-1].get("cost_at_entry") or 0.0)
        share = BUDGET_SHARE[phase] * max_budget
        if spent < share:
            return None
        _state["notified"].append(phase)
        _persist_locked()
        following = _next_phase(phase)
        return (
            f"[PHASE BUDGET] The {phase} phase has spent ${spent:.2f}, its share "
            f"(${share:.2f}) of the scan budget. Wrap it up"
            + (f" and call advance_phase to move on to {following}." if following else ".")
        )
