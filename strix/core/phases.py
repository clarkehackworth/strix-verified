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


def gate_failures(phase: str, facts: dict[str, Any]) -> list[str]:
    """What still stands between ``phase`` and the next one. Pure."""
    budget_ended = bool(facts.get("budget_ended"))
    failures: list[str] = []
    if phase == "recon":
        if not facts.get("notes") and not facts.get("coverage_entries"):
            failures.append(
                "recon recorded nothing: save what was mapped (create_note or record_coverage) "
                "so later agents build on it instead of rediscovering it"
            )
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
        unattempted = facts.get("unattempted_core_classes") or []
        if unattempted and not budget_ended:
            failures.append(
                f"{len(unattempted)} core web risk class(es) were never attempted: "
                f"{', '.join(unattempted)}. Testing is still open, so dispatch a hunter for "
                "each — or, if one truly cannot apply to this target, record it with "
                "record_coverage(outcome='not_applicable') and a reason. A breadth scan must "
                "disposition every core class, not skip whole OWASP categories silently."
            )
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
