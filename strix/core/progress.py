"""How far along the scan is, computed from what it has recorded.

Nothing here asks a model for a number. Each stage's fraction comes from facts
the scan already keeps: the endpoint inventory, the coverage ledger, the agent
graph and the validators' verdicts. The stages are weighted by their share of
the budget (:data:`strix.core.phases.BUDGET_SHARE`).

The estimate is conservative (open work counts from the moment it is known,
and a half-tested endpoint earns partial credit only), and it is allowed to go
down: when new work turns up, the percentage drops and ``notice`` says why.

:func:`track` recomputes it every few seconds into ``run.json``'s ``progress``
and ``<run>/progress.json``, which is what the TUI and the web viewer show.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import statistics
import time
from collections import deque
from datetime import UTC, datetime
from typing import Any

from strix.core import phases
from strix.core.agents import RUN_TIMER, TERMINAL_STATUSES, TIMED_STATUSES


logger = logging.getLogger(__name__)

PROGRESS_JSON = "progress.json"
INTERVAL_SECONDS = 5.0
# A drop this large (percentage points) since the last peak is explained.
_RETREAT_POINTS = 3.0
_NOTICE_SECONDS = 30.0
# No ETA before this much is done: the rate is not yet worth extrapolating.
_ETA_MIN_PERCENT = 10.0
_ETA_WINDOW_SECONDS = 600.0
# Testing cannot read as finished while an agent that may still file work runs.
_TESTING_CAP_WHILE_RUNNING = 0.95
_MAX_TODOS = 50

# Totals whose growth explains a drop, with the words used to say so.
_GROWTH_LABELS: tuple[tuple[str, str], ...] = (
    ("endpoints_total", "new endpoint(s)"),
    ("classes_open", "more risk class(es) open"),
    ("follow_ups", "new follow-up(s)"),
    ("rechecks", "new re-check(s)"),
    ("workers_total", "new agent(s)"),
    ("findings", "new finding(s) to validate"),
    ("todos_total", "new todo(s)"),
)


def _ratio(done: float, total: float) -> float:
    return max(0.0, min(1.0, done / total)) if total > 0 else 0.0


def _testing_units(facts: dict[str, Any]) -> tuple[float, float]:
    """``(open, total)`` units of testing work. Pure."""
    counted = (
        ("checks_open", "checks_total"),
        ("classes_open", "classes_total"),
        ("follow_ups", "coverage_rows"),
        ("workers_active", "workers_total"),
    )
    open_units = sum(float(facts.get(o) or 0) for o, _ in counted)
    total = sum(float(facts.get(t) or 0) for _, t in counted)
    # Known only as open work: each adds to both sides.
    for key in ("rechecks", "open_static"):
        extra = float(facts.get(key) or 0)
        open_units += extra
        total += extra
    if total == 0:
        # Nothing recorded to measure against: the root's own plan is the only signal.
        total = float(facts.get("todos_total") or 0)
        open_units = total - float(facts.get("todos_done") or 0)
    return open_units, total


def stage_fractions(facts: dict[str, Any]) -> dict[str, float]:
    """Each stage's completed fraction, 0..1. Pure."""
    started = bool(facts.get("workers_total"))
    modelled = _ratio(facts.get("threat_models") or 0, facts.get("targets") or 0)
    # Recon is the share of the inventory verified; testing may start before it is done.
    if facts.get("endpoints_total"):
        recon = _ratio(facts.get("endpoints_verified") or 0, facts["endpoints_total"])
    else:
        # No inventory to measure: agents out testing means mapping is behind the scan.
        recon = 1.0 if started or modelled >= 1.0 else 0.0
    if started and not facts.get("targets"):
        modelled = 1.0
    open_units, total = _testing_units(facts)
    testing = 1.0 - _ratio(open_units, total) if total else 0.0
    if facts.get("workers_active"):
        testing = min(testing, _TESTING_CAP_WHILE_RUNNING)
    findings = facts.get("findings") or 0
    # With nothing filed, validation is as done as the testing that feeds it.
    validated = _ratio(facts.get("verdicts") or 0, findings) if findings else 1.0
    fractions = {
        "recon": recon,
        "threat_model": modelled,
        "testing": testing,
        "validation": testing * validated,
        "report": 1.0 if facts.get("finished") else 0.0,
    }
    # Explicit phases (headless) are authoritative for what is already behind.
    current = facts.get("phase")
    if current in phases.PHASES:
        for name in phases.PHASES[: phases.PHASES.index(current)]:
            if name != "recon" or not facts.get("endpoints_total"):
                fractions[name] = 1.0
    if facts.get("finished"):
        fractions = dict.fromkeys(fractions, 1.0)
    return fractions


def _details(facts: dict[str, Any]) -> dict[str, str]:
    def count(done_key: str, total_key: str, noun: str) -> str:
        total = int(facts.get(total_key) or 0)
        return f"{int(facts.get(done_key) or 0)}/{total} {noun}" if total else ""

    def done_of(open_key: str, total_key: str, noun: str) -> str:
        total = int(facts.get(total_key) or 0)
        return f"{total - int(facts.get(open_key) or 0)}/{total} {noun}" if total else ""

    testing = [
        done_of("checks_open", "checks_total", "checks"),
        done_of("classes_open", "classes_total", "classes"),
        f"{facts['follow_ups']} follow-ups" if facts.get("follow_ups") else "",
        f"{facts['rechecks']} re-checks" if facts.get("rechecks") else "",
        f"{facts['workers_active']} agents running" if facts.get("workers_active") else "",
    ]
    return {
        "recon": count("endpoints_verified", "endpoints_total", "endpoints verified"),
        "threat_model": count("threat_models", "targets", "targets"),
        "testing": " · ".join(part for part in testing if part),
        "validation": count("verdicts", "findings", "verdicts"),
        "report": "",
    }


def _label(facts: dict[str, Any]) -> str:
    """What the scan is visibly doing: its phase when phases are tracked, else who is working."""
    if facts.get("finished"):
        return "done"
    if facts.get("phase"):
        return str(facts["phase"]).replace("_", " ")
    parts = [
        f"{n} {noun}{'' if n == 1 else 's'}"
        for n, noun in (
            (int(facts.get("workers_active") or 0), "agent"),
            (int(facts.get("validators_active") or 0), "validator"),
        )
        if n
    ]
    return " · ".join(parts)


def estimate(facts: dict[str, Any]) -> dict[str, Any]:
    """The progress document for a set of facts, without ETA or notice. Pure."""
    fractions = stage_fractions(facts)
    skipped = set(facts.get("skipped_phases") or [])
    weights = {name: w for name, w in phases.BUDGET_SHARE.items() if name not in skipped}
    percent = 100.0 * sum(weights[n] * fractions[n] for n in weights) / sum(weights.values())
    details = _details(facts)
    phase_seconds = facts.get("phase_seconds") or {}
    return {
        "percent": round(percent, 1),
        # Nothing to measure yet: show activity, not a number.
        "indeterminate": percent == 0 and not facts.get("finished"),
        "label": _label(facts),
        "stages": [
            {
                "name": name,
                "fraction": round(fractions[name], 3),
                "detail": details[name],
                "seconds": round(float(phase_seconds.get(name) or 0), 1),
            }
            for name in phases.PHASES
            if name not in skipped
        ],
    }


def eta_seconds(
    samples: deque[tuple[float, float]] | list[tuple[float, float]],
    *,
    cost: float = 0.0,
    max_budget: float | None = None,
) -> float | None:
    """Seconds left, from ``(run_seconds, percent)`` samples, newest last. Pure.

    The recent rate when the scan is moving, the whole-run rate when it is not,
    and never more than the budget has left at the current burn.
    """
    if not samples:
        return None
    now, percent = samples[-1]
    if percent < _ETA_MIN_PERCENT or percent >= 100 or now <= 0:
        return None
    then, before = next(((t, p) for t, p in samples if now - t <= _ETA_WINDOW_SECONDS), samples[-1])
    recent = (percent - before) / (now - then) if now > then else 0.0
    rate = recent if recent > 0 else percent / now
    eta = (100.0 - percent) / rate
    if max_budget and cost > 0:
        eta = min(eta, max(0.0, max_budget - cost) / (cost / now))
    return round(eta)


def retreat_reason(before: dict[str, Any], after: dict[str, Any]) -> str:
    """Why the estimate dropped between two sets of facts. Pure."""
    grown = [
        (int(after.get(key) or 0) - int(before.get(key) or 0), words)
        for key, words in _GROWTH_LABELS
    ]
    reasons = [f"{delta} {words}" for delta, words in sorted(grown, reverse=True) if delta > 0]
    return ", ".join(reasons[:2]) or "more work found"


# --------------------------------------------------------------------------
# Reading the facts
# --------------------------------------------------------------------------


def _parse(stamp: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(stamp).replace(" UTC", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _phase_seconds() -> dict[str, float]:
    snapshot = phases.snapshot() or {}
    seconds: dict[str, float] = {}
    for visit in snapshot.get("history") or []:
        entered = _parse(visit.get("entered_at"))
        left = _parse(visit.get("left_at")) if visit.get("left_at") else datetime.now(UTC)
        if entered and left:
            name = str(visit.get("phase"))
            seconds[name] = seconds.get(name, 0.0) + max(0.0, (left - entered).total_seconds())
    return seconds


def root_todos(root_id: str | None) -> list[dict[str, Any]]:
    """The root agent's plan, in the order it shows: open work first."""
    from strix.tools.todo.tools import _todos_io_lock, _todos_storage

    with _todos_io_lock:
        todos = [dict(t) for t in (_todos_storage.get(root_id or "") or {}).values()]
    now = datetime.now(UTC)
    rank = {"in_progress": 0, "pending": 1, "done": 2}
    rows = []
    for todo in todos:
        started = _parse(todo.get("started_at")) if todo.get("started_at") else None
        ended = _parse(todo.get("completed_at")) if todo.get("completed_at") else None
        rows.append(
            {
                "title": str(todo.get("title") or "")[:200],
                "status": str(todo.get("status") or "pending"),
                "priority": str(todo.get("priority") or "normal"),
                "seconds": round(max(0.0, ((ended or now) - started).total_seconds()), 1)
                if started
                else 0.0,
                "_created": str(todo.get("created_at") or ""),
            }
        )
    rows.sort(key=lambda r: (rank.get(str(r["status"]), 1), str(r["_created"])))
    return [{k: v for k, v in row.items() if k != "_created"} for row in rows]


def _verdict_pending(validation: dict[str, Any]) -> bool:
    validators = validation.get("validators")
    if isinstance(validators, list):
        return any(v.get("verdict") == "pending" for v in validators)
    return validation.get("verdict") == "pending"


_inventory_memo: tuple[int, dict[str, Any]] | None = None


def _inventory_facts(
    endpoints: list[dict[str, Any]], entries: list[dict[str, Any]], sample: int, fraction: float
) -> dict[str, Any]:
    """Endpoint check counts. Recomputed only when the inventory or the ledger changed.

    The walk is endpoints x rows (seconds on a 700-endpoint scan), and this runs
    every few seconds for the whole scan, so an unchanged input reuses the answer.
    """
    from strix.report import endpoints as inventory

    global _inventory_memo  # noqa: PLW0603
    key = hash(json.dumps([endpoints, entries, sample, fraction], sort_keys=True, default=str))
    if _inventory_memo is not None and _inventory_memo[0] == key:
        return dict(_inventory_memo[1])
    live = inventory.live(endpoints)
    # Every endpoint owes a test and an access-control check; a write owes an
    # input check too. An untested endpoint owes all of its checks.
    owed = {
        str(e["id"]): 1
        if e["method"] == "SPA"
        else 3
        if e["method"] in inventory._WRITE_METHODS
        else 2
        for e in live
    }
    open_checks = 0
    for gap in inventory.endpoint_gaps(endpoints, entries):
        untested = gap["kind"] == "endpoint_untested"
        open_checks += owed.get(str(gap["endpoint_id"]), 1) if untested else 1
    result = {
        "endpoints_total": len(live),
        "endpoints_verified": sum(1 for e in live if e.get("verified")),
        "checks_total": sum(owed.values()),
        "checks_open": open_checks,
        "rechecks": len(
            inventory.negative_recheck_gaps(
                endpoints,
                entries,
                sample=sample,
                fraction=fraction,
            )
        ),
    }
    _inventory_memo = (key, result)
    return dict(result)


def _coverage_facts(record: dict[str, Any], graph: dict[str, Any]) -> dict[str, Any]:
    """Ledger and inventory counts. Reads only: the gate's proxy reconcile is not run."""
    from strix.config import load_settings
    from strix.report.coverage import (
        agents_from_graph,
        core_classes_for,
        dispatch_coverage_gaps,
        skill_coverage_gaps,
    )
    from strix.tools.coverage.tools import get_coverage_entries
    from strix.tools.endpoints.tools import get_endpoints

    entries = get_coverage_entries()
    facts: dict[str, Any] = {
        "coverage_rows": len(entries),
        "follow_ups": sum(1 for e in entries if e.get("outcome") == "needs_follow_up"),
    }
    settings = load_settings().verification
    scan_mode = str(record.get("scan_mode") or "").lower()
    # A quick scan is not held to the inventory or the class list, so they do not
    # measure it: it would sit low and jump to done.
    if scan_mode not in {"standard", "deep"} or not settings.coverage_gate:
        return facts
    agents = agents_from_graph(graph)
    core = core_classes_for(record)
    facts["classes_total"] = len(core)
    facts["classes_open"] = len(dispatch_coverage_gaps(entries, agents, core)) + len(
        skill_coverage_gaps(entries, agents)
    )
    diff_scope = record.get("diff_scope")
    if isinstance(diff_scope, dict) and diff_scope.get("active"):
        return facts
    facts.update(
        _inventory_facts(
            get_endpoints(),
            entries,
            settings.negative_recheck_sample,
            settings.negative_recheck_fraction,
        )
    )
    return facts


def gather(
    graph: dict[str, Any],
    state: Any,
    scan_targets: list[str],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The facts :func:`estimate` runs on, and the root's todos. Read-only."""
    from strix.tools.static_candidates.tools import open_candidate_ids
    from strix.tools.threat_model.tools import _get_impl

    statuses: dict[str, str] = graph.get("statuses") or {}
    parents: dict[str, Any] = graph.get("parent_of") or {}
    metadata: dict[str, Any] = graph.get("metadata") or {}
    root_id = next((aid for aid in statuses if parents.get(aid) is None), None)
    workers = [
        aid
        for aid in statuses
        if aid != root_id and (metadata.get(aid) or {}).get("role") != "validator"
    ]
    validators = [aid for aid in statuses if aid != root_id and aid not in workers]
    record: dict[str, Any] = getattr(state, "run_record", None) or {}
    reports = list(getattr(state, "vulnerability_reports", None) or [])
    todos = root_todos(root_id)
    snapshot = phases.snapshot() or {}
    facts: dict[str, Any] = {
        "targets": len(scan_targets),
        "threat_models": sum(1 for t in scan_targets if _get_impl(t, scan_targets).get("found")),
        "workers_total": len(workers),
        "workers_active": sum(1 for a in workers if statuses[a] not in TERMINAL_STATUSES),
        "validators_active": sum(1 for a in validators if statuses[a] in TIMED_STATUSES),
        "open_static": len(open_candidate_ids()),
        "findings": len(reports),
        "verdicts": sum(1 for r in reports if not _verdict_pending(r.get("validation") or {})),
        "todos_total": len(todos),
        "todos_done": sum(1 for t in todos if t["status"] == "done"),
        "phase": snapshot.get("current"),
        "skipped_phases": snapshot.get("skipped") or [],
        "phase_seconds": _phase_seconds(),
        "finished": root_id is not None and statuses.get(root_id) == "completed",
        **_coverage_facts(record, graph),
    }
    return facts, todos[:_MAX_TODOS]


def _agent_medians(graph: dict[str, Any], timers: dict[str, float]) -> dict[str, float]:
    """Median seconds a finished worker and a finished validator took."""
    statuses: dict[str, str] = graph.get("statuses") or {}
    parents: dict[str, Any] = graph.get("parent_of") or {}
    metadata: dict[str, Any] = graph.get("metadata") or {}
    by_kind: dict[str, list[float]] = {"worker": [], "validator": []}
    for aid, status in statuses.items():
        if parents.get(aid) is None or status not in TERMINAL_STATUSES or aid not in timers:
            continue
        kind = "validator" if (metadata.get(aid) or {}).get("role") == "validator" else "worker"
        by_kind[kind].append(timers[aid])
    return {kind: round(statistics.median(v), 1) for kind, v in by_kind.items() if v}


class Tracker:
    """Turns successive fact sets into the progress document, with ETA and drop notices."""

    def __init__(self) -> None:
        self._samples: deque[tuple[float, float]] = deque(maxlen=720)
        self._peak = 0.0
        self._peak_facts: dict[str, Any] = {}
        self._notice: dict[str, Any] | None = None
        # Set by watch_targets; outranks a drop notice until the target answers.
        self.target_notice: str | None = None

    def update(
        self,
        facts: dict[str, Any],
        todos: list[dict[str, Any]],
        *,
        run_seconds: float,
        cost: float = 0.0,
        max_budget: float | None = None,
    ) -> dict[str, Any]:
        doc = estimate(facts)
        percent = doc["percent"]
        now = time.time()
        if percent >= self._peak:
            self._peak, self._peak_facts = percent, facts
        elif self._peak - percent >= _RETREAT_POINTS:
            text = (
                f"Progress {self._peak:.0f}% → {percent:.0f}%: "
                f"{retreat_reason(self._peak_facts, facts)}"
            )
            logger.info(text)
            self._notice = {"text": text, "at": round(now, 1)}
            self._peak, self._peak_facts = percent, facts
        if self._notice and now - self._notice["at"] > _NOTICE_SECONDS:
            self._notice = None
        self._samples.append((run_seconds, percent))
        doc.update(
            eta_seconds=None
            if doc["indeterminate"] or facts.get("finished")
            else eta_seconds(self._samples, cost=cost, max_budget=max_budget),
            notice={"text": self.target_notice} if self.target_notice else self._notice,
            # A finished scan has no open work: stale bookkeeping reads as done.
            todos=[{**t, "status": "done"} for t in todos] if facts.get("finished") else todos,
            run_seconds=round(run_seconds, 1),
            updated_at=datetime.now(UTC).isoformat(),
        )
        return doc


async def refresh(
    tracker: Tracker,
    coordinator: Any,
    state: Any,
    scan_targets: list[str],
) -> dict[str, Any]:
    """Compute the progress document once and publish it to the run record and disk."""
    from strix.report.writer import atomic_write_text

    graph = await coordinator.snapshot()
    timers: dict[str, float] = graph.get("timers") or {}
    from strix.tools.todo.tools import sync_with_agents

    # The plan follows the agents its items were dispatched to, not the root's memory.
    sync_with_agents(graph.get("statuses") or {})
    # The ledger walk is linear in endpoints x rows: keep it off the event loop.
    facts, todos = await asyncio.to_thread(gather, graph, state, scan_targets)
    doc = tracker.update(
        facts,
        todos,
        run_seconds=float(timers.get(RUN_TIMER) or 0.0),
        cost=float(state.get_total_llm_cost()) if state is not None else 0.0,
        # Read each time: the operator can raise the limit mid-scan.
        max_budget=(state.run_record.get("max_budget_usd") if state is not None else None),
    )
    doc["agent_seconds"] = {aid: s for aid, s in timers.items() if aid != RUN_TIMER}
    doc["median_seconds"] = _agent_medians(graph, timers)
    if state is not None:
        state.run_record["progress"] = doc
        with contextlib.suppress(OSError):
            atomic_write_text(
                state.get_run_dir() / PROGRESS_JSON, json.dumps(doc, ensure_ascii=False)
            )
    return doc


async def track(tracker: Tracker, coordinator: Any, state: Any, scan_targets: list[str]) -> None:
    """Keep the progress document current until cancelled."""
    saved = time.monotonic()
    while True:
        try:
            await refresh(tracker, coordinator, state, scan_targets)
            # ponytail: timers reach disk with the agent graph; a hard kill loses
            # at most a minute of them. Persist per tick if that ever matters.
            if time.monotonic() - saved >= 60:
                saved = time.monotonic()
                await coordinator._maybe_snapshot()
        except Exception:
            logger.exception("progress refresh failed")
        await asyncio.sleep(INTERVAL_SECONDS)


_PROBE_SECONDS = 60.0
_PROBE_FAILURES = 3  # consecutive misses before a target is called down


async def _probe(client: Any, url: str) -> bool:
    """True when anything answers: an error page is still a live target."""
    import httpx

    try:
        await client.get(url)
    except httpx.TransportError:
        return False
    except Exception:  # noqa: BLE001 - e.g. a URL httpx rejects: no evidence it is down
        logger.debug("target probe of %s failed", url, exc_info=True)
    return True


async def _announce_back(coordinator: Any, url: str, since: str) -> None:
    _, statuses, _, _ = await coordinator.graph_snapshot()
    for aid, status in statuses.items():
        if status in ("running", "waiting"):
            await coordinator.send(
                aid,
                {
                    "from": "system",
                    "type": "target_back",
                    "content": (
                        f"[Target back] {url} stopped answering at {since} and answers again "
                        "now. Any note saying it is down, deadlocked or unrestartable is stale: "
                        "test it directly again. If a request of ours caused the outage, keep "
                        "it as a denial-of-service finding and do not send it again."
                    ),
                },
                interrupt=False,
            )


async def watch_targets(
    tracker: Tracker,
    coordinator: Any,
    scan_targets: list[str],
    *,
    interval: float = _PROBE_SECONDS,
    probe: Any = _probe,
) -> None:
    """Probe each live URL target until cancelled.

    A target that stops answering is shown as the progress notice (the operator
    may be able to restart it; the sandbox cannot), and when it answers again the
    active agents are told, so they stop working around an outage that is over.
    """
    import httpx

    urls = [t for t in scan_targets if t.startswith(("http://", "https://"))]
    if not urls:
        return
    misses = dict.fromkeys(urls, 0)
    first_miss: dict[str, str] = {}
    down: set[str] = set()
    # Pentest targets often serve self-signed certificates: reachability is all we ask.
    async with httpx.AsyncClient(timeout=10.0, verify=False) as client:  # nosec B501  # noqa: S501
        while True:
            for url in urls:
                if await probe(client, url):
                    misses[url] = 0
                    since = first_miss.pop(url, "")
                    if url in down:
                        down.discard(url)
                        logger.warning("target %s answers again (down since %s)", url, since)
                        with contextlib.suppress(Exception):
                            await _announce_back(coordinator, url, since)
                    continue
                misses[url] += 1
                first_miss.setdefault(url, datetime.now(UTC).strftime("%H:%M UTC"))
                if misses[url] == _PROBE_FAILURES:
                    down.add(url)
                    logger.warning("target %s unreachable since %s", url, first_miss[url])
            tracker.target_notice = (
                "Target down: "
                + "; ".join(f"{u} unreachable since {first_miss[u]}" for u in urls if u in down)
                if down
                else None
            )
            await asyncio.sleep(interval)
