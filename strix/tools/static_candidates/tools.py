"""The static-candidate ledger and the tools that close its entries.

Every candidate the runner's pre-pass found must end in one explicit state
before ``finish_scan`` accepts: ``confirmed`` (with the report that files it),
``ruled_out`` (naming the control at a location), ``open_proof_gap`` or
``not_applicable`` (with the reason). This is the closure discipline the prompt
asks for, enforced on a list the agents did not choose.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.report.evidence import validate_facets
from strix.report.writer import atomic_write_text
from strix.tools.static_candidates.callgraph import facets_hint
from strix.tools.static_candidates.prepass import (
    cache_key,
    load_closure_cache,
    save_closure_cache,
)


logger = logging.getLogger(__name__)

_lock = threading.RLock()
_candidates: dict[str, dict[str, Any]] = {}
_meta: dict[str, Any] = {}
_path: Path | None = None
CACHE_PATH = Path.home() / ".strix" / "cache" / "static-closures.json"

_STATES = frozenset({"confirmed", "ruled_out", "open_proof_gap", "not_applicable"})
# Closures safe to reuse when the same rule fires on byte-identical content.
# ``confirmed`` is not: a finding must be re-filed in every run that has it.
_CACHEABLE_STATES = frozenset({"ruled_out", "not_applicable"})
_LOCATION = re.compile(r"[\w./-]+:\d+|\bline\s+\d+", re.IGNORECASE)
_MIN_EVIDENCE_CHARS = 20
_PAGE_SIZE = 25


def hydrate_static_candidates_from_disk(state_dir: Path) -> None:
    global _path  # noqa: PLW0603
    _path = state_dir / "static_candidates.json"
    with _lock:
        _candidates.clear()
        _meta.clear()
        try:
            data = json.loads(_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if isinstance(data, dict):
            _candidates.update(data.get("candidates") or {})
            _meta.update(data.get("meta") or {})


def _persist_locked() -> None:
    if _path is None:
        return
    try:
        atomic_write_text(
            _path,
            json.dumps({"candidates": _candidates, "meta": _meta}, ensure_ascii=False, indent=1),
        )
    except OSError:
        logger.exception("static candidate persist to %s failed", _path)


def seed_candidates(
    found: list[dict[str, Any]],
    *,
    max_candidates: int,
    fingerprint: str,
    run_id: str | None,
    cache_path: Path | None = None,
) -> dict[str, int]:
    """Load the pre-pass result into the ledger, applying cached closures.

    Candidates beyond ``max_candidates`` (lowest severity last) are counted,
    not tracked: the report states how many the cap left out.
    """
    cache_path = cache_path or CACHE_PATH
    cache = load_closure_cache(cache_path)
    carried = rechecked = 0
    with _lock:
        _candidates.clear()
        _meta.clear()
        for n, cand in enumerate(found[:max_candidates], start=1):
            cid = f"SC-{n:04d}"
            key = cache_key(cand, cand.get("file_sha256"), fingerprint)
            entry = {**cand, "id": cid, "state": "open", "cache_key": key}
            prior = cache.get(key) if key else None
            if (
                isinstance(prior, dict)
                and prior.get("state") in _CACHEABLE_STATES
                and key
                and _due_for_recheck(key, run_id)
            ):
                # A closure can go stale without this file changing (the control
                # it named lives elsewhere), so a rotating sample is re-opened.
                entry["recheck_of"] = {
                    "state": prior["state"],
                    "evidence": prior.get("evidence", ""),
                    "run_id": prior.get("run_id"),
                }
                rechecked += 1
            elif isinstance(prior, dict) and prior.get("state") in _CACHEABLE_STATES:
                entry.update(
                    state=prior["state"],
                    evidence=prior.get("evidence", ""),
                    carried_from=prior.get("run_id"),
                    closed_at=prior.get("closed_at"),
                )
                if prior.get("facets"):
                    entry["facets"] = prior["facets"]
                carried += 1
            _candidates[cid] = entry
        _meta.update(
            total_found=len(found),
            tracked=min(len(found), max_candidates),
            over_cap=max(0, len(found) - max_candidates),
            fingerprint=fingerprint,
            run_id=run_id,
            cache_path=str(cache_path),
        )
        _persist_locked()
    return {
        "tracked": len(_candidates),
        "carried": carried,
        "rechecked": rechecked,
        "over_cap": _meta["over_cap"],
    }


_RECHECK_ONE_IN = 5


def _due_for_recheck(key: str, run_id: str | None) -> bool:
    """Pick about one carried closure in five, a different fifth each run."""
    digest = hashlib.sha256(f"{key}|{run_id}".encode()).digest()
    return digest[0] % _RECHECK_ONE_IN == 0


def refresh_facets_hints(endpoints: list[dict[str, Any]] | None = None) -> int:
    """Recompute every candidate's ``facets_hint`` against the endpoint inventory.

    Run after the inventory is seeded and again whenever candidates are listed:
    the inventory is built after the pre-pass, and an agent recording an
    endpoint's auth sharpens the hint. Returns how many candidates carry one.
    """
    if endpoints is None:
        from strix.tools.endpoints.tools import get_endpoints

        endpoints = get_endpoints()
    hinted = 0
    with _lock:
        changed = False
        for cand in _candidates.values():
            hint = facets_hint(cand, endpoints)
            if hint != cand.get("facets_hint"):
                changed = True
                if hint is None:
                    cand.pop("facets_hint", None)
                else:
                    cand["facets_hint"] = hint
            hinted += hint is not None
        if changed:
            _persist_locked()
    return hinted


def get_static_candidates() -> list[dict[str, Any]]:
    with _lock:
        return [dict(c) for c in _candidates.values()]


def open_candidate_ids() -> list[str]:
    with _lock:
        return [cid for cid, c in _candidates.items() if c.get("state") == "open"]


def static_summary() -> dict[str, Any] | None:
    """Counts per state plus the pre-pass totals, or ``None`` when no pre-pass ran."""
    with _lock:
        if not _meta:
            return None
        counts: dict[str, int] = {}
        for c in _candidates.values():
            counts[c["state"]] = counts.get(c["state"], 0) + 1
        return {**_meta, "states": counts}


def _report_exists(report_id: str) -> bool:
    from strix.report.state import get_global_report_state

    state = get_global_report_state()
    return bool(state) and any(
        r.get("id") == report_id
        for r in state.vulnerability_reports  # type: ignore[union-attr]
    )


def _facets_per_candidate(ids: list[str], raw: Any, errors: list[str]) -> dict[str, dict[str, Any]]:
    """Validated facets by candidate id. ``raw`` is one facets object or ``{id: facets}``."""
    if raw in (None, "", {}):
        return {}
    per_id = isinstance(raw, dict) and all(str(k).upper().startswith("SC-") for k in raw)
    out: dict[str, dict[str, Any]] = {}
    for cid in ids:
        facets, problems = validate_facets(raw.get(cid) if per_id else raw)
        errors.extend(f"{cid}: {p}" if per_id else p for p in problems if p not in errors)
        if facets:
            out[cid] = facets
    if per_id:
        stray = sorted(set(raw) - set(ids))
        if stray:
            errors.append(f"facets given for id(s) not being closed: {', '.join(stray[:10])}")
    return out


def _close_impl(
    ids: list[str],
    state: str,
    evidence: str,
    report_id: str | None,
    agent_id: str | None,
    facets: Any = None,
) -> dict[str, Any]:
    state = (state or "").strip().lower()
    evidence = (evidence or "").strip()
    report_id = (report_id or "").strip() or None
    errors: list[str] = []
    established = _facets_per_candidate(ids, facets, errors)
    if state not in _STATES:
        errors.append(f"state must be one of {sorted(_STATES)}")
    if len(evidence) < _MIN_EVIDENCE_CHARS:
        errors.append("evidence is required: what you checked and what you saw")
    if state == "ruled_out" and not _LOCATION.search(evidence):
        errors.append(
            "ruled_out must name the control at a location (file:line, or 'line N'): "
            "'safe because <control> at <file:line> <does what> before <sink>'"
        )
    if state == "confirmed" and (report_id is None or not _report_exists(report_id)):
        errors.append("confirmed needs the report_id of the filed finding")
    with _lock:
        unknown = [i for i in ids if i not in _candidates]
        if unknown:
            errors.append(f"unknown candidate id(s): {', '.join(unknown[:10])}")
        if not ids:
            errors.append("pass at least one candidate id")
        if errors:
            return {"success": False, "error": "Validation failed", "errors": errors}

        closed_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        cache_path = Path(_meta.get("cache_path") or CACHE_PATH)
        # One piece of evidence stretched over several candidates is the lazy
        # closure a cache must not make permanent: only single closures carry.
        cacheable = state in _CACHEABLE_STATES and len(ids) == 1
        cache = load_closure_cache(cache_path) if cacheable else None
        for cid in ids:
            cand = _candidates[cid]
            cand.update(
                state=state,
                evidence=evidence[:2000],
                report_id=report_id,
                closed_by=agent_id,
                closed_at=closed_at,
            )
            cand.pop("carried_from", None)
            cand.pop("recheck_of", None)
            # What the agent established replaces the static starting value.
            cand.pop("facets", None)
            if cid in established:
                cand["facets"] = established[cid]
            if cache is not None and cand.get("cache_key"):
                cache[cand["cache_key"]] = {
                    **({"facets": established[cid]} if cid in established else {}),
                    "state": state,
                    "evidence": evidence[:2000],
                    "run_id": _meta.get("run_id"),
                    "closed_at": closed_at,
                    "rule": cand.get("rule"),
                    "file": cand.get("file"),
                }
        _persist_locked()
        if cache is not None:
            save_closure_cache(cache_path, cache)
        remaining = sum(1 for c in _candidates.values() if c["state"] == "open")
    return {"success": True, "closed": ids, "state": state, "open_remaining": remaining}


#: One line per derived field, sent only when a listed candidate carries it.
_FIELD_NOTES = (
    (
        "facets_hint",
        "facets_hint is a starting value from the call graph and the endpoint inventory, not a "
        "finding: your evidence overrides it (a hint marked weak means only that no caller was "
        "found). Pass the facets you establish to close_static_candidates.",
    ),
    (
        "component_reach",
        "component_reach is how far the pre-pass got for a dependency (present < shipped < "
        "imported); symbol_called and beyond are yours to establish. component_hint is a lead "
        "to confirm, not a verdict.",
    ),
    (
        "deepen",
        "deepen=false: this scan mode does not take that dependency past `imported`. Close it "
        "at the component_reach shown instead of tracing the vulnerable symbol. deepen=true: "
        "establish whether the vulnerable function is called and attacker-reachable.",
    ),
)


@function_tool(timeout=30)
async def list_static_candidates(
    ctx: RunContextWrapper,
    state: str = "open",
    page: int = 1,
) -> str:
    """List static-analysis candidates the system found before the scan started.

    The runner ran opengrep (taint mode), gitleaks and trivy (dependency
    advisories and configuration checks) over the source and grouped the hits
    (one candidate per rule and file). ``notes`` in the result explains the
    derived fields a candidate may carry (``facets_hint``, ``component_reach``,
    ``deepen``). Raw output is in
    ``/workspace/.source-aware/``. Every candidate must be closed with
    ``close_static_candidates`` before ``finish_scan`` is accepted.

    Args:
        state: ``open`` (default), ``all``, or one closure state.
        page: 1-indexed, 25 per page.
    """
    del ctx
    await asyncio.to_thread(refresh_facets_hints)
    wanted = (state or "open").strip().lower()
    rows = [c for c in get_static_candidates() if wanted == "all" or c.get("state") == wanted]
    start = max(0, (max(1, page) - 1) * _PAGE_SIZE)
    shown = [
        {
            k: c.get(k)
            for k in (
                "id",
                "tool",
                "rule",
                "file",
                "root",
                "lines",
                "severity",
                "message",
                "cwe",
                "advisories",
                "state",
                "carried_from",
                "class",
                "reach",
                "entry_path",
                "entry_kind",
                "graph_coverage",
                "facets_hint",
                "facets",
                "scope",
                "relationship",
                "imported",
                "import_sites",
                "component_reach",
                "component_hint",
                "deepen",
                "recheck_of",
            )
            if c.get(k) is not None and c.get(k) != [] and c.get(k) != ""
        }
        for c in rows[start : start + _PAGE_SIZE]
    ]
    return json.dumps(
        {
            "success": True,
            "total": len(rows),
            "page": page,
            "candidates": shown,
            "notes": [n for key, n in _FIELD_NOTES if any(key in row for row in shown)],
            "summary": static_summary(),
        },
        ensure_ascii=False,
        default=str,
    )


# Not strict: ``facets`` is a free-form object, as on the reporting tools.
@function_tool(timeout=30, strict_mode=False)
async def close_static_candidates(
    ctx: RunContextWrapper,
    ids: list[str],
    state: str,
    evidence: str,
    report_id: str | None = None,
    facets: dict[str, Any] | None = None,
) -> str:
    """Close one or more static candidates with exactly one explicit state.

    Close several at once only when one piece of evidence truly covers all of
    them (the same rule hitting test fixtures, the same sanitizer guarding each).

    Args:
        ids: Candidate ids (``SC-0001``...).
        state: ``confirmed`` (you filed a report for it: pass ``report_id``),
            ``ruled_out`` (name the control at a location: "safe because
            <control> at <file:line> <does what> before <sink>"),
            ``open_proof_gap`` (could neither confirm nor rule out: name the
            gap), or ``not_applicable`` (test code, vendored file, rule
            misfire: say which).
        evidence: What you checked and what you saw.
        report_id: Required with ``confirmed``.
        facets: Optional. What you established about reachability, in the same
            shape as a finding's facets (``input_control``, ``exposure``,
            ``precondition``, ``gates``, ``input_source``, ``basis``). It
            replaces the candidate's ``facets_hint``. One object applies to
            every id in the call; ``{"SC-0001": {...}, "SC-0002": {...}}``
            gives each its own.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    agent_id = inner.get("agent_id")
    result = _close_impl(
        [str(i).strip() for i in ids or []],
        state,
        evidence,
        report_id,
        agent_id if isinstance(agent_id, str) else None,
        facets,
    )
    return json.dumps(result, ensure_ascii=False, default=str)
