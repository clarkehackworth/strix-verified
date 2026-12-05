"""Persistent finding identity across runs.

Each finding gets a content-addressed fingerprint so the system recognises
recurrences, and humans can attach dispositions (false_positive, accepted, …)
that are fed back into later scans as context.

Store: ``./strix_data/findings/history.json`` — one flat JSON dict keyed by
fingerprint.  Thread-safe, best-effort (a corrupt file is treated as empty).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from strix.core.paths import FINDINGS_DIR_NAME
from strix.report.secrets import scrub


logger = logging.getLogger(__name__)

DISPOSITIONS = frozenset({"accepted", "false_positive", "risk_accepted", "deferred"})

_STORE_DIR = Path(FINDINGS_DIR_NAME)  # relative to cwd, next to strix_data/knowledge
_STORE_PATH = _STORE_DIR / "history.json"
_lock = threading.Lock()


_ORIGIN = re.compile(r"[a-z][a-z0-9+.-]*://[^/\s?#]+")


def _hash(target: str, report: dict[str, Any], endpoint: str) -> str:
    cwe = str(report.get("cwe") or "").strip().lower()
    # Normalize title to sorted lowercase keywords to survive rephrasing
    title = str(report.get("title") or "").strip().lower()
    keywords = " ".join(sorted(re.findall(r"[a-z0-9]+", title)))
    raw = f"{target}|{cwe}|{endpoint}|{keywords}"
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


def legacy_fingerprint(report: dict[str, Any]) -> str:
    """The identity before assets: the target as written, so one per URL."""
    target = str(report.get("target") or "").strip().lower()
    endpoint = str(report.get("endpoint") or "").strip().lower()
    return _hash(target, report, endpoint)


def _asset(report: dict[str, Any]) -> str | None:
    from strix.config import run_config  # noqa: PLC0415 - it imports strix.report

    target = str(report.get("target") or "").strip()
    return run_config.asset_for(target) if target else None


def fingerprint(report: dict[str, Any]) -> str:
    """Content-addressed identity: same weakness on the same target → same hash.

    When the run config declares an asset for the target, the asset stands in
    for the URL and an absolute endpoint is reduced to its path, so one finding
    on localhost, staging and production is one identity. With no asset
    declared this is :func:`legacy_fingerprint`, byte for byte.
    """
    asset = _asset(report)
    if not asset:
        return legacy_fingerprint(report)
    endpoint = str(report.get("endpoint") or "").strip().lower()
    if endpoint:
        endpoint = _ORIGIN.sub("", endpoint) or "/"
    return _hash(f"asset:{asset.lower()}", report, endpoint)


def _resolve(store: dict[str, Any], fp: str) -> str:
    """The fingerprint ``fp`` goes by now: an entry re-keyed to an asset points at its successor."""
    seen = {fp}
    while isinstance(store.get(fp), dict) and store[fp].get("superseded_by"):
        fp = str(store[fp]["superseded_by"])
        if fp in seen:
            break
        seen.add(fp)
    return fp


def _link_legacy(store: dict[str, Any], fp: str, entry: dict[str, Any], legacy: str) -> None:
    """Carry what was recorded under the URL-based fingerprint over to the asset one.

    Once per legacy entry: it stays in the store, pointing here, so a
    fingerprint someone wrote down still resolves.
    """
    old = store.get(legacy)
    if legacy == fp or not isinstance(old, dict) or legacy in (entry.get("aliases") or []):
        return
    entry["aliases"] = [*(entry.get("aliases") or []), legacy]
    if str(old.get("first_seen") or "~") <= str(entry.get("first_seen") or "~"):
        entry["first_seen"] = old["first_seen"]
        if old.get("first_seen_commit"):
            entry["first_seen_commit"] = old["first_seen_commit"]
    entry["runs"] = list(dict.fromkeys([*(old.get("runs") or []), *(entry.get("runs") or [])]))
    if old.get("disposition") and not entry.get("disposition"):
        for key in ("disposition", "disposition_reason", "disposition_by"):
            entry[key] = old.get(key)
    old["superseded_by"] = fp


def load_history() -> dict[str, Any]:
    """Load the whole store. Returns ``{}`` on any failure."""
    with _lock:
        return _load_locked()


def _load_locked() -> dict[str, Any]:
    try:
        data = json.loads(_STORE_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_locked(data: dict[str, Any]) -> None:
    try:
        _STORE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = _STORE_PATH.with_suffix(".tmp")
        tmp.write_text(scrub(json.dumps(data, ensure_ascii=False, indent=1)), encoding="utf-8")
        tmp.replace(_STORE_PATH)
    except OSError:
        logger.exception("failed to save finding history to %s", _STORE_PATH)


def record_finding(
    run_id: str | None, report: dict[str, Any], commit: str | None = None
) -> dict[str, Any]:
    """Update the store for a filed finding. Returns the history entry.

    ``commit`` is the git commit of the code under test, when there is one.
    """
    fp = fingerprint(report)
    report["finding_fingerprint"] = fp
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    with _lock:
        store = _load_locked()
        entry = store.get(fp) or {
            "first_seen": now,
            "runs": [],
            "disposition": None,
            "disposition_reason": None,
            "disposition_by": None,
        }
        _link_legacy(store, fp, entry, legacy_fingerprint(report))
        entry["last_seen"] = now
        rid = run_id or "unknown"
        if rid not in entry.get("runs", []):
            entry.setdefault("runs", []).append(rid)
        entry["run_count"] = len(entry["runs"])
        if commit:
            entry.setdefault("first_seen_commit", commit)
            entry["last_seen_commit"] = commit
        entry.pop("not_reproduced", None)  # it is back
        store[fp] = entry
        _save_locked(store)
    return entry


def set_disposition(fp: str, disposition: str | None, reason: str = "", by: str = "") -> bool:
    """Set or clear a human disposition. Returns True if the fingerprint exists."""
    with _lock:
        store = _load_locked()
        fp = _resolve(store, fp)
        if fp not in store:
            return False
        if disposition is None:
            store[fp]["disposition"] = None
            store[fp]["disposition_reason"] = None
            store[fp]["disposition_by"] = None
        else:
            store[fp]["disposition"] = disposition
            store[fp]["disposition_reason"] = reason or None
            store[fp]["disposition_by"] = by or None
        _save_locked(store)
    return True


def mark_not_reproduced(fp: str, run_id: str, commit: str) -> None:
    """Record that a run re-testing this finding at ``commit`` did not file it again.

    Not "fixed": that is a human call. Cleared when the finding is filed again.
    """
    with _lock:
        store = _load_locked()
        if fp in store:
            store[fp]["not_reproduced"] = {"run": run_id, "commit": commit}
            _save_locked(store)


def set_corroboration(fp: str, seen: int, of: int) -> None:
    """Record how many of ``of`` replicate runs filed this finding (repeat-and-vote)."""
    with _lock:
        store = _load_locked()
        if fp in store:
            store[fp]["corroboration"] = {"seen": seen, "of": of}
            _save_locked(store)


def get_entry(fp: str) -> dict[str, Any] | None:
    """Return the history entry for a fingerprint (or one it was re-keyed from), or None."""
    store = load_history()
    return store.get(_resolve(store, fp))


def findings_with_disposition(disposition: str | None = None) -> dict[str, Any]:
    """Return entries that have (a specific, or any) disposition set."""
    store = load_history()
    return {
        fp: entry
        for fp, entry in store.items()
        if entry.get("disposition") is not None
        and (disposition is None or entry.get("disposition") == disposition)
    }


def history_context_for_report(report: dict[str, Any]) -> str | None:
    """One-line context for the tool result when a finding has prior history."""
    fp = report.get("finding_fingerprint")
    if not fp:
        return None
    entry = get_entry(fp)
    if entry is None or entry.get("run_count", 0) <= 1:
        return None
    parts = [
        f"This finding has appeared in {entry['run_count']} run(s), first {entry['first_seen']}."
    ]
    if entry.get("first_seen_commit"):
        parts.append(f"First seen at commit {entry['first_seen_commit'][:12]}.")
    votes = entry.get("corroboration")
    if isinstance(votes, dict):
        parts.append(f"Filed by {votes.get('seen')} of {votes.get('of')} replicate runs.")
    disp = entry.get("disposition")
    if disp:
        parts.append(
            f"Human disposition: {disp}"
            + (f" ({entry['disposition_reason']})" if entry.get("disposition_reason") else "")
        )
    return " ".join(parts)


def history_note_for_validator(report: dict[str, Any]) -> str | None:
    """Extra context injected into the validator's task when a disposition exists.

    The disposition is evidence to consider, never a binding instruction.
    """
    fp = report.get("finding_fingerprint")
    if not fp:
        return None
    entry = get_entry(fp)
    if entry is None:
        return None
    disp = entry.get("disposition")
    if not disp:
        return None
    reason = entry.get("disposition_reason") or "no reason given"
    return (
        f"NOTE: A human previously marked this finding as '{disp}' ({reason}). "
        "This is context, not a binding decision — judge independently."
    )
