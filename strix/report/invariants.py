"""Integrity checks over what Strix keeps between runs.

The knowledge store and the finding history are read by later runs as fact. A
corrupt entry there does not fail anything: the next ``--since`` run just starts
from wrong or missing knowledge and reports success. Each invariant below names
one way that can happen, as a property of the data, and how to detect it.

Deterministic, AI-free and read-only. The registry is append-only: when a new
kind of silent corruption turns up, it gets an entry. Fork code.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from strix.report import history, knowledge


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from pathlib import Path


_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_JSON_FILES = {
    "meta.json": dict,
    "coverage.json": dict,
    "notes.json": dict,
    "threat_models.json": dict,
    "vulnerabilities.json": list,
}


@dataclass(frozen=True)
class Invariant:
    id: str
    claim: str
    #: What goes wrong when it does not hold: shown with every violation.
    rationale: str
    check: Callable[[], list[str]]


def _read(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _snapshot_dirs() -> Iterator[Path]:
    root = knowledge._ROOT
    # <repo_id>/branches/<branch>/ holds the branch's latest documents, not a snapshot.
    yield from (p for p in root.glob("*/*/*") if p.is_dir() and p.parent.name != "branches")


def _readable() -> list[str]:
    out = []
    for snap in _snapshot_dirs():
        for path in snap.iterdir():
            kind = _JSON_FILES.get(path.name)
            if kind is not None and not isinstance(_read(path), kind):
                out.append(f"{path}: unreadable, or not a JSON {kind.__name__}")
        if not (snap / "meta.json").is_file():
            out.append(f"{snap}: no meta.json")
    return out


def _keyed_as_stored() -> list[str]:
    out = []
    for snap in _snapshot_dirs():
        meta = _read(snap / "meta.json")
        if not isinstance(meta, dict):
            continue
        sha, run = str(meta.get("sha")), str(meta.get("run"))
        if not _HEX40.match(sha):
            out.append(f"{snap}: sha {sha!r} is not a full commit hash")
        if (snap.parent.name, snap.name) != (sha, run):
            out.append(f"{snap}: meta says {run} @ {sha[:12]}, but it is stored elsewhere")
    return out


def _origin_is_not_a_run_checkout() -> list[str]:
    out = []
    for snap in _snapshot_dirs():
        meta = _read(snap / "meta.json")
        origin = str((meta or {}).get("origin") or "") if isinstance(meta, dict) else ""
        if "/strix_data/runs/" in origin and "/sources/" in origin:
            out.append(f"{snap}: origin is a --ref checkout ({origin}), not the repository")
    return out


def _not_empty() -> list[str]:
    return [
        f"{snap}: holds nothing but meta.json"
        for snap in _snapshot_dirs()
        if not any((snap / name).is_file() for name in _JSON_FILES if name != "meta.json")
    ]


def _carried_entries_have_a_source() -> list[str]:
    known = {(snap.parent.name, snap.name) for snap in _snapshot_dirs()}
    out = []
    for snap in _snapshot_dirs():
        for name in ("coverage.json", "notes.json"):
            data = _read(snap / name)
            for key, entry in (data if isinstance(data, dict) else {}).items():
                source = entry.get("carried_from") if isinstance(entry, dict) else None
                if not isinstance(source, dict):
                    continue
                if (str(source.get("sha")), str(source.get("run"))) not in known:
                    out.append(
                        f"{snap / name}: entry {key} was carried from run "
                        f"{source.get('run')} @ {str(source.get('sha'))[:12]}, which is not stored"
                    )
    return out


def _findings_have_history() -> list[str]:
    store = history.load_history()
    out = []
    for snap in _snapshot_dirs():
        findings = _read(snap / "vulnerabilities.json")
        for finding in findings if isinstance(findings, list) else []:
            if not isinstance(finding, dict):
                continue
            fp = finding.get("finding_fingerprint") or history.fingerprint(finding)
            if fp not in store:
                out.append(f"{snap}: finding {finding.get('id')} ({fp}) has no history entry")
    return out


def _history_is_well_formed() -> list[str]:
    out = []
    for fp, entry in history.load_history().items():
        if not isinstance(entry, dict) or not entry.get("runs"):
            out.append(f"history {fp}: no runs recorded")
            continue
        commits = [entry.get("first_seen_commit"), entry.get("last_seen_commit")]
        gone = entry.get("not_reproduced")
        if isinstance(gone, dict) and gone.get("commit"):
            commits.append(gone["commit"])
        out.extend(
            f"history {fp}: commit {commit!r} is not a full commit hash"
            for commit in commits
            if commit and not _HEX40.match(str(commit))
        )
        if entry.get("disposition") and entry["disposition"] not in history.DISPOSITIONS:
            out.append(f"history {fp}: unknown disposition {entry['disposition']!r}")
    return out


REGISTRY: tuple[Invariant, ...] = (
    Invariant(
        "K001",
        "Every stored file parses, and every snapshot has its meta.json.",
        "An unreadable file is treated as empty, so a later --since run silently starts "
        "without the coverage, notes or findings it was meant to carry.",
        _readable,
    ),
    Invariant(
        "K002",
        "A snapshot is stored under the commit and run its meta.json names.",
        "--since finds snapshots by path and trusts meta.json for the commit to diff "
        "against; if they disagree, the run diffs against the wrong commit.",
        _keyed_as_stored,
    ),
    Invariant(
        "K003",
        "A snapshot's origin is the repository, not a per-run --ref checkout.",
        "A checkout path under strix_data/runs/ stops existing when the run is deleted, and "
        "it names a different place every run, so the origin stops identifying anything.",
        _origin_is_not_a_run_checkout,
    ),
    Invariant(
        "K004",
        "A snapshot holds at least one thing a run learned.",
        "An empty snapshot can be the newest one, and a bare --since picks the newest: "
        "the run would then carry nothing while saying it continued a prior run.",
        _not_empty,
    ),
    Invariant(
        "K005",
        "An entry carried from a prior run points at a snapshot that is stored.",
        "A carried coverage entry asserts something this run did not test; if its source "
        "is gone, nobody can check what the assertion rested on.",
        _carried_entries_have_a_source,
    ),
    Invariant(
        "K006",
        "Every finding in a snapshot has an entry in the finding history.",
        "Recurrence, dispositions and 'not reproduced' all hang off the history entry; a "
        "finding without one is new every time it appears.",
        _findings_have_history,
    ),
    Invariant(
        "K007",
        "History entries name their runs, full commit hashes and known dispositions.",
        "A truncated or mistyped commit cannot be diffed against, and an unknown "
        "disposition is passed to validators as if a human had said it.",
        _history_is_well_formed,
    ),
)


def verify() -> list[tuple[Invariant, list[str]]]:
    """Run every invariant. Returns each with its violations (empty when it holds)."""
    return [(invariant, invariant.check()) for invariant in REGISTRY]
