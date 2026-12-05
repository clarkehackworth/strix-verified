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

from strix.report import evidence, history, knowledge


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
    # projects/<project>/runs/<run>/; branches/<branch>/ holds documents, not a snapshot.
    yield from (p for p in knowledge.projects_root().glob("*/runs/*") if p.is_dir())


def _snapshot_refs(snap: Path) -> list[dict[str, Any]]:
    meta = _read(snap / "meta.json")
    refs = meta.get("refs") if isinstance(meta, dict) else None
    return [ref for ref in refs if isinstance(ref, dict)] if isinstance(refs, list) else []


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
        run, project = str(meta.get("run")), str(meta.get("project"))
        if (snap.parent.parent.name, snap.name) != (project, run):
            out.append(
                f"{snap}: meta says run {run} of project {project}, but it is stored elsewhere"
            )
        refs = _snapshot_refs(snap)
        if not refs:
            out.append(f"{snap}: meta.json names no repository commits")
        for ref in refs:
            sha = str(ref.get("sha"))
            if not _HEX40.match(sha):
                out.append(f"{snap}: sha {sha!r} of {ref.get('name')} is not a full commit hash")
    return out


def _origin_is_not_a_run_checkout() -> list[str]:
    out = []
    for snap in _snapshot_dirs():
        for ref in _snapshot_refs(snap):
            origin = str(ref.get("origin") or "")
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
    known = {
        (str(ref.get("sha")), snap.name)
        for snap in _snapshot_dirs()
        for ref in _snapshot_refs(snap)
    }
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


def _projects_name_their_repositories() -> list[str]:
    out: list[str] = []
    for snap in _snapshot_dirs():
        project = _read(snap.parent.parent / "project.json")
        repos = set(project.get("repo_ids") or []) if isinstance(project, dict) else set()
        out.extend(
            f"{snap}: tested repository {ref.get('name')} ({ref.get('repo_id')}), "
            "which its project.json does not list"
            for ref in _snapshot_refs(snap)
            if ref.get("repo_id") not in repos
        )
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


def _findings_with_proofs() -> Iterator[tuple[str, dict[str, Any], list[dict[str, Any]]]]:
    """``(where, finding, stored proofs)`` for every run snapshot and consolidated set."""
    paths = [snap / "vulnerabilities.json" for snap in _snapshot_dirs()]
    paths += sorted(knowledge.findings_root().glob("*/branches/*/vulnerabilities.json"))
    for path in paths:
        findings = _read(path)
        for finding in findings if isinstance(findings, list) else []:
            if not isinstance(finding, dict):
                continue
            stored = finding.get("proofs")
            proofs = [
                p for p in (stored if isinstance(stored, list) else []) if isinstance(p, dict)
            ]
            name = finding.get("finding_fingerprint") or finding.get("id")
            yield f"{path.parent}: finding {name}", finding, proofs


def _proven_in_is_backed() -> list[str]:
    out: list[str] = []
    for where, finding, proofs in _findings_with_proofs():
        claimed = finding.get("proven_in")
        backed = {
            str(p.get("environment") or "code")
            for p in proofs
            if p.get("result") == "positive" and not p.get("stale") and not p.get("privileged")
        }
        out.extend(
            f"{where}: proven_in names {env!r} with no positive, current proof for it"
            for env in (claimed if isinstance(claimed, list) else [])
            if env not in backed
        )
    return out


def _has_artifact(finding: dict[str, Any], proof: dict[str, Any]) -> bool:
    poc = finding.get("poc_verification")
    poc = poc if isinstance(poc, dict) else {}
    return any(
        str(value or "").strip()
        for value in (proof.get("artifact"), poc.get("output_tail"), poc.get("evidence_line"))
    ) or bool(finding.get("http_exchange_ids") or str(finding.get("evidence") or "").strip())


def _positive_proofs_have_evidence() -> list[str]:
    return [
        f"{where}: positive proof in {proof.get('environment')!r} has no PoC output, HTTP "
        "exchange or evidence text behind it"
        for where, finding, proofs in _findings_with_proofs()
        for proof in proofs
        if proof.get("result") == "positive" and not _has_artifact(finding, proof)
    ]


def _proofs_name_known_tiers() -> list[str]:
    return [
        f"{where}: proof names environment {proof.get('environment')!r}, "
        f"not one of {list(evidence.TIERS)}"
        for where, _, proofs in _findings_with_proofs()
        for proof in proofs
        if proof.get("environment") not in evidence.TIERS
    ]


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
        "A snapshot is stored under the project and run its meta.json names, with full commits.",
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
    Invariant(
        "K008",
        "A project's project.json lists every repository its stored runs tested.",
        "A scan finds its project by the set of repositories in project.json; one missing "
        "there starts a second project and loses what the first one knew.",
        _projects_name_their_repositories,
    ),
    Invariant(
        "K009",
        "Every environment in a finding's proven_in has a positive proof that is not stale.",
        "proven_in is what reports print as 'proven in production'; without a proof entry "
        "behind it, or with one made against code that has since changed, that line is false.",
        _proven_in_is_backed,
    ),
    Invariant(
        "K010",
        "Every positive proof has its artifact: PoC output, an HTTP exchange or evidence text.",
        "A positive proof makes the finding a vulnerability in that environment whatever the "
        "static judgement said; with nothing stored, nobody can check that it ever fired.",
        _positive_proofs_have_evidence,
    ),
    Invariant(
        "K011",
        "Every proof names a known environment tier.",
        "Proofs are ranked by tier; an unknown one is ranked as local, so a typo can stand "
        "in for, or hide, a production proof.",
        _proofs_name_known_tiers,
    ),
)


def verify() -> list[tuple[Invariant, list[str]]]:
    """Run every invariant. Returns each with its violations (empty when it holds)."""
    return [(invariant, invariant.check()) for invariant in REGISTRY]
