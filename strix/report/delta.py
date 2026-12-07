"""Where a prior finding was lost: one stage per finding, each with a different fix.

When a finding an earlier run reported is absent from a later one, "the count
went down" is not a diagnosis. The finding stopped at exactly one step:

    deleted        its code is gone                       -> resolved, nothing to do
    carried        its code did not change                -> not re-tested, still stands
    not_examined   in scope, but nothing looked at it     -> a coverage problem
    reopened       its ledger entry was reopened, not closed -> the run stopped short
    judged_absent  an agent looked and cleared it         -> a detection/judgement call
    weaker         filed again, but verified less well    -> a PoC/validator problem
    unknown        none of the above could be shown

AI-free and read-only over the two runs. Fork code.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from strix.core.paths import runtime_state_dir
from strix.report import evidence, finding_match, history
from strix.report.funnel import STAGES, stage_reached
from strix.report.writer import atomic_write_text


_CLEARED = frozenset({"ruled_out", "no_issue_found", "not_applicable"})

EXPLANATIONS: dict[str, str] = {
    "deleted": "its code no longer exists",
    "carried": "its code did not change, so it was not re-tested and still stands",
    "not_examined": "in scope, but no coverage entry shows anyone looked at it",
    "reopened": "its coverage entry was reopened for re-test and never closed",
    "judged_absent": "an agent examined it and cleared it",
    "weaker": "filed again, but it passed fewer checks than before",
    "unknown": "no recorded fact explains it",
}


def _load(path: Path, default: Any) -> Any:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default
    return data if isinstance(data, type(default)) else default


def _files(finding: dict[str, Any]) -> list[str]:
    locations = finding.get("code_locations")
    return [
        str(loc["file"])
        for loc in (locations if isinstance(locations, list) else [])
        if isinstance(loc, dict) and loc.get("file")
    ]


def gate_sources(finding: dict[str, Any]) -> list[str]:
    """Where a finding's closed gates are closed: the files that would expose it if changed.

    A ``source`` is ``path:line`` or a deployment-model reference; the line is dropped.
    """
    gates = evidence.facets_of(finding).get("gates")
    return [
        re.sub(r":\d+(-\d+)?$", "", str(gate["source"]))
        for gate in (gates if isinstance(gates, list) else [])
        if isinstance(gate, dict) and gate.get("state") == "closed" and gate.get("source")
    ]


def _fingerprint(finding: dict[str, Any]) -> str:
    return str(finding.get("finding_fingerprint") or history.fingerprint(finding))


def _matches(
    prior: list[dict[str, Any]], current: list[dict[str, Any]]
) -> dict[int, dict[str, Any]]:
    """Prior index -> the current finding that reports it: same fingerprint, else the
    endpoint / CWE / sink-location score in :mod:`strix.report.finding_match`."""
    by_fp = {_fingerprint(f): f for f in current}
    scored = finding_match.match(prior, current)
    out: dict[int, dict[str, Any]] = {}
    for i, finding in enumerate(prior):
        found = by_fp.get(_fingerprint(finding)) or scored.get(i)
        if found is not None:
            out[i] = found
    return out


def _changed(record: dict[str, Any]) -> set[str] | None:
    """Files the new run's diff scope covered, or None when it scanned everything."""
    scope = record.get("diff_scope")
    if not isinstance(scope, dict) or not scope.get("active"):
        return None
    changed: set[str] = set()
    for repo in scope.get("repos") or []:
        for key in ("analyzable_files", "deleted_files"):
            changed.update(repo.get(key) or [])
        changed.update(str(r.get("old_path")) for r in repo.get("renamed_files") or [])
    return changed


def _context_touched(finding: dict[str, Any], record: dict[str, Any]) -> bool:
    """Whether a closed gate of the finding cites a context file that changed.

    A gate source is written as the agent saw the path (``/workspace/infra/...``
    or ``infra/...``) and the record lists paths relative to the context
    source, so this is a substring match, like ``knowledge._touched``.
    """
    baseline = record.get("baseline")
    changed = (baseline.get("context_changed") if isinstance(baseline, dict) else None) or []
    cited = " ".join(gate_sources(finding))
    return any(str(path) in cited for path in changed)


def _exists(file: str, record: dict[str, Any]) -> bool | None:
    """Whether a finding's file is still in a source tree; None when no tree is on disk."""
    roots = [
        Path(str(ref.get("source_path")))
        for ref in record.get("source_refs") or []
        if isinstance(ref, dict) and Path(str(ref.get("source_path"))).is_dir()
    ]
    if not roots:
        return None
    return any((root / file).is_file() or (root.parent / file).is_file() for root in roots)


def _classify(
    prior: dict[str, Any],
    record: dict[str, Any],
    coverage: list[dict[str, Any]],
    changed: set[str] | None,
) -> tuple[str, str]:
    files = _files(prior)
    if files and all(_exists(file, record) is False for file in files):
        return "deleted", ", ".join(files)
    # A practice is carried only while what keeps it closed is unchanged too.
    if (
        changed is not None
        and files
        and not changed.intersection([*files, *gate_sources(prior)])
        and not _context_touched(prior, record)
    ):
        return "carried", ", ".join(files)

    needles = [*files, str(prior.get("endpoint") or "")]
    mentions = [
        entry
        for entry in coverage
        if any(n and n in f"{entry.get('surface')} {entry.get('evidence')}" for n in needles)
    ]
    # An entry seeded from the prior run only counts once this run has acted on it.
    fresh = [e for e in mentions if not (e.get("carried_from") or {}).get("run")]
    cleared = [e for e in fresh if e.get("outcome") in _CLEARED]
    if cleared:
        entry = cleared[0]
        return "judged_absent", f"{entry.get('outcome')}: {str(entry.get('evidence') or '')[:300]}"
    if any(e.get("outcome") == "needs_follow_up" for e in mentions):
        return "reopened", str(mentions[0].get("surface") or "")
    if not mentions:
        return "not_examined", ", ".join(n for n in needles if n)
    return "unknown", ""


def trace(run_dir: Path, prior_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per prior finding that is absent from, or weaker in, the run at ``run_dir``."""
    record = _load(run_dir / "run.json", {})
    current = [f for f in _load(run_dir / "vulnerabilities.json", []) if isinstance(f, dict)]
    ledger = _load(runtime_state_dir(run_dir) / "coverage.json", {})
    coverage = [entry for entry in ledger.values() if isinstance(entry, dict)]
    changed = _changed(record)

    rows = []
    priors = [p for p in prior_findings if p.get("finding_class") != "dependency_cve"]
    matched = _matches(priors, current)
    for index, prior in enumerate(priors):
        match = matched.get(index)
        if match is None:
            stage, detail = _classify(prior, record, coverage, changed)
        elif stage_reached(match) < stage_reached(prior):
            stage = "weaker"
            detail = (
                f"was '{STAGES[stage_reached(prior)][1]}', "
                f"now '{STAGES[stage_reached(match)][1]}' ({match.get('id')})"
            )
        else:
            continue
        rows.append(
            {
                "id": prior.get("id"),
                "title": prior.get("title"),
                "severity": prior.get("severity"),
                "lost_at": stage,
                "why": EXPLANATIONS[stage],
                "detail": detail,
            }
        )
    return rows


def write(run_dir: Path, prior_findings: list[dict[str, Any]]) -> None:
    atomic_write_text(
        run_dir / "finding_delta.json", json.dumps(trace(run_dir, prior_findings), indent=1)
    )


def render(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return "Every prior finding was filed again at least as strongly."
    lines = []
    for stage, why in EXPLANATIONS.items():
        group = [row for row in rows if row["lost_at"] == stage]
        if not group:
            continue
        lines.append(f"{stage} ({len(group)}): {why}")
        for row in group:
            lines.append(f"  - [{str(row['severity']).upper()}] {row['title']} ({row['id']})")
            if row["detail"]:
                lines.append(f"      {row['detail']}")
    return "\n".join(lines)
