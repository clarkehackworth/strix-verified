"""What Strix knew about a project at each run, kept between runs.

A *project* is the set of repositories scanned together (``apps`` + ``api``),
or the name given with ``--project``. Everything a run learns is about the
whole scan, not one repository, so it is stored once per project:

- ``./strix_data/knowledge/projects/<project>/project.json``: its repositories.
- ``.../runs/<run_name>/``: a copy of what the run had learned (threat models,
  coverage ledger, notes, findings) plus ``meta.json`` with each repository's
  commit. A later ``--since`` run is seeded from one. Git is the
  content-addressed part: a carried entry is still trusted when none of the
  files it names changed since the commit it was learned at, and is reopened
  (``needs_follow_up``) when one did. Nothing here is ever pruned.
- ``.../branches/<branch>/``: the latest documents for the branch
  (``threat_model.md``, ``architecture.md``, ``pentest_report.md``, ...). Every
  scan of the branch reads them first and writes its own over them as it saves.

Findings are consolidated per project branch too, in ``./strix_data/findings/
projects/<project>/branches/<branch>/``: see :func:`consolidate`.

``repo_id`` is a repository's root commit, so every clone and checkout path of
one repository is the same repository and no cwd is involved. The branch is the
branch name when every repository is on the same one, else each repository's
``<name>@<branch>``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from strix.bench.common import same_defect
from strix.core.paths import KNOWLEDGE_DIR_NAME, runtime_state_dir
from strix.report import delta, evidence, funnel, history, project_report
from strix.report import endpoints as endpoint_inventory
from strix.report.writer import atomic_write_text
from strix.tools.deployment.model import render_markdown as render_deployment_markdown


logger = logging.getLogger(__name__)

_ROOT = Path(KNOWLEDGE_DIR_NAME)  # relative to cwd, next to strix_data/runs
_STATE_FILES = ("threat_models.json", "coverage.json", "notes.json", "deployment.json")
_RUN_FILES = ("vulnerabilities.json", "penetration_test_report.md")
REPORT_NAME = "pentest_report.md"


def _load(path: Path, default: Any) -> Any:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default
    return data if isinstance(data, type(default)) else default


def _refs(record: dict[str, Any]) -> list[dict[str, Any]]:
    refs = record.get("source_refs")
    return [
        ref
        for ref in (refs if isinstance(refs, list) else [])
        if isinstance(ref, dict) and ref.get("repo_id") and ref.get("sha")
    ]


def _context_refs(record: dict[str, Any]) -> list[dict[str, Any]]:
    refs = record.get("context_refs")
    return [ref for ref in (refs if isinstance(refs, list) else []) if isinstance(ref, dict)]


# --- projects -------------------------------------------------------------


def projects_root() -> Path:
    return _ROOT / "projects"


def findings_root() -> Path:
    return history._STORE_DIR / "projects"


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9._-]+", "-", text.lower()).strip("-.") or "repo"


def _repo_name(ref: dict[str, Any]) -> str:
    return _slug(str(ref.get("workspace_subdir") or Path(str(ref.get("origin") or "")).name))


def _repo_ids(refs: list[dict[str, Any]]) -> list[str]:
    return sorted({str(ref["repo_id"]) for ref in refs})


def _projects() -> list[dict[str, Any]]:
    """Every project: its ``project.json`` plus ``name``."""
    return [
        {**_load(path, {}), "name": path.parent.name}
        for path in sorted(projects_root().glob("*/project.json"))
    ]


def project_name(refs: list[dict[str, Any]], explicit: str | None = None) -> str:
    """The project a run over ``refs`` belongs to.

    ``--project NAME`` names it outright. Otherwise it is the project that holds
    exactly these repositories, or a new one named after them (``api+apps``),
    with a hash appended when that name is taken by another set.
    """
    if explicit and explicit.strip():
        return _slug(explicit.strip())
    ids = _repo_ids(refs)
    for project in _projects():
        if not project.get("named") and sorted(project.get("repo_ids") or []) == ids:
            return str(project["name"])
    base = "+".join(sorted({_repo_name(ref) for ref in refs})) or "project"
    taken = _load(projects_root() / base / "project.json", {})
    if taken and sorted(taken.get("repo_ids") or []) != ids:
        return f"{base}-{hashlib.sha256('+'.join(ids).encode()).hexdigest()[:8]}"
    return base


def _ensure_project(name: str, refs: list[dict[str, Any]], *, named: bool) -> None:
    path = projects_root() / name / "project.json"
    meta = _load(path, {})
    repos = {str(r.get("repo_id")): r for r in meta.get("repos") or [] if isinstance(r, dict)}
    for ref in refs:
        repos[str(ref["repo_id"])] = {
            "repo_id": ref["repo_id"],
            "name": _repo_name(ref),
            "origin": ref.get("origin"),
        }
    updated = {
        "name": name,
        "named": bool(meta.get("named") or named),
        "repo_ids": sorted(repos),
        "repos": [repos[key] for key in sorted(repos)],
        "created": meta.get("created") or datetime.now(UTC).isoformat(),
    }
    if updated != meta:
        atomic_write_text(path, json.dumps(updated, indent=1))


def branch_key(refs: list[dict[str, Any]]) -> str:
    """The branch of a scan: one name when every repository is on it, else per repository."""
    names = {str(ref.get("ref") or "detached") for ref in refs}
    if len(names) == 1:
        return names.pop()
    return "+".join(sorted(f"{_repo_name(ref)}@{ref.get('ref') or 'detached'}" for ref in refs))


def _where(refs: list[dict[str, Any]], project: str | None) -> tuple[str, str]:
    """``(project dir name, quoted branch dir name)`` for a scan over ``refs``."""
    return project_name(refs, project), quote(branch_key(refs), safe="")  # feat/x -> feat%2Fx


def _record_project(record: dict[str, Any]) -> str | None:
    project = record.get("project")
    return project if isinstance(project, str) and project else None


def branch_dir(refs: list[dict[str, Any]], project: str | None = None) -> Path:
    name, branch = _where(refs, project)
    return projects_root() / name / "branches" / branch


def findings_dir(refs: list[dict[str, Any]], project: str | None = None) -> Path:
    name, branch = _where(refs, project)
    return findings_root() / name / "branches" / branch


def _ref_meta(ref: dict[str, Any]) -> dict[str, Any]:
    return {
        "repo_id": ref["repo_id"],
        "name": _repo_name(ref),
        "origin": ref.get("origin"),
        "workspace_subdir": ref.get("workspace_subdir"),
        "ref": ref.get("ref"),
        "sha": ref["sha"],
        "dirty": bool(ref.get("dirty")),
    }


def _fallback_dirs(own: Path, refs: list[dict[str, Any]], marker: str) -> list[Path]:
    """Where a branch never scanned starts from, best first.

    The project's other branches, then other projects sharing a repository
    (most shared first). Within each, the most recently written.
    ponytail: most recent, not nearest ancestor.
    """
    ids = set(_repo_ids(refs))
    root = own.parent.parent.parent  # .../projects
    found: list[tuple[int, float, Path]] = []
    for path in root.glob(f"*/branches/*/{marker}"):
        directory = path.parent
        if directory == own:
            continue
        project = _load(projects_root() / directory.parent.parent.name / "project.json", {})
        shared = len(ids & set(project.get("repo_ids") or []))
        same = directory.parent.parent == own.parent.parent
        if same or shared:
            found.append((2**16 if same else shared, path.stat().st_mtime, directory))
    found.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return [directory for _, _, directory in found]


# --- saving ---------------------------------------------------------------


def snapshot(run_dir: Path, record: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    """Copy what this run knows into its project's store, once for all its repositories.

    Called on every save, so an interrupted run still leaves what it learned. A
    run that has learned nothing yet writes nothing, so it cannot become the
    newest (empty) snapshot a later ``--since`` would pick.
    """
    refs = _refs(record)
    state_dir = runtime_state_dir(run_dir)
    sources = [state_dir / name for name in _STATE_FILES] + [run_dir / n for n in _RUN_FILES]
    sources = [path for path in sources if path.is_file()]
    if not refs or not sources:
        return
    name = project_name(refs, _record_project(record))
    _ensure_project(name, refs, named=bool(_record_project(record)))
    dest = projects_root() / name / "runs" / run_dir.name
    dest.mkdir(parents=True, exist_ok=True)
    for path in sources:
        shutil.copyfile(path, dest / path.name)
    meta = {
        "run": run_dir.name,
        "run_dir": str(run_dir.resolve()),
        "project": name,
        "branch": branch_key(refs),
        "refs": [_ref_meta(ref) for ref in refs],
        # Context sources (an infrastructure repository) as this run read them: the
        # next run diffs against these to reopen findings whose gate cites one.
        "context_refs": _context_refs(record),
        "status": record.get("status"),
        "start_time": record.get("start_time"),
        "end_time": record.get("end_time"),
        "baseline": record.get("baseline"),
    }
    atomic_write_text(dest / "meta.json", json.dumps(meta, indent=1, default=str))

    if record.get("status") == "completed":
        _stamp_not_reproduced(record, findings)


def on_save(run_dir: Path, record: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    """Hook for ``ReportState.save_run_data``: snapshot, and never fail the save.

    Also keeps the run's ``funnel.json`` and the branch's ``pentest_report.md``
    current and, once a ``--since`` run completes, writes ``finding_delta.json``
    (where each prior finding went).
    """
    try:
        migrate()
        snapshot(run_dir, record, findings)
        update_branch(run_dir, record)
        consolidate(run_dir, record, findings)
        write_report(record)
        funnel.write(run_dir, findings)
        prior = baseline_snapshots(record)
        if prior and record.get("status") == "completed":
            delta.write(run_dir, prior_findings(prior))
    except Exception:
        logger.exception("knowledge snapshot failed (non-fatal)")


def branch_findings(refs: list[dict[str, Any]], project: str | None = None) -> Path | None:
    """The consolidated ``vulnerabilities.json`` for the project branch, if any.

    A branch never scanned starts from a copy of the nearest known one: its own,
    so that what it fixes is not marked fixed on the other. Copied from another
    project, it keeps only findings in its own repositories, or in none (live).
    """
    migrate()
    own = findings_dir(refs, project)
    if (own / "vulnerabilities.json").is_file():
        return own / "vulnerabilities.json"
    sources = _fallback_dirs(own, refs, "vulnerabilities.json")
    if not sources:
        return None
    source, ids = sources[0], set(_repo_ids(refs))
    kept = [
        entry
        for entry in _load(source / "vulnerabilities.json", [])
        if isinstance(entry, dict)
        and (source.parent.parent == own.parent.parent or entry.get("repo_id") in (None, *ids))
    ]
    own.mkdir(parents=True, exist_ok=True)
    for entry in kept:
        write_up = source / "vulnerabilities" / f"{entry.get('finding_fingerprint')}.md"
        if write_up.is_file():
            (own / "vulnerabilities").mkdir(exist_ok=True)
            shutil.copyfile(write_up, own / "vulnerabilities" / write_up.name)
    atomic_write_text(
        own / "vulnerabilities.json", json.dumps(kept, ensure_ascii=False, indent=2, default=str)
    )
    return own / "vulnerabilities.json"


def seed_retests(run_dir: Path, prior: list[dict[str, Any]]) -> None:
    """Open one coverage entry per prior finding to re-test, so its verdict is on the ledger."""
    if not prior:
        return
    path = runtime_state_dir(run_dir) / "coverage.json"
    coverage = _load(path, {})
    for finding in prior:
        fp = str(finding.get("finding_fingerprint"))
        title = " ".join(str(finding.get("title") or "").split())[:160]
        coverage[f"prior-{fp[:8]}"] = {
            "surface": " ".join(str(finding.get("endpoint") or title or fp).split())[:200],
            "risk_area": f"prior finding: {title}",
            "outcome": "needs_follow_up",
            "evidence": (
                f"Filed by an earlier run, last seen @ "
                f"{str(finding.get('last_seen_commit'))[:12]}. Not re-tested yet."
            ),
            "created_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "prior_finding": fp,
        }
    atomic_write_text(path, json.dumps(coverage, ensure_ascii=False))


def _seen_commits(entry: dict[str, Any]) -> list[str]:
    """The commits a finding was last seen at: its own repository's, else every one scanned."""
    own = entry.get("last_seen_commit")
    if own:
        return [str(own)]
    commits = entry.get("last_seen_commits")
    return [str(sha) for sha in (commits.values() if isinstance(commits, dict) else [])]


def _mark_remediated(
    merged: dict[str, Any], run_dir: Path, record: dict[str, Any], refs: list[dict[str, Any]]
) -> bool:
    """Mark findings this run showed to be fixed. True when anything changed.

    Both must hold: an agent re-tested it and closed its coverage entry
    ``ruled_out``, and a file the finding or that verdict names changed since
    the commit the finding was last seen at (for a finding in no one
    repository, since the commit of any repository scanned then). Not
    reproducing alone is not enough.
    ponytail: "names" is a substring match on the path, like ``_touched``.
    """
    coverage = _load(runtime_state_dir(run_dir) / "coverage.json", {})
    changed_since = record.get("changed_since")
    changed_since = changed_since if isinstance(changed_since, dict) else {}
    shas = {str(ref["repo_id"]): str(ref["sha"]) for ref in refs}
    dirty = False
    for verdict in coverage.values():
        entry = merged.get(str(verdict.get("prior_finding"))) if isinstance(verdict, dict) else None
        if not entry or verdict.get("outcome") != "ruled_out" or entry.get("remediated"):
            continue
        if entry.get("last_seen_run") == run_dir.name:  # filed again by this very run
            continue
        evidence = str(verdict.get("evidence") or "")
        named = json.dumps(entry.get("code_locations") or []) + " " + evidence
        changed = {path for sha in _seen_commits(entry) for path in changed_since.get(sha) or []}
        files = sorted(path for path in changed if path in named)
        if files:
            entry["remediated"] = {
                "run": run_dir.name,
                "commit": shas.get(str(entry.get("repo_id"))),
                "commits": shas,
                "files": files,
                "evidence": evidence,
            }
            dirty = True
    return dirty


def consolidate(run_dir: Path, record: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    """Merge this run's findings into the consolidated set for its project branch.

    The run keeps its own copy. ``<findings>/projects/<project>/branches/<branch>/``
    holds ``vulnerabilities.json``, one entry per fingerprint: the latest report
    of it, stamped with the runs and commits that filed it, and its write-up as
    ``vulnerabilities/<fingerprint>.md``. Every finding goes in, also one found
    only through a live target or spanning repositories: ``repo_id`` and
    ``last_seen_commit`` are set when it belongs to one repository, and
    ``last_seen_commits`` holds every repository's commit. A finding a later
    run does not file again stays, with its old ``last_seen_*``, and gains
    ``remediated`` once a run shows it fixed (:func:`_mark_remediated`);
    filing it again clears that.
    """
    refs = _refs(record)
    if not refs:
        return
    run = run_dir.name
    dest = findings_dir(refs, _record_project(record))
    index = dest / "vulnerabilities.json"
    stored = [entry for entry in _load(index, []) if isinstance(entry, dict)]
    before_text = json.dumps(stored, sort_keys=True, default=str)
    merged = {
        str(entry.get("finding_fingerprint")): entry
        for entry in stored
        # Seen only by this run so far: rebuilt below, so a report it deleted goes.
        if entry.get("runs") != [run]
    }
    commits = {str(ref["repo_id"]): str(ref["sha"]) for ref in refs}
    # A finding merged into an earlier one (:func:`_fold_duplicates`) on a previous save.
    alias_of = {
        str(alias): fp for fp, entry in merged.items() for alias in entry.get("aliases") or []
    }
    for finding in findings:
        fp = str(finding.get("finding_fingerprint") or history.fingerprint(finding))
        fp = alias_of.get(fp, fp)
        old = merged.get(fp, {})
        owner = owner_ref(finding, refs)
        sha = str(owner["sha"]) if owner else None
        # What it was before this run touched it: later saves of the run compare against that.
        before = old.get("prior_kind") if old.get("last_seen_run") == run else None
        if old and not before:
            before = {"kind": evidence.kind(old), "commit": old.get("last_seen_commit"), "run": run}
        merged[fp] = {
            **finding,
            **({"aliases": old["aliases"]} if old.get("aliases") else {}),
            **_joined_proofs(old, finding),
            **({"prior_kind": before} if before else {}),
            "finding_fingerprint": fp,
            "repo_id": owner["repo_id"] if owner else None,
            "first_seen_run": old.get("first_seen_run") or run,
            "first_seen_commit": old.get("first_seen_commit") or sha,
            "first_seen_commits": old.get("first_seen_commits") or commits,
            "last_seen_run": run,
            "last_seen_commit": sha,
            "last_seen_commits": commits,
            "runs": list(dict.fromkeys([*(old.get("runs") or []), run])),
        }
        source = run_dir / "vulnerabilities" / f"{finding.get('id')}.md"
        if source.is_file():
            (dest / "vulnerabilities").mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, dest / "vulnerabilities" / f"{fp}.md")
    folded = _fold_duplicates(merged, dest / "vulnerabilities")
    changed_since = record.get("changed_since")
    for entry in merged.values():
        _age_proofs(
            entry,
            commits.get(str(entry.get("repo_id"))),
            changed_since if isinstance(changed_since, dict) else {},
        )
        _flag_newly_exposed(entry, run, commits.get(str(entry.get("repo_id"))))
    fixed = _mark_remediated(merged, run_dir, record, refs)
    after = json.dumps(list(merged.values()), sort_keys=True, default=str)
    if findings or fixed or folded or after != before_text:
        atomic_write_text(
            index, json.dumps(list(merged.values()), ensure_ascii=False, indent=2, default=str)
        )


def _joined_proofs(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """``proofs`` of two filings of one finding: the newest per (environment, commit).

    A negative replaces only a proof for its own environment and commit, so it
    never removes a positive made elsewhere or against another build. Empty
    when neither filing stored proofs: a legacy report is mapped on read.
    """
    if not (old.get("proofs") or new.get("proofs")):
        return {}
    merged: dict[tuple[Any, Any], dict[str, Any]] = {}
    for proof in [*evidence.proofs_of(old), *evidence.proofs_of(new)]:
        key = (proof.get("environment"), proof.get("commit"))
        kept = merged.get(key)
        if kept and proof.get("at") and str(kept.get("at") or "") > str(proof["at"]):
            continue
        merged[key] = dict(proof)  # a copy: ageing must not edit the run's own report
    return {"proofs": list(merged.values())}


def _known_commit(value: Any) -> str:
    text = str(value or "").strip()
    return "" if text.lower() == "unknown" else text


def _age_proofs(entry: dict[str, Any], current: str | None, changed_since: dict[str, Any]) -> None:
    """Carry each proof made against another commit forward, or mark it stale.

    A proof holds for ``current`` only if none of the finding's code changed
    since the commit it was made against: then it gets ``carried_from`` (that
    commit) and ``carried_to``. Otherwise ``stale``, which drops it from
    ``proven_in`` and queues the finding for re-test (:func:`retest`). Nothing
    is decided without the facts: a proof at an unknown commit, a finding that
    names no file, or a commit with no recorded diff is left as it is.
    """
    proofs = [p for p in entry.get("proofs") or [] if isinstance(p, dict)]
    if not proofs:
        return
    named = json.dumps(entry.get("code_locations") or [])
    has_files = bool(delta._files(entry))
    for proof in proofs:
        made = _known_commit(proof.get("commit"))
        if not made or not current or not has_files:
            continue
        if current.startswith(made):
            for key in ("carried_from", "carried_to", "stale"):
                proof.pop(key, None)
            continue
        changed = next(
            (files for sha, files in changed_since.items() if str(sha).startswith(made)), None
        )
        if not isinstance(changed, list):
            continue
        if _touched(named, {str(path) for path in changed}):
            proof["stale"] = True
            proof.pop("carried_from", None)
            proof.pop("carried_to", None)
        else:
            proof.pop("stale", None)
            proof.update(carried_from=made, carried_to=current)
    entry["proven_in"] = evidence.positive_environments(entry)


def _lost_proof(entry: dict[str, Any]) -> bool:
    """Whether an environment's only proofs are stale: no run has tested it there since."""
    proofs = [p for p in entry.get("proofs") or [] if isinstance(p, dict)]
    current = {p.get("environment") for p in proofs if not p.get("stale")}
    return any(p.get("stale") and p.get("environment") not in current for p in proofs)


def _flag_newly_exposed(entry: dict[str, Any], run: str, current: str | None) -> None:
    """Call out a practice that this run found exploitable; cleared by the next run."""
    before = entry.get("prior_kind") if entry.get("last_seen_run") == run else None
    now = evidence.kind(entry)
    if (
        isinstance(before, dict)
        and before.get("kind") == "practice"
        and now in ("vulnerability", "unclassified")
    ):
        entry["newly_exposed"] = {
            "from_kind": "practice",
            "to_kind": now,
            "commit_range": f"{before.get('commit') or 'unknown'}..{current or 'unknown'}",
        }
    else:
        entry.pop("newly_exposed", None)


_FIRST_SEEN = ("first_seen_run", "first_seen_commit", "first_seen_commits")


def _title_keywords(finding: dict[str, Any]) -> frozenset[str]:
    return frozenset(re.findall(r"[a-z0-9]+", str(finding.get("title") or "").lower()))


def _same_finding(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Whether two consolidated entries filed by different runs are one finding.

    The fingerprint hashes the CWE and endpoint, which a run re-filing a prior
    finding can word differently (CWE-538 then CWE-200, an endpoint then none),
    so the same finding came back under a new fingerprint. Two entries one run
    filed are never merged here: that run's own dedupe kept them apart.
    """
    if set(a.get("runs") or []) & set(b.get("runs") or []):
        return False
    if a.get("repo_id") != b.get("repo_id"):
        return False
    if "dependency_cve" in (a.get("finding_class"), b.get("finding_class")):
        return bool(a.get("cve")) and a.get("cve") == b.get("cve")
    same_title = _title_keywords(a) == _title_keywords(b) and bool(_title_keywords(a))
    return same_title or same_defect(a, b)


def _fold_duplicates(merged: dict[str, dict[str, Any]], write_ups: Path) -> bool:
    """Merge entries that are one finding filed under drifted fingerprints. True if any.

    The entry seen first keeps its fingerprint (dispositions and re-test leads
    name it); the later report's content wins, the runs are joined, and the
    later fingerprint is kept in ``aliases``.
    """
    entries = sorted(merged.values(), key=lambda e: str(e.get("timestamp") or ""))
    kept: list[dict[str, Any]] = []
    for entry in entries:
        matches = [k for k in kept if _same_finding(k, entry)]
        entry.pop("possibly_same_as", None)
        if len(matches) > 1 and not delta._files(entry):
            # A live result with no code to tie it to one of them: a wrong merge would
            # hide a finding, so it stays its own, with links.
            entry["possibly_same_as"] = [str(k["finding_fingerprint"]) for k in matches]
            matches = []
        if not matches:
            kept.append(entry)
            continue
        older = matches[0]
        fp, alias = str(older["finding_fingerprint"]), str(entry["finding_fingerprint"])
        aliases = [*(older.get("aliases") or []), alias, *(entry.get("aliases") or [])]
        first = {k: older.get(k) for k in _FIRST_SEEN}
        runs = list(dict.fromkeys([*(older.get("runs") or []), *(entry.get("runs") or [])]))
        proofs = _joined_proofs(older, entry)
        older.clear()
        older.update(
            {
                **entry,
                **proofs,
                **first,
                "finding_fingerprint": fp,
                "aliases": [a for a in dict.fromkeys(aliases) if a != fp],
                "runs": runs,
            }
        )
        source = write_ups / f"{alias}.md"
        if source.is_file():
            source.replace(write_ups / f"{fp}.md")
    if len(kept) == len(merged):
        return False
    merged.clear()
    merged.update({str(e["finding_fingerprint"]): e for e in kept})
    return True


def branch_knowledge(
    refs: list[dict[str, Any]], project: str | None = None
) -> dict[str, Any] | None:
    """The latest documents for the project branch: its ``branch.json`` plus ``dir``.

    A branch never scanned starts from the nearest known one (see
    :func:`_fallback_dirs`), so a new feature branch inherits what is known
    about its parent, and a scan of one repository what a scan of the whole
    project learned.
    """
    if not refs:
        return None
    migrate()
    own = branch_dir(refs, project)
    if (own / "branch.json").is_file():
        return {**_load(own / "branch.json", {}), "dir": str(own)}
    for directory in _fallback_dirs(own, refs, "branch.json"):
        meta = _load(directory / "branch.json", {})
        if meta.get("refs"):
            return {**meta, "dir": str(directory)}
    return None


def branch_doc(record: dict[str, Any], name: str) -> str:
    """The project branch's current ``name`` document for a run, or ''."""
    known = branch_knowledge(_refs(record), _record_project(record))
    path = Path(known["dir"]) / name if known else None
    return path.read_text(encoding="utf-8") if path and path.is_file() else ""


def run_docs(run_dir: Path) -> dict[str, str]:
    """The documents a run wrote itself: its threat model and each ``wiki`` note."""
    state_dir = runtime_state_dir(run_dir)
    docs: dict[str, str] = {}
    model = _threat_model_markdown(state_dir, f"run '{run_dir.name}'")
    if model:
        docs["threat_model.md"] = model
    deployed = _load(state_dir / "deployment.json", {})
    if deployed.get("environments"):
        docs["deployment.md"] = render_deployment_markdown(deployed, f"run '{run_dir.name}'")
    for note in _load(state_dir / "notes.json", {}).values():
        if isinstance(note, dict) and note.get("category") == "wiki" and note.get("content"):
            slug = re.sub(r"[^a-z0-9]+", "-", str(note.get("title") or "").lower()).strip("-")
            docs[f"{slug or 'notes'}.md"] = str(note["content"]).rstrip() + "\n"
    docs.pop(REPORT_NAME, None)  # generated, never a note's to replace
    found = _run_endpoints(state_dir)
    if found:
        coverage = _load(state_dir / "coverage.json", {})
        entries = [e for e in coverage.values() if isinstance(e, dict)]
        # Generated from the inventory, so a note of the same name cannot replace it.
        docs[endpoint_inventory.ENDPOINTS_DOC] = endpoint_inventory.render_markdown(
            found, entries, f"run '{run_dir.name}'"
        )
    return docs


def _run_endpoints(state_dir: Path) -> list[dict[str, Any]]:
    stored = _load(state_dir / endpoint_inventory.ENDPOINTS_JSON, {})
    if not isinstance(stored, dict):
        return []
    return [stored[key] for key in sorted(stored) if isinstance(stored[key], dict)]


def seed_endpoints(run_dir: Path, known_dir: Path, label: str, changed: set[str] | None) -> int:
    """Start a run's endpoint inventory from the branch's. Returns how many were carried.

    An endpoint a previous run verified stays verified while the file its
    handler is in is unchanged; otherwise it comes back as an unverified lead
    for recon to confirm. ``changed`` is ``None`` when what changed since is
    unknown, which trusts nothing. A run that already has an inventory (a
    resume) is left alone.
    """
    dest = runtime_state_dir(run_dir) / endpoint_inventory.ENDPOINTS_JSON
    prior = _load(known_dir / endpoint_inventory.ENDPOINTS_JSON, [])
    if dest.exists() or not isinstance(prior, list):
        return 0
    carried: dict[str, dict[str, Any]] = {}
    keys: set[str] = set()
    for record in prior:
        if not isinstance(record, dict) or record.get("removed"):
            continue
        if not record.get("method") or not record.get("path"):
            continue
        origin = record.get("origin") or record.get("source")
        endpoint = record
        if origin == "observed":
            # Folds the payload paths an older inventory recorded as endpoints.
            path = endpoint_inventory.normalize_observed_path(str(record["path"]))
            endpoint = {**record, "path": path}
        key = endpoint_inventory.endpoint_key(str(endpoint["method"]), str(endpoint["path"]))
        if key in keys:
            continue
        keys.add(key)
        handler_file = str(endpoint.get("handler") or "").rsplit(":", 1)[0]
        if changed is None:
            trusted = False
        elif handler_file:
            trusted = not any(
                handler_file == name or handler_file.endswith(f"/{name}") for name in changed
            )
        else:
            trusted = not changed
        endpoint_id = f"EP-{len(carried) + 1:04d}"
        kept = {
            k: v
            for k, v in endpoint.items()
            # identities_seen is who sent requests in that run, not a fact about the endpoint.
            if k
            not in {
                "id",
                "recorded_by",
                "updated_at",
                "removed_by",
                "carried_from",
                "identities_seen",
            }
        }
        carried[endpoint_id] = {
            **kept,
            "id": endpoint_id,
            "key": key,
            "source": "knowledge",
            **({"origin": origin} if origin else {}),
            "verified": bool(endpoint.get("verified")) and trusted,
            "carried_from": label,
        }
    if carried:
        dest.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(dest, json.dumps(carried, ensure_ascii=False, indent=1))
    return len(carried)


def update_branch(run_dir: Path, record: dict[str, Any]) -> None:
    """Write what this run documented over its project branch's documents.

    The threat model, and each ``wiki`` note as ``<title>.md``. A document the
    run did not write is left as it was, so the directory is always the latest
    known for the branch.
    """
    docs = run_docs(run_dir)
    refs = _refs(record)
    if not docs or not refs:
        return
    dest = branch_dir(refs, _record_project(record))
    for name, text in docs.items():
        atomic_write_text(dest / name, text)
    found = _run_endpoints(runtime_state_dir(run_dir))
    if found:
        # The data behind endpoints.md: the next run's inventory starts from it.
        atomic_write_text(
            dest / endpoint_inventory.ENDPOINTS_JSON,
            json.dumps(found, ensure_ascii=False, indent=1),
        )
    deployed = runtime_state_dir(run_dir) / "deployment.json"
    if deployed.is_file():
        # The data behind deployment.md: the staleness check reads its evidence paths.
        shutil.copyfile(deployed, dest / deployed.name)
    _stamp_branch(dest, refs, run_dir.name, _context_refs(record))


def _stamp_branch(
    dest: Path,
    refs: list[dict[str, Any]],
    run: str,
    context_refs: list[dict[str, Any]] | None = None,
) -> None:
    meta = {
        "branch": branch_key(refs),
        "refs": [_ref_meta(ref) for ref in refs],
        **({"context_refs": context_refs} if context_refs else {}),
        "run": run,
        "updated": datetime.now(UTC).isoformat(),
    }
    atomic_write_text(dest / "branch.json", json.dumps(meta, indent=1))


def publish(run_dir: Path, paths: list[Path]) -> None:
    """Copy a run's synthesis documents over its branch's, keeping the branch the latest.

    Skipped when a different run has written the branch since: documents
    synthesized from an old run must not replace newer knowledge.
    """
    record = _load(run_dir / "run.json", {})
    refs = _refs(record)
    if not refs:
        return
    dest = branch_dir(refs, _record_project(record))
    meta = _load(dest / "branch.json", {})
    if meta.get("run") not in (None, run_dir.name):
        logger.warning("branch documents in %s are from a later run; not replaced", dest)
        return
    dest.mkdir(parents=True, exist_ok=True)
    for path in paths:
        shutil.copyfile(path, dest / path.name)
    _stamp_branch(dest, refs, run_dir.name, _context_refs(record))


def write_report(record: dict[str, Any]) -> None:
    """Regenerate the branch's ``pentest_report.md`` from everything known about it."""
    refs = _refs(record)
    if not refs:
        return
    project = project_name(refs, _record_project(record))
    index = findings_dir(refs, _record_project(record)) / "vulnerabilities.json"
    branch = branch_key(refs)
    runs = [snap for snap in project_snapshots(project) if snap.get("branch") == branch]
    text = project_report.render(
        project=_load(projects_root() / project / "project.json", {"name": project}),
        branch=branch,
        findings=[f for f in _load(index, []) if isinstance(f, dict)],
        runs=runs,
    )
    atomic_write_text(branch_dir(refs, _record_project(record)) / REPORT_NAME, text)


def migrate() -> None:
    """Move a store written in the per-repository layout into projects, once.

    Every reader of the store calls this first (:func:`snapshots`,
    :func:`branch_knowledge`, :func:`branch_findings`), so the first lookup
    after an upgrade, such as ``--since``, already sees the moved runs.
    """
    from strix.report import knowledge_migrate  # noqa: PLC0415 - it imports this module

    knowledge_migrate.migrate()


def baseline_snapshots(record: dict[str, Any]) -> list[dict[str, Any]]:
    """The stored snapshots a ``--since`` run continued from, per its ``run.json``."""
    baseline = record.get("baseline")
    wanted = {
        (str(snap.get("run")), str(snap.get("sha")))
        for snap in (baseline.get("snapshots") if isinstance(baseline, dict) else None) or []
        if isinstance(snap, dict)
    }
    return [
        snap
        for ref in _refs(record)
        for snap in snapshots(str(ref["repo_id"]))
        if (snap["run"], snap["sha"]) in wanted
    ]


def owner_ref(report: dict[str, Any], refs: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The repository a finding belongs to, among a run's ``source_refs``, or None.

    With several repositories, the finding is matched to the one that holds its
    code locations, else the one its target names. No match, or more than one,
    is None: a guessed repository would be worse than none.
    """
    refs = [ref for ref in refs if isinstance(ref, dict) and ref.get("sha")]
    if len(refs) == 1:
        return refs[0]
    locations = report.get("code_locations")
    files = [
        str(loc.get("file") or "")
        for loc in (locations if isinstance(locations, list) else [])
        if isinstance(loc, dict)
    ]
    target = str(report.get("target") or "")

    def owns(ref: dict[str, Any]) -> bool:
        root, subdir = Path(str(ref.get("source_path") or "")), str(ref.get("workspace_subdir"))
        for file in filter(None, files):
            # Recorded relative to the repository, or to /workspace (subdir first).
            if file.startswith(f"{subdir}/") or (root / file).is_file():
                return True
        return not any(files) and (
            f"/workspace/{subdir}" in target or str(ref.get("origin")) in target
        )

    owners = [ref for ref in refs if owns(ref)]
    return owners[0] if len(owners) == 1 else None


def commit_for(report: dict[str, Any], refs: list[dict[str, Any]]) -> str | None:
    """The commit of the repository a finding belongs to (:func:`owner_ref`), or None."""
    owner = owner_ref(report, refs)
    return str(owner["sha"]) if owner else None


def _stamp_not_reproduced(record: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    """Note prior findings this completed run was asked to re-test and did not file again."""
    baseline = record.get("baseline")
    retest = baseline.get("retest") if isinstance(baseline, dict) else None
    if not isinstance(retest, dict):
        return
    seen = {f.get("finding_fingerprint") or history.fingerprint(f) for f in findings}
    refs = _refs(record)
    index = findings_dir(refs, _record_project(record)) / "vulnerabilities.json" if refs else None
    prior = {
        str(entry.get("finding_fingerprint")): entry
        for entry in (_load(index, []) if index else [])
        if isinstance(entry, dict)
    }
    for fp, sha in retest.items():
        entry = prior.get(fp)
        # Filed again under a drifted fingerprint is still filed again.
        if fp in seen or (entry and any(_refiled(entry, f) for f in findings)):
            continue
        history.mark_not_reproduced(fp, str(record.get("run_name") or ""), str(sha))


def _refiled(prior: dict[str, Any], finding: dict[str, Any]) -> bool:
    fp = str(finding.get("finding_fingerprint") or history.fingerprint(finding))
    if fp in (prior.get("aliases") or []):
        return True
    return _same_finding({**prior, "runs": []}, {**finding, "repo_id": prior.get("repo_id")})


def project_snapshots(project: str) -> list[dict[str, Any]]:
    """Every run stored for a project, newest first. Each carries its ``dir``."""
    found = []
    for meta_path in (projects_root() / project / "runs").glob("*/meta.json"):
        meta = _load(meta_path, {})
        if meta.get("run") and meta.get("refs"):
            found.append({**meta, "dir": str(meta_path.parent)})
    found.sort(key=lambda meta: str(meta.get("start_time") or ""), reverse=True)
    return found


def snapshots(repo_id: str) -> list[dict[str, Any]]:
    """Every stored run that tested a repository, newest first, in any project.

    Each carries its ``dir`` and that repository's ``sha``, ``ref``, ``origin``
    and ``dirty``.
    """
    migrate()
    found = []
    for project in sorted(p.name for p in projects_root().glob("*") if p.is_dir()):
        for snap in project_snapshots(project):
            ref = next((r for r in snap["refs"] if r.get("repo_id") == repo_id), None)
            if ref and ref.get("sha"):
                found.append({**snap, **{k: ref.get(k) for k in ("sha", "ref", "origin", "dirty")}})
    found.sort(key=lambda meta: str(meta.get("start_time") or ""), reverse=True)
    return found


def findings_of(snap: dict[str, Any]) -> list[dict[str, Any]]:
    data = _load(Path(snap["dir"]) / "vulnerabilities.json", [])
    return [f for f in data if isinstance(f, dict)]


def _touched(text: str, changed: set[str]) -> str:
    # ponytail: substring match on the repo-relative path. An entry that names
    # no file (an endpoint, a behaviour) is never reopened here; the diff scope
    # is what points the agent at it. Map surfaces to files if that proves thin.
    return next((path for path in sorted(changed) if path in text), "")


def _distinct(snaps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One snapshot per prior run: :func:`snapshots` lists a run once per repository."""
    return list({snap["run"]: snap for snap in reversed(snaps)}.values())[::-1]


def prior_findings(snaps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [finding for snap in _distinct(snaps) for finding in findings_of(snap)]


def retest(
    snaps: list[dict[str, Any]],
    changed: set[str],
    refs: list[dict[str, Any]],
    project: str | None = None,
) -> dict[str, str]:
    """Prior findings to re-test: fingerprint -> the commit now under test.

    Those whose code the changes touch, those with a closed gate whose source
    file changed (what kept a practice from being exploitable may no longer),
    and those on the branch whose proof went stale and was not made again.
    """
    found = {
        str(f.get("finding_fingerprint") or history.fingerprint(f)): commit_for(f, refs) or ""
        for f in prior_findings(snaps)
        if _touched(json.dumps([f.get("code_locations") or [], delta.gate_sources(f)]), changed)
    }
    index = findings_dir(refs, project) / "vulnerabilities.json" if refs else None
    for entry in _load(index, []) if index else []:
        if isinstance(entry, dict) and not entry.get("remediated") and _lost_proof(entry):
            found.setdefault(str(entry.get("finding_fingerprint")), commit_for(entry, refs) or "")
    return found


def _carry(
    snaps: list[dict[str, Any]], filename: str, changed: set[str], text_keys: tuple[str, str]
) -> dict[str, Any]:
    """Merge one state file across snapshots, marking each entry carried or stale."""
    merged: dict[str, Any] = {}
    for snap in snaps:
        label = f"run '{snap['run']}' @ {str(snap['sha'])[:12]}"
        for key, entry in _load(Path(snap["dir"]) / filename, {}).items():
            if not isinstance(entry, dict):
                continue
            hit = _touched(" ".join(str(entry.get(k) or "") for k in text_keys), changed)
            entry["carried_from"] = {
                "run": snap["run"],
                "sha": snap["sha"],
                "label": label,
                "stale": hit,
            }
            # Ids are per run, so two prior runs can have minted the same one.
            merged[f"{key}-{snap['run']}" if key in merged else key] = entry
    return merged


def seed(snaps: list[dict[str, Any]], run_dir: Path, changed: set[str]) -> list[str]:
    """Start a new run from prior snapshots. Returns ``PATH:DEST`` workspace-file specs.

    ``snaps`` holds one snapshot per repository under test; when they come from
    different prior runs, what each learned is merged.

    Coverage and notes go into the run's state, where the agents' own tools
    read them: every carried entry says where it came from, and one naming a
    changed file is reopened. The threat model is handed over as a file rather
    than installed: this run's agents review it against the changes and save
    their own.
    """
    snaps = _distinct(snaps)
    state_dir = runtime_state_dir(run_dir)
    state_dir.mkdir(parents=True, exist_ok=True)

    coverage = _carry(snaps, "coverage.json", changed, ("surface", "evidence"))
    for entry in coverage.values():
        source = entry["carried_from"]
        if source["stale"]:
            note = (
                f"[STALE: {source['stale']} changed since {source['label']}; "
                f"outcome then: {entry.get('outcome')}]"
            )
            entry["outcome"] = "needs_follow_up"
        else:
            note = f"[Carried from {source['label']}; not re-tested in this run]"
        entry["evidence"] = f"{note} {entry.get('evidence') or ''}".strip()
    if coverage:
        atomic_write_text(state_dir / "coverage.json", json.dumps(coverage, ensure_ascii=False))

    notes = _carry(snaps, "notes.json", changed, ("title", "content"))
    for note_entry in notes.values():
        source = note_entry["carried_from"]
        stale = source["stale"]
        prefix = (
            f"[STALE: {stale} changed since {source['label']}]"
            if stale
            else f"[From {source['label']}]"
        )
        note_entry["content"] = f"{prefix}\n{note_entry.get('content') or ''}"
        tags = note_entry.get("tags")
        tags = tags if isinstance(tags, list) else []
        note_entry["tags"] = [*tags, "prior-run", *(["stale"] if stale else [])]
    if notes:
        atomic_write_text(state_dir / "notes.json", json.dumps(notes, ensure_ascii=False))

    specs = [
        f"{Path(snap['dir']) / name}:prior-run/{snap['run']}/{name}"
        for snap in snaps
        for name in _RUN_FILES
        if (Path(snap["dir"]) / name).is_file()
    ]
    models = "\n".join(
        _threat_model_markdown(Path(snap["dir"]), f"run '{snap['run']}' @ {str(snap['sha'])[:12]}")
        for snap in snaps
    ).strip()
    if models:
        path = run_dir / "prior" / "threat_model.md"
        atomic_write_text(path, models + "\n")
        specs.append(f"{path}:prior-run/threat_model.md")
    return specs


def _threat_model_markdown(src: Path, label: str) -> str:
    parts: list[str] = []
    for model in _load(src / "threat_models.json", {}).values():
        if not isinstance(model, dict):
            continue
        content = str(model.get("content") or "").lstrip()
        heading, _, body = content.partition("\n")
        if heading.startswith("# "):
            # The agent titled it itself (the tool asks for ``# Threat model:``).
            parts.append(f"{heading}\n\n_From {label}._\n{body}")
        else:
            parts.append(f"# Threat model: {model.get('target')} (from {label})\n")
            parts.append(content)
        amendments = model.get("amendments")
        parts.extend(
            f"\n## Amendment\n\n{item.get('content')}"
            for item in (amendments if isinstance(amendments, list) else [])
            if isinstance(item, dict)
        )
    return "\n".join(parts) + "\n" if parts else ""
