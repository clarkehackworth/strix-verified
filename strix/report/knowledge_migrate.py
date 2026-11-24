"""One-time move from the per-repository store layout to projects.

The old layout kept everything per repository: ``knowledge/<repo_id>/<sha>/<run>/``
snapshots, ``knowledge/<repo_id>/branches/<branch>/`` documents and
``findings/<repo_id>/branches/<branch>/`` consolidated findings. A run over
several repositories wrote the same documents to each, and its findings were
split between them, dropping any that belonged to no single one.

:func:`migrate` rebuilds the project store from that:

- Each run's snapshots (one per repository) become one ``projects/<p>/runs/<run>/``.
- The findings are rebuilt by replaying every run's findings in order, so a
  finding the old split dropped is recovered. A ``remediated`` mark from the old
  store is kept for a finding no later run filed again.
- Branch documents come from the old branch folders, the newest copy of each file.

The old folders are moved to ``_legacy/`` next to the new store, never deleted.
It runs once: ``projects/.migrated`` records that it did.
"""

from __future__ import annotations

import json
import logging
import shutil
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from strix.report import history, knowledge
from strix.report.writer import atomic_write_text


logger = logging.getLogger(__name__)

_lock = threading.Lock()
_LEGACY = "_legacy"
_MARKER = ".migrated"


def _legacy_repo_dirs(root: Path) -> list[Path]:
    """Old per-repository folders under ``root`` (a repo_id is 16 hex digits)."""
    if not root.is_dir():
        return []
    return [
        path
        for path in sorted(root.iterdir())
        if path.is_dir()
        and len(path.name) == 16
        and all(c in "0123456789abcdef" for c in path.name)
    ]


def _old_snapshots(repo_dir: Path) -> list[dict[str, Any]]:
    found = []
    for meta_path in repo_dir.glob("*/*/meta.json"):
        if meta_path.parent.parent.name == "branches":
            continue
        meta = knowledge._load(meta_path, {})
        if meta.get("run") and meta.get("sha"):
            found.append({**meta, "repo_id": repo_dir.name, "dir": meta_path.parent})
    return found


def _refs_for(snaps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The run's ``source_refs``: from its ``run.json`` when the run still exists."""
    record = knowledge._load(Path(str(snaps[0].get("run_dir") or "")) / "run.json", {})
    refs = knowledge._refs(record)
    if refs:
        return refs
    return [
        {
            "repo_id": snap["repo_id"],
            "sha": snap["sha"],
            "ref": snap.get("ref"),
            "origin": snap.get("origin"),
            "dirty": snap.get("dirty"),
            "workspace_subdir": Path(str(snap.get("origin") or snap["repo_id"])).name,
        }
        for snap in snaps
    ] or [{"repo_id": "unknown", "sha": "unknown", "ref": None}]


def _move_runs(repo_dirs: list[Path]) -> list[dict[str, Any]]:
    """Copy each run's snapshot into its project once. Returns the runs, oldest first."""
    by_run: dict[str, list[dict[str, Any]]] = {}
    for repo_dir in repo_dirs:
        for snap in _old_snapshots(repo_dir):
            by_run.setdefault(str(snap["run"]), []).append(snap)
    runs = []
    for run, snaps in by_run.items():
        refs = _refs_for(snaps)
        record = {
            **knowledge._load(Path(str(snaps[0].get("run_dir") or "")) / "run.json", {}),
            "source_refs": refs,
        }
        project = knowledge.project_name(refs, knowledge._record_project(record))
        knowledge._ensure_project(project, refs, named=bool(knowledge._record_project(record)))
        dest = knowledge.projects_root() / project / "runs" / run
        dest.mkdir(parents=True, exist_ok=True)
        for path in Path(snaps[0]["dir"]).iterdir():
            if path.is_file() and path.name != "meta.json":
                shutil.copyfile(path, dest / path.name)
        first = snaps[0]
        meta = {
            "run": run,
            "run_dir": first.get("run_dir"),
            "project": project,
            "branch": knowledge.branch_key(refs),
            "refs": [knowledge._ref_meta(ref) for ref in refs],
            "status": first.get("status"),
            "start_time": first.get("start_time"),
            "baseline": first.get("baseline"),
        }
        atomic_write_text(dest / "meta.json", json.dumps(meta, indent=1, default=str))
        runs.append({**meta, "record": record, "dir": dest})
    runs.sort(key=lambda run: str(run.get("start_time") or ""))
    return runs


def _replay_findings(runs: list[dict[str, Any]], old_findings: list[Path]) -> None:
    """Rebuild every project branch's findings from the runs, oldest first."""
    for run in runs:
        findings = [
            f
            for f in knowledge._load(Path(run["dir"]) / "vulnerabilities.json", [])
            if isinstance(f, dict)
        ]
        run_dir = Path(str(run.get("run_dir") or run["dir"]))
        if not run_dir.is_dir():
            run_dir = Path(run["dir"])
        # Consolidate takes the run's name from its folder; a snapshot folder is named for it too.
        knowledge.consolidate(run_dir, run["record"], findings)
    # Keep what the old store knew that a replay cannot: a fix shown by a run since deleted.
    old: dict[str, dict[str, Any]] = {}
    for index in old_findings:
        for entry in knowledge._load(index, []):
            if isinstance(entry, dict) and entry.get("remediated"):
                old[str(entry.get("finding_fingerprint"))] = entry
    if not old:
        return
    for index in knowledge.findings_root().glob("*/branches/*/vulnerabilities.json"):
        entries = [e for e in knowledge._load(index, []) if isinstance(e, dict)]
        changed = False
        for entry in entries:
            prior = old.get(str(entry.get("finding_fingerprint")))
            if (
                prior
                and not entry.get("remediated")
                and entry.get("last_seen_run") == prior.get("last_seen_run")
            ):
                entry["remediated"] = prior["remediated"]
                changed = True
        if changed:
            atomic_write_text(index, json.dumps(entries, ensure_ascii=False, indent=2, default=str))


def _move_documents(repo_dirs: list[Path], runs: list[dict[str, Any]]) -> None:
    """Copy each old branch folder's documents into the project branch its run wrote."""
    by_run = {str(run["run"]): run for run in runs}
    folders = sorted(
        (
            (str(knowledge._load(folder / "branch.json", {}).get("updated") or ""), folder)
            for repo_dir in repo_dirs
            for folder in repo_dir.glob("branches/*")
            if (folder / "branch.json").is_file()
        ),
    )
    for _, folder in folders:  # oldest first, so the newest copy of a file wins
        meta = knowledge._load(folder / "branch.json", {})
        run = by_run.get(str(meta.get("run")))
        refs = knowledge._refs(run["record"]) if run else []
        if run is None or not refs:
            logger.warning("knowledge migration: %s names no stored run; left in _legacy", folder)
            continue
        dest = knowledge.branch_dir(refs, knowledge._record_project(run["record"]))
        dest.mkdir(parents=True, exist_ok=True)
        for path in folder.glob("*.md"):
            shutil.copyfile(path, dest / path.name)
        knowledge._stamp_branch(dest, refs, str(meta.get("run")))
        stamped = knowledge._load(dest / "branch.json", {})
        stamped["updated"] = meta.get("updated") or stamped.get("updated")
        atomic_write_text(dest / "branch.json", json.dumps(stamped, indent=1))


def _retire(paths: list[Path], root: Path) -> None:
    legacy = root / _LEGACY
    for path in paths:
        target = legacy / path.name
        legacy.mkdir(parents=True, exist_ok=True)
        if target.exists():
            shutil.rmtree(target)  # a previous attempt's partial copy
        shutil.move(str(path), str(target))


def migrate() -> bool:
    """Move an old per-repository store into projects. True when it moved anything."""
    marker = knowledge.projects_root() / _MARKER
    with _lock:
        if marker.is_file():
            return False
        knowledge_dirs = _legacy_repo_dirs(knowledge._ROOT)
        findings_dirs = _legacy_repo_dirs(history._STORE_DIR)
        if not knowledge_dirs and not findings_dirs:
            if knowledge._ROOT.is_dir() or history._STORE_DIR.is_dir():
                atomic_write_text(marker, datetime.now(UTC).isoformat() + "\n")
            return False
        logger.info(
            "Moving the knowledge store to the project layout (%d repositories)",
            len(knowledge_dirs),
        )
        old_findings = [i for d in findings_dirs for i in d.glob("branches/*/vulnerabilities.json")]
        runs = _move_runs(knowledge_dirs)
        _replay_findings(runs, old_findings)
        _move_documents(knowledge_dirs, runs)
        for run in runs:
            knowledge.write_report(run["record"])
        _retire(knowledge_dirs, knowledge._ROOT)
        _retire(findings_dirs, history._STORE_DIR)
        atomic_write_text(marker, datetime.now(UTC).isoformat() + "\n")
        return True
