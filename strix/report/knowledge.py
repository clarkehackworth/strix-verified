"""What Strix knew about a repository at a commit, kept between runs.

Store: ``./strix_data/knowledge/<repo_id>/<sha>/<run_name>/`` holds a copy of what
the run had learned (threat models, coverage ledger, notes, findings) plus a
``meta.json``. ``repo_id`` is the repository's root commit, so every clone and
checkout path of one repository shares a store and no cwd is involved.

A later run started with ``--since`` is seeded from a snapshot. Git is the
content-addressed part: a carried entry is still trusted when none of the files
it names changed between the snapshot's commit and the tree under test, and is
reopened (``needs_follow_up``) when one did. Nothing here is ever pruned.

Next to the per-run snapshots, ``<repo_id>/branches/<branch>/`` holds the latest
documents for a branch (``threat_model.md``, ``architecture.md``, ...): every
scan of the branch reads them first and writes its own over them as it saves.

Findings are consolidated the same way, in ``./strix_data/findings/<repo_id>/
branches/<branch>/``: see :func:`consolidate`.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from strix.core.paths import KNOWLEDGE_DIR_NAME, runtime_state_dir
from strix.report import delta, funnel, history
from strix.report.writer import atomic_write_text


logger = logging.getLogger(__name__)

_ROOT = Path(KNOWLEDGE_DIR_NAME)  # relative to cwd, next to strix_data/runs
_STATE_FILES = ("threat_models.json", "coverage.json", "notes.json")
_RUN_FILES = ("vulnerabilities.json", "penetration_test_report.md")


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


def snapshot(run_dir: Path, record: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    """Copy what this run knows into the store, under each commit it tested.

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
    for ref in refs:
        dest = _ROOT / str(ref["repo_id"]) / str(ref["sha"]) / run_dir.name
        dest.mkdir(parents=True, exist_ok=True)
        for path in sources:
            shutil.copyfile(path, dest / path.name)
        meta = {
            "run": run_dir.name,
            "run_dir": str(run_dir.resolve()),
            "sha": ref["sha"],
            "ref": ref.get("ref"),
            "origin": ref.get("origin"),
            "dirty": bool(ref.get("dirty")),
            "status": record.get("status"),
            "start_time": record.get("start_time"),
            "baseline": record.get("baseline"),
        }
        atomic_write_text(dest / "meta.json", json.dumps(meta, indent=1, default=str))

    if record.get("status") == "completed":
        _stamp_not_reproduced(record, findings)


def on_save(run_dir: Path, record: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    """Hook for ``ReportState.save_run_data``: snapshot, and never fail the save.

    Also keeps the run's ``funnel.json`` current and, once a ``--since`` run
    completes, writes ``finding_delta.json`` (where each prior finding went).
    """
    try:
        snapshot(run_dir, record, findings)
        update_branch(run_dir, record)
        consolidate(run_dir, record, findings)
        funnel.write(run_dir, findings)
        prior = baseline_snapshots(record)
        if prior and record.get("status") == "completed":
            delta.write(run_dir, prior_findings(prior))
    except Exception:
        logger.exception("knowledge snapshot failed (non-fatal)")


def _branch(ref: dict[str, Any]) -> Path:
    name = quote(str(ref.get("ref") or "detached"), safe="")  # feat/x -> feat%2Fx
    return Path(str(ref["repo_id"])) / "branches" / name


def branch_dir(ref: dict[str, Any]) -> Path:
    return _ROOT / _branch(ref)


def branch_findings(ref: dict[str, Any]) -> Path | None:
    """The consolidated ``vulnerabilities.json`` for the branch of ``ref``, if any.

    A branch never scanned starts from a copy of the repository's most recently
    written one: its own, so that what it fixes is not marked fixed on the other.
    """
    own = history._STORE_DIR / _branch(ref)
    if not (own / "vulnerabilities.json").is_file():
        others = list(own.parent.glob("*/vulnerabilities.json"))
        if not others:
            return None
        newest = max(others, key=lambda path: path.stat().st_mtime)
        shutil.copytree(newest.parent, own, dirs_exist_ok=True)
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


def _mark_remediated(
    merged: dict[str, Any], run_dir: Path, record: dict[str, Any], sha: str
) -> bool:
    """Mark findings this run showed to be fixed. True when anything changed.

    Both must hold: an agent re-tested it and closed its coverage entry
    ``ruled_out``, and a file the finding or that verdict names changed since
    the commit the finding was last seen at. Not reproducing alone is not enough.
    ponytail: "names" is a substring match on the path, like ``_touched``.
    """
    coverage = _load(runtime_state_dir(run_dir) / "coverage.json", {})
    changed_since = record.get("changed_since")
    changed_since = changed_since if isinstance(changed_since, dict) else {}
    dirty = False
    for verdict in coverage.values():
        entry = merged.get(str(verdict.get("prior_finding"))) if isinstance(verdict, dict) else None
        if not entry or verdict.get("outcome") != "ruled_out" or entry.get("remediated"):
            continue
        if entry.get("last_seen_run") == run_dir.name:  # filed again by this very run
            continue
        evidence = str(verdict.get("evidence") or "")
        named = json.dumps(entry.get("code_locations") or []) + " " + evidence
        changed = changed_since.get(str(entry.get("last_seen_commit"))) or []
        files = sorted(path for path in changed if path in named)
        if files:
            entry["remediated"] = {
                "run": run_dir.name,
                "commit": sha,
                "files": files,
                "evidence": evidence,
            }
            dirty = True
    return dirty


def consolidate(run_dir: Path, record: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    """Merge this run's findings into the consolidated set for its branch.

    The run keeps its own copy. ``<findings>/<repo_id>/branches/<branch>/`` holds
    ``vulnerabilities.json``, one entry per fingerprint: the latest report of it,
    stamped with the runs and commits that filed it, and its write-up as
    ``vulnerabilities/<fingerprint>.md``. A finding a later run does not file
    again stays, with its old ``last_seen_*``, and gains ``remediated`` once a
    run shows it fixed (:func:`_mark_remediated`); filing it again clears that.
    """
    refs = _refs(record)
    run = run_dir.name
    for ref in refs:
        dest = history._STORE_DIR / _branch(ref)
        index = dest / "vulnerabilities.json"
        merged = {
            str(entry.get("finding_fingerprint")): entry
            for entry in _load(index, [])
            # Seen only by this run so far: rebuilt below, so a report it deleted goes.
            if isinstance(entry, dict) and entry.get("runs") != [run]
        }
        before = len(_load(index, []))
        mine = [f for f in findings if commit_for(f, refs) == ref["sha"]]
        for finding in mine:
            fp = str(finding.get("finding_fingerprint") or history.fingerprint(finding))
            old = merged.get(fp, {})
            merged[fp] = {
                **finding,
                "finding_fingerprint": fp,
                "first_seen_run": old.get("first_seen_run") or run,
                "first_seen_commit": old.get("first_seen_commit") or ref["sha"],
                "last_seen_run": run,
                "last_seen_commit": ref["sha"],
                "runs": list(dict.fromkeys([*(old.get("runs") or []), run])),
            }
            source = run_dir / "vulnerabilities" / f"{finding.get('id')}.md"
            if source.is_file():
                (dest / "vulnerabilities").mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, dest / "vulnerabilities" / f"{fp}.md")
        fixed = _mark_remediated(merged, run_dir, record, str(ref["sha"]))
        if mine or fixed or len(merged) != before:
            atomic_write_text(
                index, json.dumps(list(merged.values()), ensure_ascii=False, indent=2, default=str)
            )


def branch_knowledge(ref: dict[str, Any]) -> dict[str, Any] | None:
    """The latest documents for the branch of ``ref``: its ``branch.json`` plus ``dir``.

    A branch never scanned starts from the repository's most recently updated
    branch, so a new feature branch inherits what is known about its parent.
    ponytail: most recent, not nearest ancestor.
    """
    own = branch_dir(ref)
    dirs = [own] if (own / "branch.json").is_file() else [p.parent for p in own.parent.glob("*/*")]
    metas = [{**_load(d / "branch.json", {}), "dir": str(d)} for d in dict.fromkeys(dirs)]
    return max(
        (meta for meta in metas if meta.get("sha")),
        key=lambda meta: str(meta.get("updated") or ""),
        default=None,
    )


def branch_doc(record: dict[str, Any], name: str) -> str:
    """The branch's current ``name`` document for a run's repository, or ''."""
    for ref in _refs(record):
        known = branch_knowledge(ref)
        path = Path(known["dir"]) / name if known else None
        if path and path.is_file():
            return path.read_text(encoding="utf-8")
    return ""


def run_docs(run_dir: Path) -> dict[str, str]:
    """The documents a run wrote itself: its threat model and each ``wiki`` note."""
    state_dir = runtime_state_dir(run_dir)
    docs: dict[str, str] = {}
    model = _threat_model_markdown(state_dir, f"run '{run_dir.name}'")
    if model:
        docs["threat_model.md"] = model
    for note in _load(state_dir / "notes.json", {}).values():
        if isinstance(note, dict) and note.get("category") == "wiki" and note.get("content"):
            slug = re.sub(r"[^a-z0-9]+", "-", str(note.get("title") or "").lower()).strip("-")
            docs[f"{slug or 'notes'}.md"] = str(note["content"]).rstrip() + "\n"
    return docs


def update_branch(run_dir: Path, record: dict[str, Any]) -> None:
    """Write what this run documented over its branch's documents.

    The threat model, and each ``wiki`` note as ``<title>.md``. A document the
    run did not write is left as it was, so the directory is always the latest
    known for the branch.
    ponytail: a run over several repositories writes the same documents to each.
    """
    docs = run_docs(run_dir)
    if not docs:
        return
    for ref in _refs(record):
        dest = branch_dir(ref)
        for name, text in docs.items():
            atomic_write_text(dest / name, text)
        _stamp_branch(dest, ref, run_dir.name)


def _stamp_branch(dest: Path, ref: dict[str, Any], run: str) -> None:
    meta = {
        "branch": ref.get("ref"),
        "sha": ref["sha"],
        "run": run,
        "updated": datetime.now(UTC).isoformat(),
    }
    atomic_write_text(dest / "branch.json", json.dumps(meta, indent=1))


def publish(run_dir: Path, paths: list[Path]) -> None:
    """Copy a run's synthesis documents over its branch's, keeping the branch the latest.

    Skipped for a branch a different run has written since: documents synthesized
    from an old run must not replace newer knowledge.
    """
    for ref in _refs(_load(run_dir / "run.json", {})):
        dest = branch_dir(ref)
        meta = _load(dest / "branch.json", {})
        if meta.get("run") not in (None, run_dir.name):
            logger.warning("branch documents in %s are from a later run; not replaced", dest)
            continue
        dest.mkdir(parents=True, exist_ok=True)
        for path in paths:
            shutil.copyfile(path, dest / path.name)
        _stamp_branch(dest, ref, run_dir.name)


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


def commit_for(report: dict[str, Any], refs: list[dict[str, Any]]) -> str | None:
    """The commit of the repository a finding belongs to, among a run's ``source_refs``.

    With several repositories, the finding is matched to the one that holds its
    code locations, else the one its target names. No match, or more than one,
    stamps nothing: a guessed commit would be worse than none.
    """
    refs = [ref for ref in refs if isinstance(ref, dict) and ref.get("sha")]
    if len(refs) == 1:
        return str(refs[0]["sha"])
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
    return str(owners[0]["sha"]) if len(owners) == 1 else None


def _stamp_not_reproduced(record: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    """Note prior findings this completed run was asked to re-test and did not file again."""
    baseline = record.get("baseline")
    retest = baseline.get("retest") if isinstance(baseline, dict) else None
    if not isinstance(retest, dict):
        return
    seen = {f.get("finding_fingerprint") or history.fingerprint(f) for f in findings}
    for fp, sha in retest.items():
        if fp not in seen:
            history.mark_not_reproduced(fp, str(record.get("run_name") or ""), str(sha))


def snapshots(repo_id: str) -> list[dict[str, Any]]:
    """Every snapshot of a repository, newest run first. Each carries its ``dir``."""
    found = []
    for meta_path in (_ROOT / repo_id).glob("*/*/meta.json"):
        meta = _load(meta_path, {})
        if meta.get("sha") and meta.get("run"):
            found.append({**meta, "dir": str(meta_path.parent)})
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
    """One snapshot per prior run: a run over several repositories is stored under each."""
    return list({snap["run"]: snap for snap in reversed(snaps)}.values())[::-1]


def prior_findings(snaps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [finding for snap in _distinct(snaps) for finding in findings_of(snap)]


def retest(
    snaps: list[dict[str, Any]], changed: set[str], refs: list[dict[str, Any]]
) -> dict[str, str]:
    """Prior findings whose code the changes touch: fingerprint -> the commit now under test."""
    return {
        str(f.get("finding_fingerprint") or history.fingerprint(f)): commit_for(f, refs) or ""
        for f in prior_findings(snaps)
        if _touched(json.dumps(f.get("code_locations") or []), changed)
    }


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
        parts.append(f"# Threat model: {model.get('target')} (from {label})\n")
        parts.append(str(model.get("content") or ""))
        amendments = model.get("amendments")
        parts.extend(
            f"\n## Amendment\n\n{item.get('content')}"
            for item in (amendments if isinstance(amendments, list) else [])
            if isinstance(item, dict)
        )
    return "\n".join(parts) + "\n" if parts else ""
