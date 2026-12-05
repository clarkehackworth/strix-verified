"""Git identity for code targets: which commit a run tested, and what changed since.

Modelled on previous research: ``(repo, ref@sha)`` addressing:

- a moving ref (a branch) is resolved to its commit once, and the commit is what
  ``run.json`` records (``source_refs``), so a run stays reproducible;
- what a run learned is kept per project, with each repository's commit
  (:mod:`strix.report.knowledge`);
- ``--ref`` scans a named branch/tag/commit from its own checkout instead of
  whatever happens to be checked out;
- ``--since`` starts a new run from a prior run's recorded commit: the diff since
  then is the scope, and the prior findings ride along as context;
- ``--resume`` notices that the source moved while the run was stopped.

This is fork code. Upstream files call into it through one-line hooks (marked
``# fork hook``) so that merging upstream stays a matter of keeping those lines:

- ``cli_args.py``: :func:`add_arguments`, :func:`on_resume_args`, :func:`on_resume_loaded`
- ``scan_setup.py``: :func:`before_sources`, :func:`after_persist`
- ``report/state.py``: ``knowledge.on_save`` (and ``commit_for`` on the history call)
- ``main.py``: dispatch to :mod:`strix.interface.insight_cli` (funnel, lost, corroborate,
  knowledge, synthesize)

``tests/test_git_state.py::test_hooks_are_wired_into_the_cli`` fails if a merge drops one.
The diff helpers borrowed from ``interface/utils.py`` are imported by name, so an
upstream rename shows up as an import error rather than a silent behaviour change.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.core.paths import run_dir_for
from strix.interface.utils import (
    DiffScopeResult,
    RepoDiffScope,
    _classify_diff_entries,
    _parse_name_status_z,
    _run_git_command_raw,
    build_diff_scope_instruction,
    resolve_workspace_files,
)
from strix.report import knowledge
from strix.report.history import get_entry
from strix.report.runs import list_run_summaries
from strix.report.writer import read_run_record, write_run_record
from strix.tools.deployment.model import evidence_paths_under


if TYPE_CHECKING:
    import argparse
    from collections.abc import Callable


_MAX_LISTED = 100
# A context directory that is not a git checkout is tracked by per-file hashes,
# bounded so run.json (rewritten every few seconds) stays small.
_CONTEXT_MAX_FILES = 1000
_CONTEXT_MAX_FILE_BYTES = 2 * 1024 * 1024
_CONTEXT_SKIP_DIRS = frozenset({".git", "node_modules", ".terraform", "__pycache__", ".venv"})


def _git(repo: Path | str, *args: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *args],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def resolve_ref(repo: Path | str, ref: str = "") -> tuple[str, str]:
    """Resolve ``ref`` to a commit in ``repo`` and return ``(label, sha)``.

    With no ``ref`` the checked-out commit is used, labelled by its branch, else a
    tag on it, else its short hash. A named ref must exist locally (``ref`` or
    ``origin/ref``); this never fetches, and a miss is an error rather than
    quietly scanning HEAD.
    """
    if ref:
        if ref.startswith("-"):
            raise ValueError(f"--ref {ref}: not a valid git ref")
        # A fresh clone only has the default branch locally; others live under origin/.
        hits = (
            (name, _git(repo, "rev-parse", "--verify", "--quiet", f"{name}^{{commit}}"))
            for name in (ref, f"origin/{ref}")
        )
        found = next(((name, r.stdout.strip()) for name, r in hits if r.returncode == 0), None)
        if found:
            return found
        raise ValueError(
            f"--ref {ref}: no such branch, tag or commit in {repo}. "
            "Refs are not fetched for you; run `git fetch` first."
        )

    head = _git(repo, "rev-parse", "HEAD").stdout.strip()
    # symbolic-ref fails on a detached HEAD, which is exactly when a tag should name it.
    label = _git(repo, "symbolic-ref", "--quiet", "--short", "HEAD").stdout.strip()
    if not label:
        tags = _git(repo, "tag", "--points-at", "HEAD", "--sort=-creatordate").stdout.split()
        label = tags[0] if tags else head[:12]
    return label, head


def checkout_ref(repo: Path, ref: str, dest: Path | None = None) -> tuple[str, str, str]:
    """Check ``ref`` out and return ``(path, label, sha)``.

    With ``dest``, the commit goes into a local clone there and ``repo`` is left
    untouched (a clone rather than a ``git worktree``, so git still works once
    the tree is copied into the sandbox). Without it, ``repo`` itself is
    detached at the commit: only for a clone Strix made and owns.
    """
    top = _git(repo, "rev-parse", "--show-toplevel").stdout.strip()
    if not top:
        raise ValueError(f"--ref {ref}: {repo} is not a git repository")
    label, sha = resolve_ref(repo, ref)
    path = repo
    if dest is not None:
        if dest.exists():  # left by a killed run
            shutil.rmtree(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest = dest.resolve()
        clone = _git(top, "clone", "--quiet", "--no-checkout", top, str(dest), timeout=1800)
        if clone.returncode != 0:
            raise ValueError(f"--ref {ref}: could not clone {top}: {clone.stderr.strip()}")
        # The target may be a subdirectory of its repository.
        path = dest / repo.resolve().relative_to(Path(top).resolve())
        repo = dest
    checkout = _git(repo, "checkout", "--quiet", "--detach", sha, timeout=1800)
    if checkout.returncode != 0:
        raise ValueError(f"--ref {ref}: checkout of {sha[:12]} failed: {checkout.stderr.strip()}")
    return str(path), label, sha


def materialize_ref(targets_info: list[dict[str, Any]], ref: str, run_name: str) -> None:
    """Point every code target at ``ref``. Raises when there is no code target to pin."""
    pinned = 0
    for target in targets_info:
        details = target["details"]
        if target["type"] == "repository" and details.get("cloned_repo_path"):
            _, label, _ = checkout_ref(Path(details["cloned_repo_path"]), ref)
        elif target["type"] == "local_code" and details.get("target_path"):
            source = details["target_path"]
            # Under the run dir, not the OS temp dir: --resume needs it to still be there.
            dest = run_dir_for(run_name) / "sources" / (details.get("workspace_subdir") or "repo")
            details["target_path"], label, _ = checkout_ref(Path(source), ref, dest)
            details["source_repo"] = source
        else:
            continue
        details["ref_label"] = label
        pinned += 1
    if not pinned:
        raise ValueError("--ref needs a repository or local directory target")


def source_refs(targets_info: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The commit each git-backed code target is at, for ``run.json``.

    ``origin`` is the target's identity across runs (the repo URL, or the local
    path the user named), which is how ``--since`` finds a prior run of it.
    """
    refs: list[dict[str, Any]] = []
    for target in targets_info:
        details = target.get("details") or {}
        if target.get("type") == "repository":
            path, origin = details.get("cloned_repo_path"), details.get("target_repo")
        elif target.get("type") == "local_code":
            path = details.get("target_path")
            origin = details.get("source_repo") or path
        else:
            continue
        if not path or not Path(path).is_dir():
            continue
        label, sha = resolve_ref(path)
        if not sha:  # not a git repository, or no commits yet
            continue
        # ponytail: tracked files only, so an untracked new file is not seen as
        # dirty (nor diffed by --since). Hash the tree if that ever matters.
        dirty = bool(_git(path, "status", "--porcelain", "--untracked-files=no").stdout.strip())
        refs.append(
            {
                "origin": origin,
                # The root commit: the same for every clone and checkout path of
                # one repository, so it keys what is known about it between runs.
                "repo_id": min(_git(path, "rev-list", "--max-parents=0", "HEAD").stdout.split())[
                    :16
                ],
                "source_path": path,
                "workspace_subdir": details.get("workspace_subdir"),
                "ref": details.get("ref_label") or label,
                "sha": sha,
                "dirty": dirty,
            }
        )
    return refs


def _file_digest(path: Path) -> str:
    """A short content hash; a file too large to read is identified by its size."""
    try:
        size = path.stat().st_size
        if size > _CONTEXT_MAX_FILE_BYTES:
            return f"size:{size}"
        return hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    except OSError:
        return ""  # gone or unreadable: differs from any recorded hash


def _hash_context(root: Path, cited: set[str]) -> dict[str, Any]:
    """Per-file hashes of a non-git context directory: the cited files, else the tree."""
    if cited:
        names, truncated = sorted(cited)[:_CONTEXT_MAX_FILES], len(cited) > _CONTEXT_MAX_FILES
    else:
        names = []
        # Path.walk: sorted and pruned, so the bound picks the same files every run.
        for folder, dirs, filenames in root.walk():
            dirs[:] = sorted(d for d in dirs if d not in _CONTEXT_SKIP_DIRS)
            names.extend((folder / name).relative_to(root).as_posix() for name in sorted(filenames))
            if len(names) > _CONTEXT_MAX_FILES:
                break
        names, truncated = names[:_CONTEXT_MAX_FILES], len(names) > _CONTEXT_MAX_FILES
    hashes = {name: _file_digest(root / name) for name in names}
    return {
        "files": hashes,
        "content_hash": hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest(),
        "hashed": "cited" if cited else "tree",
        **({"truncated": True} if truncated else {}),
    }


def context_refs(
    local_sources: list[dict[str, Any]], model: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    """Where each read-only context source (an infrastructure repository) is, for ``run.json``.

    Shaped like a :func:`source_refs` entry so the next run can say what changed
    in it: a git checkout records its commit; any other directory records a
    hash per file, of the files the deployment ``model`` cites inside it, or of
    its tree (bounded) when there is no model yet.
    """
    refs: list[dict[str, Any]] = []
    for source in local_sources:
        path = str(source.get("source_path") or "")
        if not source.get("role") or not source.get("read_only") or not Path(path).is_dir():
            continue
        ref: dict[str, Any] = {
            "origin": path,
            "source_path": path,
            "workspace_subdir": source.get("workspace_subdir"),
            "role": source.get("role"),
        }
        try:
            label, sha = resolve_ref(path)
        except (OSError, subprocess.SubprocessError):  # no git binary: fall back to hashes
            label, sha = "", ""
        if sha:
            dirty = _git(path, "status", "--porcelain", "--untracked-files=no", "--", ".")
            ref.update(ref=label, sha=sha, dirty=bool(dirty.stdout.strip()))
        else:
            cited = evidence_paths_under(model or {}, str(source.get("workspace_subdir") or ""))
            ref.update(_hash_context(Path(path), {c for c in cited if (Path(path) / c).is_file()}))
        refs.append(ref)
    return refs


def context_changed(
    then: Any, now: list[dict[str, Any]]
) -> list[tuple[dict[str, Any], list[str] | None]]:
    """Per current context source, the files changed since ``then`` recorded it.

    Paths are relative to the source's root, which is how a gate ``source``
    names them after any ``/workspace/<subdir>/`` prefix. ``None`` when it
    cannot be known (not recorded then, the commit is gone, git then and a
    plain directory now), so the caller can say so instead of reporting "none".
    """
    recorded = {
        str(r.get("origin")): r
        for r in (then if isinstance(then, list) else [])
        if isinstance(r, dict)
    }
    result: list[tuple[dict[str, Any], list[str] | None]] = []
    for ref in now:
        old = recorded.get(str(ref["origin"]))
        files: list[str] | None = None
        if old and old.get("sha") and ref.get("sha"):
            # --relative: a context source may be a subdirectory of a larger repository.
            diff = _git(
                ref["source_path"], "diff", "--name-only", "--no-renames", "--relative", old["sha"]
            )
            if diff.returncode == 0:
                files = sorted(line for line in diff.stdout.split("\n") if line)
        elif old and isinstance(old.get("files"), dict):
            root = Path(ref["source_path"])
            files = sorted(
                name for name, digest in old["files"].items() if _file_digest(root / name) != digest
            )
        result.append((ref, files))
    return result


def _context_lines(known: dict[str, Any], context: list[dict[str, Any]]) -> list[str]:
    """Instruction lines: what changed in each context source since the branch's documents."""
    model = knowledge._load(Path(known["dir"]) / "deployment.json", {})
    lines = []
    for ref, files in context_changed(known.get("context_refs"), context):
        where = f"/workspace/{ref.get('workspace_subdir')} ({ref.get('role')} context)"
        if files is None:
            lines.append(
                f"  {where}: what changed since is unknown. Check deployment.md against it and "
                "save the model again (save_deployment_model)."
            )
            continue
        shown = ", ".join(files[:_MAX_LISTED]) + (" ..." if len(files) > _MAX_LISTED else "")
        line = f"  {where}: files changed since ({len(files)}): {shown or 'none'}"
        if files:
            cited = evidence_paths_under(model, str(ref.get("workspace_subdir") or ""))
            stale = sorted(f for f in files if f in cited)
            line += (
                ". deployment.md was written before these changes"
                + (f" and cites {', '.join(stale[:_MAX_LISTED])}" if stale else "")
                + ": re-read them, correct the deployment model (save_deployment_model or "
                "amend_deployment_model), and re-test any finding whose gate cites one."
            )
        lines.append(line)
    return lines


def changed_files(repo: Path | str, sha: str) -> set[str]:
    """Repo-relative paths that differ between commit ``sha`` and the tree at ``repo``."""
    diff = _git(repo, "diff", "--name-only", "--no-renames", sha)
    if diff.returncode != 0:
        raise ValueError(
            f"The prior run tested commit {sha[:12]}, which is no longer in '{repo}'. "
            "Fetch it, or run a full scan (drop --since)."
        )
    return {line for line in diff.stdout.split("\n") if line}


def _pick_snapshot(since: str, ref: dict[str, Any], exclude: str) -> dict[str, Any] | None:
    """The snapshot ``--since`` means for one repository, or None.

    ``since`` is a run name, else a branch/tag/commit that was scanned; empty
    means the newest snapshot.
    ponytail: newest by run start, not nearest ancestor of the tree under test.
    Name the run or commit when the newest one is on an unrelated branch.
    """
    snaps = [s for s in knowledge.snapshots(ref["repo_id"]) if s["run"] != exclude]
    by_run = [s for s in snaps if s["run"] == since]
    if by_run:
        return by_run[0]
    # Only a finished run is a baseline: one interrupted part-way would scope
    # the new scan to the diff and skip everything it never got to. Resume it.
    snaps = [s for s in snaps if s.get("status") == "completed"]
    if not since:
        return snaps[0] if snaps else None
    try:
        _, sha = resolve_ref(ref["source_path"], since)
    except ValueError:
        return None
    return next((s for s in snaps if s["sha"] == sha), None)


def load_baseline(
    since: str,
    current: list[dict[str, Any]],
    run_dir: Path,
    project: str | None = None,
    context: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Start a run from what a prior run knew (``--since``).

    Seeds ``run_dir`` from the knowledge store and returns ``shas`` (current
    source path -> the commit the prior run tested), ``instruction``,
    ``workspace_files`` (``PATH:DEST`` specs) and ``record`` (for ``run.json``).
    """
    picked = [(ref, snap) for ref in current if (snap := _pick_snapshot(since, ref, run_dir.name))]
    if not picked:
        raise ValueError(
            f"--since {since}: no prior run by that name, and no scanned commit by that ref, "
            "for this repository"
            if since
            else "--since: nothing is known about this repository yet "
            "(needs a git target and one prior run of it; run a full scan first)"
        )
    snaps = [snap for _, snap in picked]
    runs = sorted({snap["run"] for snap in snaps})
    lines = [
        f"This scan continues prior run(s) {', '.join(repr(run) for run in runs)} of the same "
        "target. The code has changed since; the changed files listed below are everything "
        "that differs.",
    ]
    shas: dict[str, str] = {}
    changed: set[str] = set()
    for ref, ref_snap in picked:
        shas[ref["source_path"]] = ref_snap["sha"]
        changed |= changed_files(ref["source_path"], ref_snap["sha"])
        note = " (uncommitted changes included)" if ref["dirty"] else ""
        if ref_snap.get("dirty"):
            note += " (the prior run also had uncommitted changes, so the baseline is approximate)"
        lines.append(
            f"- {ref['origin']}: {ref_snap.get('ref')} @ {ref_snap['sha'][:12]} -> "
            f"{ref['ref']} @ {ref['sha'][:12]}{note}"
        )
    # A gate that cites the deployment model is closed by a file in a context
    # repository, not in the code under test: a change there is the tripwire too.
    context_files: set[str] = set()
    for snap in snaps:
        for _, files in context_changed(snap.get("context_refs"), context or []):
            context_files.update(files or [])
    if context_files:
        lines.append(
            "- infrastructure context (not a target): "
            + ", ".join(sorted(context_files)[:_MAX_LISTED])
        )
    changed |= context_files

    findings = knowledge.prior_findings(snaps)
    lines.append("")
    if findings:
        lines.append(f"Prior findings ({len(findings)}):")
        lines.extend(_finding_line(f) for f in findings[:_MAX_LISTED])
        if len(findings) > _MAX_LISTED:
            lines.append(f"- ... ({len(findings) - _MAX_LISTED} more in the file below)")
    else:
        lines.append("No prior findings.")

    files = knowledge.seed(snaps, run_dir, changed)
    lines.extend(
        [
            "",
            "What carries over from the prior run:",
            "- Its coverage ledger and notes are already loaded (list_coverage, list_notes). "
            "An entry marked STALE names code that has changed and was reopened as "
            "needs_follow_up: re-test it and move it with update_coverage. An entry marked "
            "'Carried' was not re-tested in this run; leave it unless the changes affect it.",
            "- A prior finding whose code or endpoint is touched by the changes: re-test it. "
            "Report it again if it still reproduces; if it is fixed, say so in the final report.",
            "- A prior finding in unchanged code still stands. Do not spend budget re-deriving "
            "it or report it again, but do use it as a lead: check whether the new changes "
            "chain with it or widen its impact.",
            "- A human disposition (e.g. false_positive) is context, not a binding decision.",
        ]
    )
    if files:
        lines.append(
            "- Its records are in /workspace/prior-run/ (context, not a target). If "
            "threat_model.md is there, review it against the changes and save the updated "
            "model with save_threat_model instead of deriving one from scratch."
        )
    return {
        "shas": shas,
        "instruction": "\n".join(lines),
        "workspace_files": files,
        "record": {
            "snapshots": [
                {"origin": ref["origin"], "run": snap["run"], "sha": snap["sha"]}
                for ref, snap in picked
            ],
            # Prior findings this run is asked to re-test, with the commit it tests them at.
            "retest": knowledge.retest(snaps, changed, current, project),
            # Kept apart from the diff scope, which is code only (delta reads this).
            "context_changed": sorted(context_files),
        },
    }


def _changed_since_fn(current: list[dict[str, Any]]) -> Callable[[Any, str], list[str] | None]:
    """``(repo_id, sha) -> files changed since`` in that repository, or None when unknown."""
    by_repo = {str(ref["repo_id"]): ref for ref in current}

    def changed(repo_id: Any, sha: str) -> list[str] | None:
        ref = by_repo.get(str(repo_id))
        if ref is None:
            return None
        try:
            return sorted(changed_files(ref["source_path"], sha))
        except ValueError:  # commit gone: nothing can be shown to have changed
            return None

    return changed


def _branch_findings(
    current: list[dict[str, Any]],
    retest: set[str] | None,
    project: str | None,
    changed: Callable[[Any, str], list[str] | None],
) -> tuple[list[dict[str, Any]], dict[str, list[str]], list[str]]:
    """The project branch's open findings to re-test, files changed since each, and mounts."""
    index = knowledge.branch_findings(current, project)
    if not index:
        return [], {}, []
    prior = [
        f
        for f in knowledge._load(index, [])
        if isinstance(f, dict)
        and not f.get("remediated")
        and (retest is None or f.get("finding_fingerprint") in retest)
    ]
    changed_since: dict[str, list[str]] = {}
    for finding in prior:
        commits = finding.get("last_seen_commits")
        pairs = list(commits.items()) if isinstance(commits, dict) else []
        if finding.get("last_seen_commit"):
            pairs = [(finding.get("repo_id"), str(finding["last_seen_commit"]))]
        # A proof is aged against the commit it was made at, which a deployed_ref can
        # put outside the commits the finding was last seen at.
        pairs += [
            (finding.get("repo_id"), str(proof["commit"]))
            for proof in finding.get("proofs") or []
            if isinstance(proof, dict) and proof.get("commit")
        ]
        for repo_id, sha in pairs:
            if sha and sha not in changed_since and (files := changed(repo_id, sha)) is not None:
                changed_since[sha] = files
    specs = [f"{index.resolve()}:prior-findings/vulnerabilities.json"] if retest is None else []
    return prior, changed_since, specs


def load_context(  # noqa: PLR0912
    current: list[dict[str, Any]],
    run_dir: Path,
    retest: set[str] | None = None,
    project: str | None = None,
    context: list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """The project branch's knowledge documents and prior findings, for every scan of a git target.

    Mounts them under ``/workspace/knowledge/`` with the files changed since
    they were written, and asks the agent to keep them current: what it saves
    is written back by ``knowledge.update_branch``. The branch's consolidated
    findings ride along as leads to re-test; under ``--since``, which lists its
    own, ``retest`` names the ones it wants re-tested. Each finding to re-test
    gets an open coverage entry, whose verdict ``knowledge.consolidate`` reads to
    mark it remediated. Narrows nothing. Returns ``instruction``,
    ``workspace_files`` (``PATH:DEST`` specs), ``record`` and ``changed_since``
    (prior commit -> files changed since it).
    """
    if not current:
        return None
    knowledge.migrate()
    name = knowledge.project_name(current, project)
    lines = [
        f"Knowledge base for this target (project '{name}', branch "
        f"'{knowledge.branch_key(current)}'), kept between runs:"
    ]
    specs: list[str] = []
    record = []
    changed = _changed_since_fn(current)
    prior, changed_since, finding_specs = _branch_findings(current, retest, project, changed)
    specs.extend(finding_specs)
    known = knowledge.branch_knowledge(current, project)
    if not known:
        lines.append("- Nothing recorded yet.")
    else:
        docs = sorted(
            doc for doc in Path(known["dir"]).glob("*.md") if doc.name != knowledge.REPORT_NAME
        )
        specs.extend(f"{doc.resolve()}:knowledge/{doc.name}" for doc in docs)
        record.append({key: known.get(key) for key in ("branch", "run", "refs")})
        source = Path(known["dir"]).parent.parent.name
        lines.append(
            f"- /workspace/knowledge/ ({', '.join(doc.name for doc in docs)}), as of run "
            f"'{known.get('run')}' on '{known.get('branch')}'"
            + (f" of project '{source}'" if source != name else "")
            + "."
        )
        changed_files: set[str] | None = set()
        for ref in current:
            then = next(
                (r for r in known.get("refs") or [] if r.get("repo_id") == ref["repo_id"]), None
            )
            if then is None:
                lines.append(f"  {ref['origin']}: not covered by these documents.")
                continue
            files = changed(ref["repo_id"], str(then["sha"]))
            if files is None or changed_files is None:
                changed_files = None
            else:
                changed_files.update(files)
            if files is None:
                lines.append(
                    f"  {ref['origin']} @ {str(then['sha'])[:12]}: that commit is gone, so what "
                    "changed since is unknown."
                )
                continue
            shown = ", ".join(files[:_MAX_LISTED]) + (" ..." if len(files) > _MAX_LISTED else "")
            lines.append(
                f"  {ref['origin']} @ {str(then['sha'])[:12]}: files changed since "
                f"({len(files)}): {shown or 'none'}"
            )
        lines.extend(_context_lines(known, context or []))
        carried = knowledge.seed_endpoints(
            run_dir, Path(known["dir"]), f"run '{known.get('run')}'", changed_files
        )
        if carried:
            lines.append(
                f"  The endpoint inventory starts from that run's {carried} endpoint(s) "
                "(list_endpoints). One whose handler file changed since, or that was never "
                "confirmed, is marked unverified: confirm it against the code and the live "
                "target and record it again with record_endpoints, or remove it."
            )
    if specs:
        lines.extend(
            [
                "",
                "Read these documents before testing, to learn how the application works. They "
                "are context, not a target and not coverage: test everything in scope and "
                "report every finding you prove. They describe the commit named above, so "
                "check what they say against each changed file.",
            ]
        )
    knowledge.seed_retests(run_dir, prior)
    if prior and retest is None:
        lines.extend(["", f"Findings earlier runs filed on this branch ({len(prior)}):"])
        lines.extend(
            f"{_finding_line(f)} (last seen @ {str(f.get('last_seen_commit'))[:12]})"
            for f in prior[:_MAX_LISTED]
        )
        if len(prior) > _MAX_LISTED:
            lines.append(f"- ... ({len(prior) - _MAX_LISTED} more)")
        lines.append(
            "Their full reports are in /workspace/prior-findings/ (context, not a target). "
            "They are leads, not results: this scan's report must stand on its own. Re-test "
            "each one early. File it again if it still reproduces (it is recognised as the "
            "same finding); if it no longer does, say in the final report that it is fixed. "
            "Also check whether a new change chains with one or widens its impact, and do "
            "not let them narrow the scan: test everything else in scope as usual. A human "
            "disposition (e.g. false_positive) is context, not a binding decision."
        )
    if prior:
        lines.extend(
            [
                "",
                f"Each of the {len(prior)} earlier finding(s) to re-test has an open coverage "
                "entry (list_coverage: needs_follow_up, risk area 'prior finding: ...'). Close "
                "it with update_coverage once you have re-tested it:",
                "- reported: it still reproduces and you filed it again.",
                "- ruled_out: it is remediated. Use this only when both hold: a code change "
                "made since the commit it was last seen at fixes it, and it no longer "
                "reproduces. In evidence, name the changed file, say what the code does now "
                "that stops the attack, and say how you re-tested. This marks the finding "
                "remediated for later runs, and is checked against the files that changed.",
                "- no_issue_found: it no longer reproduces but no code change explains it. "
                "Say what you tried. Not reproducing is not the same as fixed, so the finding "
                "stays open for later runs.",
                "- blocked: it cannot be re-tested here (say what stops it).",
            ]
        )
    lines.extend(
        [
            "",
            "Keep the knowledge base current. What you save replaces the branch's document "
            "for later runs; a document you do not save is kept as it is. Save each one in "
            "full, revised from the existing document when there is one:",
            "- Threat model: save_threat_model.",
            '- Architecture: create_note with category "wiki" and title "architecture": '
            "purpose, components and what each is responsible for, request and data flows, "
            "data stores and external dependencies, and where authentication and "
            "authorization are enforced.",
            '- Inputs and outputs: a wiki note titled "input-output". For an API, each endpoint '
            "with its parameters and response format; for a CLI, its commands, flags, "
            "streams and exit codes; for another kind of program, the equivalent.",
            "- Endpoints: endpoints.md is generated from the endpoint inventory, so keep the "
            "inventory current with record_endpoints and remove_endpoints instead of writing "
            "a note for it. Every endpoint, with its auth requirement, inputs and outputs, "
            "belongs there; input-output is the narrative reference built on it.",
            "- Any other long-lived document: one wiki note each, titled by its name.",
        ]
    )
    return {
        "instruction": "\n".join(lines),
        "workspace_files": specs,
        "record": record,
        "changed_since": changed_since,
    }


def _finding_line(finding: dict[str, Any]) -> str:
    # Report text came from a model reading the target: keep each on one line.
    def clean(value: Any) -> str:
        return " ".join(str(value or "").split())[:200]

    where = [clean(finding.get("endpoint"))]
    locations = finding.get("code_locations")
    where.extend(
        clean(loc.get("file"))
        for loc in (locations if isinstance(locations, list) else [])[:3]
        if isinstance(loc, dict)
    )
    line = f"- [{clean(finding.get('severity'))}] {clean(finding.get('title'))}"
    if any(where):
        line += " — " + ", ".join(w for w in where if w)
    entry = get_entry(str(finding.get("finding_fingerprint") or "")) or {}
    if entry.get("first_seen_commit"):
        line += f" (first seen @ {clean(entry['first_seen_commit'])[:12]})"
    if entry.get("disposition"):
        line += f" (human disposition: {clean(entry['disposition'])})"
    return line


def drift_note(recorded: Any) -> str:
    """What changed in the sources since a run started, for the agent it resumes.

    ponytail: always measured from the run's first commit, so a second resume
    repeats the first one's list. Re-record source_refs per resume if that grates.
    """
    notes: list[str] = []
    for ref in recorded if isinstance(recorded, list) else []:
        if not isinstance(ref, dict) or not ref.get("sha"):
            continue
        path = str(ref.get("source_path") or "")
        if not Path(path).is_dir():
            continue
        label, sha = resolve_ref(path)
        if not sha or sha == ref["sha"]:
            continue
        diff = _git(path, "diff", "--name-only", str(ref["sha"]))
        files = diff.stdout.split("\n") if diff.returncode == 0 else []
        files = [f for f in files if f]
        notes.append(
            f"{ref.get('origin') or path}: {ref.get('ref')} @ {str(ref['sha'])[:12]} -> "
            f"{label} @ {sha[:12]}"
        )
        notes.extend(f"- {f}" for f in files[:_MAX_LISTED])
        if len(files) > _MAX_LISTED:
            notes.append(f"- ... ({len(files) - _MAX_LISTED} more files)")
    if not notes:
        return ""
    return "\n".join(
        [
            "The source code changed while this run was stopped. Changed files:",
            *notes,
            "Conclusions you reached about these files may be stale: re-check any finding or "
            "dismissed lead that touches them, and test the new code, before carrying on "
            "from where you left off.",
        ]
    )


def since_scope(local_sources: list[dict[str, Any]], shas: dict[str, str]) -> DiffScopeResult:
    """The diff scope for ``--since``: everything that differs from the prior commit.

    A plain tree diff against the working tree, not upstream's merge-base diff:
    it includes uncommitted edits and stays right when the branch was switched
    or rebased in between. Same result shape as ``resolve_diff_scope_context``.
    """
    scopes = []
    for source in local_sources:
        path = str(source.get("source_path") or "")
        sha = shas.get(path)
        if not sha:
            continue
        changed_files(path, sha)  # raises a clear error when the commit is gone
        diff = _run_git_command_raw(
            Path(path),
            ["diff", "--name-status", "-z", "--find-renames", "--find-copies", sha],
        )
        classified = _classify_diff_entries(_parse_name_status_z(diff.stdout))
        scopes.append(
            RepoDiffScope(
                source_path=path,
                workspace_subdir=source.get("workspace_subdir"),
                base_ref="prior run",
                merge_base=sha,
                added_files=classified["added_files"],
                modified_files=classified["modified_files"],
                renamed_files=classified["renamed_files"],
                deleted_files=classified["deleted_files"],
                analyzable_files=classified["analyzable_files"],
            )
        )
    instruction = build_diff_scope_instruction(scopes)
    metadata = {
        "active": True,
        "mode": "since",
        "repos": [scope.to_metadata() for scope in scopes],
        "total_repositories": len(scopes),
        "total_analyzable_files": sum(len(scope.analyzable_files) for scope in scopes),
        "total_deleted_files": sum(len(scope.deleted_files) for scope in scopes),
    }
    return DiffScopeResult(
        active=True, mode="since", instruction_block=instruction, metadata=metadata
    )


# --- Hooks: the only entry points upstream files call --------------------------


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--ref",
        type=str,
        metavar="REF",
        help=(
            "Branch, tag or commit of the code target to scan, instead of whatever is "
            "checked out. Resolved to a commit once and scanned from its own checkout; "
            "your working tree is left alone. The ref must already be fetched."
        ),
    )
    parser.add_argument(
        "--since",
        type=str,
        nargs="?",
        const="",
        metavar="RUN_OR_REF",
        help=(
            "Continue from a prior run of the same repository: scope the scan to what "
            "changed since the commit that run tested, with what it learned (coverage, "
            "notes, findings, threat model) carried over. Takes a run name or a scanned "
            "branch/tag/commit; without a value, the newest prior run. With --scope-mode "
            "full, carries the context without narrowing the scope. This is the default "
            "when the repository has a prior run; pass --fresh to opt out."
        ),
    )
    parser.add_argument(
        "--project",
        type=str,
        metavar="NAME",
        help=(
            "Name of the project this scan belongs to, for the knowledge base and the "
            "combined pentest report. Default: the set of repositories scanned together "
            "(e.g. 'api+apps'). Name it to keep scans of different repository sets in one "
            "project."
        ),
    )
    parser.add_argument(
        "--fresh",
        action="store_true",
        help=(
            "Do not continue from the newest prior run automatically: scan the whole "
            "target, with the branch's knowledge and findings as background only."
        ),
    )


def on_resume_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Validate ``--resume`` against our flags; derive the run for a bare headless one."""
    if args.ref or args.since is not None or getattr(args, "fresh", False):
        parser.error(
            "Cannot combine --resume with --ref/--since/--fresh: a resumed run keeps the "
            "source it started with. Start a new run with --since <run_name> instead."
        )
    if args.resume.strip() or not args.non_interactive:
        return
    # Nobody to ask, so derive it: the newest run that was interrupted. With none,
    # resume stays blank and upstream reports the error with the run list.
    unfinished = [
        run.run_name for run in list_run_summaries() if run.resumable and run.status != "completed"
    ]
    if unfinished:
        args.resume = unfinished[0]


def on_resume_loaded(args: argparse.Namespace, state: dict[str, Any]) -> None:
    """Tell a resumed agent what changed in the source, ahead of the user's new text."""
    drift = drift_note(state.get("source_refs"))
    if drift:
        extra = getattr(args, "user_explicit_instruction", None)
        args.user_explicit_instruction = f"{drift}\n\n{extra}" if extra else drift


def before_sources(args: argparse.Namespace) -> None:
    """Before the run's sources are collected: pin ``--ref`` and note each commit."""
    ref = getattr(args, "ref", None)
    if ref:
        materialize_ref(args.targets_info, ref, args.run_name)
    args.source_refs = source_refs(args.targets_info)


def after_persist(args: argparse.Namespace) -> None:
    """After upstream wrote ``run.json``: apply ``--since`` and add our keys to the record.

    Runs last so upstream's own preparation is untouched. In ``--since`` mode it
    replaces whatever diff scope upstream resolved, rebuilding the instruction
    from the user's own text.
    """
    run_dir = run_dir_for(args.run_name)
    record = read_run_record(run_dir)
    record["source_refs"] = args.source_refs
    project = getattr(args, "project", None)
    if project:
        record["project"] = project
    branch = knowledge.branch_knowledge(args.source_refs, project)
    context_now = context_refs(
        getattr(args, "local_sources", None) or [],
        knowledge._load(Path(branch["dir"]) / "deployment.json", {}) if branch else None,
    )
    if context_now:
        record["context_refs"] = context_now
    since = getattr(args, "since", None)
    # A re-scan continues the newest prior run by default (--fresh opts out).
    if (
        since is None
        and not getattr(args, "fresh", False)
        and any(_pick_snapshot("", ref, run_dir.name) for ref in args.source_refs)
    ):
        since = ""
    baseline = (
        load_baseline(since, args.source_refs, run_dir, project, context_now)
        if since is not None
        else None
    )
    context = load_context(
        args.source_refs,
        run_dir,
        set(baseline["record"]["retest"]) if baseline else None,
        project=project,
        context=context_now,
    )
    known = context["instruction"] if context else ""
    if baseline:
        blocks = [baseline["instruction"]]
        if args.scope_mode != "full":
            scope = since_scope(args.local_sources, baseline["shas"])
            args.diff_scope = scope.metadata
            blocks.append(scope.instruction_block)
        blocks.extend([known, getattr(args, "user_instruction", None) or ""])
        args.instruction = "\n\n".join(block for block in blocks if block)
        args.workspace_files = [
            *(getattr(args, "workspace_files", None) or []),
            *resolve_workspace_files(baseline["workspace_files"]),
        ]
        record.update(baseline=baseline["record"], diff_scope=args.diff_scope)
    elif context:
        args.instruction = "\n\n".join(
            block for block in (known, getattr(args, "instruction", None)) if block
        )
    if context:
        args.workspace_files = [
            *(getattr(args, "workspace_files", None) or []),
            *resolve_workspace_files(context["workspace_files"]),
        ]
        record.update(knowledge=context["record"], changed_since=context["changed_since"])
    if context or baseline:
        record.update(instruction=args.instruction, workspace_files=args.workspace_files)
    write_run_record(run_dir, record)
