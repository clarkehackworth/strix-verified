"""The knowledge store keyed by project: what is stored once, found again, and migrated."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.viewer import transcript
from strix.report import history, knowledge, knowledge_migrate, project_report


if TYPE_CHECKING:
    from pathlib import Path


API, APPS = "a" * 16, "b" * 16
SHA_API, SHA_APPS = "1" * 40, "2" * 40


@pytest.fixture(autouse=True)
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(history, "_STORE_DIR", tmp_path / "findings")
    monkeypatch.setattr(history, "_STORE_PATH", tmp_path / "findings" / "history.json")
    monkeypatch.setattr(knowledge, "_ROOT", tmp_path / "knowledge")
    return tmp_path


def _ref(repo_id: str, sha: str, name: str, branch: str = "main") -> dict[str, Any]:
    return {
        "repo_id": repo_id,
        "sha": sha,
        "ref": branch,
        "origin": f"/src/{name}",
        "source_path": f"/src/{name}",
        "workspace_subdir": name,
    }


def _run(
    tmp_path: Path,
    name: str,
    refs: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    *,
    start: str = "2026-11-01T00:00:00+00:00",
    project: str | None = None,
    wiki: str = "how it works",
) -> tuple[Path, dict[str, Any]]:
    """A finished run, saved to the store the way ``ReportState.save_run_data`` does."""
    run_dir = tmp_path / "strix_data/runs" / name
    state = run_dir / ".state"
    state.mkdir(parents=True)
    (run_dir / "vulnerabilities").mkdir()
    for finding in findings:
        history.record_finding(name, finding, None)
        (run_dir / "vulnerabilities" / f"{finding['id']}.md").write_text(f"# {finding['title']}\n")
    (run_dir / "vulnerabilities.json").write_text(json.dumps(findings))
    (state / "notes.json").write_text(
        json.dumps({"w": {"title": "Architecture", "content": wiki, "category": "wiki"}})
    )
    (state / "coverage.json").write_text(
        json.dumps({"c1": {"surface": "/graphql", "outcome": "needs_follow_up", "risk_area": "x"}})
    )
    record = {
        "run_name": name,
        "status": "completed",
        "start_time": start,
        "source_refs": refs,
        **({"project": project} if project else {}),
    }
    (run_dir / "run.json").write_text(json.dumps(record))
    knowledge.on_save(run_dir, record, findings)
    return run_dir, record


def _finding(fid: str, title: str, **extra: Any) -> dict[str, Any]:
    return {"id": fid, "title": title, "severity": "medium", "endpoint": f"/{fid}", **extra}


def test_a_multi_repo_run_is_stored_once_with_every_finding(tmp_path: Path) -> None:
    refs = [_ref(API, SHA_API, "api"), _ref(APPS, SHA_APPS, "apps")]
    in_api = _finding("v1", "IDOR", code_locations=[{"file": "api/views.py"}])
    live = _finding("v2", "CORS reflects any origin", target="http://app.local/")
    run_dir, record = _run(tmp_path, "r1", refs, [in_api, live])

    project = tmp_path / "knowledge" / "projects" / "api+apps"
    assert json.loads((project / "project.json").read_text())["repo_ids"] == [API, APPS]
    assert sorted(p.name for p in (tmp_path / "knowledge").iterdir()) == ["projects"]
    branch = project / "branches" / "main"
    assert (branch / "architecture.md").read_text() == "how it works\n"
    meta = json.loads((project / "runs" / "r1" / "meta.json").read_text())
    assert [r["sha"] for r in meta["refs"]] == [SHA_API, SHA_APPS]

    stored = json.loads(
        (tmp_path / "findings/projects/api+apps/branches/main/vulnerabilities.json").read_text()
    )
    by_title = {f["title"]: f for f in stored}
    # The live finding belongs to no one repository: kept, with every commit scanned.
    assert by_title["IDOR"]["repo_id"] == API
    assert by_title["IDOR"]["last_seen_commit"] == SHA_API
    assert by_title["CORS reflects any origin"]["repo_id"] is None
    assert by_title["CORS reflects any origin"]["last_seen_commits"] == {
        API: SHA_API,
        APPS: SHA_APPS,
    }

    report = (branch / knowledge.REPORT_NAME).read_text()
    assert report.startswith("# Penetration Test Report: api+apps")
    assert "## Open findings (2)" in report
    assert "CORS reflects any origin" in report and "live target" in report
    assert "repository `api`" in report

    # The viewer shows the project's documents, the report first.
    knowledge_view = transcript.read_knowledge(run_dir)
    assert knowledge_view["project"] == "api+apps"
    assert [d["name"] for d in knowledge_view["docs"]] == [knowledge.REPORT_NAME, "architecture.md"]

    # --since finds the run from either repository, at that repository's commit.
    assert [(s["run"], s["sha"]) for s in knowledge.snapshots(APPS)] == [("r1", SHA_APPS)]
    assert knowledge.baseline_snapshots(
        {**record, "baseline": {"snapshots": [{"run": "r1", "sha": SHA_API}]}}
    )[0]["dir"] == str(project / "runs" / "r1")


def test_a_scan_of_one_repository_starts_from_the_project_it_was_part_of(
    tmp_path: Path,
) -> None:
    both = [_ref(API, SHA_API, "api"), _ref(APPS, SHA_APPS, "apps")]
    in_api = _finding("v1", "IDOR", code_locations=[{"file": "api/views.py"}])
    in_apps = _finding("v2", "DOM XSS", code_locations=[{"file": "apps/page.tsx"}])
    live = _finding("v3", "CORS reflects any origin")
    _run(tmp_path, "r1", both, [in_api, in_apps, live])

    alone = [_ref(API, SHA_API, "api")]
    known = knowledge.branch_knowledge(alone)
    assert known is not None and known["dir"].endswith("projects/api+apps/branches/main")
    assert knowledge.project_name(alone) == "api"

    # Its own findings store starts from the project's, without the other repository's.
    index = knowledge.branch_findings(alone)
    assert index is not None and "projects/api/" in str(index)
    titles = {f["title"] for f in json.loads(index.read_text())}
    assert titles == {"IDOR", "CORS reflects any origin"}


def test_a_named_project_collects_different_repository_sets(tmp_path: Path) -> None:
    _run(tmp_path, "r1", [_ref(API, SHA_API, "api")], [], project="Monarch")
    _run(tmp_path, "r2", [_ref(APPS, SHA_APPS, "apps")], [], project="Monarch")
    project = json.loads((tmp_path / "knowledge/projects/monarch/project.json").read_text())
    assert project["repo_ids"] == [API, APPS]
    assert project["named"] is True
    # A scan of the same repositories without --project does not land in a named project.
    assert knowledge.project_name([_ref(API, SHA_API, "api")]) == "api"


def test_branch_key_names_each_repository_when_their_branches_differ() -> None:
    same = [_ref(API, SHA_API, "api", "main"), _ref(APPS, SHA_APPS, "apps", "main")]
    mixed = [_ref(API, SHA_API, "api", "feat/x"), _ref(APPS, SHA_APPS, "apps", "main")]
    assert knowledge.branch_key(same) == "main"
    assert knowledge.branch_key(mixed) == "api@feat/x+apps@main"
    assert knowledge.branch_dir(mixed).name == "api%40feat%2Fx%2Bapps%40main"


def test_project_names_never_collide(tmp_path: Path) -> None:
    _run(tmp_path, "r1", [_ref(API, SHA_API, "api")], [])
    other = [_ref("c" * 16, SHA_API, "api")]
    assert knowledge.project_name(other).startswith("api-")


def test_report_groups_findings_by_status() -> None:
    def row(title: str, **extra: Any) -> dict[str, Any]:
        finding = _finding(title, title, **extra)
        fp = history.fingerprint(finding)
        history.record_finding("r1", finding, None)
        return {**finding, "finding_fingerprint": fp, "first_seen_run": "r1", "runs": ["r1"]}

    rows = [
        row("open-one", severity="high"),
        row("refuted-one", validation={"verdict": "refuted"}),
        row("fixed-one", remediated={"run": "r2", "files": ["a.py"]}),
        row("accepted-one"),
    ]
    history.set_disposition(rows[3]["finding_fingerprint"], "risk_accepted", "by design")
    text = project_report.render(
        project={"name": "p", "repos": []}, branch="main", findings=rows, runs=[]
    )
    assert "## Open findings (1)" in text
    assert "## Refuted by validation (1)" in text
    assert "## Remediated (1)" in text
    assert "| medium | fixed-one | `r2` | `a.py` |" in text
    assert "| medium | accepted-one | risk_accepted | by design |" in text
    assert "| **Total** | 1 | 1 | 1 | 1 |" in text


def _legacy_store(tmp_path: Path) -> None:
    """A store as the per-repository layout left it, for one run over two repositories."""
    run_dir = tmp_path / "strix_data/runs/old"
    run_dir.mkdir(parents=True)
    refs = [_ref(API, SHA_API, "api"), _ref(APPS, SHA_APPS, "apps")]
    (run_dir / "run.json").write_text(
        json.dumps({"run_name": "old", "status": "completed", "source_refs": refs})
    )
    in_api = _finding("v1", "IDOR", code_locations=[{"file": "api/views.py"}])
    live = _finding("v2", "CORS reflects any origin")
    for ref in refs:
        snap = tmp_path / "knowledge" / ref["repo_id"] / ref["sha"] / "old"
        snap.mkdir(parents=True)
        (snap / "vulnerabilities.json").write_text(json.dumps([in_api, live]))
        meta = {
            "run": "old",
            "run_dir": str(run_dir),
            "sha": ref["sha"],
            "ref": "main",
            "origin": ref["origin"],
            "status": "completed",
            "start_time": "2026-10-01T00:00:00+00:00",
        }
        (snap / "meta.json").write_text(json.dumps(meta))
        branch = tmp_path / "knowledge" / ref["repo_id"] / "branches" / "main"
        branch.mkdir(parents=True)
        (branch / "threat_model.md").write_text("the model\n")
        (branch / "branch.json").write_text(
            json.dumps({"branch": "main", "sha": ref["sha"], "run": "old", "updated": "2026"})
        )
    # The old split kept only the finding tied to one repository, and knew it was fixed.
    old = tmp_path / "findings" / API / "branches" / "main"
    old.mkdir(parents=True)
    fixed = {
        **in_api,
        "finding_fingerprint": history.fingerprint(in_api),
        "last_seen_run": "old",
        "remediated": {"run": "gone", "files": ["api/views.py"]},
    }
    (old / "vulnerabilities.json").write_text(json.dumps([fixed]))


def test_migration_moves_the_old_layout_into_projects(tmp_path: Path) -> None:
    _legacy_store(tmp_path)

    assert knowledge_migrate.migrate() is True

    project = tmp_path / "knowledge" / "projects" / "api+apps"
    assert (project / "runs" / "old" / "meta.json").is_file()
    assert (project / "branches" / "main" / "threat_model.md").read_text() == "the model\n"
    assert (project / "branches" / "main" / knowledge.REPORT_NAME).is_file()
    stored = json.loads(
        (tmp_path / "findings/projects/api+apps/branches/main/vulnerabilities.json").read_text()
    )
    by_title = {f["title"]: f for f in stored}
    # The finding the old split dropped is recovered; the old fix mark is kept.
    assert set(by_title) == {"IDOR", "CORS reflects any origin"}
    assert by_title["IDOR"]["remediated"]["run"] == "gone"
    # The old folders are kept aside, not deleted, and it runs once.
    assert sorted(p.name for p in (tmp_path / "knowledge" / "_legacy").iterdir()) == [API, APPS]
    assert (tmp_path / "findings" / "_legacy" / API).is_dir()
    assert not (tmp_path / "knowledge" / API).exists()
    assert knowledge_migrate.migrate() is False


def test_migration_is_a_no_op_on_a_new_store(tmp_path: Path) -> None:
    assert knowledge_migrate.migrate() is False
    assert not (tmp_path / "knowledge").exists()


def test_the_first_lookup_after_an_upgrade_sees_the_old_runs(tmp_path: Path) -> None:
    """``--since RUN`` is the first thing a scan reads; it must not find an empty store."""
    _legacy_store(tmp_path)
    assert [(s["run"], s["sha"]) for s in knowledge.snapshots(API)] == [("old", SHA_API)]
    assert knowledge.branch_knowledge([_ref(APPS, SHA_APPS, "apps")]) is not None
