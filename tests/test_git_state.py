"""--ref, --since and resume drift: the commit a run tested, and what changed since."""

from __future__ import annotations

import importlib
import json
import subprocess
import sys
from typing import TYPE_CHECKING

import pytest

from strix.interface import git_state
from strix.report import history, knowledge
from strix.report.state import ReportState


if TYPE_CHECKING:
    from pathlib import Path


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(history, "_STORE_DIR", tmp_path / "findings")
    monkeypatch.setattr(history, "_STORE_PATH", tmp_path / "findings" / "history.json")
    monkeypatch.setattr(knowledge, "_ROOT", tmp_path / "knowledge")
    path = tmp_path / "app"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    _git(path, "config", "user.email", "t@example.com")
    _git(path, "config", "user.name", "t")
    (path / "a.py").write_text("one\n")
    (path / "b.py").write_text("one\n")
    _git(path, "add", ".")
    _git(path, "commit", "-q", "-m", "first")
    return path


def _target(path: Path) -> list[dict]:
    return [
        {"type": "local_code", "details": {"target_path": str(path), "workspace_subdir": "app"}}
    ]


def _finished_run(tmp_path: Path, name: str, refs: list[dict]) -> Path:
    """A run that learned something, saved to the knowledge store like a real one."""
    run_dir = tmp_path / "strix_data/runs" / name
    state = run_dir / ".state"
    state.mkdir(parents=True)
    finding = {
        "title": "SQL injection\nin login",
        "severity": "high",
        "endpoint": "/login",
        "code_locations": [{"file": "a.py", "start_line": 1}],
    }
    history.record_finding(name, finding, refs[0]["sha"])
    (run_dir / "vulnerabilities.json").write_text(json.dumps([finding]))
    (state / "coverage.json").write_text(
        json.dumps(
            {
                "c1": {"surface": "a.py login()", "outcome": "ruled_out", "evidence": "param"},
                "c2": {"surface": "c.py upload", "outcome": "no_issue_found", "evidence": "ok"},
            }
        )
    )
    (state / "notes.json").write_text(json.dumps({"n1": {"title": "auth", "content": "in a.py"}}))
    (state / "threat_models.json").write_text(
        json.dumps({"app": {"target": "app", "content": "Overview: a login service."}})
    )
    record = {
        "run_name": name,
        "status": "completed",
        "start_time": "2026-11-01T00:00:00+00:00",
        "source_refs": refs,
    }
    knowledge.snapshot(run_dir, record, [finding])
    return run_dir


def test_findings_are_consolidated_per_branch(repo: Path, tmp_path: Path) -> None:
    refs = git_state.source_refs(_target(repo))
    finding = {"id": "v1", "title": "SQL injection", "severity": "high", "endpoint": "/login"}
    for name in ("r1", "r2"):
        run_dir = tmp_path / "strix_data/runs" / name
        (run_dir / "vulnerabilities").mkdir(parents=True)
        (run_dir / "vulnerabilities" / "v1.md").write_text(f"# from {name}\n")
        knowledge.consolidate(run_dir, {"source_refs": refs}, [dict(finding)])

    branch = tmp_path / "findings" / "projects" / "app" / "branches" / "main"
    (entry,) = json.loads((branch / "vulnerabilities.json").read_text())
    assert (entry["first_seen_run"], entry["last_seen_run"], entry["runs"]) == (
        "r1",
        "r2",
        ["r1", "r2"],
    )
    fp = entry["finding_fingerprint"]
    assert (branch / "vulnerabilities" / f"{fp}.md").read_text() == "# from r2\n"

    # Any later scan of the repository gets them as leads, even on a new branch and
    # without --since (which carries its own).
    _git(repo, "checkout", "-q", "-b", "feat")
    now = git_state.source_refs(_target(repo))
    (repo / "a.py").write_text("fixed\n")
    r3 = tmp_path / "strix_data/runs" / "r3"
    context = git_state.load_context(now, r3)
    assert "[high] SQL injection — /login" in context["instruction"]
    assert context["workspace_files"][0].endswith(
        "vulnerabilities.json:prior-findings/vulnerabilities.json"
    )
    assert "SQL injection" not in git_state.load_context(now, r3, set())["instruction"]

    # The new branch got its own copy: what it fixes is not fixed on main.
    main, branch = branch, branch.parent / "feat"
    # Remediated takes both: the agent's ruled_out verdict, and a changed file it names.
    record = {"source_refs": now, "changed_since": context["changed_since"]}
    ledger = r3 / ".state" / "coverage.json"
    coverage = json.loads(ledger.read_text())
    (verdict,) = coverage.values()
    assert (verdict["outcome"], verdict["prior_finding"]) == ("needs_follow_up", fp)
    verdict.update(outcome="ruled_out", evidence="No longer reproduces.")
    ledger.write_text(json.dumps(coverage))
    knowledge.consolidate(r3, record, [])
    assert "remediated" not in json.loads((branch / "vulnerabilities.json").read_text())[0]
    verdict["evidence"] = "a.py now binds the parameter; the payload no longer reproduces."
    ledger.write_text(json.dumps(coverage))
    knowledge.consolidate(r3, record, [])
    fixed = json.loads((branch / "vulnerabilities.json").read_text())[0]["remediated"]
    assert (fixed["run"], fixed["files"]) == ("r3", ["a.py"])
    assert "SQL injection" not in git_state.load_context(now, r3)["instruction"]
    assert "remediated" not in json.loads((main / "vulnerabilities.json").read_text())[0]
    run_dir, refs = r3, now

    # A report only one run ever filed goes when that run deletes it.
    other = {**finding, "id": "v2", "title": "XSS", "endpoint": "/q"}
    knowledge.consolidate(run_dir, {"source_refs": refs}, [dict(finding), other])
    knowledge.consolidate(run_dir, {"source_refs": refs}, [dict(finding)])
    assert len(json.loads((branch / "vulnerabilities.json").read_text())) == 1


def test_a_finding_refiled_with_a_drifted_cwe_and_endpoint_stays_one_entry(
    repo: Path, tmp_path: Path
) -> None:
    """The fingerprint hashes CWE and endpoint; a re-filing run that words either
    differently must not make the branch report carry the finding twice."""
    refs = git_state.source_refs(_target(repo))
    base = {"title": "Prometheus /metrics endpoint served unauthenticated", "severity": "medium"}
    filings = {
        "r1": {**base, "id": "v8", "cwe": "CWE-538", "endpoint": "/metrics", "timestamp": "1"},
        "r2": {**base, "id": "v8", "cwe": "CWE-200", "severity": "high", "timestamp": "2"},
    }
    for name, finding in filings.items():
        run_dir = tmp_path / "strix_data/runs" / name
        (run_dir / "vulnerabilities").mkdir(parents=True)
        (run_dir / "vulnerabilities" / "v8.md").write_text(f"# from {name}\n")
        knowledge.consolidate(run_dir, {"source_refs": refs}, [dict(finding)])
    # Every save consolidates again; the merged finding must stay merged.
    r2 = tmp_path / "strix_data/runs" / "r2"
    knowledge.consolidate(r2, {"source_refs": refs}, [dict(filings["r2"])])
    # One run's own pair is never merged here: its dedupe kept them apart.
    other = {**base, "id": "v9", "cwe": "CWE-79", "timestamp": "3"}
    knowledge.consolidate(r2, {"source_refs": refs}, [dict(filings["r2"]), other])

    branch = tmp_path / "findings" / "projects" / "app" / "branches" / "main"
    entries = json.loads((branch / "vulnerabilities.json").read_text())
    assert len(entries) == 2
    merged = next(e for e in entries if e["id"] == "v8")
    first_fp = history.fingerprint(filings["r1"])
    assert merged["finding_fingerprint"] == first_fp
    assert merged["aliases"] == [history.fingerprint(filings["r2"])]
    assert (merged["first_seen_run"], merged["runs"]) == ("r1", ["r1", "r2"])
    assert merged["severity"] == "high"  # the later report's content wins
    assert (branch / "vulnerabilities" / f"{first_fp}.md").read_text() == "# from r2\n"


def test_ref_scans_a_branch_from_its_own_checkout(repo: Path, tmp_path: Path) -> None:
    first = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "-b", "feature")
    (repo / "a.py").write_text("two\n")
    _git(repo, "commit", "-qam", "second")

    targets = _target(repo)
    git_state.materialize_ref(targets, "main", "run-1")

    details = targets[0]["details"]
    pinned = tmp_path / "strix_data/runs" / "run-1" / "sources" / "app"
    assert details["target_path"] == str(pinned)
    assert (pinned / "a.py").read_text() == "one\n"
    assert (repo / "a.py").read_text() == "two\n"  # the working tree is untouched
    assert _git(repo, "rev-parse", "--abbrev-ref", "HEAD") == "feature"
    (ref,) = git_state.source_refs(targets)
    assert (ref["origin"], ref["ref"], ref["sha"], ref["dirty"]) == (
        str(repo),
        "main",
        first,
        False,
    )

    with pytest.raises(ValueError, match="no such branch"):
        git_state.materialize_ref(_target(repo), "nope", "run-2")


def test_since_seeds_the_new_run_and_reopens_what_the_changes_touch(
    repo: Path, tmp_path: Path
) -> None:
    old_refs = git_state.source_refs(_target(repo))
    _finished_run(tmp_path, "run-old", old_refs)
    # Changes land on another branch plus an uncommitted edit: both must show up.
    _git(repo, "checkout", "-q", "-b", "next")
    (repo / "a.py").write_text("two\n")
    _git(repo, "commit", "-qam", "second")
    (repo / "b.py").write_text("dirty\n")

    current = git_state.source_refs(_target(repo))
    assert current[0]["repo_id"] == old_refs[0]["repo_id"]
    run_dir = tmp_path / "strix_data/runs" / "run-new"
    baseline = git_state.load_baseline("", current, run_dir)

    assert baseline["shas"] == {str(repo): old_refs[0]["sha"]}
    assert baseline["record"]["snapshots"] == [
        {"origin": str(repo), "run": "run-old", "sha": old_refs[0]["sha"]}
    ]
    first_seen = f"(first seen @ {old_refs[0]['sha'][:12]})"
    assert (
        f"- [high] SQL injection in login — /login, a.py {first_seen}" in (baseline["instruction"])
    )
    assert [spec.rsplit(":", 1)[1] for spec in baseline["workspace_files"]] == [
        "prior-run/run-old/vulnerabilities.json",
        "prior-run/threat_model.md",
    ]
    assert "a login service" in (run_dir / "prior" / "threat_model.md").read_text()

    # a.py changed, so what was concluded about it is reopened; c.py did not.
    coverage = json.loads((run_dir / ".state" / "coverage.json").read_text())
    assert coverage["c1"]["outcome"] == "needs_follow_up"
    assert coverage["c1"]["evidence"].startswith("[STALE: a.py changed since run 'run-old'")
    assert coverage["c2"]["outcome"] == "no_issue_found"
    assert coverage["c2"]["evidence"].startswith("[Carried from run 'run-old'")
    notes = json.loads((run_dir / ".state" / "notes.json").read_text())
    assert notes["n1"]["tags"] == ["prior-run", "stale"]

    scope = git_state.since_scope(
        [{"source_path": str(repo), "workspace_subdir": "app"}], baseline["shas"]
    )
    assert scope.metadata["repos"][0]["modified_files"] == ["a.py", "b.py"]

    # The new run completes without filing the a.py finding again.
    ((fp, sha),) = baseline["record"]["retest"].items()
    assert sha == current[0]["sha"]
    record = {
        "run_name": "run-new",
        "status": "completed",
        "source_refs": current,
        "baseline": baseline["record"],
    }
    knowledge.snapshot(run_dir, record, [])
    entry = history.get_entry(fp)
    assert entry["first_seen_commit"] == old_refs[0]["sha"]
    assert entry["not_reproduced"] == {"run": "run-new", "commit": current[0]["sha"]}


def test_since_takes_a_run_name_or_a_scanned_ref(repo: Path, tmp_path: Path) -> None:
    refs = git_state.source_refs(_target(repo))
    _finished_run(tmp_path, "run-old", refs)
    run_dir = tmp_path / "strix_data/runs" / "run-new"

    for since in ("run-old", "main", refs[0]["sha"][:10]):
        (snap,) = git_state.load_baseline(since, refs, run_dir)["record"]["snapshots"]
        assert snap["sha"] == refs[0]["sha"]
    with pytest.raises(ValueError, match="no prior run by that name"):
        git_state.load_baseline("missing", refs, run_dir)


def test_since_over_two_repositories_merges_what_each_prior_run_learned(
    repo: Path, tmp_path: Path
) -> None:
    other = tmp_path / "lib"
    other.mkdir()
    _git(other, "init", "-q", "-b", "main")
    _git(other, "config", "user.email", "t@example.com")
    _git(other, "config", "user.name", "t")
    (other / "z.py").write_text("one\n")
    _git(other, "add", ".")
    _git(other, "commit", "-q", "-m", "first")
    targets = [
        *_target(repo),
        {"type": "local_code", "details": {"target_path": str(other), "workspace_subdir": "lib"}},
    ]
    app_ref, lib_ref = git_state.source_refs(targets)
    # Each repository was last scanned by a different run; both minted coverage id "c1".
    _finished_run(tmp_path, "run-app", [app_ref])
    lib_run = tmp_path / "strix_data/runs" / "run-lib"
    (lib_run / ".state").mkdir(parents=True)
    (lib_run / ".state" / "coverage.json").write_text(
        json.dumps({"c1": {"surface": "z.py parse()", "outcome": "ruled_out", "evidence": "x"}})
    )
    knowledge.snapshot(
        lib_run,
        {
            "run_name": "run-lib",
            "status": "completed",
            "start_time": "2026-11-02T00:00:00+00:00",
            "source_refs": [lib_ref],
        },
        [],
    )
    (other / "z.py").write_text("two\n")
    _git(other, "commit", "-qam", "second")

    current = git_state.source_refs(targets)
    run_dir = tmp_path / "strix_data/runs" / "run-new"
    baseline = git_state.load_baseline("", current, run_dir)

    assert baseline["shas"] == {str(repo): app_ref["sha"], str(other): lib_ref["sha"]}
    coverage = json.loads((run_dir / ".state" / "coverage.json").read_text())
    by_surface = {entry["surface"]: entry for entry in coverage.values()}
    assert len(coverage) == 3  # the colliding "c1" ids both survive
    assert by_surface["z.py parse()"]["outcome"] == "needs_follow_up"
    assert "run 'run-lib'" in by_surface["z.py parse()"]["evidence"]
    assert by_surface["a.py login()"]["evidence"].startswith("[Carried from run 'run-app'")

    # A finding is stamped with the commit of the repository that holds its code.
    in_lib = {"code_locations": [{"file": "z.py"}]}
    in_app = {"code_locations": [{"file": "app/a.py"}]}
    assert knowledge.commit_for(in_lib, current) == current[1]["sha"]
    assert knowledge.commit_for(in_app, current) == current[0]["sha"]
    assert knowledge.commit_for({"target": "https://example.com"}, current) is None


def test_resume_reports_source_drift_only_when_the_commit_moved(repo: Path) -> None:
    recorded = git_state.source_refs(_target(repo))
    assert git_state.drift_note(recorded) == ""

    (repo / "b.py").write_text("two\n")
    _git(repo, "commit", "-qam", "second")

    note = git_state.drift_note(recorded)
    assert "changed while this run was stopped" in note
    assert "- b.py" in note
    assert "- a.py" not in note


def test_hooks_are_wired_into_the_cli(
    repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The fork's whole footprint in upstream files is a handful of hook lines.

    This drives the real CLI path through every one of them, so a merge from
    upstream that drops a hook fails here instead of silently losing a feature.
    """
    cli_main = importlib.import_module("strix.interface.main")

    def prepare(*argv: str) -> dict:
        monkeypatch.setattr(sys, "argv", ["strix", "-n", *argv])
        args = cli_main.parse_arguments()  # add_arguments
        cli_main.prepare_run(args)  # before_sources, after_persist
        return json.loads((tmp_path / "strix_data/runs" / args.run_name / "run.json").read_text())

    first = prepare("-t", str(repo))
    assert first["source_refs"][0]["ref"] == "main"
    run_dir = tmp_path / "strix_data/runs" / first["run_name"]
    (run_dir / ".state").mkdir(exist_ok=True)
    (run_dir / ".state" / "notes.json").write_text(
        json.dumps(
            {
                "n": {"title": "t", "content": "c"},
                "w": {"title": "Architecture", "content": "how it works", "category": "wiki"},
            }
        )
    )
    state = ReportState(first["run_name"])
    state.hydrate_from_run_dir()
    state.save_run_data(status="completed")  # knowledge.on_save

    _git(repo, "checkout", "-q", "-b", "feat")
    (repo / "a.py").write_text("two\n")
    _git(repo, "commit", "-qam", "second")
    _git(repo, "checkout", "-q", "main")

    # The branch's documents: written on save, read by the next scan of any branch.
    branch = tmp_path / "knowledge" / "projects" / "app" / "branches" / "main"
    assert (branch / "architecture.md").read_text() == "how it works\n"
    plain = prepare("-t", str(repo), "--ref", "feat", "--fresh", "--instruction", "check auth")
    assert plain["knowledge"][0]["run"] == first["run_name"]
    assert "files changed since (1): a.py" in plain["instruction"]
    assert plain["instruction"].endswith("check auth")
    assert plain["workspace_files"][0]["workspace_path"] == "/workspace/knowledge/architecture.md"
    assert "baseline" not in plain

    # A re-scan with no flag continues the newest prior run, same as a bare --since.
    second = prepare("-t", str(repo), "--ref", "feat", "--instruction", "check auth")
    assert second["source_refs"][0]["ref"] == "feat"
    assert second["baseline"]["snapshots"][0]["run"] == first["run_name"]
    assert second["diff_scope"]["repos"][0]["modified_files"] == ["a.py"]
    assert second["instruction"].startswith("This scan continues prior run")
    assert second["instruction"].endswith("check auth")

    # An interrupted run is never a baseline: the next scan is not diff-scoped to it.
    state.run_record["status"] = "interrupted"
    state.save_run_data()
    third = prepare("-t", str(repo), "--ref", "feat", "--instruction", "check auth")
    assert "baseline" not in third

    # on_resume_args (derives the run) and on_resume_loaded (drift note).
    (run_dir / ".state" / "agents.json").write_text("{}")
    (repo / "b.py").write_text("two\n")
    _git(repo, "commit", "-qam", "third")
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "--resume"])
    resumed = cli_main.parse_arguments()
    assert resumed.resume == first["run_name"]
    assert "- b.py" in resumed.user_explicit_instruction


def test_threat_model_doc_keeps_one_title_when_the_agent_wrote_one(tmp_path: Path) -> None:
    (tmp_path / "threat_models.json").write_text(
        json.dumps({"t": {"target": "app", "content": "# Threat model: app\n\n## Overview\nx"}})
    )
    doc = knowledge._threat_model_markdown(tmp_path, "run 'r1'")
    assert doc.count("\n# ") + doc.startswith("# ") == 1
    assert doc.startswith("# Threat model: app\n\n_From run 'r1'._\n")


def test_carried_inventory_folds_payload_paths(tmp_path: Path) -> None:
    known = tmp_path / "known"
    known.mkdir()
    (known / "endpoints.json").write_text(
        json.dumps(
            [
                {"method": "GET", "path": "/rest/track-order/:id", "source": "static"},
                {"method": "GET", "path": "/rest/track-order/1%27%3b", "source": "observed"},
                {"method": "GET", "path": "/ftp/a.md%00", "source": "observed"},
            ]
        )
    )
    run_dir = tmp_path / "run"
    assert knowledge.seed_endpoints(run_dir, known, "r0", set()) == 2
    carried = json.loads((run_dir / ".state" / "endpoints.json").read_text())
    ftp = next(e for e in carried.values() if e["path"].startswith("/ftp"))
    assert (ftp["path"], ftp["origin"]) == ("/ftp/:id", "observed")


def test_a_refiled_finding_under_a_drifted_fingerprint_is_not_stamped_not_reproduced(
    repo: Path, tmp_path: Path
) -> None:
    refs = git_state.source_refs(_target(repo))
    title = "Prometheus /metrics endpoint served unauthenticated"
    old = {"id": "v8", "title": title, "cwe": "CWE-538", "endpoint": "/metrics"}
    history.record_finding("r1", old, refs[0]["sha"])
    knowledge.consolidate(tmp_path / "strix_data/runs/r1", {"source_refs": refs}, [dict(old)])
    fp = old["finding_fingerprint"]
    refiled = {"id": "v8", "title": title, "cwe": "CWE-200"}
    record = {"source_refs": refs, "run_name": "r2", "baseline": {"retest": {fp: "abc"}}}

    knowledge._stamp_not_reproduced(record, [refiled])
    assert "not_reproduced" not in history.get_entry(fp)
    knowledge._stamp_not_reproduced(record, [])
    assert history.get_entry(fp)["not_reproduced"]["run"] == "r2"
