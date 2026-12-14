from __future__ import annotations

import json
import subprocess
import sys
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

from strix.core.paths import run_dir_for, runtime_state_dir
from strix.interface import cli_args, git_state, pr_scope, scan_setup
from strix.report.writer import read_run_record


if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize("reference", ["org/api#1", "org-name/repo.name#123"])
def test_parse_reference(reference: str) -> None:
    assert pr_scope.parse_reference(reference) == reference


@pytest.mark.parametrize(
    "reference", ["#1", "org/api", "org/api#0", "org/api#1;whoami", "../api#1"]
)
def test_reject_invalid_reference(reference: str) -> None:
    with pytest.raises(ValueError, match="owner/repo#number"):
        pr_scope.parse_reference(reference)


def test_read_grouped_file_and_deduplicate(tmp_path: Path) -> None:
    path = tmp_path / "prs.txt"
    path.write_text("# Uploads\norg/api#1\n\n# Historical context\norg/apps#2\norg/api#1\n")
    assert pr_scope.read_references(["org/api#1"], [str(path)]) == [
        {"reference": "org/api#1", "group": "Uploads"},
        {"reference": "org/apps#2", "group": "Historical context"},
    ]


@pytest.mark.parametrize(
    "remote",
    [
        "git@github.com:Org/api.git",
        "https://github.com/Org/api.git",
        "ssh://git@github.com/Org/api",
    ],
)
def test_remote_identity(remote: str) -> None:
    assert pr_scope.github_repository(remote) == "org/api"


def test_reject_non_github_remote() -> None:
    assert pr_scope.github_repository("https://example.com/org/api.git") is None


@pytest.fixture
def resolved_scope(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict:
    def git(path: str, *args: str) -> str:
        assert path == str(tmp_path)
        if args[:2] == ("config", "--get-regexp"):
            return "remote.origin.url git@github.com:org/api.git"
        if args == ("rev-parse", "--show-toplevel"):
            return str(tmp_path)
        if args == ("rev-parse", "HEAD"):
            return "abc123"
        if args == ("status", "--porcelain"):
            return " M upload.py"
        raise AssertionError(args)

    def gh(endpoint: str, *, paginate: bool = False) -> dict | list:
        if paginate:
            assert endpoint.endswith("/files?per_page=100")
            return [[{"filename": "upload.py", "status": "renamed", "previous_filename": "old.py"}]]
        return {
            "number": 1,
            "title": "Uploads",
            "state": "closed",
            "merged_at": None,
            "merge_commit_sha": None,
            "head": {"sha": "pr123"},
            "changed_files": 1,
        }

    monkeypatch.setattr(pr_scope, "_git", git)
    monkeypatch.setattr(pr_scope, "_gh", gh)
    targets = [
        {"type": "local_code", "details": {"target_path": str(tmp_path), "workspace_subdir": "api"}}
    ]
    return pr_scope.resolve_scope([{"reference": "org/api#1", "group": "Historical"}], targets)


def test_scope_records_current_source_and_unmerged_history(resolved_scope: dict) -> None:
    assert resolved_scope["repositories"][0]["head"] == "abc123"
    assert resolved_scope["repositories"][0]["dirty"] is True
    pr = resolved_scope["pull_requests"][0]
    assert pr["merged_at"] is None
    assert pr["head_sha"] == "pr123"
    assert pr["files"][0]["previous_filename"] == "old.py"
    instruction = pr_scope.build_instruction(resolved_scope)
    assert "current implementation" in instruction
    assert "not a historical diff review" in instruction
    assert "untrusted" in instruction
    assert "old.py" in instruction


def test_mirror_mapping(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def git(path: str, *args: str) -> str:
        if args[:2] == ("config", "--get-regexp"):
            return "remote.mcp.url http://host.docker.internal:7803/plugins/git/git/api.git"
        if args == ("rev-parse", "--show-toplevel"):
            return path
        return "abc123" if args == ("rev-parse", "HEAD") else ""

    monkeypatch.setattr(pr_scope, "_git", git)
    monkeypatch.setattr(pr_scope, "fetch_pull_request", lambda entry: entry)
    targets = [
        {"type": "local_code", "details": {"target_path": str(tmp_path), "workspace_subdir": "api"}}
    ]
    scope = pr_scope.resolve_scope(
        [{"reference": "org/api#1", "group": ""}], targets, [f"Org/API={tmp_path}"]
    )
    assert scope["repositories"][0]["repository"] == "org/api"
    assert scope["repositories"][0]["source_path"] == str(tmp_path)


@pytest.mark.parametrize(
    "mappings, message",
    [
        (["org/api"], "expected OWNER/REPO=PATH"),
        (["org/api="], "expected OWNER/REPO=PATH"),
        (["../api=/repo"], "expected OWNER/REPO=PATH"),
        (["org/other=/repo"], "not in the PR scope"),
        (["org/api=/other"], "not a local target"),
        (["org/api=/repo", "org/api=/repo"], "Duplicate"),
        (["org/api=/repo", "org/apps=/repo"], "Duplicate"),
        (["org/api=/repo", "org/api=/other"], "Duplicate"),
    ],
)
def test_invalid_mirror_mappings(mappings: list[str], message: str) -> None:
    targets = [
        {"type": "local_code", "details": {"target_path": "/repo", "workspace_subdir": "api"}}
    ]
    references = [{"reference": f"org/{name}#1", "group": ""} for name in ("api", "apps")]
    with pytest.raises(ValueError, match=message):
        pr_scope.resolve_scope(references, targets, mappings)


def test_cli_mapping_requires_pr_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["strix", "-t", ".", "--scope-repo", "org/api=."])
    with pytest.raises(SystemExit) as exc:
        cli_args.parse_arguments()
    assert exc.value.code == 2


def test_cli_passes_mirror_mapping(monkeypatch: pytest.MonkeyPatch, resolved_scope: dict) -> None:
    monkeypatch.setattr(
        sys, "argv", ["strix", "-t", ".", "--scope-pr", "org/api#1", "--scope-repo", "org/api=."]
    )
    received = []

    def resolve(_references: list, _targets: list, mappings: list) -> dict:
        received.extend(mappings)
        return resolved_scope

    monkeypatch.setattr(pr_scope, "resolve_scope", resolve)
    cli_args.parse_arguments()
    assert received == ["org/api=."]


def test_unmatched_target_fails_before_github(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        pr_scope, "_git", lambda *_args: "remote.origin.url git@github.com:org/other.git"
    )
    with pytest.raises(ValueError, match="must match exactly one PR repository"):
        pr_scope.resolve_scope(
            [{"reference": "org/api#1", "group": ""}],
            [
                {
                    "type": "local_code",
                    "details": {"target_path": "/repo", "workspace_subdir": "other"},
                }
            ],
        )


@pytest.mark.parametrize(
    "changed_files, pages",
    [(3001, []), (2, [[{"filename": "one.py", "status": "added"}]]), (1, {})],
)
def test_incomplete_files_are_rejected(
    monkeypatch: pytest.MonkeyPatch, changed_files: int, pages: object
) -> None:
    def gh(_endpoint: str, *, paginate: bool = False) -> object:
        return pages if paginate else {"number": 1, "changed_files": changed_files}

    monkeypatch.setattr(pr_scope, "_gh", gh)
    with pytest.raises(ValueError, match=r"file list|file-list"):
        pr_scope.fetch_pull_request({"reference": "org/api#1", "group": ""})


@pytest.mark.parametrize(
    "flags",
    [
        ["--scope-mode", "diff"],
        ["--diff-base", "main"],
        ["--since"],
        ["--resume", "old"],
        ["--ref", "main"],
    ],
)
def test_cli_rejects_conflicting_scope(monkeypatch: pytest.MonkeyPatch, flags: list[str]) -> None:
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "-t", ".", "--scope-pr", "org/api#1", *flags])
    with pytest.raises(SystemExit) as exc:
        cli_args.parse_arguments()
    assert exc.value.code == 2


def test_preview_requires_pr_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "-t", ".", "--preview-scope"])
    with pytest.raises(SystemExit) as exc:
        cli_args.parse_arguments()
    assert exc.value.code == 2


@pytest.mark.parametrize("budget_flags", [[], ["--max-budget", "none"]])
def test_preview_exits_without_preparing_run(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    resolved_scope: dict,
    budget_flags: list[str],
) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        ["strix", "-n", "-t", ".", "--scope-pr", "org/api#1", "--preview-scope", *budget_flags],
    )
    monkeypatch.setattr(pr_scope, "resolve_scope", lambda *_args: resolved_scope)
    with pytest.raises(SystemExit) as exc:
        cli_args.parse_arguments()
    assert exc.value.code == 0
    assert json.loads(capsys.readouterr().out)["pull_requests"][0]["reference"] == "org/api#1"


def test_cli_feature_scope_disables_automatic_baseline(
    monkeypatch: pytest.MonkeyPatch, resolved_scope: dict
) -> None:
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "-t", ".", "--scope-pr", "org/api#1"])
    monkeypatch.setattr(pr_scope, "resolve_scope", lambda *_args: resolved_scope)
    args = cli_args.parse_arguments()
    assert args.fresh is True
    assert args.scope_mode == "full"
    assert args.pr_scope == resolved_scope


def test_gh_pagination_uses_argument_array(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def run(command: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append((command, kwargs))
        return SimpleNamespace(returncode=0, stdout='[[{"filename": "a.py"}], []]')

    monkeypatch.setattr(pr_scope.shutil, "which", lambda _tool: "/bin/gh")
    monkeypatch.setattr(pr_scope.subprocess, "run", run)
    result = pr_scope._gh("repos/org/api/pulls/1/files?per_page=100", paginate=True)
    assert result == [[{"filename": "a.py"}], []]
    assert calls[0][0] == [
        "/bin/gh",
        "api",
        "--hostname",
        "github.com",
        "--paginate",
        "--slurp",
        "repos/org/api/pulls/1/files?per_page=100",
    ]
    assert "shell" not in calls[0][1]
    assert calls[0][1]["timeout"] == 120


@pytest.mark.parametrize("failure", ["missing", "failed", "timeout", "json"])
def test_gh_failures_are_actionable(monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    monkeypatch.setattr(
        pr_scope.shutil, "which", lambda _tool: None if failure == "missing" else "/bin/gh"
    )

    def run(command: list[str], **_kwargs: object) -> SimpleNamespace:
        if failure == "timeout":
            raise subprocess.TimeoutExpired(command, 120)
        return SimpleNamespace(returncode=1 if failure == "failed" else 0, stdout="not JSON")

    monkeypatch.setattr(pr_scope.subprocess, "run", run)
    with pytest.raises(
        ValueError, match=r"requires gh|gh auth login|could not complete|invalid JSON"
    ):
        pr_scope._gh("repos/org/api/pulls/1")


def test_missing_repository_is_rejected() -> None:
    with pytest.raises(ValueError, match="No local target matches org/api"):
        pr_scope.resolve_scope([{"reference": "org/api#1", "group": ""}], [])


def test_nonlocal_targets_are_rejected() -> None:
    with pytest.raises(ValueError, match="local repository targets only"):
        pr_scope.resolve_scope([{"reference": "org/api#1", "group": ""}], [{"type": "repository"}])


@pytest.mark.parametrize("contents", ["", "# Only comments\n", "org/api#1\nnot-a-pr"])
def test_bad_scope_file_fails(tmp_path: Path, contents: str) -> None:
    path = tmp_path / "prs.txt"
    path.write_text(contents)
    with pytest.raises(ValueError):
        pr_scope.read_references([], [str(path)])


def test_prepare_and_resume_persist_scope_without_refetch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, resolved_scope: dict
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "strix",
            "-n",
            "-t",
            str(tmp_path),
            "--scope-pr",
            "org/api#1",
            "--instruction",
            "Review uploads only",
        ],
    )
    monkeypatch.setattr(pr_scope, "resolve_scope", lambda *_args: resolved_scope)
    monkeypatch.setattr(scan_setup, "generate_run_name", lambda _targets: "feature-run")
    monkeypatch.setattr(git_state, "before_sources", lambda args: setattr(args, "source_refs", []))
    monkeypatch.setattr(git_state, "load_context", lambda *_args, **_kwargs: None)
    args = cli_args.parse_arguments()
    scan_setup.prepare_run(args)
    run_dir = run_dir_for(args.run_name)
    record = read_run_record(run_dir)
    assert record["pr_scope"] == resolved_scope
    assert record["scope_mode"] == "full"
    assert record["diff_scope"]["active"] is False
    assert "PR FEATURE SCOPE" in record["instruction"]
    assert "Review uploads only" in record["instruction"]
    assert record["user_instruction"] == "Review uploads only"
    state_dir = runtime_state_dir(run_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "agents.json").write_text("{}")
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "--resume", "feature-run"])
    resumed = cli_args.parse_arguments()
    assert resumed.pr_scope == resolved_scope
    assert resumed.scope_mode == "full"
    assert resumed.instruction == record["instruction"]


@pytest.mark.parametrize("scenario", ["multi", "duplicate", "ambiguous", "subdirectory"])
def test_repository_matching(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, scenario: str
) -> None:
    def git(path: str, *args: str) -> str:
        if args[:2] == ("config", "--get-regexp"):
            name = "api" if scenario == "duplicate" else path.rsplit("/", 1)[-1]
            remote = f"remote.origin.url git@github.com:org/{name}.git"
            return (
                remote + "\nremote.other.url git@github.com:org/apps.git"
                if scenario == "ambiguous"
                else remote
            )
        if args == ("rev-parse", "--show-toplevel"):
            return str(tmp_path) if scenario == "subdirectory" else path
        if args == ("rev-parse", "HEAD"):
            return "abc123"
        return ""

    monkeypatch.setattr(pr_scope, "_git", git)
    monkeypatch.setattr(pr_scope, "fetch_pull_request", lambda entry: entry)
    targets = [
        {
            "type": "local_code",
            "details": {"target_path": str(tmp_path / name), "workspace_subdir": name},
        }
        for name in ("api", "apps")
    ]
    references = [{"reference": f"org/{name}#1", "group": ""} for name in ("api", "apps")]
    if scenario == "multi":
        scope = pr_scope.resolve_scope(references, targets)
        assert [repo["repository"] for repo in scope["repositories"]] == ["org/api", "org/apps"]
    else:
        with pytest.raises(ValueError, match=r"Multiple local targets|exactly one|repository root"):
            pr_scope.resolve_scope(references, targets)
