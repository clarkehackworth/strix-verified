"""Funnel, loss tracing, corroboration, store invariants and synthesis documents."""

from __future__ import annotations

import asyncio
import importlib
import json
import sys
from typing import TYPE_CHECKING, Any

import pytest

from strix.report import corroborate, delta, funnel, history, invariants, knowledge, synthesis


if TYPE_CHECKING:
    from pathlib import Path


SHA = "a" * 40
PROVEN = {
    "validation": {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
    "poc_verification": {"status": "verified"},
}


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(history, "_STORE_DIR", tmp_path / "findings")
    monkeypatch.setattr(history, "_STORE_PATH", tmp_path / "findings" / "history.json")
    monkeypatch.setattr(knowledge, "_ROOT", tmp_path / "knowledge")


def _finding(fid: str, title: str, file: str, **extra: Any) -> dict[str, Any]:
    return {
        "id": fid,
        "title": title,
        "severity": "high",
        "cwe": "CWE-89",
        "code_locations": [{"file": file, "start_line": 10, "end_line": 12}],
        **extra,
    }


def _run(tmp_path: Path, name: str, findings: list[dict[str, Any]], **record: Any) -> Path:
    run_dir = tmp_path / "strix_data/runs" / name
    (run_dir / ".state").mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({"run_name": name, **record}))
    (run_dir / "vulnerabilities.json").write_text(json.dumps(findings))
    return run_dir


def test_funnel_counts_each_stage_cumulatively(tmp_path: Path) -> None:
    run_dir = _run(
        tmp_path,
        "r",
        [
            _finding("v1", "proven", "a.py", **PROVEN),
            _finding(
                "v2",
                "real but unreached",
                "b.py",
                validation={"verdict": "refuted", "claim_correct": "yes", "reached": "no"},
            ),
            # A verified PoC with no validator verdict never enters the chain.
            _finding("v3", "poc only", "c.py", poc_verification={"status": "verified"}),
            {"id": "v4", "finding_class": "dependency_cve", "title": "CVE"},
        ],
    )

    result = funnel.funnel(run_dir)

    assert result["stages"] == {
        "filed": 3,
        "validated": 2,
        "claim_correct": 2,
        "attacker_input": 1,
        "exposed_surface": 1,
        "proven": 1,
    }
    assert result["poc_verified_any"] == 2
    assert result["dependency_cves"] == 1
    assert [p["id"] for p in result["proven"]] == ["v1"]
    assert "Proven exploitable (1):" in funnel.render([result])


def test_lost_names_the_stage_each_prior_finding_stopped_at(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    for name in ("kept.py", "cleared.py", "ignored.py", "open.py", "again.py"):
        (src / name).write_text("x\n")
    prior = [
        _finding("p1", "SQL injection in removed handler", "gone.py"),
        _finding("p2", "SQL injection in kept handler", "kept.py"),
        _finding("p3", "SQL injection in cleared handler", "cleared.py"),
        _finding("p4", "SQL injection in ignored handler", "ignored.py"),
        _finding("p5", "SQL injection in open handler", "open.py"),
        _finding("p6", "SQL injection in again handler", "again.py", **PROVEN),
    ]
    run_dir = _run(
        tmp_path,
        "new",
        [_finding("v1", "SQL injection in again handler", "again.py")],
        source_refs=[{"source_path": str(src), "sha": SHA}],
        diff_scope={
            "active": True,
            "repos": [{"analyzable_files": ["cleared.py", "ignored.py", "open.py", "again.py"]}],
        },
    )
    (run_dir / ".state" / "coverage.json").write_text(
        json.dumps(
            {
                "c1": {"surface": "cleared.py", "outcome": "ruled_out", "evidence": "now bound"},
                "c2": {
                    "surface": "open.py",
                    "outcome": "needs_follow_up",
                    "carried_from": {"run": "old", "sha": SHA},
                },
            }
        )
    )

    rows = {row["id"]: row["lost_at"] for row in delta.trace(run_dir, prior)}

    assert rows == {
        "p1": "deleted",
        "p2": "carried",
        "p3": "judged_absent",
        "p4": "not_examined",
        "p5": "reopened",
        "p6": "weaker",
    }
    assert "judged_absent (1)" in delta.render(delta.trace(run_dir, prior))


def test_vote_records_how_many_runs_filed_each_finding(tmp_path: Path) -> None:
    shared = _finding("v1", "SQL injection in login", "a.py")
    history.record_finding("a", dict(shared), SHA)
    runs = [
        _run(tmp_path, "a", [shared, _finding("v2", "Path traversal in export", "x.py")]),
        _run(tmp_path, "b", [_finding("v9", "SQL injection in login form", "a.py")]),
        _run(tmp_path, "c", [_finding("v1", "SQLi in login", "a.py")]),
    ]

    tally = corroborate.vote(runs)

    assert [(d["seen"], d["title"]) for d in tally["defects"]] == [
        (3, "SQL injection in login"),
        (1, "Path traversal in export"),
    ]
    assert json.loads((runs[0] / "corroboration.json").read_text())["findings"] == {
        "v1": 3,
        "v2": 1,
    }
    assert history.get_entry(history.fingerprint(shared))["corroboration"] == {"seen": 3, "of": 3}
    assert funnel.funnel(runs[0])["corroboration"] == {"of": 3, "seen_by_all": 1, "seen_once": 1}


def test_invariants_hold_for_a_real_snapshot_and_catch_corruption(tmp_path: Path) -> None:
    finding = _finding("v1", "SQL injection in login", "a.py")
    history.record_finding("r", finding, SHA)
    run_dir = _run(tmp_path, "r", [finding])
    record = {
        "run_name": "r",
        "source_refs": [{"repo_id": "b" * 16, "sha": SHA, "origin": "/repo"}],
    }
    knowledge.snapshot(run_dir, record, [finding])

    assert [inv.id for inv, found in invariants.verify() if found] == []

    snap = tmp_path / "knowledge" / "projects" / "repo" / "runs" / "r"
    (snap / "vulnerabilities.json").write_text("{not json")
    meta = json.loads((snap / "meta.json").read_text())
    (snap / "meta.json").write_text(json.dumps({**meta, "project": "elsewhere"}))

    assert [inv.id for inv, found in invariants.verify() if found] == ["K001", "K002"]


def test_synthesize_grounds_each_document_in_the_run_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("def login(): pass\n")
    (tmp_path / "secret.txt").write_text("outside the source tree\n")
    run_dir = _run(
        tmp_path,
        "r",
        [
            _finding("v1", "SQL injection in login", "a.py"),
            _finding("v2", "Escapes the tree", "../secret.txt"),
        ],
        source_refs=[{"source_path": str(src), "sha": SHA, "repo_id": "r1", "ref": "feat/x"}],
    )
    (run_dir / ".state" / "threat_models.json").write_text(
        json.dumps({"app": {"target": "app", "content": "Overview: a login service."}})
    )
    seen: list[tuple[str, str]] = []

    async def fake_complete(instruction: str, context: str) -> str:
        seen.append((instruction, context))
        return "# Title\n\nBody."

    monkeypatch.setattr(synthesis, "_complete", fake_complete)

    written = asyncio.run(synthesis.synthesize(run_dir, list(synthesis.DOCS)))

    assert [path.name for path in written] == [
        "architecture.md",
        "secure-code-review.md",
        "refactoring.md",
        "attack-surface-profile.md",
        "input-output.md",
    ]
    assert "Existing version" not in seen[4][1]
    # Copied over the branch's latest documents, but not once a later run owns them.
    branch = knowledge._ROOT / "projects" / "repo" / "branches" / "feat%2Fx"
    assert (branch / "input-output.md").read_text() == written[4].read_text()
    (branch / "branch.json").write_text(json.dumps({"run": "later", "sha": SHA}))
    (branch / "input-output.md").write_text("newer\n")
    asyncio.run(synthesis.synthesize(run_dir, ["input-output"]))
    assert (branch / "input-output.md").read_text() == "newer\n"
    # The branch's current document is handed to the model whole, to update.
    assert "Update it" in seen[-1][0]
    assert seen[-1][1].endswith("# Existing version of this document\n\nnewer")

    # A document with sections is updated by section: untouched ones are kept verbatim.
    (branch / "branch.json").write_text(json.dumps({"run": "r", "sha": SHA}))
    doc = "# IO\n\nIntro.\n\n## A\n\nold a\n\n## B\n\n```\n## not a heading\n```\n\n## C\n\nold c"
    (branch / "input-output.md").write_text(doc + "\n")
    replies = ["## a\n\nnew a\n\n## A2\n\nadded\n\n## C\nREMOVED\n\nEND OF UPDATE"]

    async def fake_update(*_: str) -> str:
        return replies.pop()

    monkeypatch.setattr(synthesis, "_complete", fake_update)
    asyncio.run(synthesis.synthesize(run_dir, ["input-output"]))
    merged = (
        "# IO\n\nIntro.\n\n## a\n\nnew a\n\n## A2\n\nadded\n\n## B\n\n```\n## not a heading\n```"
    )
    assert (branch / "input-output.md").read_text().startswith(merged + "\n\n---")

    # A cut-off reply (no end line) or a gutted document never reaches the branch.
    for bad in ("## a\n\nhalf a sec", "# IO\nREMOVED\n\n## B\nREMOVED\n\nEND OF UPDATE"):
        replies.append(bad)
        asyncio.run(synthesis.synthesize(run_dir, ["input-output"]))
        assert (branch / "input-output.md").read_text().startswith(merged + "\n\n---")
    assert written[0].read_text().startswith("# Title")
    assert "not a fresh read of the whole codebase" in written[0].read_text()
    context = seen[0][1]
    assert "a login service" in context
    assert "def login(): pass" in context
    assert "outside the source tree" not in context


def test_commands_are_dispatched_from_the_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The fork hook in main.py: a merge that drops it fails here."""
    cli_main = importlib.import_module("strix.interface.main")
    _run(tmp_path, "r", [_finding("v1", "proven", "a.py", **PROVEN)])

    for argv, expected in (
        (["funnel", "r"], "Proven exploitable (1):"),
        (["knowledge", "verify"], "K001"),
        (["lost", "r", "--against", "r"], "Every prior finding was filed again"),
    ):
        monkeypatch.setattr(sys, "argv", ["strix", *argv])
        with pytest.raises(SystemExit) as exit_info:
            cli_main.main()
        assert exit_info.value.code == 0
        assert expected in capsys.readouterr().out
