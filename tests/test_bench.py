"""Variance and ground-truth scoring, and the prompt baseline gate."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from strix.agents.fingerprint import prompt_fingerprint
from strix.bench.common import same_defect
from strix.bench.ground_truth import load_corpus, score
from strix.bench.prompt_baseline import read_baseline
from strix.bench.variance import analyze


if TYPE_CHECKING:
    from pathlib import Path


def _finding(title: str, file: str, line: int, cwe: str | None = None) -> dict[str, Any]:
    return {
        "title": title,
        "cwe": cwe,
        "code_locations": [{"file": file, "start_line": line, "end_line": line + 2}],
    }


SQLI_A = _finding("SQL injection in search query builder", "app/db.py", 40, "CWE-89")
SQLI_B = _finding("SQLi via search parameter in query builder", "app/db.py", 52, "CWE-89")
XSS = _finding("Reflected XSS in search page", "app/views.py", 10, "CWE-79")


def test_same_defect() -> None:
    assert same_defect(SQLI_A, SQLI_B)
    assert not same_defect(SQLI_A, XSS)
    assert not same_defect(SQLI_A, {**SQLI_B, "cwe": "CWE-79"})


def test_variance_reports_cv_union_and_overlap() -> None:
    runs = [
        {
            "name": "r1",
            "findings": [SQLI_A, XSS],
            "cost": 1.0,
            "status": "completed",
            "fingerprint": "f",
        },
        {
            "name": "r2",
            "findings": [SQLI_B],
            "cost": 1.0,
            "status": "completed",
            "fingerprint": "f",
        },
    ]
    result = analyze(runs)
    assert result["union_distinct_defects"] == 2
    assert result["found_by_every_run"] == 1
    assert result["per_run"][1]["share_of_union"] == 0.5
    assert result["cv"] == round(0.5 / 1.5, 3)


def _write_run(path: Path, findings: list[dict[str, Any]]) -> Path:
    path.mkdir(parents=True)
    (path / "run.json").write_text(json.dumps({"status": "completed"}))
    (path / "vulnerabilities.json").write_text(json.dumps(findings))
    return path


def test_ground_truth_recall_and_residual(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus.yaml"
    corpus.write_text(
        "cases:\n"
        "  - id: c1\n    repo: https://example.invalid/r\n    vulnerable_ref: a\n    fixed_ref: b\n"
        "    sites:\n      - {file: app/db.py, start_line: 45, end_line: 46, cwe: CWE-89}\n"
        "      - {file: app/auth.py, start_line: 5, cwe: CWE-287}\n"
    )
    vuln = _write_run(tmp_path / "v", [SQLI_A])
    fixed = _write_run(tmp_path / "f", [])
    result = score(load_corpus(corpus), {"c1": (vuln, fixed)}, tolerance=10)
    assert result["recall"] == 0.5
    assert result["reported_after_fix_rate"] == 0.0
    assert score(load_corpus(corpus), {"c1": (vuln, None)}, tolerance=0)["recall"] == 0.0


def test_prompt_baseline_is_current() -> None:
    """Prompts and skills changed? Measure, then re-record the baseline:

    python -m strix.bench.prompt_baseline --benchmark "<what you measured>"
    """
    assert read_baseline()["fingerprint"] == prompt_fingerprint(), (
        test_prompt_baseline_is_current.__doc__
    )
