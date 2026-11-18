"""Tests for persistent finding history (3.3)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from strix.report import history


@pytest.fixture(autouse=True)
def _isolate_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(history, "_STORE_DIR", tmp_path)
    monkeypatch.setattr(history, "_STORE_PATH", tmp_path / "history.json")


def _report(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "title": "SQL Injection in login",
        "target": "https://example.com",
        "cwe": "CWE-89",
        "endpoint": "/api/login",
    }
    base.update(overrides)
    return base


def test_fingerprint_stable_and_content_addressed() -> None:
    r = _report()
    fp1 = history.fingerprint(r)
    fp2 = history.fingerprint(r)
    assert fp1 == fp2
    assert len(fp1) == 24  # truncated sha256

    # Different target → different fingerprint
    assert history.fingerprint(_report(target="https://other.com")) != fp1
    # Different CWE → different fingerprint
    assert history.fingerprint(_report(cwe="CWE-79")) != fp1
    # Title word order doesn't matter (normalized to sorted keywords)
    assert history.fingerprint(_report(title="login in Injection SQL")) == fp1


def test_record_finding_creates_and_updates() -> None:
    r = _report()
    entry = history.record_finding("run-1", r)
    assert "finding_fingerprint" in r
    assert entry["run_count"] == 1
    assert entry["disposition"] is None

    # Second run updates
    r2 = _report()
    entry2 = history.record_finding("run-2", r2)
    assert entry2["run_count"] == 2
    assert "run-1" in entry2["runs"]
    assert "run-2" in entry2["runs"]


def test_record_finding_idempotent_same_run() -> None:
    r = _report()
    history.record_finding("run-1", r)
    history.record_finding("run-1", r)
    entry = history.get_entry(r["finding_fingerprint"])
    assert entry is not None
    assert entry["run_count"] == 1


def test_disposition_set_and_clear() -> None:
    r = _report()
    history.record_finding("run-1", r)
    fp = r["finding_fingerprint"]

    assert history.set_disposition(fp, "false_positive", "not exploitable", "jeff")
    entry = history.get_entry(fp)
    assert entry is not None
    assert entry["disposition"] == "false_positive"
    assert entry["disposition_reason"] == "not exploitable"

    assert history.set_disposition(fp, None)
    entry = history.get_entry(fp)
    assert entry is not None
    assert entry["disposition"] is None


def test_disposition_unknown_fingerprint() -> None:
    assert not history.set_disposition("nonexistent", "accepted")


def test_findings_with_disposition() -> None:
    r1 = _report()
    r2 = _report(title="XSS in search", cwe="CWE-79")
    history.record_finding("run-1", r1)
    history.record_finding("run-1", r2)
    history.set_disposition(r1["finding_fingerprint"], "false_positive")

    all_disp = history.findings_with_disposition()
    assert len(all_disp) == 1
    fp_disp = history.findings_with_disposition("accepted")
    assert len(fp_disp) == 0


def test_history_context_for_report() -> None:
    r = _report()
    history.record_finding("run-1", r)
    # First run only: no context
    assert history.history_context_for_report(r) is None

    history.record_finding("run-2", r)
    ctx = history.history_context_for_report(r)
    assert ctx is not None
    assert "2 run(s)" in ctx


def test_history_note_for_validator_with_disposition() -> None:
    r = _report()
    history.record_finding("run-1", r)
    history.set_disposition(r["finding_fingerprint"], "false_positive", "not real")

    note = history.history_note_for_validator(r)
    assert note is not None
    assert "false_positive" in note
    assert "not real" in note
    assert "context" in note.lower()


def test_history_note_for_validator_no_disposition() -> None:
    r = _report()
    history.record_finding("run-1", r)
    assert history.history_note_for_validator(r) is None


def test_validator_task_includes_history() -> None:
    """When a report has a disposition, validator_task includes the note."""
    from strix.tools.validation.tools import validator_task

    r = _report(id="vuln-0001", description="test")
    history.record_finding("run-1", r)
    history.set_disposition(r["finding_fingerprint"], "false_positive", "FP in prior audit")

    task = validator_task(r)
    assert "false_positive" in task
    assert "FP in prior audit" in task


def test_corrupt_store_handled(tmp_path: Path) -> None:
    (tmp_path / "history.json").write_text("not json")
    assert history.load_history() == {}
    # Recording still works — overwrites the corrupt file
    r = _report()
    entry = history.record_finding("run-1", r)
    assert entry["run_count"] == 1
