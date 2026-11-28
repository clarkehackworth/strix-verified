"""Phases, model tiers, the call graph script, and the AI-free run commands."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from strix.config import codex
from strix.core import phases, tiers
from strix.interface.main import findings_fail_build
from strix.interface.run_tools import check_run, reprovable, trace_lines
from strix.report.poc_verify import enforcement_error
from strix.report.sarif import _result_properties
from strix.tools.static_candidates.prepass import cache_key
from strix.tools.static_candidates.tools import _due_for_recheck


# --- phases -------------------------------------------------------------------


@pytest.fixture
def phase_state(tmp_path: Path):
    phases.hydrate_phases_from_disk(tmp_path)
    yield tmp_path
    phases._state.clear()
    phases._path = None


def test_resolve_skipped() -> None:
    assert phases.resolve_skipped(["recon"], None) == ["recon"]
    assert phases.resolve_skipped(None, ["testing"]) == ["recon", "threat_model", "validation"]
    for bad in ((["nope"], None), (["report"], None), (["recon"], ["testing"])):
        with pytest.raises(ValueError):
            phases.resolve_skipped(*bad)


def test_phase_gates_and_advance(phase_state: Path) -> None:
    phases.init_phases(["threat_model"], cost=0.0)
    assert phases.current() == "recon"
    refused = phases.advance({}, "mapped", 1.0)
    assert refused["success"] is False and refused["unmet"]
    moved = phases.advance({"notes": 1}, "mapped", 1.0)
    assert moved == {"success": True, "left": "recon", "phase": "testing", "next": "validation"}
    assert phases.blocks_new_workers() is None
    assert phases.advance_to_report({"open_static": 2}, 2.0)  # open candidates block
    assert phases.advance_to_report({}, 2.0) == []
    assert phases.current() == "report"
    assert phases.blocks_new_workers()
    # persisted: a resumed scan picks up where it stopped
    phases.hydrate_phases_from_disk(phase_state)
    assert phases.current() == "report"


def test_report_blockers_checks_like_advance_to_report_without_moving(phase_state: Path) -> None:
    phases.init_phases([], cost=0.0)
    blocked = phases.report_blockers({"notes": 1})
    assert blocked and blocked[0].startswith("threat_model phase:")
    assert phases.report_blockers({"notes": 1, "threat_models": 1}) == []
    assert phases.current() == "recon"  # nothing was entered
    assert phases.report_blockers({"notes": 1}) == phases.advance_to_report({"notes": 1}, 0.0)


def test_budget_ended_lifts_static_gate() -> None:
    assert phases.gate_failures("testing", {"open_static": 3, "budget_ended": True}) == []
    assert phases.gate_failures("validation", {"pending_validations": 1})


def test_unattempted_core_classes_block_leaving_testing() -> None:
    failures = phases.gate_failures("testing", {"unattempted_core_classes": ["csrf", "ssrf"]})
    assert failures and "csrf" in failures[0] and "ssrf" in failures[0]
    # budget exhaustion lifts the gate — you can't dispatch anymore anyway
    assert (
        phases.gate_failures(
            "testing", {"unattempted_core_classes": ["csrf"], "budget_ended": True}
        )
        == []
    )


def test_budget_notice_once(phase_state: Path) -> None:
    phases.init_phases([], cost=0.0)
    assert phases.budget_notice(1.0, 100.0) is None
    assert "recon" in (phases.budget_notice(20.0, 100.0) or "")
    assert phases.budget_notice(30.0, 100.0) is None


# --- tiers --------------------------------------------------------------------


def test_light_tier(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        tiers,
        "get_available_skills",
        lambda: {"reconnaissance": [{"name": "subdomains"}], "vulnerabilities": [{"name": "sqli"}]},
    )

    def cfg(light: str = "", **agent_models: str) -> Any:
        return SimpleNamespace(tiers=SimpleNamespace(light_model=light, agent_models=agent_models))

    with_light = cfg("cheap")
    assert tiers.model_for(["reconnaissance/subdomains"], with_light, "main") == "cheap"
    assert tiers.model_for(["subdomains", "sqli"], with_light, "main") == "main"
    assert tiers.model_for([], with_light, "main") == "main"
    assert tiers.model_for(["subdomains"], cfg(), "main") == "main"
    # Per-agent-type map: skill name beats category; mixed mappings fall through.
    mapped = cfg("cheap", vulnerabilities="poc", sqli="sqlm", reconnaissance="rec")
    assert tiers.model_for(["vulnerabilities/sqli"], mapped, "main") == "sqlm"
    assert tiers.model_for(["xss"], cfg(vulnerabilities="poc"), "main") == "main"  # unknown skill
    assert tiers.model_for(["subdomains"], mapped, "main") == "rec"
    assert tiers.model_for(["subdomains", "sqli"], mapped, "main") == "main"
    assert tiers.model_for(["subdomains"], cfg("cheap", sqli="x"), "main") == "cheap"
    assert tiers.model_of({tiers.MODEL_NAME_KEY: "x"}, "d") == "x"
    assert tiers.model_of({}, "d") == "d"


# --- one-shot PoCs and static cache --------------------------------------------


def test_not_rerun_needs_captured_evidence_for_high() -> None:
    verdict = {"status": "not_rerun", "reason": "consumes a one-time token"}
    assert enforcement_error(verdict, confidence="high", mode="enforce")
    assert (
        enforcement_error(verdict, confidence="high", mode="enforce", captured_evidence=True)
        is None
    )
    assert enforcement_error(verdict, confidence="medium", mode="enforce") is None


def test_cache_key_includes_repo_and_path() -> None:
    base = {"tool": "opengrep", "rule": "r", "file": "a.py", "repo": "one"}
    key = cache_key(base, "sha", "fp")
    assert key != cache_key({**base, "repo": "two"}, "sha", "fp")
    assert key != cache_key({**base, "file": "b.py"}, "sha", "fp")
    assert cache_key(base, None, "fp") is None


def test_recheck_is_deterministic_and_sparse() -> None:
    picks = [_due_for_recheck(f"k{i}", "run-1") for i in range(500)]
    assert picks == [_due_for_recheck(f"k{i}", "run-1") for i in range(500)]
    assert 40 < sum(picks) < 160


# --- call graph script ----------------------------------------------------------


def test_callgraph_python(tmp_path: Path) -> None:
    script = Path("strix/tools/static_candidates/callgraph_sandbox.py").resolve()
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("def handler():\n    helper()\n\ndef helper():\n    pass\n")
    graph = tmp_path / "graph.json"
    subprocess.run([sys.executable, script, "build", src, graph], check=True, capture_output=True)  # noqa: S603
    out = subprocess.run(  # noqa: S603
        [sys.executable, script, "query", graph, "callers", "helper"],
        check=True,
        capture_output=True,
        text=True,
    )
    callers = json.loads(out.stdout)["callers"]
    assert any("handler" in json.dumps(row["caller"]) for row in callers)


# --- verify / trace / reprove / fail-on-verified / SARIF -------------------------


def _run(
    tmp_path: Path, reports: list[dict], record: dict, audit: list[dict] | None = None
) -> Path:
    (tmp_path / "run.json").write_text(json.dumps(record))
    (tmp_path / "vulnerabilities.json").write_text(json.dumps(reports))
    if audit is not None:
        (tmp_path / "llm_audit.jsonl").write_text("\n".join(json.dumps(a) for a in audit))
    return tmp_path


def test_check_run_flags_inconsistencies(tmp_path: Path) -> None:
    reports = [
        {
            "id": "v1",
            "confidence": "high",
            "poc_verification": {"status": "not_reproduced"},
            "agent_id": "a1",
        },
        {"id": "v2", "validation": {"verdict": "pending"}, "agent_id": "ghost"},
    ]
    record = {
        "status": "completed",
        "phases": {"current": "testing"},
        "max_budget_usd": 10,
        "llm_usage": {"cost": 12},
    }
    run = _run(tmp_path, reports, record, audit=[{"agent_id": "a1"}])
    (run / "static_candidates.json").write_text(json.dumps([{"id": "s1", "state": "open"}]))
    text = "\n".join(check_run(run))
    for expected in (
        "v1: confidence high",
        "v2: validation still pending",
        "phase testing",
        "exceeds",
        "ghost has no audit lines",
    ):
        assert expected in text
    assert "static candidate" not in text  # over budget, so open candidates are allowed


def test_check_run_clean(tmp_path: Path) -> None:
    run = _run(tmp_path, [{"id": "v1", "confidence": "medium"}], {"status": "completed"})
    assert check_run(run) == []


def test_trace_follows_reporter_and_validator(tmp_path: Path) -> None:
    reports = [
        {"id": "v1", "title": "t", "agent_id": "a1", "validation": {"validator_agent_id": "val"}}
    ]
    audit = [
        {"agent_id": "a1", "output": [{"type": "function_call", "name": "create_report"}]},
        {"agent_id": "other", "output": []},
        {"agent_id": "val", "output": [{"type": "message", "content": [{"text": "confirmed"}]}]},
    ]
    lines = trace_lines(_run(tmp_path, reports, {}, audit), "v1")
    assert sum("reporter" in line for line in lines) == 1
    assert any("create_report" in line for line in lines)
    assert any("confirmed" in line for line in lines)


def test_reprovable_skips_one_shot_and_dependency() -> None:
    reports = [
        {"id": "a", "poc_script_code": "x"},
        {"id": "b", "poc_script_code": "x", "poc_verification": {"status": "not_rerun"}},
        {"id": "c", "poc_script_code": "x", "finding_class": "dependency_cve"},
        {"id": "d"},
    ]
    assert [r["id"] for r in reprovable(reports)] == ["a"]


def test_fail_on_verified() -> None:
    unverified = {"severity": "high"}
    verified = {"severity": "low", "validation": {"verdict": "confirmed"}}
    assert findings_fail_build([unverified], None)
    assert not findings_fail_build([unverified], None, verified_only=True)
    assert findings_fail_build([verified], None, verified_only=True)
    assert not findings_fail_build([verified], "high", verified_only=True)


def test_sarif_carries_verification() -> None:
    props = _result_properties(
        {
            "id": "v1",
            "poc_verification": {"status": "verified"},
            "validation": {"verdict": "confirmed"},
        }
    )
    v = props["strix"]["verification"]
    assert v["disposition"] == "confirmed"
    assert v["poc_status"] == "verified"
    assert v["validator_verdict"] == "confirmed"


def test_provider_content_policy_errors_are_guardrails() -> None:
    assert codex.is_content_guardrail_error(
        Exception("litellm.ContentPolicyViolationError: blocked")
    )
    assert codex.is_content_guardrail_error(
        Exception("The response was filtered due to Azure OpenAI's content management policy")
    )
    assert not codex.is_content_guardrail_error(Exception("rate limit exceeded"))
