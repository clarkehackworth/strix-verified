"""Scope guard, static candidate ledger + closure cache, audit log, default budget."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.core.scope_guard import allowed_hosts, audit_proxy_hosts, host_in_scope, scope_error
from strix.interface.cli_args import NO_BUDGET, resolve_budget
from strix.llm import audit_log
from strix.tools.static_candidates import tools as ledger
from strix.tools.static_candidates.prepass import candidates_from_outputs


if TYPE_CHECKING:
    import pytest


TARGETS = [
    {"type": "web_application", "value": "https://app.example.com/login"},
    {"type": "ip_address", "value": "10.0.0.5"},
    {"type": "local_code", "value": "/src", "workspace_path": "/workspace/src"},
]


def test_scope_allows_targets_subdomains_and_local_services() -> None:
    allowed = allowed_hosts(TARGETS, ["partner.example.org"])
    assert allowed == {"app.example.com", "10.0.0.5", "partner.example.org"}
    assert host_in_scope("api.app.example.com", allowed)
    assert host_in_scope("localhost", allowed) and host_in_scope("127.0.0.1", allowed)
    assert not host_in_scope("example.com", allowed)  # the parent is not the target
    assert not host_in_scope("evil-app.example.com", allowed)
    assert not host_in_scope("10.0.0.6", allowed)
    assert audit_proxy_hosts(["app.example.com", "evil.test"], allowed) == ["evil.test"]


def test_scope_error_only_when_enforced_and_url_is_outside() -> None:
    allowed = allowed_hosts(TARGETS, [])
    enforced = {"scope_hosts": allowed}
    assert scope_error(enforced, "https://evil.test/x")
    assert scope_error(enforced, "https://app.example.com/x") is None
    assert scope_error(enforced, "/api/login", "src/app.py") is None  # paths are not hosts
    assert scope_error({"scope_hosts": None}, "https://evil.test/x") is None
    repo = {"scope_hosts": allowed, "scope_target_values": ("https://github.com/acme/app",)}
    assert scope_error(repo, "https://github.com/acme/app") is None
    assert scope_error(repo, "https://github.com/other/thing")


OPENGREP = {
    "results": [
        {
            "check_id": "py.sqli",
            "path": "app/db.py",
            "start": {"line": 10},
            "extra": {"severity": "ERROR", "message": "sql", "metadata": {"cwe": ["CWE-89: SQLi"]}},
        },
        {
            "check_id": "py.sqli",
            "path": "app/db.py",
            "start": {"line": 22},
            "extra": {"severity": "ERROR", "message": "sql", "metadata": {}},
        },
        {
            "check_id": "py.style",
            "path": "app/x.py",
            "start": {"line": 1},
            "extra": {"severity": "INFO", "message": "noise"},
        },
    ]
}
GITLEAKS = [{"RuleID": "aws-key", "File": "conf/settings.py", "StartLine": 4, "Description": "AWS"}]
TRIVY = {
    "Results": [
        {
            "Target": "requirements.txt",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-1",
                    "PkgName": "jinja2",
                    "InstalledVersion": "2.0",
                    "Severity": "HIGH",
                },
                {
                    "VulnerabilityID": "CVE-2024-2",
                    "PkgName": "jinja2",
                    "InstalledVersion": "2.0",
                    "Severity": "HIGH",
                },
            ],
        }
    ]
}


def test_candidates_group_by_rule_and_file() -> None:
    found = candidates_from_outputs(
        {"opengrep": OPENGREP, "gitleaks": GITLEAKS, "trivy-fs": TRIVY}, root="/workspace/src"
    )
    by_tool = {c["tool"]: c for c in found}
    assert len(found) == 3  # INFO dropped; two sqli hits in one file grouped
    assert by_tool["opengrep"]["lines"] == [10, 22] and by_tool["opengrep"]["cwe"] == "CWE-89"
    assert by_tool["gitleaks"]["cwe"] == "CWE-798"
    assert by_tool["trivy"]["advisories"] == ["CVE-2024-1", "CVE-2024-2"]


def test_ledger_closure_rules_and_cross_run_cache(tmp_path: Path) -> None:
    cache = tmp_path / "cache.json"
    found = candidates_from_outputs({"opengrep": OPENGREP, "gitleaks": GITLEAKS}, root="/w")
    for c in found:
        c["file_sha256"] = "abc" + c["file"]

    ledger.hydrate_static_candidates_from_disk(tmp_path / "run1")
    ledger.seed_candidates(
        found, max_candidates=10, fingerprint="fp", run_id="run1", cache_path=cache
    )
    ids = ledger.open_candidate_ids()
    assert len(ids) == 2

    no_location = ledger._close_impl(
        [ids[0]], "ruled_out", "parameterized everywhere, fine", None, "a"
    )
    assert no_location["success"] is False
    no_report = ledger._close_impl(
        [ids[0]], "confirmed", "exploited it with a working PoC", "vuln-0042", "a"
    )
    assert no_report["success"] is False
    ok = ledger._close_impl(
        [ids[0]],
        "ruled_out",
        "safe because cursor.execute(q, params) at app/db.py:10 binds input",
        None,
        "a",
    )
    assert ok["success"] is True and ok["open_remaining"] == 1
    gap = ledger._close_impl(
        [ids[1]], "open_proof_gap", "key format matches but could not test it", None, "a"
    )
    assert gap["success"] is True

    # Same rule on byte-identical content, same prompts: the ruled_out closure carries over.
    ledger.hydrate_static_candidates_from_disk(tmp_path / "run2")
    counts = ledger.seed_candidates(
        found, max_candidates=10, fingerprint="fp", run_id="run2", cache_path=cache
    )
    assert counts["carried"] == 1
    assert len(ledger.open_candidate_ids()) == 1  # open_proof_gap is never carried
    # A prompt change invalidates every cached closure.
    ledger.seed_candidates(
        found, max_candidates=10, fingerprint="fp2", run_id="run3", cache_path=cache
    )
    assert len(ledger.open_candidate_ids()) == 2
    ledger.hydrate_static_candidates_from_disk(tmp_path / "empty")


def test_finish_refuses_with_open_candidates_unless_budget_ended_it(tmp_path: Path) -> None:
    from strix.tools.finish.tool import _open_static_candidates_refusal

    found = candidates_from_outputs({"gitleaks": GITLEAKS}, root="/w")
    ledger.hydrate_static_candidates_from_disk(tmp_path)
    ledger.seed_candidates(
        found, max_candidates=10, fingerprint="fp", run_id="r", cache_path=tmp_path / "c.json"
    )

    class Coordinator:
        reserve_stopped = False
        budget_stopped = False

    refusal = _open_static_candidates_refusal(Coordinator())
    assert refusal is not None and refusal["open_static_candidates"] == ["SC-0001"]
    Coordinator.reserve_stopped = True
    assert _open_static_candidates_refusal(Coordinator()) is None
    ledger.hydrate_static_candidates_from_disk(tmp_path / "empty")


def test_audit_log_writes_deltas_redacts_and_fails_loud(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit_log.configure_audit_log(path)
    try:
        turn1 = [{"role": "user", "content": "task: test app.example.com"}]
        audit_log.record_exchange(
            model="m",
            system_instructions="SYS",
            model_input=turn1,
            output=[{"type": "message", "content": "Authorization: Bearer abc.def"}],
        )
        turn2 = [
            *turn1,
            {"role": "assistant", "content": "ok"},
            {"role": "user", "content": "next"},
        ]
        audit_log.record_exchange(
            model="m", system_instructions="SYS", model_input=turn2, output=[]
        )
        lines = [json.loads(line) for line in path.read_text().splitlines()]
        assert lines[0]["full"] is True and lines[0]["system"] == "SYS"
        assert lines[1]["full"] is False and "system" not in lines[1]
        assert [i["content"] for i in lines[1]["input"]] == ["ok", "next"]
        assert "abc.def" not in path.read_text()

        audit_log.configure_audit_log(tmp_path / "missing" / "dir" / "file")
        (tmp_path / "missing").write_text("not a dir")  # mkdir under a file fails
        audit_log.record_exchange(model="m", system_instructions="S", model_input="x", output=[])
        assert audit_log.audit_failed()
    finally:
        audit_log.configure_audit_log(None)


def test_budget_defaults_by_mode_and_none_disables(capsys: pytest.CaptureFixture[str]) -> None:
    assert resolve_budget(None, "quick") == 10.0
    assert resolve_budget(None, "deep") == 50.0
    assert resolve_budget(7.5, "deep") == 7.5
    assert resolve_budget(NO_BUDGET, "deep") is None
    assert "no LLM spend limit" in capsys.readouterr().err


def test_stale_validators_are_not_respawned() -> None:
    from strix.core.agents import AgentCoordinator
    from strix.core.execution import respawn_subagents

    async def scenario() -> tuple[str, list[Any]]:
        coordinator = AgentCoordinator()
        await coordinator.register("root", "Root", None)
        await coordinator.register("v1", "Validator vuln-0001", "root", role="validator")
        built: list[Any] = []
        await respawn_subagents(
            coordinator=coordinator,
            factory=lambda **kw: built.append(kw),
            agents_db_path=Path("/nonexistent"),
            sessions_to_close=[],
            run_config=None,  # type: ignore[arg-type]
            max_turns=5,
            interactive=False,
            parent_ctx={},
            root_id="root",
        )
        return coordinator.statuses["v1"], built

    status, built = asyncio.run(scenario())
    assert status == "stopped" and built == []
