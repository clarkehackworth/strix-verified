"""The run config beyond identities: environments, targets from assets, production safety."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
import requests

from strix.agents import factory
from strix.config import loader, run_config
from strix.config.settings import ActionApprovalSettings
from strix.core import runner, scope_guard
from strix.core.action_approvals import (
    build_execution_facts,
    environment_of_action,
    settings_for_environments,
)
from strix.core.inputs import build_root_task, build_scope_context
from strix.interface import cli_args, git_state, plan, scan_setup
from strix.report import history, knowledge
from strix.report import state as report_state
from strix.runtime import egress
from strix.runtime.session_manager import build_bind_mounts
from strix.tools.finish.tool import _left_on_target_refusal, _record_left_on_target
from strix.tools.test_objects import tools as test_objects


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A working directory with an ``api`` git repository (tag v1, then one more commit)."""
    monkeypatch.chdir(tmp_path)
    # Set first so monkeypatch restores what parse_arguments writes to the environment.
    monkeypatch.setenv("STRIX_RUN_CONFIG", "")
    monkeypatch.setenv(run_config.TIER_ENV, "")
    monkeypatch.setattr(history, "_STORE_DIR", tmp_path / "findings")
    monkeypatch.setattr(history, "_STORE_PATH", tmp_path / "findings" / "history.json")
    monkeypatch.setattr(knowledge, "_ROOT", tmp_path / "knowledge")
    api = tmp_path / "api"
    api.mkdir()
    (tmp_path / "infra").mkdir()
    _git(api, "init", "-q", "-b", "main")
    _git(api, "config", "user.email", "t@example.com")
    _git(api, "config", "user.name", "t")
    (api / "app.py").write_text("one\n")
    _git(api, "add", ".")
    _git(api, "commit", "-q", "-m", "one")
    _git(api, "tag", "v1")
    (api / "app.py").write_text("two\n")
    _git(api, "commit", "-q", "-am", "two")
    yield tmp_path
    run_config.configure(None)


def _config(**production: Any) -> dict[str, Any]:
    return {
        "project": "shop",
        "assets": [
            {
                "name": "shop-api",
                "source": "./api",
                "environments": {
                    "staging": {"url": "https://staging.shop.example.com", "deployed_ref": "v1"},
                    "production": {
                        "url": "https://shop.example.com",
                        "authorization": "SEC-1432",
                        "safety": {"poc_rerun": "read_only", "max_requests_per_second": 50},
                        **production,
                    },
                },
            }
        ],
        "context": [{"source": "./infra", "role": "infrastructure"}],
    }


def _write(path: Path, config: dict[str, Any]) -> None:
    (path / run_config.DEFAULT_FILE).write_text(json.dumps(config), encoding="utf-8")


def _parse(monkeypatch: pytest.MonkeyPatch, *argv: str) -> Any:
    monkeypatch.setattr(sys, "argv", ["strix", "-n", *argv])
    return cli_args.parse_arguments()


def _types(args: Any) -> dict[str, str]:
    return {t["type"]: t["original"] for t in args.targets_info}


# --- wiring ------------------------------------------------------------------


def test_run_config_is_discovered_and_assets_become_targets(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(project, _config())

    args = _parse(monkeypatch, "--env", "staging")

    assert _types(args) == {
        "local_code": str(project / "api"),
        "web_application": "https://staging.shop.example.com",
    }
    assert args.project == "shop"
    assert run_config.current()["project"] == "shop"
    [record] = run_config.environment_records(args.targets_info)
    assert (record["asset"], record["label"]) == ("shop-api", "staging (declared)")
    assert record["restricted"] is True
    assert record["deployed_ref"] == "v1"


def test_without_env_no_live_target_is_guessed(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(project, _config())

    args = _parse(monkeypatch)

    assert _types(args) == {"local_code": str(project / "api")}


def test_env_naming_an_undeclared_environment_is_an_error(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(project, _config())

    with pytest.raises(SystemExit):
        _parse(monkeypatch, "--env", "dev")
    assert "no asset in the run config declares" in capsys.readouterr().err


def test_explicit_targets_and_flags_win(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(project, _config())

    args = _parse(monkeypatch, "-t", "https://other.example.org", "--project", "mine")

    assert _types(args) == {"web_application": "https://other.example.org"}
    assert args.project == "mine"


def test_invalid_assets_stop_the_run_at_the_flag(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _config()
    del config["assets"][0]["environments"]["production"]["authorization"]
    _write(project, config)

    with pytest.raises(SystemExit):
        _parse(monkeypatch, "-t", "https://shop.example.com")
    assert "'authorization' is required for production" in capsys.readouterr().err


# --- tiers ---------------------------------------------------------------------


def _live(url: str) -> list[dict[str, Any]]:
    return [{"type": "web_application", "details": {"target_url": url}, "original": url}]


def test_production_by_inference_runs_restricted_with_a_warning() -> None:
    run_config.configure(None)

    [record] = run_config.environment_records(_live("https://shop.example.com"))

    assert record["label"] == "production (inferred)"
    assert record["restricted"] is True
    assert record["safety"]["poc_rerun"] == "read_only"
    assert "runs restricted" in record["warning"]
    assert any(line.startswith("WARNING") for line in run_config.environment_lines([record]))
    assert run_config.start_problem([record]) is None  # allowed, restricted


def test_env_declares_the_tier_of_an_undeclared_target() -> None:
    run_config.configure(None, tier_override="dev")
    try:
        [record] = run_config.environment_records(_live("https://shop.example.com"))
        assert (record["label"], record["restricted"]) == ("dev (declared)", False)
        assert "warning" not in record

        # A claim of production is an evidence claim: it needs the authorization text.
        run_config.configure(None, tier_override="production")
        problem = run_config.start_problem(
            run_config.environment_records(_live("https://shop.example.com"))
        )
        assert problem is not None
        assert "authorization" in problem
    finally:
        run_config.configure(None)


def test_localhost_target_matches_its_declaration_after_the_gateway_rewrite() -> None:
    run_config.configure(
        {"assets": [{"name": "a", "environments": {"dev": {"url": "http://localhost:3000"}}}]}
    )
    try:
        target = {
            "type": "web_application",
            "details": {"target_url": "http://host.docker.internal:3000"},
            "original": "http://localhost:3000",
        }
        [record] = run_config.environment_records([target])
        assert (record["asset"], record["label"]) == ("a", "dev (declared)")
        assert record["target"] == "http://host.docker.internal:3000"
    finally:
        run_config.configure(None)


def test_identities_against_production_need_real_user_data(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    identities = [{"name": "alice", "auth": {"method": "browser_session"}}]
    _write(project, {**_config(), "identities": identities})

    with pytest.raises(SystemExit):
        _parse(monkeypatch, "--env", "production")
    assert "real_user_data" in capsys.readouterr().err

    # Staging is not refused, and the acknowledgement lifts it for production.
    assert _parse(monkeypatch, "--env", "staging").targets_info
    _write(project, {**_config(real_user_data=True), "identities": identities})
    assert _parse(monkeypatch, "--env", "production").targets_info


def test_identities_against_inferred_production_are_refused() -> None:
    run_config.configure({"identities": [{"name": "a", "auth": {"method": "token"}}]})
    try:
        problem = run_config.start_problem(
            run_config.environment_records(_live("https://shop.example.com"))
        )
        assert problem is not None
        assert "production (inferred)" in problem
    finally:
        run_config.configure(None)


# --- run.json and the scope context -----------------------------------------


class _Session:
    def __init__(self, exit_code: int = 0, stdout: bytes = b"", stderr: bytes = b"") -> None:
        self.calls: list[tuple[Any, ...]] = []
        self._result = SimpleNamespace(
            exit_code=exit_code, stdout=stdout, stderr=stderr, ok=lambda: exit_code == 0
        )

    async def exec(self, *command: Any, **_kwargs: Any) -> Any:
        self.calls.append(command)
        return self._result


def test_runner_records_environments_and_applies_egress(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(project, _config())
    args = _parse(monkeypatch, "--env", "production")
    scan_setup.attach_context_sources(args)
    saved: list[dict[str, Any]] = []
    run_record: dict[str, Any] = {
        "environments": [
            {"target": "https://shop.example.com", "source_ref": {"scanned": "deployed_ref"}}
        ]
    }
    fake = SimpleNamespace(
        run_record=run_record, save_run_data=lambda: saved.append(dict(run_record))
    )
    monkeypatch.setattr(report_state, "_global_report_state", fake)
    scan_config = {"targets": args.targets_info}

    environments = runner._load_environments(scan_config)
    scope = build_scope_context(scan_config)
    session = _Session(stdout=b"SKIPPED ipv6\n")
    asyncio.run(runner._apply_environments(scope, environments, args.local_sources, session, None))

    [record] = saved[-1]["environments"]
    assert {
        "target": "https://shop.example.com",
        "asset": "shop-api",
        "tier": "production",
        "source": "declared",
        "restricted": True,
        "authorization": "SEC-1432",
    }.items() <= record.items()
    assert "deployed_ref" in record
    assert record["source_ref"] == {"scanned": "deployed_ref"}  # kept from the run's start
    assert saved[-1]["run_config"]["project"] == "shop"
    assert saved[-1]["egress_allowlist"] == {
        "enabled": True,
        "applied": True,
        "allowed": ["host.docker.internal", "shop.example.com"],
        # The fake session is not a docker container: no privileged exec.
        "tamper_resistant": False,
        "skipped": ["ipv6"],
        "connection_rate_limits": {"shop.example.com": 50.0},
    }
    assert scope["environments"] == environments
    assert scope["context_sources"] == [{"path": "/workspace/infra", "role": "infrastructure"}]
    # The infrastructure repository is mounted, and is not a target.
    assert all("infra" not in t["value"] for t in scope["authorized_targets"])
    assert len(session.calls) == 1


def test_context_sources_are_read_only_and_not_targets(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(project, _config())
    args = _parse(monkeypatch)
    args.local_sources = [{"source_path": str(project / "api"), "workspace_subdir": "api"}]

    scan_setup.attach_context_sources(args)

    context = args.local_sources[-1]
    assert context == {
        "source_path": str(project / "infra"),
        "workspace_subdir": "infra",
        "protect_metadata": False,
        "read_only": True,
        "role": "infrastructure",
    }
    mounts = {m["target"]: m["read_only"] for m in build_bind_mounts(args.local_sources)}
    assert mounts == {"/workspace/api": False, "/workspace/infra": True}
    assert [t["type"] for t in args.targets_info] == ["local_code"]
    task = build_root_task({"targets": args.targets_info, "local_sources": args.local_sources})
    assert "/workspace/infra (infrastructure, read-only)" in task
    assert "They are not targets" in task


# --- deployed ref ------------------------------------------------------------


def test_deployed_ref_is_scanned_from_its_own_checkout(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(project, _config())
    args = _parse(monkeypatch, "--env", "staging")
    args.run_name = "run-1"
    api = project / "api"
    v1, head = _git(api, "rev-parse", "v1"), _git(api, "rev-parse", "HEAD")

    [record] = scan_setup.pin_deployed_refs(args)

    assert record["source_ref"] == {
        "deployed_sha": v1,
        "working_tree_sha": head,
        "working_tree_differs": True,
        "scanned": "deployed_ref",
        "scanned_sha": v1,
        "matches_deployed": True,
    }
    details = next(t["details"] for t in args.targets_info if t["type"] == "local_code")
    assert details["source_repo"] == str(api)
    assert details["target_path"] != str(api)
    assert _git(details["target_path"], "rev-parse", "HEAD") == v1
    assert _git(api, "rev-parse", "HEAD") == head  # the working tree is left alone


def test_explicit_ref_wins_over_deployed_ref(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(project, _config())
    args = _parse(monkeypatch, "--env", "staging", "--ref", "main")
    args.run_name = "run-2"

    [record] = scan_setup.pin_deployed_refs(args)

    assert record["source_ref"]["scanned"] == "--ref"
    assert record["source_ref"]["matches_deployed"] is False
    details = next(t["details"] for t in args.targets_info if t["type"] == "local_code")
    assert details["target_path"] == str(project / "api")  # --ref pins it afterwards


def test_version_probe_never_raises_and_compares(monkeypatch: pytest.MonkeyPatch) -> None:
    record: dict[str, Any] = {
        "version_url": "https://shop.example.com/version",
        "version_pattern": r'"version":\s*"([^"]+)"',
        "deployed_ref": "v2.13.1",
    }
    monkeypatch.setattr(
        requests,
        "get",
        lambda *_a, **_k: SimpleNamespace(text='{"version": "2.13.1"}', status_code=200),
    )
    scan_setup.probe_version(record)
    assert record["version_probe"]["observed"] == "2.13.1"
    assert record["version_probe"]["matches_deployed_ref"] is True

    def _down(*_a: Any, **_k: Any) -> Any:
        raise requests.ConnectionError("refused")

    monkeypatch.setattr(requests, "get", _down)
    scan_setup.probe_version(record)
    assert "ConnectionError" in record["version_probe"]["error"]


# --- production safety ---------------------------------------------------------


def test_egress_destinations_and_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    targets = [
        {"type": "web_application", "value": "https://shop.example.com:8443/app"},
        {"type": "local_code", "value": "/home/u/api"},
        {"type": "ip_address", "value": "203.0.113.9"},
    ]
    assert egress.allowed_destinations(targets, ["cdn.example.net", None]) == [
        "203.0.113.9",
        "cdn.example.net",
        "host.docker.internal",
        "shop.example.com",
    ]
    restricted, local = [{"restricted": True}], [{"restricted": False}]
    assert egress.enabled(restricted) is True
    assert egress.enabled(local) is False
    for value, expected in (("0", False), ("1", True)):
        monkeypatch.setenv("STRIX_EGRESS_ALLOWLIST", value)
        monkeypatch.setattr(loader, "_cached", None)
        assert egress.enabled(restricted) is expected
        assert egress.enabled(local) is expected


def test_egress_failure_refuses_to_start() -> None:
    session = _Session(exit_code=127, stderr=b"iptables is not installed in the sandbox image")

    with pytest.raises(egress.EgressError, match=r"not installed.*STRIX_EGRESS_ALLOWLIST=0"):
        asyncio.run(egress.apply(session, ["shop.example.com"]))


def test_approvals_default_on_for_restricted_unless_disabled() -> None:
    restricted, local = [{"restricted": True}], [{"restricted": False}]
    default = ActionApprovalSettings()

    headless = settings_for_environments(default, restricted, interactive=False)
    assert (headless.enabled, headless.mode) == (True, "auto")
    interactive = settings_for_environments(default, restricted, interactive=True)
    assert (interactive.enabled, interactive.mode) == (True, "ask")
    assert settings_for_environments(default, local, interactive=False).enabled is False
    disabled = ActionApprovalSettings(STRIX_ACTION_APPROVALS=False)
    assert settings_for_environments(disabled, restricted, interactive=False).enabled is False


def test_approval_judge_is_given_the_tier_of_the_target_touched() -> None:
    environments: list[dict[str, Any]] = [
        {"target": "https://shop.example.com", "tier": "production", "source": "declared"},
        {"target": "http://host.docker.internal:3000", "tier": "local", "source": "inferred"},
    ]
    for env in environments:
        env["restricted"] = env["tier"] == "production"
    facts = build_execution_facts({"environments": environments}, [])
    assert facts["environments"] == environments

    local = environment_of_action(environments, {"cmd": "curl http://host.docker.internal:3000"})
    assert [e["tier"] for e in local] == ["local"]
    # An action naming no target is judged against the restricted environments.
    unnamed = environment_of_action(environments, {"cmd": "python3 exploit.py"})
    assert unnamed == [
        {
            "target": "https://shop.example.com",
            "tier": "production",
            "source": "declared",
            "restricted": True,
        }
    ]


def test_rate_limit_spaces_requests_to_a_host(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [
        {"target": "https://shop.example.com", "safety": {"max_requests_per_second": 50}},
        {"target": "https://other.example.com", "safety": {}},
    ]
    limits = run_config.rate_limits(records)
    assert limits == {"shop.example.com": 50.0}
    monkeypatch.setattr(scope_guard, "_next_send", {})
    context = {"rate_limits": limits}

    async def _send() -> list[float]:
        return [
            await scope_guard.throttle(context, "https://shop.example.com/a"),
            await scope_guard.throttle(context, "https://shop.example.com/b"),
            await scope_guard.throttle(context, "https://other.example.com/"),
        ]

    first, second, other = asyncio.run(_send())
    assert first == 0.0
    assert 0.0 < second <= 0.02
    assert other == 0.0


# --- --plan --------------------------------------------------------------------


def test_plan_lists_retests_with_poc_safety_and_sends_nothing(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    identities = [{"name": "alice", "role": "user", "auth": {"method": "browser_session"}}]
    _write(project, {**_config(real_user_data=True), "identities": identities})
    args = _parse(monkeypatch, "--env", "production", "--plan", "--json")
    refs = git_state.source_refs(args.targets_info)
    store = knowledge.findings_dir(refs, args.project)
    store.mkdir(parents=True)
    findings = [
        {
            "finding_fingerprint": "f1",
            "title": "IDOR on orders",
            "severity": "high",
            "poc_script_code": "# STRIX_POC_SAFETY: read_only\nprint(1)",
        },
        {
            "finding_fingerprint": "f2",
            "title": "Stored XSS",
            "severity": "medium",
            "poc_script_code": "print(1)",
        },
        {"finding_fingerprint": "f3", "title": "Weak hash", "severity": "low"},
        {"finding_fingerprint": "f4", "title": "Fixed", "severity": "low", "remediated": True},
    ]
    (store / "vulnerabilities.json").write_text(json.dumps(findings), encoding="utf-8")

    assert plan.run_plan(args) == 0
    result = json.loads(capsys.readouterr().out)

    assert result["sends"] == "nothing"
    [env] = result["environments"]
    assert (env["label"], env["authorization"]) == ("production (declared)", "SEC-1432")
    assert [(r["fingerprint"], r["poc_safety"], r["poc_rerun"]) for r in env["retest"]] == [
        ("f1", "read_only", True),
        ("f2", "mutating", False),
        ("f3", None, False),
    ]
    assert "PoC re-run by the system: read_only" in env["restrictions"]
    assert "action approvals: on (mode auto)" in env["restrictions"]
    assert "egress allowlist: host.docker.internal, shop.example.com" in env["restrictions"]
    assert "rate limit: 50 request(s) per second" in env["restrictions"]
    assert result["identities"] == [
        {"name": "alice", "role": "user", "tenant": None, "auth_method": "browser_session"}
    ]
    assert not (project / "strix_data").exists()  # no run directory, no sandbox

    text = plan.render(plan.build_plan(args))
    assert "[high] IDOR on orders: PoC read_only, re-run" in text
    assert "[medium] Stored XSS: PoC mutating, not re-run" in text


# --- cleanup ledger --------------------------------------------------------------


def _finish_state(monkeypatch: pytest.MonkeyPatch, tier: str) -> Any:
    fake = SimpleNamespace(
        run_record={
            "environments": [
                {"target": "https://shop.example.com", "tier": tier, "restricted": True}
            ]
        },
        save_run_data=lambda: None,
    )
    monkeypatch.setattr(report_state, "_global_report_state", fake)
    return fake


def test_finish_is_refused_on_production_until_objects_are_settled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    test_objects.hydrate_test_objects_from_disk(tmp_path)
    fake = _finish_state(monkeypatch, "production")
    test_objects.register("alice@example.com", "account", "provisioned")
    test_objects.register("qa1@example.com", "account", "agent", removal="DELETE /api/users/7")
    test_objects.register("order-9917", "record", "agent")

    refusal = _left_on_target_refusal(None)
    assert refusal is not None
    assert refusal["success"] is False
    assert [o["identifier"] for o in refusal["left_on_target"]] == ["qa1@example.com", "order-9917"]
    assert refusal["left_on_target"][0]["removal"] == "DELETE /api/users/7"

    # A provisioned account is not the scan's to settle, and an unknown one is not accepted.
    assert test_objects.mark_removed(["alice@example.com", "nobody-1"], "x") == []
    assert test_objects.mark_removed(["qa1@example.com"], "DELETE -> 204, GET -> 404") == [
        "qa1@example.com"
    ]
    assert _left_on_target_refusal(None) is not None
    assert test_objects.acknowledge_left(["order-9917"], "orders cannot be deleted") == [
        "order-9917"
    ]
    assert _left_on_target_refusal(None) is None

    saved = json.loads((tmp_path / "test_objects.json").read_text(encoding="utf-8"))
    assert saved["qa1@example.com"]["removed"] is True
    assert saved["qa1@example.com"]["removal_evidence"] == "DELETE -> 204, GET -> 404"
    assert saved["order-9917"]["left_reason"] == "orders cannot be deleted"
    _record_left_on_target()
    assert [o["identifier"] for o in fake.run_record["left_on_target"]] == ["order-9917"]

    # Staging is not gated, a spent budget is not held, and the gate switch turns it off.
    test_objects.register("order-9918", "record", "agent")
    assert _left_on_target_refusal(None) is not None
    assert (
        _left_on_target_refusal(SimpleNamespace(reserve_stopped=True, budget_stopped=False)) is None
    )
    _finish_state(monkeypatch, "staging")
    assert _left_on_target_refusal(None) is None
    _finish_state(monkeypatch, "production")
    monkeypatch.setenv("STRIX_COVERAGE_GATE", "0")
    monkeypatch.setattr(loader, "_cached", None)
    assert _left_on_target_refusal(None) is None


def test_cleanup_tools_are_given_to_scan_agents() -> None:
    names = {getattr(tool, "name", "") for tool in factory._BASE_TOOLS}
    assert {
        "register_test_object",
        "mark_test_object_removed",
        "acknowledge_test_object_left",
    } <= names
    schema = test_objects.register_test_object.params_json_schema
    assert "removal" in schema["properties"]
