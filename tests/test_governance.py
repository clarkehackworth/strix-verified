from __future__ import annotations

import argparse
import importlib
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast


if TYPE_CHECKING:
    from pathlib import Path

import httpx
import pytest
from agents import ModelSettings

from strix.core import tiers
from strix.llm import governance, request_log


@pytest.fixture(name="_governed")
def governed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    llm = SimpleNamespace(
        max_cost=1.0,
        max_requests=10,
        max_input_tokens=1000,
        max_prompt_bytes=10000,
    )
    monkeypatch.setattr(governance, "load_settings", lambda: SimpleNamespace(llm=llm))
    token = governance._run.set(None)
    governance.configure_run(tmp_path / "scan")
    yield llm
    governance._run.reset(token)


def test_run_and_agent_scopes_preserve_existing_body(_governed: Any) -> None:
    settings = ModelSettings(extra_body={"devin_external_tools": True, "other": "preserved"})
    one = request_log.bind_call_context("one", "one")
    first = governance.prepare_settings(
        "openai/devin/claude-sonnet-5-5-medium", settings, agent_id="one"
    )
    request_log.reset_call_context(one)
    two = request_log.bind_call_context("two", "two")
    second = governance.prepare_settings("devin/claude-opus-5-5-medium", settings, agent_id="two")
    request_log.reset_call_context(two)
    assert first.extra_body and second.extra_body
    assert first.extra_body["devin_external_tools"] == "governed-v1"
    assert (
        first.extra_body["devin_external_session"]["run"]
        == second.extra_body["devin_external_session"]["run"]
    )
    assert first.extra_body["devin_external_session"]["agent"] == "one"
    assert second.extra_body["devin_external_session"]["agent"] == "two"
    assert first.extra_body["other"] == "preserved"
    assert "devin_budget" not in (settings.extra_body or {})


def test_resume_checks_saved_budget_before_model_preflight(
    _governed: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cli = importlib.import_module("strix.interface.main")
    record = tmp_path / "run.json"
    saved = json.dumps({"llm_usage": {"requests": 1299, "input_tokens": 206718314}})
    record.write_text(saved)
    panels: list[tuple[str, str]] = []

    async def warm_up() -> None:
        pytest.fail("An over-budget resume must not issue a model preflight")

    monkeypatch.setattr(cli, "run_dir_for", lambda _name: tmp_path)
    monkeypatch.setattr(cli, "warm_up_llm", warm_up)
    monkeypatch.setattr(cli, "set_scan_phase", lambda _phase: None)
    monkeypatch.setattr(cli, "report_error", lambda *_args: None)
    monkeypatch.setattr(
        cli, "_print_error_panel", lambda title, message: panels.append((title, message))
    )
    with pytest.raises(SystemExit) as exc:
        cli._bootstrap_scan(argparse.Namespace(resume="saved"))
    assert exc.value.code == 1
    assert panels and "1,299" in panels[0][1]
    assert record.read_text() == saved


def test_non_devin_models_are_unchanged(_governed: Any) -> None:
    settings = ModelSettings()
    assert governance.prepare_settings("openai/gpt-4.1", settings) is settings


def test_partial_limits_fail_closed(_governed: Any) -> None:
    _governed.max_cost = None
    with pytest.raises(RuntimeError, match="STRIX_MAX_COST"):
        governance.prepare_settings("devin/claude-opus-5-5-medium", ModelSettings())


def test_old_run_cannot_reset_request_usage(_governed: Any, tmp_path: Path) -> None:
    (tmp_path / "run.json").write_text(json.dumps({"llm_usage": {"requests": 11}}))
    with pytest.raises(RuntimeError, match="saved run"):
        governance.configure_run(tmp_path)


def test_continuation_preserves_history_and_scope_across_resumes(
    _governed: Any, tmp_path: Path
) -> None:
    record = tmp_path / "run.json"
    saved = json.dumps(
        {"status": "stopped", "llm_usage": {"requests": 1299, "input_tokens": 206718314}}
    )
    record.write_text(saved)
    window = governance.authorize_continuation(tmp_path)
    settings = ModelSettings(extra_body={"devin_external_tools": True})
    governance.configure_run(tmp_path)
    first = governance.prepare_settings("devin/claude-sonnet-5-5-medium", settings)
    governance.configure_run(tmp_path)
    second = governance.prepare_settings("devin/claude-sonnet-5-5-medium", settings)
    assert first.extra_body == second.extra_body
    assert first.extra_body and first.extra_body["devin_budget"]["max_requests"] == 10
    assert record.read_text() == saved
    with pytest.raises(FileExistsError):
        governance.authorize_continuation(tmp_path)
    assert json.loads((tmp_path / "governance-continuation.json").read_text()) == window


@pytest.mark.parametrize("metric,used", [("requests", 1309), ("input_tokens", 206719314)])
def test_continuation_does_not_rebaseline_after_new_work(
    _governed: Any, tmp_path: Path, metric: str, used: int
) -> None:
    record = tmp_path / "run.json"
    saved = {"status": "stopped", "llm_usage": {"requests": 1299, "input_tokens": 206718314}}
    record.write_text(json.dumps(saved))
    governance.authorize_continuation(tmp_path)
    saved["llm_usage"][metric] = used
    record.write_text(json.dumps(saved))
    with pytest.raises(RuntimeError, match="limit reached"):
        governance.configure_run(tmp_path)


def test_continuation_native_accounting_and_acu_stop_survive_resume(
    _governed: Any, tmp_path: Path
) -> None:
    record = tmp_path / "run.json"
    saved = {
        "status": "stopped",
        "llm_usage": {"requests": 1299, "input_tokens": 206718314},
        "governed_usage": {"requests": 1299, "cost": 493.0},
    }
    record.write_text(json.dumps(saved))
    governance.authorize_continuation(tmp_path)
    observed: list[dict[str, Any]] = []
    governance.configure_run(tmp_path, on_usage=lambda _name, usage: observed.append(usage))
    governance._observe_payload({"usage": {"devin": {"requests": 1, "acuCost": 0.3}}})
    assert observed[-1]["cost"] == 0.3
    saved["governed_usage"] = observed[-1]
    record.write_text(json.dumps(saved))
    governance.configure_run(tmp_path)
    governance._observe_payload({"usage": {"devin": {"requests": 2, "acuCost": 1.0}}})
    run = governance._run.get()
    assert run is not None
    saved["governed_usage"] = {**run.usage, "continuation": observed[-1]["continuation"]}
    record.write_text(json.dumps(saved))
    with pytest.raises(RuntimeError, match="max_cost"):
        governance.configure_run(tmp_path)
    window = json.loads((tmp_path / "governance-continuation.json").read_text())
    assert window["previous_usage"]["cost"] == 493.0


@pytest.mark.parametrize("mutation", ["limits", "disabled", "rollback", "incomplete"])
def test_continuation_rejects_unsafe_resume(_governed: Any, tmp_path: Path, mutation: str) -> None:
    record = tmp_path / "run.json"
    saved: dict[str, Any] = {
        "status": "stopped",
        "llm_usage": {"requests": 1299, "input_tokens": 206718314},
    }
    record.write_text(json.dumps(saved))
    window = governance.authorize_continuation(tmp_path)
    if mutation == "limits":
        _governed.max_requests = 20
    elif mutation == "disabled":
        for key in vars(_governed):
            setattr(_governed, key, None)
    elif mutation == "rollback":
        saved["llm_usage"]["requests"] = 0
    else:
        saved["governed_usage"] = {
            "requests": 1,
            "incomplete": True,
            "continuation": {"id": window["id"]},
        }
    record.write_text(json.dumps(saved))
    with pytest.raises(RuntimeError):
        governance.configure_run(tmp_path)


@pytest.mark.parametrize("disable", [False, True])
def test_continuation_rejects_runtime_limit_changes(
    _governed: Any, tmp_path: Path, disable: bool
) -> None:
    (tmp_path / "run.json").write_text(
        json.dumps({"status": "stopped", "llm_usage": {"requests": 1299}})
    )
    governance.authorize_continuation(tmp_path)
    governance.configure_run(tmp_path)
    if disable:
        for key in vars(_governed):
            setattr(_governed, key, None)
    else:
        _governed.max_cost = 100
    with pytest.raises(RuntimeError, match="authorization"):
        governance.prepare_settings(
            "devin/claude-sonnet-5-5-medium",
            ModelSettings(extra_body={"devin_external_tools": True}),
        )


def test_continuation_is_bound_to_its_run(_governed: Any, tmp_path: Path) -> None:
    (tmp_path / "run.json").write_text(
        json.dumps({"status": "stopped", "llm_usage": {"requests": 1299}})
    )
    window = governance.authorize_continuation(tmp_path)
    window["run_scope"] = "another-run"
    (tmp_path / "governance-continuation.json").write_text(json.dumps(window))
    with pytest.raises(RuntimeError, match="authorization"):
        governance.configure_run(tmp_path)


def test_continuation_cannot_be_authorized_for_a_running_scan(
    _governed: Any, tmp_path: Path
) -> None:
    (tmp_path / "run.json").write_text(
        json.dumps({"status": "running", "llm_usage": {"requests": 1299}})
    )
    with pytest.raises(RuntimeError, match="stopped"):
        governance.authorize_continuation(tmp_path)


class Chunks(httpx.AsyncByteStream):
    async def __aiter__(self):
        for chunk in (
            b'data: {"usage":{"devin":{"requests":2,"acu',
            b'Cost":0.3}}}\n\n',
            b"data: [DONE]\n\n",
        ):
            yield chunk


async def test_sse_usage_is_observed_without_changing_transport(_governed: Any) -> None:
    original = b"".join([chunk async for chunk in Chunks()])
    observed = b"".join(
        [chunk async for chunk in governance._UsageStream(Chunks(), streaming=True)]
    )
    run = governance._run.get()
    assert run is not None
    assert (observed, run.usage["requests"], run.usage["cost"]) == (original, 2, 0.3)


def test_provider_extension_usage_is_observed(_governed: Any) -> None:
    governance._observe_payload(
        {
            "choices": [
                {
                    "delta": {
                        "provider_specific_fields": {"devin_usage": {"requests": 2, "acuCost": 0.3}}
                    }
                }
            ]
        }
    )
    run = governance._run.get()
    assert run is not None and run.usage["cost"] == 0.3


def test_usage_snapshots_are_not_added_twice(_governed: Any) -> None:
    for _ in range(2):
        governance._observe_payload({"usage": {"devin": {"requests": 2, "acuCost": 0.3}}})
    run = governance._run.get()
    assert run is not None and run.usage["cost"] == 0.3


def test_explicit_light_tier_for_custom_recon() -> None:
    settings = cast(
        "Any", SimpleNamespace(tiers=SimpleNamespace(agent_models={}, light_model="sonnet"))
    )
    assert tiers.model_for([], settings, "opus", tier="light") == "sonnet"
    assert tiers.model_for([], settings, "opus", tier="main") == "opus"
    with pytest.raises(ValueError):
        tiers.model_for([], settings, "opus", tier="invalid")
