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
    llm.run_dir = tmp_path / "scan"
    token = governance._run.set(None)
    governance.configure_run(llm.run_dir)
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


def test_devin_requires_a_cost_limit(_governed: Any) -> None:
    _governed.max_cost = None
    governance.configure_run(_governed.run_dir)
    with pytest.raises(RuntimeError, match="STRIX_MAX_COST"):
        governance.prepare_settings("devin/claude-opus-5-5-medium", ModelSettings())


def _budget(run_dir: Path) -> tuple[str, dict[str, Any]]:
    governance.configure_run(run_dir)
    sent = governance.prepare_settings(
        "devin/claude-sonnet-5-5-medium", ModelSettings(extra_body={"devin_external_tools": True})
    ).extra_body
    assert sent
    return sent["devin_external_session"]["run"], sent["devin_budget"]


def test_old_run_cannot_reset_request_usage(_governed: Any, tmp_path: Path) -> None:
    (tmp_path / "run.json").write_text(json.dumps({"llm_usage": {"requests": 11}}))
    with pytest.raises(RuntimeError, match=r"STRIX_MAX_REQUESTS.*--resume"):
        governance.configure_run(tmp_path)


def test_raising_a_limit_resumes_with_the_remaining_budget(_governed: Any, tmp_path: Path) -> None:
    record = tmp_path / "run.json"
    scope, budget = _budget(tmp_path)
    assert budget == {
        "max_requests": 10,
        "max_input_tokens": 1000,
        "max_prompt_bytes": 10000,
        "max_acu": 1.0,
    }
    assert _budget(tmp_path) == (scope, budget)  # ordinary resume: same pinned budget
    saved = json.dumps(
        {
            "llm_usage": {"requests": 10, "input_tokens": 400},
            "governed_usage": {"requests": 10, "cost": 0.75},
        }
    )
    record.write_text(saved)
    with pytest.raises(RuntimeError, match="limit reached"):
        governance.configure_run(tmp_path)
    assert governance.limit_change(tmp_path) is None
    _governed.max_requests, _governed.max_cost = 30, 2.0
    assert "Run limits changed" in (governance.limit_change(tmp_path) or "")
    raised_scope, raised = _budget(tmp_path)
    assert raised_scope != scope
    assert raised == {
        "max_requests": 20,
        "max_input_tokens": 600,
        "max_prompt_bytes": 10000,
        "max_acu": 1.25,
    }
    assert _budget(tmp_path) == (raised_scope, raised)
    assert record.read_text() == saved
    # Limits can change again, any number of times.
    _governed.max_requests = 40
    assert _budget(tmp_path)[1]["max_requests"] == 30


def test_gateway_usage_stays_a_run_total_across_windows(_governed: Any, tmp_path: Path) -> None:
    record = tmp_path / "run.json"
    saved: dict[str, Any] = {
        "llm_usage": {"requests": 5},
        "governed_usage": {"requests": 5, "cost": 0.5},
    }
    record.write_text(json.dumps(saved))
    _governed.max_cost = 2.0
    observed: list[dict[str, Any]] = []
    governance.configure_run(tmp_path, on_usage=lambda _name, usage: observed.append(usage))
    governance._observe_payload({"usage": {"devin": {"requests": 1, "acuCost": 0.3}}})
    assert (observed[-1]["requests"], observed[-1]["cost"]) == (6, 0.8)
    saved["governed_usage"] = observed[-1]
    record.write_text(json.dumps(saved))
    governance.configure_run(tmp_path, on_usage=lambda _name, usage: observed.append(usage))
    governance._observe_payload({"usage": {"devin": {"requests": 2, "acuCost": 1.6}}})
    assert (observed[-1]["requests"], observed[-1]["cost"]) == (7, 2.1)
    saved["governed_usage"] = observed[-1]
    record.write_text(json.dumps(saved))
    with pytest.raises(RuntimeError, match="STRIX_MAX_COST"):
        governance.configure_run(tmp_path)


def test_limits_are_independent_and_old_authorizations_are_ignored(
    _governed: Any, tmp_path: Path
) -> None:
    (tmp_path / "governance-continuation.json").write_text("{}")
    (tmp_path / "run.json").write_text(json.dumps({"llm_usage": {"requests": 9999}}))
    _governed.max_requests = _governed.max_input_tokens = _governed.max_prompt_bytes = None
    assert _budget(tmp_path)[1] == {"max_acu": 1.0}
    for key in vars(_governed):
        setattr(_governed, key, None)
    assert governance.validate_run(tmp_path) is False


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
