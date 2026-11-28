from __future__ import annotations

from typing import TYPE_CHECKING, Any

from strix.config import settings as settings_module
from strix.interface.tui.backend.model_roles import model_usage, models_snapshot


if TYPE_CHECKING:
    import pytest


def _settings(monkeypatch: pytest.MonkeyPatch, **env: str) -> Any:
    for key in (
        "STRIX_LIGHT_MODEL",
        "STRIX_FALLBACK_MODEL",
        "STRIX_AGENT_MODELS",
        "STRIX_VALIDATOR_MODEL",
        "STRIX_DEDUPE_MODEL",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("STRIX_LLM", "opus-5-5")
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return settings_module.Settings()


def test_roles_cover_every_configured_model(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _settings(
        monkeypatch,
        STRIX_LIGHT_MODEL="haiku",
        STRIX_FALLBACK_MODEL="sonnet",
        STRIX_AGENT_MODELS='{"vulnerabilities": "opus-4-8", "validator": "gpt"}',
    )
    roles = {row["role"]: row["model"] for row in models_snapshot(settings, {})["roles"]}
    assert roles == {
        "Main": "opus-5-5",
        "Light": "haiku",
        "Validator": "gpt",
        "Dedupe": "haiku",
        "Agent: vulnerabilities": "opus-4-8",
        "Fallback": "sonnet",
    }


def test_an_unset_fallback_says_how_to_set_one(monkeypatch: pytest.MonkeyPatch) -> None:
    roles = models_snapshot(_settings(monkeypatch), {})["roles"]
    fallback = roles[-1]
    assert (fallback["role"], fallback["model"]) == ("Fallback", "none")
    assert "STRIX_FALLBACK_MODEL" in fallback["note"]


def test_usage_is_rolled_up_per_model_busiest_first() -> None:
    usage = {
        "agents": [
            {"model": "opus-4-8", "total_tokens": 10, "cost": 1.0},
            {
                "model": "opus-5-5",
                "total_tokens": 300,
                "input_tokens": 250,
                "output_tokens": 50,
                "input_tokens_details": [{"cached_tokens": 100}, {"cached_tokens": 20}],
                "cost": 3.0,
            },
            {
                "model": "opus-4-8",
                "total_tokens": 20,
                "input_tokens": 15,
                "output_tokens": 5,
                "input_tokens_details": {"cached_tokens": 4},
                "cost": 0.5,
            },
            {"model": None, "total_tokens": 1},
        ]
    }
    zero = {"input_tokens": 0, "cached_tokens": 0, "output_tokens": 0}
    assert model_usage(usage) == [
        {
            "model": "opus-5-5",
            "agents": 1,
            "tokens": 300,
            "input_tokens": 250,
            "cached_tokens": 120,
            "output_tokens": 50,
            "cost": 3.0,
        },
        {
            "model": "opus-4-8",
            "agents": 2,
            "tokens": 30,
            "input_tokens": 15,
            "cached_tokens": 4,
            "output_tokens": 5,
            "cost": 1.5,
        },
        {"model": "unknown", "agents": 1, "tokens": 1, **zero, "cost": 0.0},
    ]
