"""Model tiers: which model an agent runs on, decided in code.

- The main model (``STRIX_LLM``) does the testing.
- A light model (``STRIX_LIGHT_MODEL``) runs sub-agents whose skills are all
  reconnaissance or tooling: mapping and running scanners does not need the
  strongest model, and it is most of the token volume.
- A fallback model (``STRIX_FALLBACK_MODEL``) takes over an agent once when the
  provider refuses its request on content policy, instead of the agent failing.
- Per-agent-type models (``STRIX_AGENT_MODELS``, JSON) override both for the
  agents they name: a skill, a skill category, or ``validator``.

Every spawn records the model it runs on in its context (``MODEL_NAME_KEY``),
so usage is priced against the model that actually served it.
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Any

from strix.core.inputs import make_model_settings
from strix.skills import get_available_skills


if TYPE_CHECKING:
    from agents import RunConfig

    from strix.config.settings import Settings


MODEL_NAME_KEY = "model_name"
FALLBACK_RUN_CONFIG_KEY = "fallback_run_config"
ACTIVE_RUN_CONFIG_KEY = "_active_run_config"

LIGHT_SKILL_CATEGORIES = frozenset({"reconnaissance", "tooling"})


def derive_run_config(base: RunConfig, settings: Settings, model: str) -> RunConfig:
    """``base`` re-pointed at ``model``, with model settings resolved for it."""
    if model == base.model:
        return base
    return dataclasses.replace(
        base,
        model=model,
        model_settings=make_model_settings(
            settings.llm.reasoning_effort,
            model_name=model,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            request_timeout=settings.llm.timeout,
            prompt_cache=settings.llm.prompt_cache,
            extra_headers=settings.llm.extra_headers,
            extra_body=settings.llm.extra_body,
        ),
    )


def _light_skill_names() -> frozenset[str]:
    names: set[str] = set()
    for category, skills in get_available_skills().items():
        if category in LIGHT_SKILL_CATEGORIES:
            names.update(str(skill.get("name")) for skill in skills)
    return frozenset(names)


def is_light_task(skills: list[str]) -> bool:
    """True when every requested skill is a reconnaissance or tooling skill.

    An agent with no skills is not light: nothing says what it will do.
    """
    if not skills:
        return False
    light = _light_skill_names()
    return all(skill.rsplit("/", 1)[-1] in light for skill in skills)


def _skill_categories() -> dict[str, str]:
    return {
        str(skill.get("name")): category
        for category, skills in get_available_skills().items()
        for skill in skills
    }


def model_for(skills: list[str], settings: Settings, main_model: str, *, tier: str = "auto") -> str:
    """The model a sub-agent with ``skills`` runs on.

    ``STRIX_AGENT_MODELS`` applies when every skill maps (by name, else by
    category) to the same model; then the light tier; then the main model.
    """
    if tier not in {"auto", "light", "main"}:
        raise ValueError(f"unknown model tier: {tier}")
    overrides = settings.tiers.agent_models
    if overrides and skills:
        categories = _skill_categories()
        picked = set()
        for skill in skills:
            category, _, name = skill.rpartition("/")
            picked.add(overrides.get(name) or overrides.get(category or categories.get(name, "")))
        if len(picked) == 1 and (model := (picked.pop() or "").strip()):
            return model
    light = (settings.tiers.light_model or "").strip()
    if tier == "main":
        return main_model
    return light if light and (tier == "light" or is_light_task(skills)) else main_model


def model_of(context: dict[str, Any], default: str) -> str:
    name = context.get(MODEL_NAME_KEY)
    return name if isinstance(name, str) and name else default
