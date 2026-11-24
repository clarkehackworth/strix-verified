"""Jinja-based system-prompt renderer."""

from __future__ import annotations

import logging
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from strix.skills import get_available_skills, load_skills, skill_search_dirs
from strix.utils.resource_paths import get_strix_resource_path


logger = logging.getLogger(__name__)


_PROMPT_DIRNAME = "prompts"

# Marks where the system prompt is split so the part before it can be cached.
# Removed before the prompt is sent.
CACHE_POINT = "<cache_point>"


def _resolve_skills(
    *,
    requested: list[str] | None,
    scan_mode: str = "deep",
    is_whitebox: bool = False,
    is_root: bool = False,
    is_diff_scoped: bool = False,
    has_live_target: bool = True,
) -> list[str]:
    """Build the deduped, ordered skills list for the prompt render.

    Each agent gets only the knowledge its role uses; everything else stays
    one ``load_skill`` away in the catalog.

    1. Whatever the caller asked for, in order.
    2. ``scan_modes/<mode>`` (always), plus ``scan_modes/diff`` when the
       run is scoped to a change set — diff scope overlays the depth
       mode rather than replacing it.
    3. ``analysis/counterevidence`` (always — closure discipline governs
       both the agents that close candidates and the root that reconciles
       them).
    4. Root only: ``coordination/root_agent`` and, with source,
       ``coordination/source_aware_whitebox``. The root never touches the
       target, so it gets no tooling or report-writing skills.
    5. Everyone else: ``tooling/python`` and
       ``analysis/severity_calibration``; ``tooling/agent_browser`` when
       the scan has a live target (code-only scans load it on demand);
       with source, ``custom/source_aware_sast`` and
       ``analysis/source_aware_discovery``.

    ``analysis/fix_verification`` is never automatic: a patch task asks
    for it in its ``skills``.
    """
    ordered: list[str] = list(requested or [])
    ordered.append(f"scan_modes/{scan_mode}")
    if is_diff_scoped:
        ordered.append("scan_modes/diff")
    ordered.append("analysis/counterevidence")
    if is_root:
        ordered.append("coordination/root_agent")
        if is_whitebox:
            ordered.append("coordination/source_aware_whitebox")
    else:
        ordered.append("tooling/python")
        if has_live_target:
            ordered.append("tooling/agent_browser")
        ordered.append("analysis/severity_calibration")
        if is_whitebox:
            ordered.append("custom/source_aware_sast")
            ordered.append("analysis/source_aware_discovery")

    deduped: list[str] = []
    seen: set[str] = set()
    for skill in ordered:
        if skill and skill not in seen:
            deduped.append(skill)
            seen.add(skill)
    return deduped


def _has_live_target(system_prompt_context: dict[str, Any] | None) -> bool:
    """Whether the scan has a target other than mounted source.

    With no targets known (a bare render), assume one so the browser
    guidance is kept rather than silently dropped.
    """
    # Lazy: strix.core.inputs imports strix.config.models, which imports this module.
    from strix.core.inputs import WHITEBOX_TARGET_TYPES  # noqa: PLC0415

    targets = (system_prompt_context or {}).get("authorized_targets") or []
    if not targets:
        return True
    return any(t.get("type") not in WHITEBOX_TARGET_TYPES for t in targets)


def render_system_prompt(
    *,
    skills: list[str] | None = None,
    scan_mode: str = "deep",
    is_whitebox: bool = False,
    is_root: bool = False,
    is_diff_scoped: bool = False,
    interactive: bool = False,
    parallel_tool_calls: bool = False,
    system_prompt_context: dict[str, Any] | None = None,
    include_scope: bool = True,
    supports_images: bool = True,
    report_tool: str = "create_vulnerability_report",
    coverage_tools: bool = True,
) -> str:
    """Render the system prompt. Returns empty string on template failure.

    The per-run scope (targets, MCP connections) goes last so the rest of the
    prompt is an identical prefix across runs and can be served from cache.
    """
    try:
        prompt_dir = get_strix_resource_path("agents", _PROMPT_DIRNAME)
        loader_dirs = [prompt_dir, *skill_search_dirs()]
        env = Environment(
            loader=FileSystemLoader(loader_dirs),
            autoescape=select_autoescape(
                enabled_extensions=(),
                default_for_string=False,
            ),
        )

        has_live_target = _has_live_target(system_prompt_context)
        shared = {
            name.split("/")[-1]
            for name in _resolve_skills(
                requested=None,
                scan_mode=scan_mode,
                is_whitebox=is_whitebox,
                is_root=is_root,
                is_diff_scoped=is_diff_scoped,
                has_live_target=has_live_target,
            )
        }
        skills_to_load = _resolve_skills(
            requested=skills,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_root=is_root,
            is_diff_scoped=is_diff_scoped,
            has_live_target=has_live_target,
        )
        skill_content = load_skills(
            skills_to_load, supports_images=supports_images, coverage_tools=coverage_tools
        )
        env.globals["get_skill"] = lambda name: skill_content.get(name, "")

        # Skills every agent of this kind loads come first, so siblings share them
        # as a cached prefix; the ones the caller asked for vary and go after.
        rendered = env.get_template("system_prompt.jinja").render(
            shared_skill_names=[name for name in skill_content if name in shared],
            requested_skill_names=[name for name in skill_content if name not in shared],
            available_skills=get_available_skills(),
            interactive=interactive,
            parallel_tool_calls=parallel_tool_calls,
            is_root=is_root,
            is_whitebox=is_whitebox,
            system_prompt_context=system_prompt_context or {},
            include_scope=include_scope,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            **skill_content,
        )
    except Exception:
        logger.exception("render_system_prompt failed; returning empty prompt")
        return ""
    else:
        logger.debug(
            "render_system_prompt: scan_mode=%s root=%s whitebox=%s skills=%d prompt_len=%d",
            scan_mode,
            is_root,
            is_whitebox,
            len(skill_content),
            len(rendered),
        )
        return str(rendered)


def render_scope_prompt(system_prompt_context: dict[str, Any] | None) -> str:
    """Render only the per-run scope block that ends the system prompt."""
    prompt_dir = get_strix_resource_path("agents", _PROMPT_DIRNAME)
    env = Environment(
        loader=FileSystemLoader(prompt_dir),
        autoescape=select_autoescape(enabled_extensions=(), default_for_string=False),
    )
    rendered = env.get_template("scope.jinja").render(
        system_prompt_context=system_prompt_context or {},
    )
    return str(rendered).strip()
