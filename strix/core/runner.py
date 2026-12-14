"""Top-level Strix scan runner."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import logging
import os
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents import RunConfig
from agents.sandbox import SandboxRunConfig
from openai import RateLimitError

from strix.agents.factory import build_strix_agent, make_child_factory
from strix.agents.prompt import render_scope_prompt, render_system_prompt
from strix.config import codex, load_settings
from strix.config import run_config as declared
from strix.config.models import (
    StrixProvider,
    configure_sdk_api_route,
    configure_sdk_model_defaults,
    model_supports_images,
    supports_strict_tool_schemas,
    uses_chat_completions_tool_schema,
)
from strix.config.settings import DEFAULT_MAX_TURNS, ActionApprovalSettings
from strix.core import phases, progress
from strix.core.action_approvals import (
    ActionApprovalGuard,
    ApprovalEventSink,
    build_execution_facts,
    settings_for_environments,
)
from strix.core.agents import AgentCoordinator, BudgetPolicy
from strix.core.execution import (
    respawn_subagents,
    run_agent_loop,
)
from strix.core.execution import (
    spawn_child_agent as start_child_agent,
)
from strix.core.hooks import (
    SUBAGENT_TURN_LIMITS_KEY,
    BudgetExceededError,
    ReportUsageHooks,
    recomputed_budget_flags,
)
from strix.core.inputs import (
    WHITEBOX_TARGET_TYPES,
    build_root_task,
    build_scan_targets,
    build_scope_context,
    make_model_settings,
)
from strix.core.paths import run_dir_for, runtime_state_dir
from strix.core.scope_guard import allowed_hosts
from strix.core.sessions import open_agent_session
from strix.core.source_analysis import build_call_graphs, run_static_baseline, source_trees
from strix.core.tiers import (
    FALLBACK_RUN_CONFIG_KEY,
    MODEL_NAME_KEY,
    derive_run_config,
    model_for,
)
from strix.core.validation import make_validator_spawner, pending_validation_ids
from strix.report.state import get_global_report_state, record_governed_usage
from strix.runtime import session_manager
from strix.telemetry import set_scan_phase
from strix.telemetry.logging import set_scan_id, setup_scan_logging
from strix.tools.finish.tool import finish_scan
from strix.tools.output_store import (
    WORKSPACE_SPILL_DIR,
    configure_spill_writer,
)
from strix.tools.reporting.tool import create_vulnerability_report


if TYPE_CHECKING:
    from agents.memory import SQLiteSession
    from agents.result import RunResultBase
    from agents.tool import Tool

    from strix.runtime.status import StatusSink
    from strix.tools.mcp import (
        McpConnectionRequest,
        McpRegistry,
    )


logger = logging.getLogger(__name__)

_MCP_PROMPT_WARMUP_TIMEOUT_SECONDS = 30.0

StreamEventSink = Callable[[str, Any], None]

# Receives the run's MCP connection roster as a list of non-secret status dicts
# ({"name", "provider", "tool_count", "dead", "state"}), once when the connections
# are registered and again on lifecycle transitions. An interface
# can persist it, render it, or forward it on as connection status. Kept as a
# snapshot of the whole roster (not a per-
# connection delta) so every call carries a consistent, current picture.
McpStatusSink = Callable[[list[dict[str, Any]]], None]


def _mcp_roster_payload(registry: McpRegistry) -> list[dict[str, Any]]:
    """The run's MCP roster as non-secret lifecycle status dicts."""
    return [
        {
            "name": status.name,
            "provider": status.provider,
            "tool_count": status.tool_count,
            "dead": status.dead,
            "state": status.state,
        }
        for status in registry.statuses()
    ]


def _mcp_prompt_roster(registry: McpRegistry) -> list[dict[str, Any]]:
    """The MCP roster rendered in agent prompts, with only verified counts."""
    return [
        {
            "name": summary.name,
            "purpose": summary.purpose,
            "tool_count": summary.tool_count if summary.state == "catalog_ready" else None,
            "state": summary.state,
        }
        for summary in registry.summaries()
    ]


def _configure_resources(scope_context: dict[str, Any]) -> None:
    """Load the run config's identities and guarded resources, and give agents the lease tools.

    Raises on an unusable config: a run told to guard its browsers must not start unguarded.
    """
    from strix.agents.factory import register_agent_tools
    from strix.tools.resources import registry
    from strix.tools.resources.tools import RESOURCE_TOOLS
    from strix.tools.test_objects.tools import register

    registry.configure(registry.load_run_config())
    if not registry.configured():
        return
    register_agent_tools(*RESOURCE_TOOLS)
    roster = registry.roster()
    scope_context["resources"] = roster
    for entry in roster["identities"]:
        # The approval judge treats declared accounts as the test's own.
        username = (registry.identity(entry["name"]) or {}).get("auth", {}).get("username")
        if username:
            register(str(username), "account", "provisioned")


def _load_environments(scan_config: dict[str, Any]) -> list[dict[str, Any]]:
    """Make the run config current and say which environment each live target is.

    Runs before the sandbox exists, so a run that must not start (an unusable
    config, identities against production without ``real_user_data``) is
    refused before a container or a request is made. A resumed run keeps what
    its start recorded about each target (the scanned commit, the version read).
    """
    config = declared.load()
    declared.configure(config, tier_override=os.environ.get(declared.TIER_ENV))
    try:  # the secret scrub is a separate piece; without it there is nothing to register with
        from strix.report.secrets import register_run_config_secrets
    except ImportError:
        pass
    else:
        register_run_config_secrets(config)
    environments = declared.environment_records(scan_config.get("targets") or [])
    if problem := declared.start_problem(environments):
        raise ValueError(problem)
    report_state = get_global_report_state()
    recorded = (report_state.run_record.get("environments") if report_state else None) or []
    for environment in environments:
        prior: dict[str, Any] = next(
            (r for r in recorded if r.get("target") == environment["target"]), {}
        )
        environment.update(
            {key: prior[key] for key in ("source_ref", "version_probe") if key in prior}
        )
        if environment.get("warning"):
            logger.warning("%s", environment["warning"])
    return environments


async def _apply_environments(
    scope_context: dict[str, Any],
    environments: list[dict[str, Any]],
    local_sources: list[dict[str, Any]],
    session: Any,
    proxy_upstream: str | None,
) -> None:
    """Put the environments in the scope context and ``run.json``, and restrict egress.

    ``environments`` and ``context_sources`` are the keys prompts and reports read.
    """
    from strix.runtime import egress

    if environments:  # absent, not empty, for a run with no live target
        scope_context["environments"] = environments
    context_sources = [
        {"path": f"/workspace/{source['workspace_subdir']}", "role": source["role"]}
        for source in local_sources
        if source.get("role") and source.get("workspace_subdir")
    ]
    if context_sources:
        scope_context["context_sources"] = context_sources
    record: dict[str, Any] = {"environments": environments}
    if declared.current():
        record["run_config"] = declared.public_view()
    if egress.enabled(environments):
        destinations = egress.allowed_destinations(
            scope_context.get("authorized_targets", []),
            [*load_settings().verification.extra_hosts(), proxy_upstream],
        )
        record["egress_allowlist"] = await egress.apply(
            session, destinations, declared.rate_limits(environments)
        )
    report_state = get_global_report_state()
    if report_state is not None:
        report_state.run_record.update(record)
        report_state.save_run_data()


def _record_mcp_connections(connection_names: list[str]) -> None:
    """Record which MCP servers this run configured, for the interfaces.

    A server's tools are offered to the model under a name built from the
    connection name and the tool's own name, which cannot be split back apart, so
    the TUI and the run viewer need the names to match a tool call against before
    they can show which server it went out to. Kept on the run record because the
    viewer reads a finished run from disk.
    """
    report_state = get_global_report_state()
    if report_state is None:
        return
    report_state.record_mcp_connections(connection_names)


def _note_exit_reason(reason: str) -> None:
    """Record why the scan stopped so the end-of-scan beacon reports it."""
    report_state = get_global_report_state()
    if report_state is not None and report_state.scan_ended_exit_reason is None:
        report_state.scan_ended_exit_reason = reason


def _persist_mcp_status(roster: list[dict[str, Any]]) -> None:
    """Write the run's non-secret MCP connection status roster to run.json.

    The viewer rebuilds its display by re-reading the run's files from disk, so
    it cannot see the in-memory ``mcp_status_sink`` the TUI consumes. Persisting
    the same non-secret roster (name / provider / tool_count / dead) gives the
    viewer a source it can poll. Runs regardless of whether an interface sink is
    attached, so the standalone / non-TUI CLI path records health too.
    """
    report_state = get_global_report_state()
    if report_state is None:
        return
    report_state.record_mcp_connection_status(roster)


def _merge_root_prompt_context(
    scope_context: dict[str, Any],
    extra_system_prompt_context: dict[str, Any] | None,
) -> dict[str, Any]:
    if not extra_system_prompt_context:
        return scope_context
    reserved_keys = scope_context.keys() & extra_system_prompt_context.keys()
    if reserved_keys:
        raise ValueError(
            "extra_system_prompt_context cannot override built-in scope keys: "
            f"{sorted(reserved_keys)}",
        )
    return {**scope_context, **extra_system_prompt_context}


def _compose_root_instructions_override(
    root_instructions_override: str | None,
    *,
    skills: list[str],
    scan_mode: str,
    is_whitebox: bool,
    is_diff_scoped: bool,
    interactive: bool,
    parallel_tool_calls: bool,
    system_prompt_context: dict[str, Any],
    supports_images: bool,
    report_tool: str,
    coverage_tools: bool,
    proxy_tools: bool,
    replace_scan_prompt: bool = False,
) -> str | None:
    if root_instructions_override is None:
        return None
    if replace_scan_prompt:
        return f"{root_instructions_override}\n\n{render_scope_prompt(system_prompt_context)}"

    base_instructions = render_system_prompt(
        skills=skills,
        scan_mode=scan_mode,
        is_whitebox=is_whitebox,
        is_root=True,
        is_diff_scoped=is_diff_scoped,
        interactive=interactive,
        parallel_tool_calls=parallel_tool_calls,
        system_prompt_context=system_prompt_context,
        include_scope=False,
        supports_images=supports_images,
        report_tool=report_tool,
        coverage_tools=coverage_tools,
        proxy_tools=proxy_tools,
    )
    return (
        f"{base_instructions}\n\n"
        "<root_scan_instructions_override>\n"
        "The following root scan instructions describe the task configuration.\n\n"
        f"{root_instructions_override}\n"
        "</root_scan_instructions_override>\n\n"
        f"{render_scope_prompt(system_prompt_context)}"
    )


async def _watch_silent_workers(coordinator: Any, threshold: int) -> None:
    """Poll once a minute; the coordinator tells each parent once per silence."""
    while True:
        await asyncio.sleep(min(60, threshold))
        with contextlib.suppress(Exception):
            await coordinator.notify_silent_workers(threshold)


async def run_strix_scan(
    *,
    scan_config: dict[str, Any],
    scan_id: str | None = None,
    image: str,
    local_sources: list[dict[str, Any]] | None = None,
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    coordinator: AgentCoordinator | None = None,
    interactive: bool = False,
    max_turns: int = DEFAULT_MAX_TURNS,
    max_budget_usd: float | None = None,
    budget_policy: BudgetPolicy = "stop",
    model: str | None = None,
    cleanup_on_exit: bool = True,
    event_sink: StreamEventSink | None = None,
    root_instructions_override: str | None = None,
    replace_root_scan_prompt: bool = False,
    extra_system_prompt_context: dict[str, Any] | None = None,
    status_sink: StatusSink | None = None,
    mcp_connection_requests: list[McpConnectionRequest] | None = None,
    mcp_status_sink: McpStatusSink | None = None,
    action_approvals: ActionApprovalSettings | None = None,
    approval_event_sink: ApprovalEventSink | None = None,
    root_finish_tool: Tool = finish_scan,
    report_tool: Tool = create_vulnerability_report,
    coverage_tools: bool = True,
    proxy: bool = True,
    proxy_upstream: str | None = None,
    subagent_turn_limits: Mapping[str, int] | None = None,
    select_tools: Callable[..., Sequence[Tool]] | None = None,
) -> RunResultBase | None:
    """Run or resume one Strix scan against a sandbox.

    ``root_instructions_override`` adds root scan instructions to the rendered
    root prompt without replacing the system-verified scope block.
    ``replace_root_scan_prompt=True`` makes it the root's whole prompt, followed
    by the scope, instead of adding it to the rendered scan prompt.
    ``extra_files`` entries (``{"workspace_path", "content"}``) are placed into
    the sandbox workspace at session bring-up; see
    :func:`strix.runtime.session_manager.create_or_reuse`.
    ``extra_system_prompt_context`` is merged into the root agent's scan
    context before prompt rendering. Child agents keep the standard scan prompt
    and context.
    ``budget_policy`` decides what happens when the LLM spend reaches
    ``max_budget_usd``: ``"stop"`` warns the agents as the limit approaches and
    ends the scan at it; ``"pause"`` tells the agents nothing and parks every
    agent before its next LLM call until the caller resumes the scan through
    ``coordinator.resume_budget()`` (optionally with a higher limit) or cancels
    it. ``coordinator.pause_budget()`` parks a running scan the same way.
    When the LLM provider rejects a call because the account is out of quota or
    credits, the scan pauses under either policy: every agent parks with its
    session intact and ``coordinator.pause_reason`` is set. It stays paused until
    ``coordinator.resume_budget()``, a user message in interactive mode, or a
    restart with ``--resume``.
    ``mcp_connection_requests`` supplies the run's MCP connections from any
    source: when given, the engine connects those requests; when ``None`` (the
    command-line default) it reads ``~/.strix/mcp-servers.json`` itself. Either
    way the engine does the connecting, so the caller passes inert configs plus
    metadata and never live sessions.
    ``action_approvals`` overrides action approval settings for this scan.
    ``approval_event_sink`` receives checked, requested, resolved, and automatic
    block events. Resolve pending IDs through ``coordinator.action_approvals``.
    ``root_finish_tool`` is the tool the root agent ends the run with.
    ``report_tool`` is the tool every agent files findings with, in place of
    ``create_vulnerability_report``.
    ``coverage_tools=False`` drops the coverage ledger tools and their prompt
    rules from every agent.
    ``subagent_turn_limits`` maps a skill name to a soft turn limit for sub-agents
    spawned with that skill (the largest applies). Agents are warned 10 turns
    before it and reminded past it, but never stopped.
    ``select_tools`` picks each agent's tools; see ``build_strix_agent``.
    """

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    if scan_id is None:
        scan_id = f"scan-{uuid.uuid4().hex[:8]}"

    run_dir = run_dir_for(scan_id)
    run_dir.mkdir(parents=True, exist_ok=True)
    state_dir = runtime_state_dir(run_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    teardown_logging = setup_scan_logging(run_dir)
    from strix.llm.audit_log import configure_audit_log

    configure_audit_log(
        run_dir / "llm_audit.jsonl" if load_settings().verification.audit_log else None
    )
    set_scan_id(scan_id)

    agents_path = state_dir / "agents.json"
    agents_db = state_dir / "agents.db"
    is_resume = agents_path.exists()

    logger.info(
        "%s Strix scan %s (image=%s, max_turns=%d, interactive=%s, run_dir=%s)",
        "Resuming" if is_resume else "Starting",
        scan_id,
        image,
        max_turns,
        interactive,
        run_dir,
    )

    settings = load_settings()
    from strix.llm.governance import configure_run

    configure_run(run_dir, on_usage=record_governed_usage)
    configure_sdk_model_defaults(settings)
    resolved_model = (model or settings.llm.model or "").strip()
    if not resolved_model:
        raise RuntimeError(
            "No LLM model configured. Set STRIX_LLM env or pass model= to run_strix_scan().",
        )
    if resolved_model != (settings.llm.model or "").strip() and not codex.subscription_model(
        resolved_model
    ):
        configure_sdk_api_route(resolved_model, settings)
    logger.info("LLM model resolved: %s", resolved_model)
    chat_completions_tools = uses_chat_completions_tool_schema(resolved_model, settings)
    strict_tool_schemas = supports_strict_tool_schemas(resolved_model)
    if not strict_tool_schemas:
        logger.info("Sending non-strict tool schemas: %s caps strict tools", resolved_model)
    supports_images = model_supports_images(resolved_model)
    if not supports_images:
        logger.info("Leaving out image tools: %s does not accept images", resolved_model)

    if budget_policy not in ("stop", "pause"):
        raise ValueError(f"unknown budget_policy: {budget_policy!r}")
    if coordinator is None:
        coordinator = AgentCoordinator()
    environments = _load_environments(scan_config)
    coordinator.action_approvals = ActionApprovalGuard(
        action_approvals
        if action_approvals is not None
        else settings_for_environments(
            settings.action_approvals, environments, interactive=interactive
        ),
        event_sink=approval_event_sink,
        default_model=resolved_model,
    )
    approval_settings = coordinator.action_approvals.settings
    if approval_settings.enabled and approval_settings.mode == "ask" and not interactive:
        logger.warning(
            "Action approvals are in ask mode but this scan is non-interactive; "
            "approvals will be decided by the timeout policy (%s).",
            approval_settings.on_timeout,
        )
    coordinator.set_snapshot_path(agents_path)
    coordinator.set_budget_policy(budget_policy)
    coordinator.set_llm_concurrency(load_settings().verification.llm_max_concurrency)
    coordinator.set_active_agent_cap(load_settings().verification.max_active_agents)
    coordinator.root_finish_tool = root_finish_tool.name
    coordinator.start_clock()

    from strix.tools.coverage.tools import hydrate_coverage_from_disk
    from strix.tools.notes.tools import hydrate_notes_from_disk
    from strix.tools.test_objects.tools import (
        hydrate_test_objects_from_disk,
        seed_provisioned_accounts,
    )
    from strix.tools.threat_model.tools import hydrate_threat_models_from_disk
    from strix.tools.todo.tools import hydrate_todos_from_disk

    hydrate_todos_from_disk(state_dir)
    hydrate_notes_from_disk(state_dir)
    hydrate_test_objects_from_disk(state_dir)
    seed_provisioned_accounts(str(scan_config.get("user_instructions") or ""))
    hydrate_coverage_from_disk(state_dir)
    hydrate_threat_models_from_disk(state_dir)
    from strix.tools.deployment.tools import hydrate_deployment_model_from_disk

    hydrate_deployment_model_from_disk(state_dir)
    from strix.tools.static_candidates.tools import hydrate_static_candidates_from_disk

    hydrate_static_candidates_from_disk(state_dir)
    from strix.tools.endpoints.tools import hydrate_endpoints_from_disk

    hydrate_endpoints_from_disk(state_dir)
    phases.hydrate_phases_from_disk(state_dir)

    root_id: str | None = None
    if is_resume:
        try:
            snap = json.loads(agents_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: agents.json is unreadable: {exc}",
            ) from exc
        if not agents_db.exists():
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: missing SDK session database at {agents_db}",
            )
        await coordinator.restore(snap)
        await coordinator.clear_restored_provider_pause()
        report_state = get_global_report_state()
        if report_state is not None:
            budget_stopped, reserve_stopped = recomputed_budget_flags(
                report_state.get_total_llm_cost(),
                max_budget_usd,
                interactive=interactive,
                budget_policy=budget_policy,
            )
            # Under the pause policy the hooks re-park at the first call if the
            # spend is still at the limit, so a restored pause flag would only
            # hold agents back after the limit was raised.
            await coordinator.reset_budget_stops(
                budget_stopped=budget_stopped,
                reserve_stopped=reserve_stopped,
                budget_paused=(
                    interactive and budget_policy != "pause" and coordinator.budget_paused
                ),
            )
        for aid, parent in coordinator.parent_of.items():
            if parent is None:
                root_id = aid
                break
        if root_id is None:
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: agents.json has no root agent (parent=None)",
            )
        logger.info(
            "Resume: restored coordinator with %d agent(s); root=%s",
            len(coordinator.statuses),
            root_id,
        )
    else:
        root_id = uuid.uuid4().hex[:8]

    logger.info("Bringing up sandbox session for scan %s", scan_id)
    set_scan_phase("sandbox_init")
    from strix.runtime import egress

    bundle = await session_manager.create_or_reuse(
        scan_id,
        image=image,
        local_sources=local_sources or [],
        extra_files=extra_files,
        status_sink=status_sink,
        proxy=proxy,
        proxy_upstream=proxy_upstream,
        # Decided before the container exists: it cannot be taken away afterwards.
        net_admin=not egress.enabled(environments),
    )
    report("Waiting for the first model response")
    logger.info("Sandbox ready for scan %s", scan_id)
    set_scan_phase("agent_setup")

    sandbox_session = bundle["session"]

    async def _spill_to_workspace(output_id: str, text: str) -> str | None:
        """Write an oversized tool result into the sandbox; return its path or None."""
        path = f"{WORKSPACE_SPILL_DIR}/{output_id}.txt"
        try:
            await sandbox_session.write(Path(path), io.BytesIO(text.encode("utf-8")))
        except Exception:
            logger.exception("failed to spill tool output to sandbox workspace")
            return None
        return path

    configure_spill_writer(_spill_to_workspace)

    sessions_to_close: list[SQLiteSession] = []
    mcp_registry: McpRegistry | None = None
    watchdog: asyncio.Task[None] | None = None
    progress_task: asyncio.Task[None] | None = None
    target_watch: asyncio.Task[None] | None = None
    progress_tracker = progress.Tracker()
    progress_targets = build_scan_targets(scan_config)

    try:
        targets = scan_config.get("targets") or []
        scan_mode = str(scan_config.get("scan_mode") or "deep")
        is_whitebox = any(t.get("type") in WHITEBOX_TARGET_TYPES for t in targets)
        diff_scope = scan_config.get("diff_scope")
        is_diff_scoped = bool(isinstance(diff_scope, dict) and diff_scope.get("active"))
        skills = list(scan_config.get("skills") or [])
        root_task = build_root_task(scan_config)
        # A resumed scan keeps the selection its phase state was started with.
        skipped_phases = list(scan_config.get("skip_phases") or []) or [
            p for p in phases.PHASES if phases.skipped(p)
        ]
        if not interactive and not is_resume and settings.verification.phases:
            phase_state = get_global_report_state()
            phases.init_phases(
                skipped_phases, phase_state.get_total_llm_cost() if phase_state else 0.0
            )
            if skipped_phases:
                kept = [p for p in phases.PHASES if p not in skipped_phases]
                root_task = (
                    f"{root_task}\n\nPHASES: this scan runs only these phases: "
                    f"{', '.join(kept)}. Skipped: {', '.join(skipped_phases)}. Do no work "
                    "that belongs to a skipped phase."
                )
        call_graphs: list[str] = []
        if is_whitebox:
            trees = source_trees(scan_config)
            if settings.verification.call_graph:
                report("Building the call graph")
                call_graphs = await build_call_graphs(sandbox_session, trees)
            if not is_resume and settings.verification.static_prepass:
                report("Running the static baseline (opengrep, gitleaks, trivy)")
                note = await run_static_baseline(sandbox_session, trees, settings, scan_mode)
                if note:
                    root_task = f"{root_task}\n\n{note}"
        if not is_resume and coverage_tools:
            # The endpoint inventory starts from the previous run's (already in
            # the run state) plus, with source mounted, what the code declares.
            from strix.tools.endpoints.prepass import inventory_note, seed_inventory

            if is_whitebox and not is_diff_scoped:
                report("Extracting routes for the endpoint inventory")
                note = await seed_inventory(sandbox_session, trees)
            else:
                note = inventory_note()
            if note:
                root_task = f"{root_task}\n\n{note}"
        model_settings = make_model_settings(
            settings.llm.reasoning_effort,
            model_name=resolved_model,
            force_required_tool_choice=settings.llm.force_required_tool_choice,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            request_timeout=settings.llm.timeout,
            prompt_cache=settings.llm.prompt_cache,
            extra_headers=settings.llm.extra_headers,
            extra_body=settings.llm.extra_body,
        )
        run_config = RunConfig(
            model=resolved_model,
            model_provider=StrixProvider(),
            model_settings=model_settings,
            sandbox=SandboxRunConfig(client=bundle["client"], session=bundle["session"]),
            trace_include_sensitive_data=False,
            # A hallucinated tool name is a recoverable model mistake, not a scan-ending
            # error: hand it back as a tool result so the agent can correct itself.
            tool_not_found_behavior="return_error_to_model",
        )
        hooks = ReportUsageHooks(
            model=resolved_model,
            max_budget_usd=max_budget_usd,
            max_turns=max_turns,
            interactive=interactive,
            budget_policy=budget_policy,
            record_tool_timings=settings.telemetry.run_record_timings,
        )
        coordinator.set_budget_limit_setter(hooks.set_max_budget_usd)
        budget_state = get_global_report_state()
        if budget_state is not None:
            # Recorded so a resume runs under the same limit without being told again.
            budget_state.run_record["max_budget_usd"] = max_budget_usd
        if interactive and budget_policy != "pause":
            coordinator.set_budget_extender(hooks.extend_budget)

        scope_context = build_scope_context(scan_config)
        _configure_resources(scope_context)
        await _apply_environments(
            scope_context, environments, local_sources or [], bundle["session"], proxy_upstream
        )

        # Attach the run's MCP connections and hold their live sessions in a
        # per-run registry. The connections are source-agnostic: a caller
        # (the SaaS/pro product) can supply them as mcp_connection_requests, and
        # when it does not the command-line path reads them from
        # ~/.strix/mcp-servers.json here. Either way one shared engine routine
        # does the connecting and populating. Nothing is registered as an agent
        # tool: every agent reaches these connections on demand through the
        # list_mcps / describe_mcp / call_mcp tools, guided by brief static prompt
        # guidance when any connection exists. Fail-open: a missing config, or a
        # server that will not connect, must never break a run.
        from strix.tools.mcp import (
            McpConnectionRequest,
            McpRegistry,
            load_user_mcp_configs,
        )

        mcp_registry = McpRegistry()
        try:
            if mcp_connection_requests is None:
                # Command-line default: read the user's file and wrap each config
                # in a bare request (no provider or transform), so this path is
                # exactly the old behavior.
                mcp_requests = [
                    McpConnectionRequest(config=config) for config in load_user_mcp_configs()
                ]
            else:
                mcp_requests = mcp_connection_requests
            if mcp_requests:
                for request in mcp_requests:
                    mcp_registry.register(request)
                _record_mcp_connections(mcp_registry.names())
                report(
                    f"MCP: configured {len(mcp_registry)} connection(s); "
                    "connecting and listing tools"
                )
                scope_context["mcp_available"] = True
                scope_context["mcp_connections"] = _mcp_prompt_roster(mcp_registry)

                def _emit_mcp_status() -> None:
                    scope_context["mcp_connections"] = _mcp_prompt_roster(mcp_registry)
                    roster = _mcp_roster_payload(mcp_registry)
                    _persist_mcp_status(roster)
                    if mcp_status_sink is not None:
                        try:
                            mcp_status_sink(roster)
                        except Exception:
                            logger.exception("MCP status sink failed")

                mcp_registry.set_status_sink(_emit_mcp_status)
                _emit_mcp_status()
                warmup_task = mcp_registry.start_warmup(max_concurrency=6)
                await asyncio.wait(
                    {warmup_task},
                    timeout=_MCP_PROMPT_WARMUP_TIMEOUT_SECONDS,
                )
        except Exception:
            logger.exception("Failed to configure user MCP servers; continuing without them")

        root_context = _merge_root_prompt_context(scope_context, extra_system_prompt_context)
        root_instructions = _compose_root_instructions_override(
            root_instructions_override,
            skills=skills,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            system_prompt_context=root_context,
            supports_images=supports_images,
            report_tool=report_tool.name,
            coverage_tools=coverage_tools,
            proxy_tools=proxy,
            replace_scan_prompt=replace_root_scan_prompt,
        )

        root_agent = build_strix_agent(
            name="Root Agent",
            skills=skills,
            is_root=True,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
            system_prompt_context=root_context,
            instructions_override=root_instructions,
            supports_images=supports_images,
            finish_tool=root_finish_tool,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            proxy_tools=proxy,
            select_tools=select_tools,
        )

        if not is_resume:
            await coordinator.register(
                root_id,
                "Root Agent",
                parent_id=None,
                task=root_task,
                skills=skills,
            )

        child_agent_builder = make_child_factory(
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
            system_prompt_context=scope_context,
            supports_images=supports_images,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            proxy_tools=proxy,
            select_tools=select_tools,
        )

        # Sub-agents run on the model their skills map to (STRIX_AGENT_MODELS,
        # then STRIX_LIGHT_MODEL); tool schemas depend on the model, so each
        # model gets its own builder and run config.
        tier_builders: dict[str, tuple[Any, RunConfig]] = {
            resolved_model: (child_agent_builder, run_config)
        }

        def _tier(model_name: str) -> tuple[Any, RunConfig]:
            if model_name not in tier_builders:
                tier_builders[model_name] = (
                    make_child_factory(
                        scan_mode=scan_mode,
                        is_whitebox=is_whitebox,
                        is_diff_scoped=is_diff_scoped,
                        interactive=interactive,
                        parallel_tool_calls=settings.llm.parallel_tool_calls,
                        chat_completions_tools=uses_chat_completions_tool_schema(
                            model_name, settings
                        ),
                        strict_tool_schemas=supports_strict_tool_schemas(model_name),
                        system_prompt_context=scope_context,
                        supports_images=model_supports_images(model_name),
                        report_tool=report_tool,
                        coverage_tools=coverage_tools,
                        select_tools=select_tools,
                    ),
                    derive_run_config(run_config, settings, model_name),
                )
            return tier_builders[model_name]

        async def spawn_child_agent(**kwargs: Any) -> dict[str, Any]:
            child_model = model_for(
                list(kwargs.get("skills") or []),
                settings,
                resolved_model,
                tier=kwargs.pop("model_tier", "auto"),
            )
            factory, child_run_config = _tier(child_model)
            kwargs["parent_ctx"] = {**kwargs["parent_ctx"], MODEL_NAME_KEY: child_model}
            return await start_child_agent(
                coordinator=coordinator,
                factory=factory,
                agents_db_path=agents_db,
                sessions_to_close=sessions_to_close,
                run_config=child_run_config,
                max_turns=max_turns,
                interactive=interactive,
                event_sink=event_sink,
                hooks=hooks,
                **kwargs,
            )

        spawn_validator = make_validator_spawner(
            settings=settings,
            main_model=resolved_model,
            run_config=run_config,
            coordinator=coordinator,
            agents_db_path=agents_db,
            sessions_to_close=sessions_to_close,
            interactive=interactive,
            scope_context=scope_context,
            is_whitebox=is_whitebox,
            root_context=lambda: context,
            event_sink=event_sink,
            hooks=hooks,
        )
        if "validation" in skipped_phases:
            spawn_validator = None
        verification = settings.verification
        # Headless only: interactively the user widens scope in conversation.
        scope_hosts = (
            allowed_hosts(scope_context.get("authorized_targets", []), verification.extra_hosts())
            if verification.scope_enforce and not interactive
            else None
        )

        context: dict[str, Any] = {
            "coordinator": coordinator,
            "spawn_validator": spawn_validator,
            "scope_hosts": scope_hosts,
            "call_graphs": call_graphs,
            MODEL_NAME_KEY: resolved_model,
            FALLBACK_RUN_CONFIG_KEY: (
                derive_run_config(run_config, settings, fallback)
                if (fallback := (settings.tiers.fallback_model or "").strip())
                else None
            ),
            "scope_target_values": tuple(
                str(t["value"])
                for t in scope_context.get("authorized_targets", [])
                if t.get("value")
            ),
            "sandbox_session": bundle["session"],
            "caido_client": bundle["caido_client"],
            "mcp_registry": mcp_registry,
            "agent_id": root_id,
            "parent_id": None,
            "interactive": interactive,
            "spawn_child_agent": spawn_child_agent,
            "scan_targets": build_scan_targets(scan_config),
            "approval_execution_facts": build_execution_facts(scope_context, local_sources or []),
            "rate_limits": declared.rate_limits(environments),
            "max_context_images": settings.runtime.max_context_images,
            "supports_images": supports_images,
            "coverage_tools": coverage_tools,
            SUBAGENT_TURN_LIMITS_KEY: dict(subagent_turn_limits or {}),
        }

        root_session = open_agent_session(root_id, agents_db)
        sessions_to_close.append(root_session)
        await coordinator.attach_runtime(root_id, session=root_session)

        if is_resume:
            await respawn_subagents(
                coordinator=coordinator,
                factory=child_agent_builder,
                agents_db_path=agents_db,
                sessions_to_close=sessions_to_close,
                run_config=run_config,
                max_turns=max_turns,
                interactive=interactive,
                parent_ctx=context,
                root_id=root_id,
                event_sink=event_sink,
                hooks=hooks,
            )

        if is_resume and spawn_validator is not None:
            for report_id in pending_validation_ids():
                await spawn_validator(report_id, resume=True)

        # On resume the task is seeded only if root's session is still empty
        # (interrupted before its first turn); otherwise its history drives it.
        initial_input: Any = root_task

        # Resume + new ``--instruction``: SDK replay drives root from
        # agents.db with ``initial_input=[]``, so a brand-new instruction
        # passed on the resume CLI would otherwise be silently ignored.
        # Inject it as a fresh user message in root's SDK session; the
        # next run cycle will replay it with the rest of the session.
        resume_instruction = str(scan_config.get("resume_instruction") or "").strip()
        if is_resume and resume_instruction:
            await coordinator.send(
                root_id,
                {
                    "from": "user",
                    "type": "instruction",
                    "priority": "high",
                    "content": resume_instruction,
                },
            )
            logger.info(
                "Resume: injected new instruction into root SDK session (len=%d)",
                len(resume_instruction),
            )

        async with coordinator._lock:
            root_status = coordinator.statuses.get(root_id)

        set_scan_phase("agent_loop")
        silent_s = settings.verification.worker_silent_seconds
        if interactive and silent_s:
            watchdog = asyncio.create_task(_watch_silent_workers(coordinator, silent_s))
        progress_task = asyncio.create_task(
            progress.track(
                progress_tracker, coordinator, get_global_report_state(), progress_targets
            )
        )
        target_watch = asyncio.create_task(
            progress.watch_targets(progress_tracker, coordinator, progress_targets)
        )
        result = await run_agent_loop(
            agent=root_agent,
            initial_input=initial_input,
            run_config=run_config,
            context=context,
            max_turns=max_turns,
            coordinator=coordinator,
            agent_id=root_id,
            interactive=interactive,
            session=root_session,
            start_parked=bool(interactive and is_resume and root_status != "running"),
            event_sink=event_sink,
            hooks=hooks,
        )
        if not interactive and result is not None:
            final = getattr(result, "final_output", None)
            # Lifecycle tools mark the root completed.
            async with coordinator._lock:
                root_completed = coordinator.statuses.get(root_id) == "completed"
            if not root_completed:
                logger.error(
                    "Scan %s ended without calling finish_scan. The agent "
                    "emitted a text-only turn instead of a lifecycle tool call, "
                    "so no executive report was written. Final output (first "
                    "300 chars): %r",
                    scan_id,
                    str(final)[:300],
                )
        return result  # noqa: TRY300
    except BudgetExceededError as exc:
        logger.info("Scan %s stopped: %s", scan_id, exc)
        _note_exit_reason("budget_exceeded")
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "stopped")
        return None
    except RateLimitError as exc:
        logger.warning(
            "Scan %s stopped: persistent rate limit from the LLM provider (%s). "
            "Resume with 'strix --resume %s' once the limit clears.",
            scan_id,
            exc,
            scan_id,
        )
        _note_exit_reason("rate_limited")
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "stopped")
        return None
    # SystemExit: the headless CLI's SIGINT handler exits from inside the loop.
    except (asyncio.CancelledError, KeyboardInterrupt, SystemExit):
        logger.info("Scan %s interrupted by the user", scan_id)
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "running")
        raise
    except BaseException:
        logger.exception("Strix scan %s failed", scan_id)
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "failed")
        raise
    finally:
        if watchdog is not None:
            watchdog.cancel()
        if target_watch is not None:
            target_watch.cancel()
        if progress_task is not None:
            progress_task.cancel()
            # Leave the final picture on disk (a finished scan reads 100%).
            with contextlib.suppress(Exception):
                await progress.refresh(
                    progress_tracker, coordinator, get_global_report_state(), progress_targets
                )
                # run.json was last written inside finish_scan, before the root's
                # status flipped: write the finished picture into it too.
                if (state := get_global_report_state()) is not None:
                    state.save_run_data()
        coordinator.action_approvals.block_pending()
        configure_spill_writer(None)
        configure_audit_log(None)
        # Settle descendants before closing sessions: on a clean finish a child
        # can still be mid-turn, and closing its session underneath it crashes it.
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.cancel_descendants(root_id)
        for s in sessions_to_close:
            with contextlib.suppress(Exception):
                s.close()
        if mcp_registry is not None:
            with contextlib.suppress(Exception):
                await mcp_registry.close()
        with contextlib.suppress(Exception):
            await coordinator._maybe_snapshot()
        if cleanup_on_exit:
            logger.info("Tearing down sandbox session for scan %s", scan_id)
            await session_manager.cleanup(scan_id)
        logger.info("Strix scan %s done", scan_id)
        teardown_logging()
