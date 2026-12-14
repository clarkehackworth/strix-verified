"""Scan bootstrap shared by the CLI entry point and the TUI setup flow.

Target resolution, run preparation, model preflight, and start-of-run
telemetry live here so ``strix.interface.main`` (the CLI) and
``strix.interface.tui.runtime`` (interactive setup) depend on one module
instead of each other. Everything raises ordinary exceptions; rendering
errors and exiting the process is the caller's job.
"""

from __future__ import annotations

import asyncio
import logging
import re
import unicodedata
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

from strix.config import Settings, codex, load_settings, run_config
from strix.core.paths import run_dir_for
from strix.interface import git_state, pr_scope
from strix.interface.utils import (
    assign_workspace_subdirs,
    clone_repository,
    collect_local_sources,
    context_local_sources,
    dedupe_local_targets,
    derive_local_base_name,
    generate_run_name,
    infer_target_type,
    is_whitebox_scan,
    read_target_list_file,
    resolve_diff_scope_context,
    rewrite_localhost_targets,
    stage_api_specs,
    write_fetched_collection,
)
from strix.telemetry import posthog, scarf
from strix.utils.api_spec import (
    SpecParseError,
    fetch_postman_collection,
    fetch_postman_environment,
    load_spec,
    spec_base_urls,
    spec_title,
)


if TYPE_CHECKING:
    import argparse

    from agents.models.interface import Model

logger = logging.getLogger(__name__)

HOST_GATEWAY_HOSTNAME = "host.docker.internal"


class ModelConnectionError(RuntimeError):
    """An ordinary model preflight failure, annotated with its model route."""

    def __init__(self, model_name: str, cause: BaseException) -> None:
        super().__init__(str(cause))
        self.model_name = model_name


def _first_non_ascii(value: str) -> tuple[int, str] | None:
    for position, char in enumerate(value):
        if ord(char) > 0x7F:
            return position, char
    return None


def _header_candidates(
    prefix: str, model: str | None, api_key: str | None, extra_headers: dict[str, str] | None
) -> list[tuple[str, str]]:
    candidates: list[tuple[str, str]] = []
    if api_key and not codex.subscription_model(model):
        candidates.append((f"{prefix}LLM_API_KEY", api_key))
    for header, value in (extra_headers or {}).items():
        candidates.append((f"{prefix}LLM_EXTRA_HEADERS header name {header!r}", header))
        candidates.append((f"{prefix}LLM_EXTRA_HEADERS value for {header!r}", value))
    return candidates


def check_header_safe_credentials(settings: Settings) -> None:
    llm = settings.llm
    dedupe = settings.dedupe
    candidates = _header_candidates("", llm.model, llm.api_key, llm.extra_headers)
    if dedupe.model:
        candidates += _header_candidates(
            "DEDUPE_", dedupe.model, (dedupe.api_key or "").strip(), dedupe.extra_headers
        )
    for setting, value in candidates:
        found = _first_non_ascii(value)
        if found is None:
            continue
        position, char = found
        raise ValueError(
            f"{setting} contains a character that cannot be sent in an HTTP header: "
            f"U+{ord(char):04X} ({unicodedata.name(char, 'unnamed character')}) "
            f"at position {position + 1} of {len(value)}. Re-enter the value without it."
        )


async def preflight_model_connection(
    model_name: str,
    *,
    settings: Settings | None = None,
) -> None:
    """Verify the configured model route before starting a scan."""
    from strix.config.models import StrixProvider, configure_sdk_model_defaults

    resolved_settings = load_settings() if settings is None else settings
    check_header_safe_credentials(resolved_settings)
    configure_sdk_model_defaults(resolved_settings)
    model = StrixProvider().get_model(model_name)
    await preflight_request(
        model,
        model_name=model_name,
        extra_headers=resolved_settings.llm.extra_headers,
        extra_body=resolved_settings.llm.extra_body,
        timeout=resolved_settings.llm.preflight_timeout,
        api_base_setting="LLM_API_BASE",
        api_key=resolved_settings.llm.api_key,
        api_base=resolved_settings.llm.api_base,
    )


async def _preflight_catalog(
    model_name: str,
    *,
    api_key: str | None,
    api_base: str | None,
    extra_headers: dict[str, str] | None,
    timeout: int,
    api_base_setting: str,
) -> None:
    if not api_base:
        raise ValueError(f"Governed preflight requires {api_base_setting}")
    headers = httpx.Headers(extra_headers or {})
    if api_key:
        headers.setdefault("Authorization", f"Bearer {api_key}")
    if "authorization" not in headers:
        raise ValueError("Governed preflight requires gateway authentication")
    async with httpx.AsyncClient(headers=headers, timeout=timeout) as client:
        response = await client.get(f"{api_base.rstrip('/')}/models")
        response.raise_for_status()
        catalog = response.json().get("data", [])
    model_id = model_name.removeprefix("openai/")
    if not any(isinstance(entry, dict) and entry.get("id") == model_id for entry in catalog):
        raise ValueError(f"Configured model is not listed by the gateway: {model_id}")


async def preflight_request(
    model: Model,
    *,
    model_name: str,
    extra_headers: dict[str, str] | None,
    extra_body: dict[str, Any] | None,
    timeout: int,
    api_base_setting: str,
    api_key: str | None = None,
    api_base: str | None = None,
) -> None:
    """Send one tiny request to ``model`` and fail if it does not answer in ``timeout`` seconds.

    ``api_base_setting`` names the environment variable that points at this
    model's endpoint, so the timeout message sends the user to the right one.
    """
    from agents.models.interface import ModelTracing

    from strix.core.inputs import make_model_settings
    from strix.llm.governance import governs

    request_settings = make_model_settings(
        None,
        model_name=model_name,
        request_timeout=timeout,
        prompt_cache=False,
        extra_headers=extra_headers,
        extra_body=extra_body,
        has_tools=False,
    )
    try:
        if governs(model_name):
            await asyncio.wait_for(
                _preflight_catalog(
                    model_name,
                    api_key=api_key,
                    api_base=api_base,
                    extra_headers=extra_headers,
                    timeout=timeout,
                    api_base_setting=api_base_setting,
                ),
                timeout=timeout,
            )
            return
        await asyncio.wait_for(
            model.get_response(
                system_instructions="You are a helpful assistant.",
                input="Reply with just 'OK'.",
                model_settings=request_settings,
                tools=[],
                output_schema=None,
                handoffs=[],
                tracing=ModelTracing.DISABLED,
                previous_response_id=None,
                conversation_id=None,
                prompt=None,
            ),
            timeout=timeout,
        )
    except (TimeoutError, httpx.TimeoutException):
        raise TimeoutError(
            f"{model_name} did not answer within {timeout}s (LLM_PREFLIGHT_TIMEOUT). "
            f"Check {api_base_setting} and that the endpoint is reachable."
        ) from None


def build_targets_info(args: argparse.Namespace) -> None:
    """Populate ``args.targets_info`` from target/target-list inputs.

    Raises :class:`ValueError` with a user-facing message on any bad input so
    callers can surface it via ``parser.error`` (CLI) or a console panel (home
    page).
    """
    args.targets_info = []
    targets = list(args.target or [])
    for target_list_path in args.target_list or []:
        targets.extend(read_target_list_file(target_list_path))

    for target in targets:
        try:
            target_type, target_dict = infer_target_type(target)
        except ValueError as e:
            raise ValueError(f"Invalid target '{target}': {e}") from None

        if target_type == "local_code":
            display_target = target_dict.get("target_path", target)
        else:
            display_target = target

        if target_type == "api_spec":
            _resolve_api_spec(target, target_dict)

        args.targets_info.append(
            {"type": target_type, "details": target_dict, "original": display_target}
        )

    args.targets_info = dedupe_local_targets(args.targets_info)

    assign_workspace_subdirs(args.targets_info)
    rewrite_localhost_targets(args.targets_info, HOST_GATEWAY_HOSTNAME)


def _resolve_api_spec(target: str, details: dict[str, Any]) -> None:
    """Read the spec up front so bad input fails before the run starts.

    Records the declared base URLs (the only thing scope authorization can take
    from a spec) and, for a ``postman://`` target, downloads the collection to a
    local file so the sandbox never needs the Postman API key.
    """
    try:
        if details.get("source") == "postman_api":
            collection_uid = str(details["collection_uid"])
            api_key = load_settings().integrations.postman_api_key or ""
            raw = fetch_postman_collection(collection_uid, api_key)
            environment_uid = str(details.get("environment_uid") or "")
            extra_variables = (
                fetch_postman_environment(environment_uid, api_key) if environment_uid else None
            )
            details["target_spec"] = write_fetched_collection(raw, collection_uid)
        else:
            raw = load_spec(str(details["target_spec"]))
            extra_variables = None
        base_urls = spec_base_urls(raw, extra_variables=extra_variables)
    except SpecParseError as exc:
        raise ValueError(f"Invalid API spec '{target}': {exc}") from None

    details["spec_title"] = spec_title(raw)
    details["base_urls"] = base_urls


def prepare_run(args: argparse.Namespace) -> None:
    """Resolve the run name, clone repos, compute diff-scope, and persist state.

    Shared by the CLI startup path and the interactive TUI setup phase (once the
    user has supplied a target via ``/target``). Mutates *args* in place and
    raises :class:`ValueError` on any preparation failure.
    """
    args.run_name = args.resume or generate_run_name(args.targets_info)

    if args.resume:
        return

    for target_info in args.targets_info:
        if target_info["type"] == "repository":
            repo_url = target_info["details"]["target_repo"]
            dest_name = target_info["details"].get("workspace_subdir")
            cloned_path = clone_repository(repo_url, args.run_name, dest_name)
            target_info["details"]["cloned_repo_path"] = cloned_path

    args.environments = pin_deployed_refs(args)
    for record in args.environments:
        probe_version(record)
    git_state.before_sources(args)  # fork hook: --ref, recorded commits
    args.local_sources = collect_local_sources(args.targets_info)
    args.local_sources.extend(stage_api_specs(args.targets_info, args.run_name))
    diff_scope = resolve_diff_scope_context(
        local_sources=args.local_sources,
        scope_mode=args.scope_mode,
        diff_base=args.diff_base,
        non_interactive=args.non_interactive,
    )
    args.diff_scope = diff_scope.metadata
    if diff_scope.instruction_block:
        if args.instruction:
            args.instruction = f"{diff_scope.instruction_block}\n\n{args.instruction}"
        else:
            args.instruction = diff_scope.instruction_block

    if feature_scope := getattr(args, "pr_scope", None):
        args.instruction = "\n\n".join(
            block
            for block in (pr_scope.build_instruction(feature_scope), args.instruction)
            if block
        )
    attach_workspace_mount(args)
    attach_context_sources(args)
    _persist_run_record(args)
    git_state.after_persist(args)  # fork hook: --since, commits into run.json


def attach_workspace_mount(args: argparse.Namespace) -> None:
    """Expose ``args.workspace_mount`` to the sandbox without making it a target.

    A workspace mount is a directory the agent works in, not something to test:
    it stays out of ``targets_info``, so it carries no authorized scope, and it
    is attached after diff-scope resolution so it contributes no diff context.
    The instruction is the only source of truth for what to do with it.
    """
    mount = getattr(args, "workspace_mount", None)
    if not mount:
        return
    args.workspace_subdir = derive_local_base_name(mount)
    local_sources = list(getattr(args, "local_sources", None) or [])
    local_sources.append(
        {
            "source_path": mount,
            "workspace_subdir": args.workspace_subdir,
            "protect_metadata": True,
        }
    )
    args.local_sources = local_sources


def attach_context_sources(args: argparse.Namespace) -> None:
    """Mount the run config's ``context`` sources read-only, without making them targets.

    Attached where the workspace mount is, for the same reasons: after diff-scope
    resolution, and outside ``targets_info``.
    """
    entries = run_config.current().get("context") or []
    if not entries:
        return
    local_sources = list(getattr(args, "local_sources", None) or [])
    local_sources.extend(context_local_sources(entries, run_config.base_dir(), local_sources))
    args.local_sources = local_sources


def _asset_code_target(
    targets_info: list[dict[str, Any]], asset_name: str | None
) -> tuple[dict[str, Any], str] | None:
    """The code target that is ``asset_name``'s source, with the path of its checkout."""
    asset = next(
        (a for a in run_config.current().get("assets") or [] if a.get("name") == asset_name), None
    )
    source = run_config.source_target(asset, run_config.base_dir()) if asset else ""
    if not source:
        return None
    for target in targets_info:
        details = target.get("details") or {}
        if target.get("type") == "repository" and details.get("target_repo") == source:
            if details.get("cloned_repo_path"):
                return target, str(details["cloned_repo_path"])
        elif target.get("type") == "local_code" and details.get("target_path"):
            path = str(details.get("source_repo") or details["target_path"])
            if Path(path).resolve() == Path(source).resolve():
                return target, path
    return None


def pin_deployed_refs(args: argparse.Namespace) -> list[dict[str, Any]]:
    """Scan what is deployed: point an asset's source at its environment's ``deployed_ref``.

    A proof belongs to a version, so the white-box side of a live run reads the
    commit that is running, from its own checkout (the ``--ref`` machinery). An
    explicit ``--ref`` wins. Each live target's record says which commit was
    scanned and whether the working tree is somewhere else. Returns the records.
    """
    records = run_config.environment_records(args.targets_info)
    user_ref = getattr(args, "ref", None)
    scanned: dict[str, str] = {}  # checkout path -> commit the run reads
    for record in records:
        deployed = record.get("deployed_ref")
        found = _asset_code_target(args.targets_info, record.get("asset"))
        if not deployed or found is None:
            continue
        target, path = found
        head = git_state.resolve_ref(path)[1]
        if not head:
            record["source_ref"] = {"note": "the asset's source is not a git repository"}
            continue
        try:
            deployed_sha: str | None = git_state.resolve_ref(path, str(deployed))[1]
        except ValueError as exc:
            if not user_ref:
                raise ValueError(
                    f"deployed_ref of {record['asset']} ({record['tier']}): {exc}"
                ) from None
            deployed_sha = None
        dirty = bool(
            git_state._git(path, "status", "--porcelain", "--untracked-files=no").stdout.strip()
        )
        info: dict[str, Any] = {
            "deployed_sha": deployed_sha,
            "working_tree_sha": head,
            "working_tree_differs": dirty or head != deployed_sha,
        }
        if user_ref:
            info["scanned"] = "--ref"
            try:
                info["scanned_sha"] = git_state.resolve_ref(path, user_ref)[1]
            except ValueError:  # before_sources reports the bad --ref
                info["scanned_sha"] = None
        else:
            if path not in scanned:
                if info["working_tree_differs"]:
                    git_state.materialize_ref([target], str(deployed), args.run_name)
                    scanned[path] = str(deployed_sha)
                else:
                    scanned[path] = head
            info["scanned"] = "deployed_ref" if scanned[path] == deployed_sha else "other"
            info["scanned_sha"] = scanned[path]
        info["matches_deployed"] = bool(deployed_sha) and info["scanned_sha"] == deployed_sha
        record["source_ref"] = info
    return records


def _same_version(observed: str, deployed: str) -> bool:
    a, b = observed.strip().lower().removeprefix("v"), deployed.strip().lower().removeprefix("v")
    short, long = sorted((a, b), key=len)
    # A short commit hash names the same commit as the full one.
    return a == b or (len(short) >= 7 and long.startswith(short))


def probe_version(record: dict[str, Any]) -> None:
    """Read the running version once (``version_url`` + ``version_pattern``). Never fatal."""
    url, pattern = record.get("version_url"), record.get("version_pattern")
    if not url or not pattern:
        return
    probe: dict[str, Any] = {"url": url, "at": datetime.now(UTC).isoformat()}
    try:
        import requests

        response = requests.get(str(url), timeout=5, headers={"User-Agent": "strix"})
        match = re.search(str(pattern), response.text)
        if match is None:
            probe["error"] = f"version_pattern matched nothing (HTTP {response.status_code})"
        else:
            probe["observed"] = (match.group(1) if match.groups() else match.group(0))[:200]
            if record.get("deployed_ref"):
                probe["matches_deployed_ref"] = _same_version(
                    probe["observed"], str(record["deployed_ref"])
                )
    except Exception as exc:  # noqa: BLE001 - a probe that fails is recorded, not raised
        probe["error"] = f"{type(exc).__name__}: {exc}"[:300]
    record["version_probe"] = probe


def telemetry_start(args: argparse.Namespace) -> None:
    model = load_settings().llm.model
    kwargs = {
        "model": model,
        "auth_mode": codex.auth_mode(model),
        "scan_mode": args.scan_mode,
        "is_whitebox": is_whitebox_scan(args.targets_info),
        "interactive": not args.non_interactive,
        "has_instructions": bool(args.instruction),
    }
    posthog.start(**kwargs)
    scarf.start(**kwargs)


def _persist_run_record(args: argparse.Namespace) -> None:
    from strix.report.writer import write_run_record

    run_dir = run_dir_for(args.run_name)
    run_dir.mkdir(parents=True, exist_ok=True)
    run_record = {
        "run_id": args.run_name,
        "run_name": args.run_name,
        "status": "running",
        "start_time": datetime.now(UTC).isoformat(),
        "end_time": None,
        "auth_mode": codex.auth_mode(load_settings().llm.model),
        "targets_info": args.targets_info,
        "scan_mode": args.scan_mode,
        "instruction": args.instruction,
        # Kept apart from instruction, which carries the diff-scope preamble: the
        # transcript replays this as the user's opening message.
        "user_instruction": getattr(args, "user_instruction", None),
        "non_interactive": args.non_interactive,
        "local_sources": getattr(args, "local_sources", []),
        # Persisted so --resume places the same workspace files again.
        "workspace_files": getattr(args, "workspace_files", []),
        # Persisted so --resume can remount the workspace: it is not a target,
        # so it cannot be rebuilt from targets_info.
        "workspace_mount": getattr(args, "workspace_mount", None),
        "diff_scope": getattr(args, "diff_scope", {"active": False}),
        # Persisted so --resume keeps the same phase selection.
        "skip_phases": getattr(args, "skipped_phases", []),
        "scope_mode": args.scope_mode,
        "diff_base": args.diff_base,
        "pr_scope": getattr(args, "pr_scope", None),
        # Which environment each live target is, and who said so (declared | inferred).
        "environments": getattr(args, "environments", None)
        or run_config.environment_records(args.targets_info),
        # --env, persisted so --resume judges the targets the same way.
        "env_tier": getattr(args, "env", None),
    }
    if run_config.current():
        run_record["run_config"] = run_config.public_view()
    write_run_record(run_dir, run_record)
