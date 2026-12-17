"""Command-line argument parsing for the ``strix`` scan entrypoint."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, cast

from strix.config import apply_config_override, run_config
from strix.config.settings import DEFAULT_MAX_TURNS
from strix.core.paths import RUNS_DIR_NAME, run_dir_for, runtime_state_dir
from strix.core.phases import resolve_skipped
from strix.interface import git_state, pr_scope
from strix.interface.scan_setup import (
    attach_context_sources,
    attach_workspace_mount,
    build_targets_info,
)
from strix.interface.utils import (
    check_mountable_dir,
    collect_local_sources,
    resolve_workspace_files,
    validate_config_file,
)
from strix.report.evidence import LIVE_TIERS
from strix.report.runs import list_run_summaries
from strix.skills import SKILLS_DIR_ENV, env_skill_dirs, validate_requested_skills
from strix.tools.resources.registry import RUN_CONFIG_ENV


# Severities ``--fail-on`` accepts, most severe first.
FAIL_ON_SEVERITIES = ("critical", "high", "medium", "low", "info")


def get_version() -> str:
    try:
        from importlib.metadata import version

        return version("strix-agent")
    except Exception:
        return "unknown"


# A scan with no spend limit is an accident waiting to happen, so every run
# gets one unless the user turns it off by name with ``--max-budget none``.
DEFAULT_BUDGET_BY_MODE = {"quick": 10.0, "standard": 25.0, "deep": 50.0}
NO_BUDGET = float("inf")


def resolve_budget(requested: float | None, scan_mode: str) -> float | None:
    """The budget to run with: the user's, the mode default, or ``None`` for ``none``."""
    if requested is None:
        return DEFAULT_BUDGET_BY_MODE.get(scan_mode, DEFAULT_BUDGET_BY_MODE["deep"])
    if requested == NO_BUDGET:
        print(  # noqa: T201 - a CLI warning the user must see before spend starts
            "WARNING: --max-budget none: this scan has no LLM spend limit.",
            file=sys.stderr,
        )
        return None
    return requested


def _positive_budget(value: str) -> float:
    if value.strip().lower() == "none":
        return NO_BUDGET
    try:
        budget = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid float value: {value!r}") from exc
    import math

    if not math.isfinite(budget) or budget <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than 0")
    return budget


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be an integer greater than 0")
    return parsed


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Strix Multi-Agent Cybersecurity Penetration Testing Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Web application penetration test
  strix --target https://example.com

  # GitHub repository analysis
  strix --target https://github.com/user/repo
  strix --target git@github.com:user/repo.git

  # Local code analysis
  strix --target ./my-project

  # API spec test (OpenAPI/Swagger file or Postman collection export)
  strix --target ./openapi.yaml --target https://api.example.com
  strix --target ./collection.postman_collection.json

  # Postman collection pulled live by id (needs POSTMAN_API_KEY); optional environment
  strix --target postman://<collection-uuid> --target https://api.example.com
  strix --target "postman://<collection-uuid>?env=<environment-uuid>"

  # Domain penetration test
  strix --target example.com

  # IP address penetration test
  strix --target 192.168.1.42

  # Multiple targets (e.g., white-box testing with source and deployed app)
  strix --target https://github.com/user/repo --target https://example.com
  strix --target ./my-project --target https://staging.example.com --target https://prod.example.com

  # Targets from a file, one target per non-empty, non-comment line
  strix --target-list ./targets.txt

  # Custom instructions (inline)
  strix --target example.com --instruction "Focus on authentication vulnerabilities"

  # Custom instructions (from file)
  strix --target example.com --instruction-file ./instructions.txt
  strix --target https://app.com --instruction-file /path/to/detailed_instructions.md

  # Extra files placed in the sandbox workspace
  strix --target ./my-project --workspace-file ./wordlist.txt
  strix --target https://app.com --workspace-file ./openapi.yaml:specs/openapi.yaml

Strix Cloud:
  strix cloud login
  strix cloud scans start --source . --yes --wait
  strix cloud                      # list every cloud resource
        """,
    )

    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"strix {get_version()}",
    )

    parser.add_argument(
        "-t",
        "--target",
        type=str,
        action="append",
        help="Target to test: URL, repository, local directory path, domain name, IP address, "
        "an API spec file (OpenAPI/Swagger .json/.yaml or a Postman collection export), or a "
        "Postman collection by id (postman://<collection-uuid>[?env=<environment-uuid>], needs "
        "POSTMAN_API_KEY). Local directories are mounted into the sandbox writable. "
        "Can be specified multiple times for multi-target scans. "
        "Fresh runs require --target or --target-list.",
    )
    parser.add_argument(
        "--target-list",
        type=str,
        action="append",
        metavar="PATH",
        help="Path to a file containing targets, one per non-empty, non-comment line. "
        "Can be specified multiple times and combined with --target.",
    )
    parser.add_argument(
        "--instruction",
        type=str,
        help="Custom instructions for the penetration test. This can be "
        "specific vulnerability types to focus on (e.g., 'Focus on IDOR and XSS'), "
        "testing approaches (e.g., 'Perform thorough authentication testing'), "
        "test credentials (e.g., 'Use the following credentials to access the app: "
        "admin:password123'), "
        "or areas of interest (e.g., 'Check login API endpoint for security issues').",
    )

    parser.add_argument(
        "--instruction-file",
        type=str,
        help="Path to a file containing detailed custom instructions for the penetration test. "
        "Use this option when you have lengthy or complex instructions saved in a file "
        "(e.g., '--instruction-file ./detailed_instructions.txt').",
    )

    parser.add_argument(
        "--skills",
        type=str,
        metavar="NAMES",
        help="Comma-separated skills to load into the root agent before the scan starts "
        "(for example '--skills idor,mass_assignment,custom/my_method'). Use the bare name "
        "or '<category>/<name>'. Unknown names stop the run and list the available skills.",
    )

    parser.add_argument(
        "--skills-dir",
        dest="skills_dir",
        action="append",
        metavar="PATH",
        help="Directory with extra skills, in the same '<category>/<name>.md' layout as the "
        "built-in set. Repeat the option for more directories. A skill with the same path as "
        f"a built-in skill replaces it. Also read from the {SKILLS_DIR_ENV} environment variable.",
    )

    parser.add_argument(
        "--workspace-file",
        type=str,
        action="append",
        metavar="PATH[:DEST]",
        help="Place a file from this machine into the sandbox workspace before the scan "
        "starts, for example a wordlist, an API specification, or notes. Repeat the option "
        "for more files. DEST is the path inside /workspace and defaults to the file name "
        "(for example '--workspace-file ./wordlist.txt:lists/wordlist.txt'). Strix copies "
        "the file into the sandbox, outside every target directory. The agent can edit the "
        "copy. The file on this machine does not change.",
    )

    parser.add_argument(
        "-n",
        "--non-interactive",
        action="store_true",
        help=(
            "Run in non-interactive mode (no TUI, exits on completion). "
            "Default is interactive mode with TUI."
        ),
    )

    parser.add_argument(
        "--fail-on",
        dest="fail_on",
        type=str.lower,
        choices=FAIL_ON_SEVERITIES,
        default=None,
        metavar="SEVERITY",
        help=(
            "Headless mode only: exit 2 only when a finding is at or above this severity "
            "(critical, high, medium, low, info). Lower findings are still written to every "
            "report artifact. A finding with an unrecognized severity always counts. "
            "Default: any finding exits 2."
        ),
    )
    parser.add_argument(
        "--fail-on-verified",
        action="store_true",
        help=(
            "Headless mode only: count only findings the system verified (PoC re-run passed "
            "against current code and/or an independent validator confirmed; a dependency once "
            "shown attacker-reachable) toward exit 2. Combines with --fail-on."
        ),
    )
    parser.add_argument(
        "--fail-on-practice",
        dest="fail_on_practice",
        type=str.lower,
        choices=FAIL_ON_SEVERITIES,
        default=None,
        metavar="SEVERITY",
        help=(
            "Headless mode only: also exit 2 for a practice (a real weakness that is not "
            "exploitable now) at or above this severity. By default --fail-on counts "
            "vulnerabilities, exposed secrets and unclassified findings, and no practice."
        ),
    )

    parser.add_argument(
        "-m",
        "--scan-mode",
        type=str,
        choices=["quick", "standard", "deep"],
        default="deep",
        help=(
            "Scan mode: "
            "'quick' for fast CI/CD checks, "
            "'standard' for routine testing, "
            "'deep' for thorough security reviews (default). "
            "Default: deep."
        ),
    )

    parser.add_argument(
        "--scope-mode",
        type=str,
        choices=["auto", "diff", "full"],
        default="auto",
        help=(
            "Scope mode for code targets: "
            "'auto' enables PR diff-scope in CI/headless runs, "
            "'diff' forces changed-files scope, "
            "'full' disables diff-scope."
        ),
    )

    parser.add_argument(
        "--diff-base",
        type=str,
        help=(
            "Target branch or commit to compare against (e.g., origin/main). "
            "Defaults to the repository's default branch."
        ),
    )

    parser.add_argument(
        "--scope-pr",
        action="append",
        metavar="OWNER/REPO#NUMBER",
        help="Use a GitHub PR as a feature-scope entry point for current local code. "
        "Repeat for more PRs. Requires authenticated gh; not a historical diff review.",
    )
    parser.add_argument(
        "--scope-pr-file",
        action="append",
        metavar="PATH",
        help="Read PR feature scope from a file: one owner/repo#number per line. "
        "Blank lines are ignored; # comment lines label groups. Repeatable.",
    )
    parser.add_argument(
        "--scope-repo",
        action="append",
        metavar="OWNER/REPO=PATH",
        help="Explicitly match a PR repository to a local target with mirrored Git remotes. "
        "Repeatable; requires --scope-pr or --scope-pr-file and a matching -t PATH.",
    )
    parser.add_argument(
        "--preview-scope",
        action="store_true",
        help="Resolve PR feature scope and print JSON, without Docker, LLM calls, or a scan. "
        "Requires --scope-pr or --scope-pr-file and local repository targets.",
    )

    git_state.add_arguments(parser)  # fork hook: --ref, --since

    parser.add_argument(
        "--config",
        type=str,
        help="Path to a custom config file (JSON) to use instead of ~/.strix/cli-config.json",
    )

    parser.add_argument(
        "--mcp-config",
        type=str,
        metavar="PATH",
        help="Path to an MCP servers JSON file to use instead of ~/.strix/mcp-servers.json.",
    )

    parser.add_argument(
        "--run-config",
        type=str,
        metavar="PATH",
        help="Path to a run config (JSON): the project's assets and their environments "
        "(local, dev, staging, production), read-only context sources, test identities, and "
        "the browsers, APIs or commands agents must lease before use. Default: "
        "./strix.run.json when it exists. See docs: advanced/environments, "
        "advanced/credentialed-testing.",
    )

    parser.add_argument(
        "--env",
        dest="env",
        type=str.lower,
        choices=LIVE_TIERS,
        default=None,
        metavar="TIER",
        help="What the run's live target is: local, dev, staging or production. Declares the "
        "tier of a live target the run config does not name (otherwise it is inferred from "
        "the URL), and, with no --target, picks that environment of the run config's assets "
        "as the target. staging and production run restricted.",
    )

    parser.add_argument(
        "--plan",
        action="store_true",
        help="Dry run: print what would be sent to each live environment (its tier, the "
        "restrictions in force, the prior findings to re-test with each PoC's safety class, "
        "the identities and resources declared) and exit. Sends nothing and starts neither "
        "a sandbox nor a model.",
    )

    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="With --plan: print the plan as JSON.",
    )

    parser.add_argument(
        "--mcp-server",
        dest="mcp_server",
        action="append",
        metavar="NAME",
        help="Use only this MCP connection for the run, by its config name "
        "(repeatable). Every other configured connection is skipped.",
    )

    parser.add_argument(
        "--mcp-exclude",
        dest="mcp_exclude",
        action="append",
        metavar="NAME",
        help="Skip this MCP connection for the run, by its config name (repeatable).",
    )

    parser.add_argument(
        "--max-budget",
        "--max-budget-usd",
        dest="max_budget_usd",
        metavar="USD",
        type=_positive_budget,
        default=None,
        help=(
            "Maximum LLM cost in USD (> 0), or 'none' for no limit. Defaults by scan mode: "
            "quick $10, standard $25, deep $50. The scan stops cleanly when this limit is "
            "reached. Graduated wrap-up warnings are sent to all agents as it is approached."
        ),
    )

    # Run limits are settings; the flags just set the env var each one is read from.
    for flag, env, kind, what in (
        ("--max-cost", "STRIX_MAX_COST", float, "gateway cost units (ACU)"),
        ("--max-requests", "STRIX_MAX_REQUESTS", _positive_int, "model requests"),
        ("--max-input-tokens", "STRIX_MAX_INPUT_TOKENS", _positive_int, "input tokens"),
        ("--max-prompt-bytes", "STRIX_MAX_PROMPT_BYTES", _positive_int, "bytes in one prompt"),
    ):
        parser.add_argument(
            flag,
            dest=env,
            metavar="N",
            type=kind,
            default=None,
            help=(
                f"Governed-gateway run limit: {what} (sets {env}). A run total, except "
                "--max-prompt-bytes. To continue a run that reached it, raise it and --resume."
            ),
        )

    parser.add_argument(
        "--skip-phases",
        dest="skip_phases",
        metavar="PHASES",
        default=None,
        help=(
            "Comma-separated scan phases to skip (headless): recon, threat_model, testing, "
            "validation. Skipping validation runs no validator agents."
        ),
    )
    parser.add_argument(
        "--only-phases",
        dest="only_phases",
        metavar="PHASES",
        default=None,
        help=(
            "Run only these phases, plus the report (headless). "
            "Example: --only-phases recon,threat_model maps the target and stops."
        ),
    )

    parser.add_argument(
        "--max-turns",
        dest="max_turns",
        metavar="N",
        type=_positive_int,
        default=DEFAULT_MAX_TURNS,
        help=(
            "Maximum turns per agent (> 0, default %(default)s). Each agent is force-stopped "
            "when it reaches this limit, with graduated wrap-up warnings as it is approached."
        ),
    )

    parser.add_argument(
        "-r",
        "--resume",
        type=str,
        nargs="?",
        const="",
        metavar="RUN_NAME",
        help=(
            "Resume a prior scan by its run name (the dir under ./strix_data/runs/). "
            "Picks up the root + every non-terminal subagent's full LLM history "
            "and agent topology. Skips fresh run-name generation. Without a "
            "name, opens a picker of the prior runs."
        ),
    )

    args = parser.parse_args()
    for env, value in vars(args).items():
        if env.startswith("STRIX_MAX_") and value is not None:
            os.environ[env] = str(value)
    args.pr_scope = None
    args.pr_references = []
    if args.scope_pr or args.scope_pr_file:
        if (
            args.resume is not None
            or args.since is not None
            or args.ref is not None
            or args.scope_mode == "diff"
            or args.diff_base is not None
        ):
            parser.error(
                "PR feature scope cannot combine with --resume, --since, --ref, "
                "--scope-mode diff, or --diff-base; it reviews current local code."
            )
        if not args.target and not args.target_list:
            parser.error("PR feature scope requires local repository targets (-t PATH)")
        try:
            args.pr_references = pr_scope.read_references(
                args.scope_pr or [], args.scope_pr_file or []
            )
        except ValueError as error:
            parser.error(str(error))
        args.scope_mode = "full"
        args.fresh = True
    elif args.preview_scope or args.scope_repo:
        parser.error("--preview-scope and --scope-repo require --scope-pr or --scope-pr-file")
    # A resume without the flag reuses the limit the run was started with
    # (restored from run.json in load_resume_state), never a fresh default.
    try:
        args.skipped_phases = resolve_skipped(
            (args.skip_phases or "").split(","), (args.only_phases or "").split(",")
        )
    except ValueError as error:
        parser.error(str(error))
    args.budget_explicit = args.max_budget_usd is not None
    if (args.resume is None or args.budget_explicit) and not args.preview_scope:
        args.max_budget_usd = resolve_budget(args.max_budget_usd, args.scan_mode)
    # Startup-resolved state lives alongside the parsed flags. The full schema
    # is established here so downstream code reads attributes directly.
    args.needs_setup = False
    args.resume_picker = False
    args.targets_info = []
    args.local_sources = []
    args.diff_scope = {"active": False}
    args.run_name = None

    if args.config:
        apply_config_override(validate_config_file(args.config))

    if args.mcp_config:
        mcp_config_path = Path(args.mcp_config).expanduser()
        if not mcp_config_path.is_file():
            parser.error(f"--mcp-config file not found: {args.mcp_config}")
        # The MCP loader reads this env var as its config-path override, so
        # setting it here makes the flag win over the default location.
        os.environ["STRIX_MCP_CONFIG"] = str(mcp_config_path)

    # The runner reads both back from the environment, as it does the MCP config.
    run_config_path = run_config.discover(args.run_config)
    declared: dict[str, Any] = {}
    if run_config_path:
        try:
            declared = run_config.load(run_config_path)
        except ValueError as exc:
            parser.error(f"--run-config: {exc}")
        os.environ[RUN_CONFIG_ENV] = str(Path(run_config_path).expanduser().resolve())
    tier = args.env or os.environ.get(run_config.TIER_ENV, "").strip().lower() or None
    if tier and tier not in LIVE_TIERS:
        parser.error(f"{run_config.TIER_ENV}: must be one of {', '.join(LIVE_TIERS)}")
    if tier:
        os.environ[run_config.TIER_ENV] = tier
    args.env = tier
    run_config.configure(declared, tier_override=tier)
    if declared.get("project") and not getattr(args, "project", None):
        args.project = str(declared["project"])

    # The skill registry reads this env var on every lookup, so writing the flag
    # into it (ahead of any entries the user already set) is enough to register.
    if args.skills_dir:
        skill_dirs: list[str] = []
        for raw in args.skills_dir:
            skills_dir = Path(raw).expanduser()
            if not skills_dir.is_dir():
                parser.error(f"--skills-dir directory not found: {raw}")
            skill_dirs.append(str(skills_dir))
        skill_dirs.extend(str(d) for d in env_skill_dirs() if str(d) not in skill_dirs)
        os.environ[SKILLS_DIR_ENV] = os.pathsep.join(skill_dirs)

    args.skills = parse_skill_names(args.skills)
    if args.skills and (skills_error := validate_requested_skills(args.skills, max_skills=None)):
        parser.error(f"--skills: {skills_error}")

    # The MCP loader reads these as its per-run include/exclude selection.
    if args.mcp_server:
        os.environ["STRIX_MCP_ONLY"] = ",".join(args.mcp_server)
    if args.mcp_exclude:
        os.environ["STRIX_MCP_EXCLUDE"] = ",".join(args.mcp_exclude)

    if (
        (args.fail_on or args.fail_on_verified or args.fail_on_practice)
        and not args.non_interactive
        and terminal_attached()
    ):
        # Without a terminal main() switches to headless anyway, so the
        # flag is only out of place when the TUI would actually open.
        parser.error("--fail-on only applies to headless runs; add -n/--non-interactive.")

    if args.instruction and args.instruction_file:
        parser.error(
            "Cannot specify both --instruction and --instruction-file. Use one or the other."
        )

    if args.instruction_file:
        instruction_path = Path(args.instruction_file)
        try:
            with instruction_path.open(encoding="utf-8") as f:
                args.instruction = f.read().strip()
                if not args.instruction:
                    parser.error(f"Instruction file '{instruction_path}' is empty")
        except Exception as e:
            parser.error(f"Failed to read instruction file '{instruction_path}': {e}")

    try:
        args.workspace_files = resolve_workspace_files(getattr(args, "workspace_file", None))
    except ValueError as error:
        parser.error(f"--workspace-file: {error}")

    args.user_explicit_instruction = args.instruction if args.resume is not None else None
    # What the user actually asked for, kept apart from args.instruction because
    # prepare_run prepends the diff-scope preamble to that. This is the text the
    # transcript shows as their opening message.
    args.user_instruction = args.instruction or None

    if args.resume is not None:
        if args.target or args.target_list:
            parser.error(
                "Cannot combine --resume with --target/--target-list. "
                "--resume picks up where the prior run left off, including the "
                "original target list."
            )
        git_state.on_resume_args(parser, args)  # fork hook: headless bare --resume
        if not args.resume.strip():
            # A bare --resume: main() opens the inline picker of prior runs
            # before anything launches; headless has nobody to pick, so it
            # lists them.
            args.resume = None
            args.resume_picker = True
            if args.non_interactive:
                parser.error(resume_run_list_message("--resume needs a run name in headless mode."))
            if not list_run_summaries():
                parser.error(f"--resume: no runs in ./{RUNS_DIR_NAME} to resume")
            return args
        try:
            load_resume_state(args)
        except ResumeError as exc:
            parser.error(str(exc))
    else:
        if not args.target and not args.target_list and declared.get("assets"):
            # No target named: the run config's assets are the targets.
            try:
                args.target = run_config.asset_targets(
                    declared, tier, run_config.base_dir(run_config_path)
                )
            except ValueError as exc:
                parser.error(str(exc))
        if not args.target and not args.target_list:
            if getattr(args, "plan", False):
                parser.error("--plan needs a target: -t/--target, or assets in the run config")
            if args.non_interactive:
                parser.error(
                    "the following arguments are required: -t/--target or --target-list "
                    "(or use --resume <run_name> to continue a prior scan)"
                )
            # Interactive launch with no target: open the normal TUI on its
            # start screen, where the user gives a target or a bare prompt
            # before the scan starts.
            args.needs_setup = True
            return args

        try:
            build_targets_info(args)
        except ValueError as e:
            parser.error(str(e))
        if args.pr_references:
            try:
                args.pr_scope = pr_scope.resolve_scope(
                    args.pr_references, args.targets_info, args.scope_repo or []
                )
            except ValueError as error:
                parser.error(str(error))
            if args.preview_scope:
                sys.stdout.write(json.dumps(args.pr_scope, ensure_ascii=True, indent=2) + "\n")
                parser.exit()

    # Refused before anything starts: nothing has been sent yet.
    if problem := run_config.start_problem(run_config.environment_records(args.targets_info)):
        parser.error(problem)
    return args


def terminal_attached() -> bool:
    """Whether the TUI can take over the terminal: a tty on both ends, not dumb."""
    if os.environ.get("TERM", "").strip().lower() == "dumb":
        return False
    return all(hasattr(stream, "isatty") and stream.isatty() for stream in (sys.stdin, sys.stdout))


class ResumeError(ValueError):
    """A prior run cannot be resumed as recorded; the message names why."""


def resume_run_list_message(lead: str) -> str:
    """``lead`` followed by the runs that ``--resume <name>`` would accept."""
    runs = list_run_summaries()
    if not runs:
        return f"{lead} There are no runs in ./{RUNS_DIR_NAME}."
    name_width = max(len(run.run_name) for run in runs)
    status_width = max(len(run.status) for run in runs)
    lines = [f"{lead} Runs in ./{RUNS_DIR_NAME}:"]
    lines.extend(
        f"  {run.run_name:<{name_width}}  {run.status:<{status_width}}  "
        f"{run.started_at[:19]:<19}  {run.target}".rstrip()
        for run in runs
    )
    return "\n".join(lines)


def parse_skill_names(raw: str | None) -> list[str]:
    """Split a comma-separated ``--skills`` value, dropping blanks and repeats."""
    names: list[str] = []
    for part in (raw or "").split(","):
        name = part.strip()
        if name and name not in names:
            names.append(name)
    return names


def load_resume_state(args: argparse.Namespace) -> None:
    """Populate ``args.targets_info`` and friends from a prior run's run.json.

    Raises :class:`ResumeError` when the run is missing, unreadable, or its
    recorded workspace is gone.
    """
    from strix.report.writer import read_run_record

    run_dir = run_dir_for(args.resume)
    state_path = run_dir / "run.json"
    if not state_path.exists():
        raise ResumeError(
            f"--resume {args.resume}: no such run "
            f"(missing {state_path}; remove --resume for a fresh start)"
        )
    try:
        state = read_run_record(run_dir)
    except (RuntimeError, TypeError) as exc:
        raise ResumeError(f"--resume {args.resume}: run.json unreadable: {exc}") from exc

    args.targets_info = state.get("targets_info") or []
    recorded_tier = state.get("env_tier")
    if recorded_tier in LIVE_TIERS and not getattr(args, "env", None):
        # The run was started with --env: its targets keep the tier it declared.
        args.env = recorded_tier
        os.environ[run_config.TIER_ENV] = recorded_tier
        run_config.configure(run_config.current(), tier_override=recorded_tier)
    if not getattr(args, "budget_explicit", False):
        persisted_budget = state.get("max_budget_usd")
        if isinstance(persisted_budget, int | float) and persisted_budget > 0:
            args.max_budget_usd = float(persisted_budget)
    # A target-less run has no targets_info at all. It is driven by its
    # instruction, over a mounted working directory or over nothing when the
    # mount was declined, so either of those is enough to resume it.
    workspace_mount = state.get("workspace_mount") or None
    if not args.targets_info and not workspace_mount and not state.get("user_instruction"):
        raise ResumeError(f"--resume {args.resume}: run.json has no targets_info")

    for target in args.targets_info:
        if not isinstance(target, dict):
            continue
        details = target.get("details") or {}
        if target.get("type") == "local_code" and details.get("target_path"):
            try:
                check_mountable_dir(Path(details["target_path"]).expanduser())
            except ValueError as exc:
                raise ResumeError(f"--resume {args.resume}: {exc}") from exc
            continue
        if target.get("type") != "repository":
            continue
        cloned = details.get("cloned_repo_path")
        if not cloned:
            continue
        if not Path(cloned).expanduser().exists():
            raise ResumeError(
                f"--resume {args.resume}: cloned repo at {cloned} is missing. "
                f"It was deleted between runs. Pick a fresh --run-name to "
                f"re-clone, or restore the directory before resuming."
            )

    args.pr_scope = state.get("pr_scope")
    if args.pr_scope:
        args.scope_mode = "full"
    if args.instruction is None:
        args.instruction = state.get("instruction")
    if not args.skills:
        stored_skills = cast("list[str]", state.get("skills") or [])
        args.skills = [str(name) for name in stored_skills if str(name).strip()]
    if not getattr(args, "user_instruction", None):
        args.user_instruction = state.get("user_instruction") or None
    args.local_sources = collect_local_sources(args.targets_info)
    # Remount the workspace the run was started with. The user already confirmed
    # this directory, so the target mount guard does not apply to it; it only has
    # to still be there.
    args.workspace_mount = workspace_mount

    # Replace the workspace files the run started with, unless this resume names
    # its own. The persisted record is revalidated like a fresh flag, so an
    # edited run.json cannot widen what a resume places. A file deleted between
    # runs is dropped rather than fatal: it is context for the agent, not scope.
    if not getattr(args, "workspace_files", None):
        restored = [
            f"{source_path}:{workspace_path}"
            for workspace_file in state.get("workspace_files") or []
            if isinstance(workspace_file, dict)
            and (source_path := Path(str(workspace_file.get("source_path") or ""))).is_file()
            and (workspace_path := str(workspace_file.get("workspace_path") or ""))
        ]
        try:
            args.workspace_files = resolve_workspace_files(restored)
        except ValueError as error:
            raise ResumeError(f"--resume {args.resume}: invalid workspace file: {error}") from error
    if workspace_mount:
        if not Path(workspace_mount).expanduser().is_dir():
            raise ResumeError(
                f"--resume {args.resume}: the working directory {workspace_mount} "
                f"is missing. Restore it before resuming, or start a fresh run."
            )
        attach_workspace_mount(args)
    attach_context_sources(args)
    if state.get("diff_scope"):
        args.diff_scope = state.get("diff_scope")
    persisted_scan_mode = state.get("scan_mode")
    if persisted_scan_mode and args.scan_mode == "deep":
        args.scan_mode = persisted_scan_mode
    agents_path = runtime_state_dir(run_dir) / "agents.json"
    if not agents_path.exists():
        raise ResumeError(
            f"--resume {args.resume}: missing {agents_path}. The run was "
            f"persisted but never reached its first agent snapshot — "
            f"there's nothing to resume from. Pick a fresh --run-name "
            f"or remove --resume to start over with the same targets."
        )
    git_state.on_resume_loaded(args, state)  # fork hook: source drift note
