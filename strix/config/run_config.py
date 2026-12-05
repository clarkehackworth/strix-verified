"""The run config (``--run-config``): assets, environments, context, identities, resources.

One JSON file describes what a run is allowed to touch and how to describe
what it proves. :mod:`strix.tools.resources.registry` owns the ``identities``
and ``resources`` keys; this module owns the rest and answers one question for
the rest of the program: *which environment is this target, and who said so?*

See ``docs/advanced/environments.mdx``.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from strix.report.evidence import LIVE_TIERS, infer_tier
from strix.tools.resources import registry


CONTEXT_ROLES = ("infrastructure",)
POC_RERUN_MODES = ("all", "read_only", "none")
#: Tiers that run restricted unless the run config says otherwise.
RESTRICTED_TIERS = ("staging", "production")
#: Picked up from the working directory when neither the flag nor the variable names a file.
DEFAULT_FILE = "strix.run.json"
#: ``--env``, handed to the runner the way ``--run-config`` is.
TIER_ENV = "STRIX_ENV_TIER"
#: Target types that are live (something answers on the network).
LIVE_TARGET_KEYS = {"web_application": "target_url", "ip_address": "target_ip"}

_config: dict[str, Any] = {}
_tier_override: str | None = None


def validate(config: dict[str, Any]) -> list[str]:  # noqa: PLR0912
    """Problems in the ``project``, ``assets`` and ``context`` keys, as plain sentences."""
    problems: list[str] = []
    assets = config.get("assets") or []
    context = config.get("context") or []
    if not isinstance(assets, list) or not isinstance(context, list):
        return ["'assets' and 'context' must be lists"]
    names: set[str] = set()
    for asset in assets:
        if not isinstance(asset, dict) or not str(asset.get("name") or "").strip():
            problems.append("every asset needs a 'name'")
            continue
        label = f"asset {asset['name']!r}"
        if asset["name"] in names:
            problems.append(f"{label} is declared twice")
        names.add(asset["name"])
        environments = asset.get("environments") or {}
        if not isinstance(environments, dict):
            problems.append(f"{label}: 'environments' must be an object keyed by tier")
            continue
        for tier, env in environments.items():
            where = f"{label}, environment {tier!r}"
            if tier not in LIVE_TIERS:
                problems.append(f"{where}: the key must be one of {', '.join(LIVE_TIERS)}")
                continue
            if not isinstance(env, dict) or not str(env.get("url") or "").startswith(
                ("http://", "https://")
            ):
                problems.append(f"{where}: needs an http(s) 'url'")
                continue
            if tier == "production" and not str(env.get("authorization") or "").strip():
                problems.append(
                    f"{where}: 'authorization' is required for production (who approved "
                    "testing it, and the reference)"
                )
            safety = env.get("safety") or {}
            if not isinstance(safety, dict):
                problems.append(f"{where}: 'safety' must be an object")
                continue
            mode = safety.get("poc_rerun")
            if mode is not None and mode not in POC_RERUN_MODES:
                problems.append(f"{where}: safety.poc_rerun must be one of {POC_RERUN_MODES}")
            rate = safety.get("max_requests_per_second")
            if rate is not None and (
                isinstance(rate, bool) or not isinstance(rate, int | float) or rate <= 0
            ):
                problems.append(f"{where}: safety.max_requests_per_second must be a number > 0")
            pattern = env.get("version_pattern")
            if pattern is not None:
                try:
                    re.compile(str(pattern))
                except re.error as exc:
                    problems.append(f"{where}: version_pattern is not a valid regex ({exc})")
    for entry in context:
        if not isinstance(entry, dict) or not str(entry.get("source") or "").strip():
            problems.append("every context entry needs a 'source' path")
        elif entry.get("role", "infrastructure") not in CONTEXT_ROLES:
            problems.append(f"context {entry['source']!r}: 'role' must be one of {CONTEXT_ROLES}")
    return problems


def discover(explicit: str | None = None) -> str | None:
    """The run config file to use: the flag, ``$STRIX_RUN_CONFIG``, else ``./strix.run.json``."""
    named = explicit or os.environ.get(registry.RUN_CONFIG_ENV)
    if named:
        return named
    return DEFAULT_FILE if Path(DEFAULT_FILE).is_file() else None


def base_dir(path: str | None = None) -> Path:
    """Where the run config's relative ``source`` paths start: the file's own directory."""
    named = path or os.environ.get(registry.RUN_CONFIG_ENV)
    return Path(named).expanduser().resolve().parent if named else Path.cwd()


def load(path: str | None = None) -> dict[str, Any]:
    """Read and validate the whole run config. Raises ``ValueError`` on any problem."""
    config = registry.load_run_config(path)
    if problems := validate(config):
        raise ValueError("run config: " + "; ".join(problems))
    return config


def configure(config: dict[str, Any] | None, *, tier_override: str | None = None) -> None:
    """Make ``config`` the current run's. ``tier_override`` is ``--env``."""
    global _config, _tier_override  # noqa: PLW0603
    _config = dict(config or {})
    _tier_override = tier_override if tier_override in LIVE_TIERS else None


def current() -> dict[str, Any]:
    return _config


def public_view() -> dict[str, Any]:
    """The run config as recorded in ``run.json``. It never held secret values, only names."""
    return {
        key: _config[key]
        for key in ("project", "assets", "context", "identities", "resources")
        if key in _config
    }


def _origin(url: str) -> tuple[str, int | None]:
    parts = urlsplit(url if "://" in url else f"//{url}")
    return (parts.hostname or "").lower(), parts.port


def environment_for(target: str) -> dict[str, Any]:
    """Which asset and tier a live target is, and whether that was declared or inferred.

    A tier that is ``production`` or ``staging`` runs restricted. A restriction
    is lifted only by a declaration, never by inference.
    """
    host, port = _origin(target)
    for asset in _config.get("assets") or []:
        for tier, env in (asset.get("environments") or {}).items():
            env_host, env_port = _origin(str(env.get("url") or ""))
            if host and host == env_host and (port == env_port or None in (port, env_port)):
                safety = dict(env.get("safety") or {})
                safety.setdefault("poc_rerun", "read_only" if tier in RESTRICTED_TIERS else "all")
                return {
                    "asset": asset["name"],
                    "tier": tier,
                    "source": "declared",
                    "url": env.get("url"),
                    "deployed_ref": env.get("deployed_ref"),
                    "version_url": env.get("version_url"),
                    "version_pattern": env.get("version_pattern"),
                    "authorization": env.get("authorization"),
                    "real_user_data": bool(env.get("real_user_data")),
                    "safety": safety,
                    "restricted": tier in RESTRICTED_TIERS,
                }
    tier = _tier_override or infer_tier(target)
    source = "declared" if _tier_override else "inferred"
    restricted = tier in RESTRICTED_TIERS
    return {
        "asset": None,
        "tier": tier,
        "source": source,
        "url": target,
        "deployed_ref": None,
        "authorization": None,
        "real_user_data": False,
        "safety": {"poc_rerun": "read_only" if restricted else "all"},
        "restricted": restricted,
    }


def asset_for(target: str) -> str | None:
    """The asset a target belongs to: a declared live URL, or a declared source path."""
    found = environment_for(target)["asset"] if "://" in target else None
    if found:
        return str(found)
    for asset in _config.get("assets") or []:
        source = str(asset.get("source") or "").rstrip("/")
        if source and target.rstrip("/").endswith(source.lstrip("./")):
            return str(asset["name"])
    return None


def tier_label(environment: dict[str, Any]) -> str:
    """``production (inferred)``: the tier is never printed without its source."""
    return f"{environment['tier']} ({environment['source']})"


def reachable_tiers(targets: list[str]) -> list[str]:
    return sorted({environment_for(t)["tier"] for t in targets if "://" in t})


def context_sources(role: str = "infrastructure") -> list[str]:
    return [
        str(entry["source"])
        for entry in _config.get("context") or []
        if entry.get("role", "infrastructure") == role
    ]


def source_target(asset: dict[str, Any], base: Path) -> str:
    """An asset's ``source`` as a target: a repository URL as written, a path made absolute."""
    source = str(asset.get("source") or "").strip()
    if not source or "://" in source or source.startswith("git@"):
        return source
    path = Path(source).expanduser()
    return str(path if path.is_absolute() else base / path)


def asset_targets(config: dict[str, Any], tier: str | None, base: Path) -> list[str]:
    """Targets for a run that names none: each asset's source, and its ``tier`` URL.

    Without ``--env`` nothing live is derived: which deployment to send traffic
    to is never guessed. Raises ``ValueError`` when ``tier`` names an
    environment no asset declares.
    """
    assets = config.get("assets") or []
    targets: list[str] = []
    live = 0
    for asset in assets:
        env = (asset.get("environments") or {}).get(tier) if tier else None
        if tier and not env and any((a.get("environments") or {}).get(tier) for a in assets):
            continue  # --env selects the assets deployed there
        if source := source_target(asset, base):
            targets.append(source)
        if env:
            targets.append(str(env["url"]))
            live += 1
    if tier and assets and not live:
        raise ValueError(f"--env {tier}: no asset in the run config declares that environment")
    return targets


def environment_records(targets_info: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One record per live target, as ``run.json`` and the scope context carry it."""
    records: list[dict[str, Any]] = []
    live: list[tuple[str, str]] = []  # (as the scan addresses it, as the user wrote it)
    for target in targets_info or []:
        details = target.get("details") or {}
        key = LIVE_TARGET_KEYS.get(str(target.get("type")))
        if key and details.get(key):
            live.append((str(details[key]), str(target.get("original") or details[key])))
        # The hosts an API specification declares are tested live too.
        live.extend((str(url), str(url)) for url in details.get("base_urls") or [])
    for value, original in dict.fromkeys(live):
        # The URL as the user wrote it is what a declaration names; a localhost
        # target is rewritten to the host gateway before it gets here.
        env = environment_for(original)
        if env["asset"] is None:
            env = environment_for(value)
        record = {
            "target": value,
            **{
                name: env.get(name)
                for name in (
                    "asset",
                    "tier",
                    "source",
                    "deployed_ref",
                    "restricted",
                    "authorization",
                    "real_user_data",
                    "safety",
                )
            },
            "label": tier_label(env),
        }
        record.update({k: env[k] for k in ("version_url", "version_pattern") if env.get(k)})
        if env["tier"] == "production" and env["source"] == "inferred":
            record["warning"] = (
                f"{value} is treated as production because nothing says otherwise. It runs "
                "restricted. Declare it in a run config (or pass --env) to state what it is."
            )
        records.append(record)
    return records


def start_problem(records: list[dict[str, Any]]) -> str | None:
    """Why this run must not start, or ``None``. Checked before anything is sent."""
    for record in records:
        if record["tier"] != "production":
            continue
        if record["source"] == "declared" and not record.get("authorization"):
            return (
                f"{record['target']} is declared production (--env) without an authorization. "
                "Declare the environment in a run config with its 'authorization' text."
            )
        if _config.get("identities") and not record.get("real_user_data"):
            return (
                f"The run config declares identities and {record['target']} is "
                f"{record['label']}. A signed-in account on production shows real user data "
                "to the agent and to the model provider, so the run is refused. Declare the "
                'environment with "real_user_data": true to acknowledge that, or state the '
                "right tier (--env) if it is not production."
            )
    return None


def restricted(records: list[dict[str, Any]]) -> bool:
    return any(record.get("restricted") for record in records)


def rate_limits(records: list[dict[str, Any]]) -> dict[str, float]:
    """Host -> ``safety.max_requests_per_second`` for the environments that set one."""
    limits: dict[str, float] = {}
    for record in records:
        rate = (record.get("safety") or {}).get("max_requests_per_second")
        host = _origin(str(record.get("target") or ""))[0]
        if rate and host:
            limits[host] = float(rate)
    return limits


def environment_lines(records: list[dict[str, Any]]) -> list[str]:
    """What a person is told at start: each live target's tier, and who said so."""
    lines: list[str] = []
    for record in records:
        asset = f" [{record['asset']}]" if record.get("asset") else ""
        lines.append(f"{record['target']}{asset}: {record['label']}")
        if record.get("warning"):
            lines.append(f"WARNING: {record['warning']}")
    return lines
