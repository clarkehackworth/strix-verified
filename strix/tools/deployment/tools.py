"""Run-scoped deployment model, mirrored to ``{state_dir}/deployment.json``.

Same life cycle as the threat model: one agent writes it during recon, every
agent on the run reads it back, the mirror keeps it across ``--resume``, and
``strix.report.knowledge`` copies it into the branch's knowledge folder
(``deployment.json`` and ``deployment.md``) so the next run starts from it
with the list of files changed since. Unlike the threat model there is one per
run, not one per target: environments are the key.
"""

from __future__ import annotations

import asyncio
import json
import logging
import tempfile
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.config import run_config
from strix.report import secrets as artifact_secrets
from strix.tools.deployment import model as deployment
from strix.tools.threat_model.tools import _caller_agent_name


logger = logging.getLogger(__name__)

STATE_FILE = "deployment.json"

_store_lock = threading.RLock()
_MODEL: dict[str, Any] = {}
_store_path: Path | None = None


def hydrate_deployment_model_from_disk(state_dir: Path) -> None:
    """Point the store at this run's mirror and load what a resumed run already saved."""
    global _store_path  # noqa: PLW0603
    _store_path = state_dir / STATE_FILE
    with _store_lock:
        _MODEL.clear()
        if not _store_path.is_file():
            return
        try:
            data = json.loads(_store_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception("%s is unreadable; starting with no deployment model", _store_path)
            return
        if isinstance(data, dict) and isinstance(data.get("environments"), dict):
            _MODEL.update(data)


def current_model() -> dict[str, Any]:
    """This run's saved model, or ``{}``. A copy: callers may not edit the store."""
    with _store_lock:
        copy: dict[str, Any] = json.loads(json.dumps(_MODEL))
    return copy


def _persist_locked() -> None:
    path = _store_path
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp.write(artifact_secrets.scrub(json.dumps(_MODEL, ensure_ascii=False)))
            tmp_path = Path(tmp.name)
        tmp_path.replace(path)
    except OSError:
        logger.exception("deployment model mirror to %s failed", path)


def _store(raw: Any, agent_name: str | None) -> dict[str, Any]:
    """Validate ``raw`` and make it the run's model. Callers hold ``_store_lock``."""
    declared = deployment.declared_environments(run_config.current())
    model, errors = deployment.validate(raw, declared)
    if errors:
        return {"success": False, "error": "Deployment model rejected.", "problems": errors}
    # Values files hold secrets; anything Strix resolved itself must not reach the knowledge store.
    model = json.loads(artifact_secrets.scrub(json.dumps(model, ensure_ascii=False)))
    _MODEL.clear()
    _MODEL.update(model, written_at=datetime.now(UTC).isoformat(), written_by=agent_name)
    _persist_locked()
    return {
        "success": True,
        "environments": sorted(model["environments"]),
        "drift": len(model.get("drift") or []),
        "message": (
            "Deployment model saved. Call get_deployment_model(route=..., flag=...) to get "
            "the per-environment exposure and gates for a finding's facets."
        ),
    }


def _save_impl(
    model: Any, drift: list[dict[str, Any]] | None, agent_name: str | None
) -> dict[str, Any]:
    raw = {**model, "drift": drift} if isinstance(model, dict) and drift is not None else model
    with _store_lock:
        return _store(raw, agent_name)


def _amend_impl(
    environments: dict[str, Any] | None,
    drift: list[dict[str, Any]] | None,
    agent_name: str | None,
) -> dict[str, Any]:
    if not environments and not drift:
        return {"success": False, "error": "Give 'environments' and/or 'drift' to amend."}
    with _store_lock:
        if not _MODEL:
            return {
                "success": False,
                "error": "No deployment model yet. Save one with save_deployment_model.",
            }
        patch = {"environments": environments or {}, "drift": drift or []}
        return _store(deployment.merge(_MODEL, patch), agent_name)


def _get_impl(route: str = "", flag: str = "") -> dict[str, Any]:
    model = current_model()
    if not model:
        return {
            "success": True,
            "found": False,
            "message": (
                "No deployment model on this run. If /workspace/knowledge/deployment.md "
                "exists it is the previous run's: review it against the changed files and "
                "save it again. Otherwise read the infrastructure sources and save one with "
                "save_deployment_model; without any, per-environment exposure is unknown."
            ),
        }
    result: dict[str, Any] = {"success": True, "found": True, "model": model}
    facets: dict[str, Any] = {}
    if route.strip():
        facets["environments"] = deployment.environment_facets(model, route.strip())
    if flag.strip():
        facets["gates"] = deployment.flag_gates(model, flag.strip())
    if route.strip() or flag.strip():
        result["facets"] = facets
    return result


@function_tool(timeout=30)
async def get_deployment_model(ctx: RunContextWrapper, route: str = "", flag: str = "") -> str:
    """Read this run's deployment model: per environment, which components are
    exposed to whom, flag values, and edge controls, each with its evidence.

    Pass ``route`` and/or ``flag`` to also get ``facets`` ready to merge into a
    finding's ``facets``: ``environments`` ({tier: {exposure}}) for the route,
    and ``gates`` (one per environment recording the flag, state open/closed,
    ``source`` = the model's evidence, ``verified_by`` deployment_model or
    cloud). A closed gate in production with an open one in staging is what
    makes a finding a practice in one and a vulnerability in the other.

    ``found: false`` means nobody saved one on this run.

    Args:
        route: A request path (``/api/export``) or a component name to derive
            per-environment exposure for.
        flag: A feature flag or env var name to derive per-environment gates for.
    """
    return json.dumps(await asyncio.to_thread(_get_impl, route, flag), ensure_ascii=False)


@function_tool(timeout=30, strict_mode=False)
async def save_deployment_model(
    ctx: RunContextWrapper,
    model: dict[str, Any],
    drift: list[dict[str, Any]] | None = None,
) -> str:
    """Save the deployment model for this scan, replacing any earlier one.

    Write it during recon from the infrastructure sources (Terraform, Helm
    values per environment, Kubernetes Ingress/Service/NetworkPolicy, compose
    files, reverse-proxy configs, Dockerfiles). Record only what a file or a
    live query shows: every component, flag and edge control needs
    ``evidence``, either ``path:line`` in a mounted source or
    ``cloud:<what was queried>`` for a fact confirmed against the live account
    through a read-only MCP connection. The save is rejected otherwise.

    Shape::

        {"environments": {"production": {
          "components": [{"name": "api", "exposure": "internet",
            "edge_auth": "none", "routes": ["/api/*"],
            "evidence": "infra/k8s/prod/ingress.yaml:12"}],
          "flags": {"ENABLE_LEGACY_EXPORT": {"value": "false",
            "evidence": "infra/helm/values-prod.yaml:88"}},
          "edge_controls": [{"kind": "waf", "evidence": "infra/tf/prod/waf.tf:1"}]}}}

    Environment keys: local, dev, staging, production, and only those the run
    config declares when it declares any. ``exposure``: internet, vpn,
    internal, none. ``edge_auth``: what authenticates at the edge (``none``,
    ``oidc``, ``mtls``, ...); an internet component without one reads as
    unauthenticated. Never copy secret values into flag values.

    Args:
        model: The model, in the shape above.
        drift: Where the repository and the live account disagree, as
            ``[{"fact", "repository_evidence": "path:line", "cloud_evidence":
            "cloud:..."}]``. Leave out when nothing was checked live.
    """
    return json.dumps(
        await asyncio.to_thread(_save_impl, model, drift, _caller_agent_name(ctx)),
        ensure_ascii=False,
    )


@function_tool(timeout=30, strict_mode=False)
async def amend_deployment_model(
    ctx: RunContextWrapper,
    environments: dict[str, Any] | None = None,
    drift: list[dict[str, Any]] | None = None,
) -> str:
    """Add to or correct the saved deployment model without rewriting it.

    A component or flag with the same name in the same environment is
    replaced; anything else is added. The same evidence rules as
    ``save_deployment_model`` apply to the merged result. Use it to record a
    fact confirmed live (re-state it with ``cloud:`` evidence) and any drift.

    Args:
        environments: Partial ``environments`` object holding only the
            components, flags and edge controls to add or replace.
        drift: Drift entries to append, as ``[{"fact", "repository_evidence":
            "path:line", "cloud_evidence": "cloud:..."}]``.
    """
    return json.dumps(
        await asyncio.to_thread(_amend_impl, environments, drift, _caller_agent_name(ctx)),
        ensure_ascii=False,
    )
