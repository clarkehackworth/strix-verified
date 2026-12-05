"""The deployment model: where each component runs and what is open there.

Pure functions over the document an agent saves with ``save_deployment_model``
(see ``docs/advanced/environments.mdx``). Every fact carries an ``evidence``
location, which is what lets a finding's gate cite the model instead of an
agent's recollection, and what lets a later run reopen the finding when the
file behind the fact changes.
"""

from __future__ import annotations

import json
import re
from fnmatch import fnmatchcase
from typing import Any

from strix.report.evidence import LIVE_TIERS


COMPONENT_EXPOSURE = ("internet", "vpn", "internal", "none")
CLOUD_PREFIX = "cloud:"
MAX_MODEL_BYTES = 512 * 1024

_CLOSED_VALUES = frozenset({"false", "0", "off", "disabled", "no", ""})
_NO_EDGE_AUTH = frozenset({"", "none", "no", "false", "off"})
_FILE_EVIDENCE = re.compile(r"^(?P<path>[^\s:][^:]*):\d+(?:-\d+)?$")
_EVIDENCE_HELP = (
    "'path:line' inside a mounted source, or 'cloud:<what was queried>' for a fact "
    "confirmed against the live account"
)


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _evidence(value: Any, where: str, errors: list[str]) -> str:
    text = _text(value)
    if not text:
        errors.append(f"{where}: needs 'evidence' ({_EVIDENCE_HELP})")
    elif text.startswith(CLOUD_PREFIX):
        if not text[len(CLOUD_PREFIX) :].strip():
            errors.append(f"{where}: evidence 'cloud:' must say what was queried")
    elif not _FILE_EVIDENCE.match(text):
        errors.append(f"{where}: evidence {text!r} is not a location; give {_EVIDENCE_HELP}")
    return text


def _component(raw: Any, where: str, errors: list[str]) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or not _text(raw.get("name")):
        errors.append(f"{where}: every component needs a 'name'")
        return None
    name = _text(raw["name"])
    where = f"{where} component {name!r}"
    exposure = _text(raw.get("exposure")).lower()
    if exposure not in COMPONENT_EXPOSURE:
        errors.append(f"{where}: exposure must be one of {list(COMPONENT_EXPOSURE)}")
    component: dict[str, Any] = {
        "name": name,
        "exposure": exposure,
        "evidence": _evidence(raw.get("evidence"), where, errors),
    }
    if _text(raw.get("edge_auth")):
        component["edge_auth"] = _text(raw["edge_auth"])
    routes = raw.get("routes")
    if routes is not None:
        if not isinstance(routes, list) or not all(_text(route) for route in routes):
            errors.append(f"{where}: 'routes' must be a list of path globs like '/api/*'")
        else:
            component["routes"] = [_text(route) for route in routes]
    return component


def _environment(raw: Any, tier: str, errors: list[str]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        errors.append(f"environments.{tier} must be an object")
        return {}
    env: dict[str, Any] = {}
    components = raw.get("components") or []
    flags = raw.get("flags") or {}
    controls = raw.get("edge_controls") or []
    if not isinstance(components, list):
        errors.append(f"environments.{tier}.components must be a list")
        components = []
    if not isinstance(flags, dict):
        errors.append(f"environments.{tier}.flags must be an object keyed by flag name")
        flags = {}
    if not isinstance(controls, list):
        errors.append(f"environments.{tier}.edge_controls must be a list")
        controls = []

    found = [_component(item, tier, errors) for item in components]
    env["components"] = [component for component in found if component]
    env["flags"] = {}
    for name, flag in flags.items():
        where = f"{tier} flag {name!r}"
        if not isinstance(flag, dict) or "value" not in flag:
            errors.append(f"{where}: must be an object with 'value' and 'evidence'")
            continue
        value = flag["value"]
        env["flags"][str(name)] = {
            # JSON booleans from a values file read the same as their string form.
            "value": str(value).lower() if isinstance(value, bool) else str(value).strip(),
            "evidence": _evidence(flag.get("evidence"), where, errors),
        }
    env["edge_controls"] = []
    for control in controls:
        if not isinstance(control, dict) or not _text(control.get("kind")):
            errors.append(f"{tier}: every edge control needs a 'kind' (waf, rate_limit, ...)")
            continue
        where = f"{tier} edge control {_text(control['kind'])!r}"
        env["edge_controls"].append(
            {
                "kind": _text(control["kind"]),
                "evidence": _evidence(control.get("evidence"), where, errors),
            }
        )
    return env


def _drift(raw: Any, errors: list[str]) -> list[dict[str, str]]:
    if raw in (None, []):
        return []
    if not isinstance(raw, list):
        errors.append("'drift' must be a list of {fact, repository_evidence, cloud_evidence}")
        return []
    entries: list[dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict) or not _text(item.get("fact")):
            errors.append("every drift entry needs a 'fact' (what the two sides disagree on)")
            continue
        where = f"drift {_text(item['fact'])!r}"
        repository = _text(item.get("repository_evidence"))
        cloud = _text(item.get("cloud_evidence"))
        if not _FILE_EVIDENCE.match(repository):
            errors.append(f"{where}: 'repository_evidence' must be 'path:line' in the repository")
        if not cloud.startswith(CLOUD_PREFIX) or not cloud[len(CLOUD_PREFIX) :].strip():
            errors.append(f"{where}: 'cloud_evidence' must be 'cloud:<what was queried>'")
        entries.append(
            {
                "fact": _text(item["fact"]),
                "repository_evidence": repository,
                "cloud_evidence": cloud,
            }
        )
    return entries


def declared_environments(run_config: dict[str, Any]) -> set[str]:
    """The tiers the run config's assets declare; empty when it declares none."""
    return {
        str(tier).lower()
        for asset in run_config.get("assets") or []
        if isinstance(asset, dict) and isinstance(asset.get("environments"), dict)
        for tier in asset["environments"]
    }


def validate(model: Any, declared: set[str] | None = None) -> tuple[dict[str, Any], list[str]]:
    """Normalize a deployment model. Returns ``(model, errors)``.

    ``declared`` is :func:`declared_environments`: when the operator named the
    environments, a model about any other one describes something out of scope.
    """
    environments = model.get("environments") if isinstance(model, dict) else None
    if not isinstance(environments, dict) or not environments:
        return {}, ["the model needs 'environments': an object keyed by tier with at least one"]
    errors: list[str] = []
    out: dict[str, Any] = {"environments": {}}
    for name, raw in environments.items():
        tier = str(name).strip().lower()
        if tier not in LIVE_TIERS:
            errors.append(f"environment {name!r} must be one of {list(LIVE_TIERS)}")
            continue
        if declared and tier not in declared:
            errors.append(
                f"environment {tier!r} is not declared in the run config "
                f"(declared: {sorted(declared)})"
            )
            continue
        out["environments"][tier] = _environment(raw, tier, errors)
    drift = _drift(model.get("drift"), errors)
    if drift:
        out["drift"] = drift
    if len(json.dumps(out, ensure_ascii=False).encode("utf-8")) > MAX_MODEL_BYTES:
        errors.append("the deployment model exceeds 512KB; tighten it")
    return out, errors


def merge(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """``base`` with ``patch`` laid over it. Neither is modified; validate the result.

    A component or flag of the same name is replaced, anything else is added,
    so two agents amending different facts both survive.
    """
    merged: dict[str, Any] = json.loads(json.dumps(base))
    environments = merged.setdefault("environments", {})
    patched = patch.get("environments")
    for name, raw in (patched if isinstance(patched, dict) else {}).items():
        tier = str(name).strip().lower()
        env = environments.setdefault(tier, {})
        if not isinstance(raw, dict):
            environments[tier] = raw  # left for validate() to reject
            continue
        if isinstance(raw.get("components"), list):
            new = {_text(c.get("name")) for c in raw["components"] if isinstance(c, dict)}
            kept = [c for c in env.get("components") or [] if c.get("name") not in new]
            env["components"] = [*kept, *raw["components"]]
        if isinstance(raw.get("flags"), dict):
            env["flags"] = {**(env.get("flags") or {}), **raw["flags"]}
        if isinstance(raw.get("edge_controls"), list):
            existing = env.get("edge_controls") or []
            env["edge_controls"] = existing + [c for c in raw["edge_controls"] if c not in existing]
    if isinstance(patch.get("drift"), list):
        existing = merged.get("drift") or []
        merged["drift"] = existing + [d for d in patch["drift"] if d not in existing]
    return merged


# --- reading --------------------------------------------------------------


def _environments(model: dict[str, Any]) -> dict[str, dict[str, Any]]:
    environments = model.get("environments") if isinstance(model, dict) else None
    if not isinstance(environments, dict):
        return {}
    return {str(k): v for k, v in environments.items() if isinstance(v, dict)}


def gate_from_flag(model: dict[str, Any], environment: str, name: str) -> dict[str, str]:
    """The gate a flag is in one environment, in the ``facets.gates`` shape.

    A flag the model does not record is ``unknown``, never closed: only a
    recorded value with its evidence may say a path is shut.
    """
    gate = {
        "kind": "feature_flag",
        "name": name,
        "state": "unknown",
        "verified_by": "deployment_model",
        "environment": environment,
    }
    flag = (_environments(model).get(environment, {}).get("flags") or {}).get(name)
    if not isinstance(flag, dict) or "value" not in flag:
        return gate
    evidence = _text(flag.get("evidence"))
    gate["state"] = "closed" if str(flag["value"]).strip().lower() in _CLOSED_VALUES else "open"
    if evidence:
        gate["source"] = evidence
    if evidence.startswith(CLOUD_PREFIX):
        gate["verified_by"] = "cloud"
    return gate


def _route_match(pattern: str, path: str) -> bool:
    # "/api/*" also covers "/api" itself.
    return fnmatchcase(path, pattern) or (pattern.endswith("/*") and path == pattern[:-2])


def _component_for(env: dict[str, Any], path_or_component: str) -> dict[str, Any] | None:
    components = [c for c in env.get("components") or [] if isinstance(c, dict)]
    for component in components:
        if component.get("name") == path_or_component:
            return component
    path = path_or_component.split("?", 1)[0]
    matches = [
        (len(pattern), index, component)
        for index, component in enumerate(components)
        for pattern in component.get("routes") or []
        if isinstance(pattern, str) and _route_match(pattern, path)
    ]
    # The longest glob is the most specific mount: "/api/admin/*" beats "/api/*".
    return max(matches, key=lambda m: (m[0], -m[1]))[2] if matches else None


def component_exposure(model: dict[str, Any], environment: str, path_or_component: str) -> str:
    """The ``facets.exposure`` of a route path (or a component by name) in one environment.

    An internet-facing component with no stated ``edge_auth`` reads as
    ``unauthenticated``: calling it protected needs the evidence, not its absence.
    """
    component = _component_for(_environments(model).get(environment, {}), path_or_component)
    if component is None:
        return "unknown"
    exposure = component.get("exposure")
    if exposure == "internet":
        open_edge = _text(component.get("edge_auth")).lower() in _NO_EDGE_AUTH
        return "unauthenticated" if open_edge else "authenticated"
    if exposure in ("vpn", "internal"):
        return "internal_network"
    return "not_exposed" if exposure == "none" else "unknown"


def environment_facets(model: dict[str, Any], path: str) -> dict[str, dict[str, str]]:
    """``facets["environments"]`` for a route: ``{tier: {"exposure": ...}}``.

    A tier whose model has no component for the route is left out, so it does
    not override what the finding already says with ``unknown``.
    """
    facets: dict[str, dict[str, str]] = {}
    for tier in _environments(model):
        exposure = component_exposure(model, tier, path)
        if exposure != "unknown":
            facets[tier] = {"exposure": exposure}
    return facets


def flag_gates(model: dict[str, Any], name: str) -> list[dict[str, str]]:
    """One gate per environment that records the flag."""
    return [
        gate_from_flag(model, tier, name)
        for tier, env in _environments(model).items()
        if name in (env.get("flags") or {})
    ]


def model_evidence_files(model: dict[str, Any]) -> set[str]:
    """The file paths the model's evidence names, as written, without the line.

    A changed one means a fact the model states may no longer hold, so a finding
    whose gate cites the model is due a re-test. ``cloud:`` evidence names no file.
    """
    cited: list[Any] = [
        d.get("repository_evidence") for d in model.get("drift") or [] if isinstance(d, dict)
    ]
    for env in _environments(model).values():
        for key in ("components", "edge_controls"):
            cited.extend(i.get("evidence") for i in env.get(key) or [] if isinstance(i, dict))
        flags = env.get("flags")
        cited.extend(
            f.get("evidence")
            for f in (flags.values() if isinstance(flags, dict) else [])
            if isinstance(f, dict)
        )
    matches = (_FILE_EVIDENCE.match(_text(item)) for item in cited)
    return {match["path"] for match in matches if match}


def evidence_paths_under(model: dict[str, Any], workspace_subdir: str) -> set[str]:
    """The cited files inside one mounted source, relative to its root.

    Agents write a path as they saw it: ``/workspace/infra/helm/values.yaml``,
    ``infra/helm/values.yaml`` or, from inside the source, ``helm/values.yaml``.
    A path under another mounted source cannot be told from the last form here,
    so the caller keeps only those that exist.
    """
    paths: set[str] = set()
    for cited in model_evidence_files(model):
        path = cited.removeprefix("/workspace/").lstrip("/")
        if workspace_subdir:
            path = path.removeprefix(f"{workspace_subdir}/")
        if path:
            paths.add(path)
    return paths


def render_markdown(model: dict[str, Any], label: str) -> str:
    """The model as the ``deployment.md`` knowledge document the next run reads."""
    lines = [f"# Deployment model\n\n_From {label}._"]
    for tier, env in _environments(model).items():
        lines.append(f"\n## {tier}\n")
        components = env.get("components") or []
        if components:
            lines.append("| Component | Exposure | Edge auth | Routes | Evidence |")
            lines.append("|---|---|---|---|---|")
            lines.extend(
                f"| {c.get('name')} | {c.get('exposure')} | {c.get('edge_auth') or ''} | "
                f"{', '.join(c.get('routes') or [])} | `{c.get('evidence')}` |"
                for c in components
            )
        lines.extend(
            f"- Flag `{name}` = `{flag.get('value')}` (`{flag.get('evidence')}`)"
            for name, flag in (env.get("flags") or {}).items()
        )
        lines.extend(
            f"- Edge control: {control.get('kind')} (`{control.get('evidence')}`)"
            for control in env.get("edge_controls") or []
        )
    drift = model.get("drift") or []
    if drift:
        lines.append("\n## Drift between the repository and the live account\n")
        lines.extend(
            f"- {d.get('fact')}: repository `{d.get('repository_evidence')}`, "
            f"account `{d.get('cloud_evidence')}`"
            for d in drift
        )
    body = {key: model[key] for key in ("environments", "drift") if model.get(key)}
    lines.append(
        "\n## Model\n\nReview against the changed files, then save it again with "
        "`save_deployment_model`.\n\n```json\n"
        + json.dumps(body, ensure_ascii=False, indent=1)
        + "\n```"
    )
    return "\n".join(lines) + "\n"
