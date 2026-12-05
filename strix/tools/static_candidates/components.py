"""Component reachability (level 5): how far a known-CVE dependency is shown to matter.

The pre-pass answers the first three tiers without a model: ``present`` (trivy
found it in a manifest or lock file), ``shipped`` (not a dev or test-only
dependency) and ``imported`` (first-party code imports it). The rest
(``symbol_called`` and up) is the agent's work, and scan mode decides for which
candidates that work is asked for (``deepen``).

Scope and imports are read inside the sandbox by ``components_sandbox.py``;
everything here is pure except :func:`annotate_components`.
"""

from __future__ import annotations

import io
import json
import logging
import shlex
import uuid
from pathlib import Path
from typing import Any

from strix.report.evidence import COMPONENT_TIERS


logger = logging.getLogger(__name__)

SCRIPT_PATH = "/workspace/.source-aware/components.py"
_SCRIPT_SOURCE = Path(__file__).with_name("components_sandbox.py")
_TIMEOUT_S = 10 * 60
SCA_TOOL = "trivy"
SCOPES = ("shipped", "dev", "unknown")
#: Result types for which trivy marks ``Dev`` on a package when run with
#: ``--include-dev-deps`` (its help text: "supported: npm, yarn, gradle"). For
#: these, a package it lists without the mark is a shipped one.
_TRIVY_DEV_AWARE = frozenset({"npm", "yarn", "gradle"})
#: Severities whose dependency CVEs are taken past ``imported``, per scan mode.
_DEEPEN_SEVERITIES: dict[str, frozenset[str]] = {
    "quick": frozenset(),
    "standard": frozenset({"critical", "high"}),
}


def trivy_scope(result_type: str, package: dict[str, Any] | None) -> str:
    """Dev or shipped as trivy reports it, ``unknown`` when it does not say."""
    if package is None:
        return "unknown"
    if package.get("Dev") is True:
        return "dev"
    return "shipped" if result_type in _TRIVY_DEV_AWARE else "unknown"


def merge_scope(current: str | None, new: str) -> str:
    """One package in several manifests: shipped anywhere is shipped."""
    for scope in SCOPES:
        if scope in (current, new):
            return scope
    return "unknown"


def component_reach(scope: str | None, imported: Any) -> str:
    """The highest tier of :data:`COMPONENT_TIERS` the pre-pass established.

    A tier needs the ones below it: a dev-only package stays ``present`` even
    when a first-party file imports it, since that file may be build tooling.
    """
    present, shipped, imported_tier = COMPONENT_TIERS[:3]
    if scope == "dev":
        tier = present
    elif imported is True:
        # Non-test first-party code imports it, so it is not a test-only dependency.
        tier = imported_tier
    else:
        tier = shipped if scope == "shipped" else present
    return tier


def component_hint(candidate: dict[str, Any]) -> str | None:
    """Why this dependency is likely a practice ("upgrade it"), for the agent to confirm."""
    sites = ", ".join(candidate.get("import_sites") or [])
    if candidate.get("scope") == "dev":
        hint = "Declared as a dev or test dependency, so it is likely not in what ships"
        if sites:
            hint += f"; but first-party code imports it at {sites}: check whether that code ships"
        return hint + ". Likely a practice (upgrade it). Confirm before closing."
    if candidate.get("imported") is False:
        via = (
            " It is a transitive dependency: its code can still run through the package that "
            "depends on it."
            if candidate.get("relationship") == "indirect"
            else ""
        )
        return (
            "No first-party import of this package was found (tests and vendored code excluded)."
            f"{via} Likely a practice (upgrade it). Confirm before closing: a plugin system or "
            "a framework can load a package without an import statement."
        )
    return None


def mark_deepen(candidates: list[dict[str, Any]], scan_mode: str) -> None:
    """Set ``deepen`` on each dependency candidate, in place.

    ``deepen: false`` means this scan stops at the tier the pre-pass found;
    ``true`` asks the agent to establish ``symbol_called`` and beyond. Quick
    deepens none, standard the critical and high ones, deep (and any other
    mode) all of them.
    """
    wanted = _DEEPEN_SEVERITIES.get(scan_mode)
    for candidate in candidates:
        if candidate.get("tool") == SCA_TOOL:
            severity = str(candidate.get("severity") or "").lower()
            candidate["deepen"] = wanted is None or severity in wanted


def apply_component_facts(candidate: dict[str, Any], facts: dict[str, Any]) -> None:
    """Fold the sandbox's answer for one package into its candidate, in place."""
    if candidate.get("scope", "unknown") == "unknown" and facts.get("scope") in SCOPES:
        # trivy's own answer wins; the manifest only fills what trivy left open.
        candidate["scope"] = facts["scope"]
    candidate.setdefault("scope", "unknown")
    imported = facts.get("imported")
    candidate["imported"] = imported if isinstance(imported, bool) else "unknown"
    sites = [str(s) for s in (facts.get("import_sites") or [])[:3]]
    if sites:
        candidate["import_sites"] = sites
    candidate["component_reach"] = component_reach(candidate["scope"], candidate["imported"])
    hint = component_hint(candidate)
    if hint:
        candidate["component_hint"] = hint


async def annotate_components(session: Any, root: str, candidates: list[dict[str, Any]]) -> None:
    """Attach scope, imports and ``component_reach`` to the dependency candidates in place."""
    components = [c for c in candidates if c.get("tool") == SCA_TOOL]
    if not components:
        return
    facts: list[dict[str, Any]] = []
    stdin_path = f"/workspace/.source-aware/{uuid.uuid4().hex}.json"
    try:
        await session.write(Path(SCRIPT_PATH), io.BytesIO(_SCRIPT_SOURCE.read_bytes()))
        payload = [
            {
                "name": c.get("package") or str(c.get("rule", "")).rsplit("@", 1)[0],
                "ecosystem": c.get("ecosystem") or "",
                "manifests": c.get("manifests") or [],
            }
            for c in components
        ]
        await session.write(Path(stdin_path), io.BytesIO(json.dumps(payload).encode("utf-8")))
        quoted = shlex.quote(stdin_path)
        command = (
            f"python3 {shlex.quote(SCRIPT_PATH)} {shlex.quote(root)} < {quoted}; "
            f"status=$?; rm -f {quoted}; exit $status"
        )
        result = await session.exec("sh", "-c", command, timeout=_TIMEOUT_S, shell=False)
        if not result.ok():
            raise RuntimeError(result.stderr.decode("utf-8", "replace")[:300])  # noqa: TRY301
        facts = json.loads(result.stdout.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 - a lead; the candidates stay at what trivy said
        logger.warning("could not read dependency scope and imports in %s", root, exc_info=True)
    for index, candidate in enumerate(components):
        found = facts[index] if index < len(facts) and isinstance(facts[index], dict) else {}
        apply_component_facts(candidate, found)
