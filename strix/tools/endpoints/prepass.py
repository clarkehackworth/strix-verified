"""Seed the endpoint inventory from source before any agent starts.

``routes_sandbox.py`` is copied into the sandbox and run over each mounted
source tree; what it finds goes into the inventory as unverified leads. The
recon phase is not complete until agents have confirmed and completed them.
"""

from __future__ import annotations

import io
import json
import logging
import shlex
from pathlib import Path
from typing import Any

from strix.tools.endpoints.tools import get_endpoints, seed_endpoints


logger = logging.getLogger(__name__)

SCRIPT_PATH = "/workspace/.source-aware/routes.py"
_SCRIPT_SOURCE = Path(__file__).with_name("routes_sandbox.py")
_TIMEOUT_S = 5 * 60


async def scan_source(session: Any, root: str) -> dict[str, Any]:
    """Routes, manifests and crypto sinks under one source root, ``{}`` on failure."""
    try:
        await session.write(Path(SCRIPT_PATH), io.BytesIO(_SCRIPT_SOURCE.read_bytes()))
        command = f"python3 {shlex.quote(SCRIPT_PATH)} {shlex.quote(root)}"
        result = await session.exec("sh", "-c", command, timeout=_TIMEOUT_S, shell=False)
        if not result.ok():
            raise RuntimeError(result.stderr.decode("utf-8", "replace")[:300])  # noqa: TRY301
        found = json.loads(result.stdout.decode("utf-8", "replace"))
    except Exception:
        # A lead generator must never block a scan: the agents still build the inventory.
        logger.exception("source scan failed for %s", root)
        return {}
    return found if isinstance(found, dict) else {}


async def seed_inventory(session: Any, trees: list[dict[str, Any]]) -> str:
    """Scan every tree; seed the endpoint inventory and the per-instance class rows.

    Returns the root's task note. The class seeds (one coverage row per
    dependency manifest and per weak-crypto sink) make the vulnerable-components
    and cryptographic-weakness classes accountable per artifact instead of one
    row for the whole class.
    """
    from strix.report import class_seeds
    from strix.tools.coverage.tools import _record_impl

    several = len(trees) > 1
    seeded_rows = 0
    for tree in trees:
        found = await scan_source(session, tree["workspace_path"])
        routes = found.get("routes") or []
        prefix = f"{tree['subdir']}/" if several else ""
        for route in routes:
            if prefix and route.get("handler"):
                route["handler"] = prefix + route["handler"]
        counts = seed_endpoints(routes, source="static")
        logger.info("route extraction for %s: %s", tree["workspace_path"], counts)

        manifests = [prefix + m for m in (found.get("manifests") or [])]
        sinks = [
            {**s, "file": prefix + str(s.get("file", ""))}
            for s in (found.get("crypto_sinks") or [])
        ]
        unlocked = [prefix + m for m in (found.get("unlocked_manifests") or [])]
        workflows = [prefix + w for w in (found.get("workflows") or [])]
        techniques = [
            {**s, "file": prefix + str(s.get("file", ""))}
            for s in (found.get("technique_sinks") or [])
        ]
        rows = class_seeds.seed_rows(
            manifests, sinks, unlocked=unlocked, workflows=workflows, technique_sinks=techniques
        )
        for row in rows:
            result = _record_impl(
                surface=row["surface"],
                risk_area=row["risk_area"],
                outcome=row["outcome"],
                evidence=row["evidence"],
                agent_id=None,
                agent_name="system (recon seed)",
            )
            seeded_rows += int(bool(result.get("success")))
    if seeded_rows:
        logger.info("seeded %d per-instance class coverage row(s)", seeded_rows)
    # The candidates were labelled before the inventory existed: join them now.
    from strix.tools.static_candidates.tools import refresh_facets_hints

    logger.info("static candidates with a facets hint: %d", refresh_facets_hints())
    return inventory_note()


def inventory_note() -> str:
    """What the root is told about the inventory it starts with, or ``""`` when it is empty."""
    seeded = [e for e in get_endpoints() if not e.get("removed")]
    if not seeded:
        return ""
    from_static = sum(1 for e in seeded if e.get("source") == "static")
    from_prior = sum(1 for e in seeded if e.get("source") == "knowledge")
    origins = []
    if from_prior:
        origins.append(f"{from_prior} carried from the previous run's inventory")
    if from_static:
        origins.append(f"{from_static} found by static route extraction")
    return (
        f"ENDPOINT INVENTORY (seeded by the system before you started): {len(seeded)} "
        f"endpoint(s) are in the inventory ({'; '.join(origins) or 'recorded earlier'}). "
        "Extraction covers verb routes, `app.use` mounts, finale/epilogue auto-REST resources "
        "and client-side SPA routes, but it is still unverified leads, not the full surface: it "
        "does not apply prefixes set where a router is mounted, cannot see routes a framework "
        "generates at runtime, and can mistake a client-side call for a route. During recon, "
        "read them with list_endpoints(show='unverified'), confirm each real one with "
        "record_endpoints (auth, inputs, outputs), add every endpoint that is missing, and "
        "remove_endpoints the mistaken ones. The system also opened one coverage row per "
        "dependency manifest, weak-crypto sink, CI workflow file and technique sink (DOM XSS "
        "sinks, template renders fed request data, re-parsed request bodies, auto-REST "
        "resources, socket.io handlers) it found — resolve those with update_coverage."
    )
