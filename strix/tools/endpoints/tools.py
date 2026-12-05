"""The endpoint inventory store and the tools agents build and read it with.

Built during recon (seeded from the previous run's inventory and from static
route extraction, then completed and corrected by agents), read during testing
to split the work and to see what nobody has tested, and written out as the
``endpoints.md`` knowledge document. See :mod:`strix.report.endpoints`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from strix.report import endpoints as inventory
from strix.report.writer import atomic_write_text
from strix.tools.coverage.tools import _caller_identity, get_coverage_entries


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

_lock = threading.RLock()
_endpoints: dict[str, dict[str, Any]] = {}
_path: Path | None = None
_PAGE_SIZE = 50
_MAX_LINES = 400
_FILTERS = ("all", "untested", "no_access_control", "no_input_check", "unverified", "removed")
_MIN_REASON_CHARS = 10


def hydrate_endpoints_from_disk(state_dir: Path) -> None:
    global _path  # noqa: PLW0603
    _path = state_dir / inventory.ENDPOINTS_JSON
    with _lock:
        _endpoints.clear()
        try:
            data = json.loads(_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if isinstance(data, dict):
            _endpoints.update(
                {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, dict)}
            )


def _persist_locked() -> None:
    if _path is None:
        return
    try:
        atomic_write_text(_path, json.dumps(_endpoints, ensure_ascii=False, indent=1))
    except OSError:
        logger.exception("endpoint inventory persist to %s failed", _path)


def get_endpoints() -> list[dict[str, Any]]:
    """Every inventory record, removed ones included, in id order."""
    with _lock:
        return [dict(_endpoints[key]) for key in sorted(_endpoints)]


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _upsert_locked(
    spec: dict[str, Any], *, source: str, verified: bool, recorded_by: str | None
) -> str:
    """Add or merge one endpoint. Returns ``added``, ``updated`` or ``unchanged``."""
    key = inventory.endpoint_key(spec["method"], spec["path"])
    existing = next((e for e in _endpoints.values() if e["key"] == key), None)
    if spec.get("auth"):
        parsed = inventory.parse_auth(spec["auth"])
        # Free text that parses to nothing does not erase what a route declaration showed.
        if parsed != inventory.AUTH_PARSED_UNKNOWN or not (existing or spec).get("auth_parsed"):
            spec = {**spec, "auth_parsed": parsed}
    if existing is None:
        endpoint_id = f"EP-{len(_endpoints) + 1:04d}"
        _endpoints[endpoint_id] = {
            "id": endpoint_id,
            "key": key,
            **spec,
            "source": source,
            "verified": verified,
            "created_at": _now(),
            **({"recorded_by": recorded_by} if recorded_by else {}),
        }
        return "added"
    if not verified:
        # A seed never overrides what is on record; it only fills what is missing.
        filled = False
        for field in ("handler", "auth_parsed"):
            if spec.get(field) and existing.get(field) in (None, "", "unknown"):
                existing[field] = spec[field]
                filled = True
        return "updated" if filled else "unchanged"
    changed = {k: v for k, v in spec.items() if v and existing.get(k) != v}
    if not changed and existing.get("verified") and not existing.get("removed"):
        return "unchanged"
    existing.update(changed)
    existing.pop("removed", None)
    existing["verified"] = True
    existing["updated_at"] = _now()
    if recorded_by:
        existing["recorded_by"] = recorded_by
    return "updated"


def observed_source_seed(observed: list[dict[str, Any]]) -> dict[str, int]:
    """Fold proxy-observed ``{method, path}`` into the inventory as verified leads.

    Observed traffic reached the target, so an endpoint new to the inventory is
    recorded verified (it exists) but with no other fields — an agent still
    confirms its auth and inputs, and it still needs a coverage entry. An
    endpoint already on record is left untouched, except for ``identities_seen``.

    A spec may carry ``identities`` (requests the proxy attributed by marker
    header). They go into the lease registry's per-identity record, the same
    one ``release_resources(touched=...)`` writes, and every endpoint's
    ``identities_seen`` is then brought up to date from that record, so the
    proxy path and the agent-reported path land in one place.
    """
    from strix.tools.resources import registry

    added = 0
    marked: dict[str, list[str]] = {}
    with _lock:
        known = {e["key"] for e in _endpoints.values()}
        for spec in observed:
            method = str(spec.get("method") or "").upper()
            path = str(spec.get("path") or "")
            if method not in inventory.METHODS or not path:
                continue
            names = spec.get("identities")
            for name in names if isinstance(names, list) else []:
                if registry.identity(str(name)) is not None:
                    marked.setdefault(str(name), []).append(f"{method} {path}")
            key = inventory.endpoint_key(method, path)
            if key in known:
                continue  # never modify or resurrect an endpoint already on record
            known.add(key)
            endpoint_id = f"EP-{len(_endpoints) + 1:04d}"
            _endpoints[endpoint_id] = {
                "id": endpoint_id,
                "key": key,
                "method": method,
                "path": path,
                "notes": "seen in proxy traffic",
                "source": "observed",
                "verified": True,
                "created_at": _now(),
            }
            added += 1
        before = registry.touched()
        for identity, requests in marked.items():
            registry.note_touched(identity, requests)
        touched = registry.touched()
        attributed = _merge_identities_locked(touched)
        if added or attributed:
            _persist_locked()
    if touched != before:
        _record_identity_requests(touched)
    return {"added": added, "attributed": attributed}


def _merge_identities_locked(touched: dict[str, list[str]]) -> int:
    """Add each identity to ``identities_seen`` of the endpoints it requested; never removes."""
    by_key = {e["key"]: e for e in _endpoints.values()}
    changed = 0
    for identity, requests in touched.items():
        for request in requests:
            method, _, path = request.partition(" ")
            endpoint = by_key.get(inventory.endpoint_key(method, path))
            if endpoint is None or identity in (endpoint.get("identities_seen") or []):
                continue
            endpoint["identities_seen"] = sorted(
                [*(endpoint.get("identities_seen") or []), identity]
            )
            changed += 1
    return changed


def _record_identity_requests(touched: dict[str, list[str]]) -> None:
    """Keep ``run.json``'s ``identity_requests`` current when the proxy attributes requests."""
    from strix.report.state import get_global_report_state

    state = get_global_report_state()
    if state is None:
        return
    state.run_record["identity_requests"] = touched
    try:
        state.save_run_data()
    except Exception:  # noqa: BLE001 - attribution must never fail a phase gate
        logger.warning("could not save identity_requests to run.json", exc_info=True)


def seed_endpoints(found: list[dict[str, Any]], *, source: str) -> dict[str, int]:
    """Load machine-found endpoints as unverified leads. Existing records win."""
    counts = {"added": 0, "updated": 0, "unchanged": 0}
    with _lock:
        for spec in found:
            method, path = str(spec.get("method") or "").upper(), str(spec.get("path") or "")
            if method not in inventory.METHODS or not path:
                continue
            clean = {"method": method, "path": path}
            clean.update(
                {
                    k: str(spec[k])
                    for k in ("auth", "inputs", "outputs", "handler", "notes")
                    if spec.get(k)
                }
            )
            # Static extraction sets this when the route names an auth middleware.
            if inventory.auth_parsed_of({"auth_parsed": spec.get("auth_parsed")}) != "unknown":
                clean["auth_parsed"] = str(spec["auth_parsed"])
            counts[_upsert_locked(clean, source=source, verified=False, recorded_by=None)] += 1
        _persist_locked()
    return counts


def _record_impl(text: str, agent_name: str | None) -> dict[str, Any]:
    lines = [line for line in (text or "").splitlines() if line.strip()]
    if not lines:
        return {"success": False, "error": "endpoints is empty: pass one endpoint per line"}
    if len(lines) > _MAX_LINES:
        return {
            "success": False,
            "error": f"{len(lines)} lines in one call; send at most {_MAX_LINES} at a time",
        }
    specs: list[dict[str, Any]] = []
    errors: list[str] = []
    for line in lines:
        parsed, error = inventory.parse_endpoint_line(line)
        specs.extend(parsed)
        if error:
            errors.append(error)
    counts = {"added": 0, "updated": 0, "unchanged": 0}
    with _lock:
        for spec in specs:
            counts[_upsert_locked(spec, source="agent", verified=True, recorded_by=agent_name)] += 1
        _persist_locked()
        total = len(inventory.live(list(_endpoints.values())))
    result: dict[str, Any] = {"success": bool(specs), **counts, "inventory_total": total}
    if errors:
        result["errors"] = errors[:20]
        result["error"] = f"{len(errors)} line(s) were not understood and were skipped"
    return result


def _remove_impl(ids: list[str], reason: str, agent_name: str | None) -> dict[str, Any]:
    if len((reason or "").strip()) < _MIN_REASON_CHARS:
        return {
            "success": False,
            "error": "reason is required: say why each is not an endpoint of this target",
        }
    removed, unknown = [], []
    with _lock:
        for raw in ids or []:
            endpoint = _endpoints.get(str(raw).strip().upper())
            if endpoint is None:
                unknown.append(str(raw))
                continue
            endpoint["removed"] = reason.strip()
            endpoint["updated_at"] = _now()
            if agent_name:
                endpoint["removed_by"] = agent_name
            removed.append(endpoint["id"])
        _persist_locked()
    result: dict[str, Any] = {"success": bool(removed), "removed": removed}
    if unknown:
        result["unknown_ids"] = unknown
    return result


def _list_impl(show: str, path_contains: str, page: int) -> dict[str, Any]:
    wanted = (show or "all").strip().lower()
    if wanted not in _FILTERS:
        return {"success": False, "error": f"show must be one of: {', '.join(_FILTERS)}"}
    everything = get_endpoints()
    entries = get_coverage_entries()
    linked = inventory.links(everything, entries)
    gap_kind = {g["endpoint_id"]: g["kind"] for g in inventory.endpoint_gaps(everything, entries)}
    needle = (path_contains or "").strip().lower()
    rows = []
    for endpoint in everything:
        endpoint_id = endpoint["id"]
        is_removed = bool(endpoint.get("removed"))
        keep = {
            "all": not is_removed,
            "untested": gap_kind.get(endpoint_id) == "endpoint_untested",
            "no_access_control": gap_kind.get(endpoint_id) == "endpoint_access_control_unchecked",
            "no_input_check": gap_kind.get(endpoint_id) == "endpoint_input_unchecked",
            "unverified": not is_removed and not endpoint.get("verified"),
            "removed": is_removed,
        }[wanted]
        if not keep or (needle and needle not in endpoint["path"].lower()):
            continue
        row = {k: v for k, v in endpoint.items() if k not in {"key", "created_at", "updated_at"}}
        if not is_removed:
            row["tested_for"] = list(
                dict.fromkeys(
                    f"{r.get('risk_area')}: {r.get('outcome')}" for r in linked[endpoint_id]
                )
            )
        rows.append(row)
    start = max(0, (max(1, page) - 1) * _PAGE_SIZE)
    return {
        "success": True,
        "endpoints": rows[start : start + _PAGE_SIZE],
        "shown": len(rows[start : start + _PAGE_SIZE]),
        "matching": len(rows),
        "page": max(1, page),
        "pages": max(1, -(-len(rows) // _PAGE_SIZE)),
        "inventory": inventory.summary(everything, entries),
    }


@function_tool(timeout=30)
async def record_endpoints(ctx: RunContextWrapper, endpoints: str) -> str:
    """Add endpoints to the scan's endpoint inventory, or correct ones already in it.

    The inventory is the list of everything the target exposes. It is built
    during recon, every agent tests against it, and it is kept between runs as
    the ``endpoints.md`` knowledge document. The testing phase does not close
    while an inventoried endpoint has no coverage entry, so an endpoint that
    is not in the inventory is an endpoint nobody is asked to test: record
    every one you find, from source, the sitemap, proxy history, API specs,
    JavaScript bundles or a response that mentions it. Record one whenever
    you meet it, in any phase.

    One endpoint per line, fields separated by ``|``::

        METHOD /path | auth | inputs | outputs | handler | notes

    - ``METHOD``: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS, or ANY for a
      route that answers every method. Each method on a path is its own
      endpoint with its own authorization: ``GET /api/Products/:id`` being
      public says nothing about ``PUT /api/Products/:id``. Write
      ``GET,PUT,DELETE /path`` to record several that share the other fields.
      Other interfaces: ``WS /path``, ``GRAPHQL Mutation.updateUser``,
      ``RPC package.Service/Method``, ``CLI command subcommand``,
      ``EVENT queue-or-topic``.
    - ``/path``: the route template, parameters as ``:id`` or ``{id}``.
      Frameworks that generate routes (REST resource helpers, CRUD
      generators, file-based routers) define endpoints no route line names:
      expand them and record each one.
    - ``auth``: what the code or the server actually requires: ``none``,
      ``user``, ``admin``, a role name, or ``unknown``. Not what you expect.
    - ``inputs``: every parameter and where it goes, e.g.
      ``path: id; query: q, fields; body JSON: email, password; header:
      X-User-Email; cookie: token; file: multipart``.
    - ``outputs``: status codes and response shape, e.g.
      ``200 JSON user (id, email, role); 401``. Note any field that should
      not be there.
    - ``handler``: ``file:line`` when source is mounted.
    - ``notes``: anything a tester should know (rate limit, feature flag,
      disabled in this deployment).

    Later fields may be left off; ``-`` leaves one empty. Recording an
    endpoint that is already there updates the fields you give and marks it
    verified. Seeded entries (from static analysis or an earlier run) are
    unverified leads until someone records them again with what they saw.

    Args:
        endpoints: The lines, up to 400 per call.
    """
    _agent_id, agent_name = _caller_identity(ctx)
    result = await asyncio.to_thread(_record_impl, endpoints, agent_name)
    return json.dumps(result, ensure_ascii=False)


def _compact_row(row: dict[str, Any]) -> str:
    """One line per endpoint: what a coordinator needs to hand the work out."""
    line = f"{row['id']} {row.get('method', '')} {row['path']}"
    if row.get("auth"):
        line += f" [auth: {row['auth']}]"
    elif row.get("auth_parsed") not in (None, "", "unknown"):
        line += f" [auth: {row['auth_parsed']} (from the route)]"
    if row.get("tested_for"):
        line += " | tested: " + "; ".join(row["tested_for"])
    return line


@function_tool(timeout=30)
async def list_endpoints(
    ctx: RunContextWrapper,
    show: str = "all",
    path_contains: str = "",
    page: int = 1,
    detail: bool | None = None,
) -> str:
    """List the endpoint inventory, with what each endpoint has been tested for.

    Read it before testing to see the target's whole surface and each
    endpoint's inputs, and to split work between agents. ``tested_for`` is
    filled from the coverage ledger: a coverage entry counts for an endpoint
    when its ``surface`` or ``operations`` names the method and path
    (``PUT /api/Products/:id``).

    Args:
        show: ``all`` (default); ``untested`` (no coverage entry names it);
            ``no_access_control`` (tested, but never for authentication or
            authorization); ``no_input_check`` (a state-changing endpoint
            whose access control was checked but never its input);
            ``unverified`` (seeded by static analysis or an earlier run, not
            yet confirmed by an agent); ``removed``.
        path_contains: Only endpoints whose path contains this text.
        page: 1-indexed, 50 per page.
        detail: ``true`` returns every field of each endpoint (handler,
            inputs, outputs, notes). ``false`` returns one line each: id,
            method, path, auth and ``tested_for``. Left unset, subagents get
            the full rows and the root agent, which reads this as a worklist,
            gets the one-line form.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    result = await asyncio.to_thread(_list_impl, show, path_contains, page)
    if detail is None:
        detail = inner.get("parent_id") is not None
    if not detail and result.get("success"):
        result["endpoints"] = [_compact_row(row) for row in result["endpoints"]]
    return json.dumps(result, ensure_ascii=False)


@function_tool(timeout=30)
async def remove_endpoints(ctx: RunContextWrapper, ids: list[str], reason: str) -> str:
    """Take mistaken entries out of the endpoint inventory.

    For a seeded entry that is not an endpoint of this target: a client-side
    HTTP call or test fixture the static extraction mistook for a route, a
    route that no longer exists in the code, a duplicate under another
    spelling. Not for an endpoint that exists but cannot be reached or was
    not tested: that one stays, with a ``blocked`` or
    ``not_applicable`` coverage entry saying why. Removed entries are kept in
    the record with the reason. To fix a path or method, record the right
    one and remove the wrong one.

    Args:
        ids: Endpoint ids (``EP-0001``...).
        reason: Why they are not endpoints of this target.
    """
    _agent_id, agent_name = _caller_identity(ctx)
    result = await asyncio.to_thread(_remove_impl, ids, reason, agent_name)
    return json.dumps(result, ensure_ascii=False)
