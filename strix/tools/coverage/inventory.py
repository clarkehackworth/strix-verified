"""Seed the coverage ledger with one row per GraphQL operation that takes a reference ID.

An authorization hunter given a whole schema samples a few resolvers and
closes the rest by analogy. Seeding a ``needs_follow_up`` row for every
operation that accepts a caller-supplied object ID turns that silence into a
visible gap: each row stays open in the report until someone tests it.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.tools.coverage.tools import _caller_identity, _record_impl


INVENTORY_RISK_AREA = "IDOR / object-level authorization (caller-supplied reference IDs)"
_ID_SCALARS = frozenset({"ID", "UUID"})
_ID_NAME = re.compile(r"(^ids?$|Ids?$|_ids?$|Key$|_key$)")
_MAX_INPUT_DEPTH = 3
_MAX_PATHS_IN_EVIDENCE = 12


def _named(type_ref: dict[str, Any] | None) -> tuple[str, str]:
    """Unwrap NON_NULL / LIST wrappers to ``(kind, name)``."""
    while isinstance(type_ref, dict) and type_ref.get("ofType") and not type_ref.get("name"):
        type_ref = type_ref["ofType"]
    if not isinstance(type_ref, dict):
        return "", ""
    return str(type_ref.get("kind") or ""), str(type_ref.get("name") or "")


def _reference_paths(
    args: list[dict[str, Any]], types: dict[str, dict[str, Any]], prefix: str = "", depth: int = 0
) -> list[str]:
    paths: list[str] = []
    for arg in args or []:
        name = str(arg.get("name") or "")
        kind, type_name = _named(arg.get("type"))
        path = f"{prefix}{name}"
        if type_name in _ID_SCALARS or (kind == "SCALAR" and _ID_NAME.search(name)):
            paths.append(path)
        elif kind == "INPUT_OBJECT" and depth < _MAX_INPUT_DEPTH:
            fields = (types.get(type_name) or {}).get("inputFields") or []
            paths.extend(_reference_paths(fields, types, f"{path}.", depth + 1))
    return paths


def graphql_reference_operations(
    introspection: dict[str, Any], *, include_queries: bool = False
) -> list[dict[str, Any]]:
    """Operations that accept reference IDs, from an introspection result. Pure."""
    schema = introspection.get("data", introspection).get("__schema") or {}
    types = {str(t.get("name")): t for t in schema.get("types") or [] if isinstance(t, dict)}
    roots = [("mutation", (schema.get("mutationType") or {}).get("name"))]
    if include_queries:
        roots.append(("query", (schema.get("queryType") or {}).get("name")))
    operations: list[dict[str, Any]] = []
    for kind, root_name in roots:
        root = types.get(str(root_name)) if root_name else None
        for field in (root or {}).get("fields") or []:
            paths = _reference_paths(field.get("args") or [], types)
            if paths:
                operations.append({"kind": kind, "name": field.get("name"), "references": paths})
    return operations


def _seed(
    operations: list[dict[str, Any]], agent_id: str | None, agent_name: str | None
) -> dict[str, Any]:
    seeded, existing = [], 0
    for op in operations:
        refs = op["references"]
        shown = ", ".join(refs[:_MAX_PATHS_IN_EVIDENCE])
        more = (
            f" (+{len(refs) - _MAX_PATHS_IN_EVIDENCE} more)"
            if len(refs) > _MAX_PATHS_IN_EVIDENCE
            else ""
        )
        result = _record_impl(
            surface=f"GraphQL {op['kind']} {op['name']}",
            risk_area=INVENTORY_RISK_AREA,
            outcome="needs_follow_up",
            evidence=(
                "Inventory row, not yet tested. Show that each reference is bound to the "
                f"caller's tenant, including nested and secondary IDs: {shown}{more}"
            ),
            agent_id=agent_id,
            agent_name=agent_name,
        )
        if result.get("success"):
            seeded.append(op["name"])
        else:
            existing += 1
    return {"seeded": len(seeded), "already_recorded": existing, "operations": seeded}


@function_tool(timeout=120)
async def inventory_graphql_operations(
    ctx: RunContextWrapper, schema_path: str, include_queries: bool = False
) -> str:
    """Open one coverage row per GraphQL operation that takes a caller-supplied object ID.

    Save an introspection result to a file in the sandbox first (the standard
    ``__schema`` query; from source, a schema dump works too), then pass its
    path. Every mutation with an ID-typed argument, or an ID-like field inside
    an input object (``ownerUserId``, ``input.categoryIds``, ``publicId``),
    gets a ``needs_follow_up`` row naming those references. Each row stays an
    open gap in the report until an agent tests it and moves it with
    ``update_coverage``, so split them between hunters by domain rather than
    handing the whole schema to one.

    Args:
        schema_path: Sandbox path of the introspection JSON
            (``{"data": {"__schema": ...}}`` or ``{"__schema": ...}``).
        include_queries: Also inventory queries. Mutations only by default,
            since queries usually share the object loaders mutations use.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    session = inner.get("sandbox_session")
    if session is None:
        return json.dumps({"success": False, "error": "No sandbox session to read the file from."})
    try:
        result = await session.exec("cat", schema_path, timeout=60, shell=False)
        introspection = json.loads(result.stdout.decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001 - report it to the agent, never crash the tool
        return json.dumps({"success": False, "error": f"Could not read {schema_path}: {exc}"})
    if not isinstance(introspection, dict):
        return json.dumps({"success": False, "error": "Not an introspection result."})
    operations = graphql_reference_operations(introspection, include_queries=include_queries)
    if not operations:
        return json.dumps(
            {"success": False, "error": "No operations with reference IDs found in the schema."}
        )
    agent_id, agent_name = _caller_identity(ctx)
    seeded = await asyncio.to_thread(_seed, operations, agent_id, agent_name)
    return json.dumps({"success": True, **seeded}, ensure_ascii=False)
