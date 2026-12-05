"""Host side of the call graph: build it in the sandbox, label candidates, expose queries.

The graph itself is built and queried by ``callgraph_sandbox.py``, which this
module copies into the sandbox. Agents used to grep for callers; these tools
answer "what calls this" and "what does this call" from one parsed graph, and
give every static candidate a first reachability label.
"""

from __future__ import annotations

import io
import json
import logging
import shlex
import uuid
from pathlib import Path
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.report.endpoints import auth_parsed_of


logger = logging.getLogger(__name__)

SCRIPT_PATH = "/workspace/.source-aware/callgraph.py"
_STDIN_DIR = "/workspace/.source-aware"
CALL_GRAPHS_KEY = "call_graphs"
_BUILD_TIMEOUT_S = 20 * 60
_SCRIPT_SOURCE = Path(__file__).with_name("callgraph_sandbox.py")


async def _run(session: Any, *args: str, stdin: str | None = None, timeout: int = 120) -> Any:
    command = "python3 " + " ".join(shlex.quote(a) for a in (SCRIPT_PATH, *args))
    if stdin is not None:
        # Stdin goes through a file: passed inline it becomes one argv string,
        # and a large candidate list overflows the exec argument limit.
        stdin_path = f"{_STDIN_DIR}/{uuid.uuid4().hex}.json"
        await session.write(Path(stdin_path), io.BytesIO(stdin.encode("utf-8")))
        quoted = shlex.quote(stdin_path)
        command = f"{command} < {quoted}; status=$?; rm -f {quoted}; exit $status"
    result = await session.exec("sh", "-c", command, timeout=timeout, shell=False)
    if not result.ok():
        raise RuntimeError(result.stderr.decode("utf-8", "replace")[:300] or "call graph failed")
    return json.loads(result.stdout.decode("utf-8", "replace"))


async def build_call_graph(session: Any, root: str, graph_path: str) -> dict[str, Any] | None:
    """Build the graph for one source root. Returns its size, or ``None`` on failure."""
    try:
        await session.write(Path(SCRIPT_PATH), io.BytesIO(_SCRIPT_SOURCE.read_bytes()))
        size: dict[str, Any] = await _run(
            session, "build", root, graph_path, timeout=_BUILD_TIMEOUT_S
        )
    except Exception:
        logger.exception("call graph build failed for %s", root)
        return None
    logger.info("call graph for %s: %s", root, size)
    return size


async def label_candidates(session: Any, graph_path: str, candidates: list[dict[str, Any]]) -> None:
    """Attach ``reach`` (and the entry path, when one exists) to each candidate in place."""
    located = [c for c in candidates if c.get("file") and c.get("lines")]
    if not located:
        return
    try:
        labels = await _run(
            session,
            "reach",
            graph_path,
            stdin=json.dumps([[c["file"], c["lines"][0]] for c in located]),
        )
    except Exception:  # noqa: BLE001 - labels are a hint; never block the scan
        logger.warning("could not label candidates from %s", graph_path, exc_info=True)
        return
    for candidate, label in zip(located, labels, strict=False):
        candidate["reach"] = label.get("reach")
        if label.get("path"):
            candidate["entry_path"] = label["path"]
        for key in ("entry", "entry_kind", "entry_span", "entry_routes", "graph_coverage"):
            if label.get(key) not in (None, "", []):
                candidate[key] = label[key]


#: Who controls the input at each class of entry point, absent other evidence.
DEFAULT_INPUT_CONTROL: dict[str, str] = {
    "route": "attacker",
    "cli": "operator",
    "consumer": "unknown",
    "task": "internal",
}
#: ``no_path_found`` is only worth a hint where the graph links this share of
#: the file's functions to a caller or an entry.
DENSE_GRAPH_COVERAGE = 0.8


def _split_location(value: Any) -> tuple[str, int] | None:
    file, _, line = str(value or "").rpartition(":")
    return (file, int(line)) if file and line.isdigit() else None


def _handler_endpoint(
    candidate: dict[str, Any], endpoints: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """The inventoried endpoint whose handler is the candidate's entry function."""
    entry = _split_location(candidate.get("entry"))
    if entry is None:
        return None
    file = entry[0]
    span = candidate.get("entry_span") or [entry[1], entry[1]]
    routes = {str(r) for r in candidate.get("entry_routes") or []}
    # With several source trees the inventory prefixes each handler with its tree.
    prefix = str(candidate.get("root") or "").rstrip("/").rsplit("/", 1)[-1] + "/"
    for endpoint in endpoints:
        handler = str(endpoint.get("handler") or "")
        if endpoint.get("removed") or not handler:
            continue
        handler = handler.removeprefix(prefix) if handler.startswith(prefix) else handler
        located = _split_location(handler)
        if handler in routes or (
            located is not None and located[0] == file and span[0] <= located[1] <= span[1]
        ):
            return endpoint
    return None


def facets_hint(
    candidate: dict[str, Any], endpoints: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """A first value for the candidate's facets, from the call graph and the inventory. Pure.

    A starting value only: the agent's evidence overrides it and a runtime
    proof replaces it. ``no_path_found`` yields a hint only on a dense graph,
    and then a ``weak`` one, because the graph cannot see dynamic dispatch.
    """
    reach = candidate.get("reach")
    if reach == "no_path_found":
        coverage = candidate.get("graph_coverage")
        if isinstance(coverage, int | float) and coverage >= DENSE_GRAPH_COVERAGE:
            return {"precondition": "none", "basis": "static_trace", "weak": True}
        return None
    if reach != "entry_path_found" or not candidate.get("entry"):
        return None
    kind = str(candidate.get("entry_kind") or "route")
    hint: dict[str, Any] = {
        "input_control": DEFAULT_INPUT_CONTROL.get(kind, "unknown"),
        "exposure": "unknown",
        "basis": "static_trace",
        "entry": candidate["entry"],
    }
    endpoint = _handler_endpoint(candidate, endpoints) if kind == "route" else None
    if endpoint is not None:
        hint["endpoint"] = f"{endpoint.get('method', '')} {endpoint.get('path', '')}".strip()
        auth = auth_parsed_of(endpoint)
        if auth == "none":
            hint["exposure"] = "unauthenticated"
        elif auth != "unknown":
            hint["exposure"] = "authenticated"
            hint["exposure_role"] = auth.removeprefix("role:")
    return hint


async def _query(ctx: RunContextWrapper, mode: str, symbol: str) -> str:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    graphs = inner.get(CALL_GRAPHS_KEY) or []
    session = inner.get("sandbox_session")
    symbol = (symbol or "").strip().rsplit(".", 1)[-1]
    if not graphs or session is None:
        return json.dumps({"success": False, "error": "No call graph was built for this scan."})
    if not symbol.isidentifier():
        return json.dumps({"success": False, "error": "Pass a bare function or method name."})
    results = []
    for graph in graphs:
        try:
            results.append({"graph": graph, **await _run(session, "query", graph, mode, symbol)})
        except Exception as exc:  # noqa: BLE001
            results.append({"graph": graph, "error": str(exc)})
    return json.dumps({"success": True, "results": results}, ensure_ascii=False)


@function_tool(timeout=150)
async def code_callers(ctx: RunContextWrapper, symbol: str) -> str:
    """List the functions that call ``symbol``, from the call graph built before the scan.

    Use this instead of grepping for call sites. Python, JavaScript, TypeScript,
    Go and Java are covered. Calls are linked by name: an empty list is NOT
    proof that nothing calls it (dynamic dispatch, reflection, framework
    routing and other languages are invisible), and a name defined many times
    is only linked within its own file.

    Args:
        symbol: Bare function or method name (``run_query``, not ``db.run_query``).
    """
    return await _query(ctx, "callers", symbol)


@function_tool(timeout=150)
async def code_callees(ctx: RunContextWrapper, symbol: str) -> str:
    """List what ``symbol`` calls, with where each callee is defined when known.

    Same graph and the same limits as ``code_callers``.

    Args:
        symbol: Bare function or method name.
    """
    return await _query(ctx, "callees", symbol)
