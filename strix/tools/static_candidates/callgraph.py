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
