"""What the runner does to mounted source before any agent starts.

For each source tree: build a call graph (also on resume: the graph lives in
the sandbox and is cheap to rebuild), then, on a fresh scan, run the static
baseline and seed the candidate ledger. Scope and scan mode are applied here,
in code: a diff-scoped scan only tracks hits in changed files, and a quick
scan tracks far fewer.
"""

from __future__ import annotations

import logging
from typing import Any

from strix.core.inputs import WHITEBOX_TARGET_TYPES, build_scope_context
from strix.report.state import get_global_report_state


logger = logging.getLogger(__name__)

_QUICK_MODE_CANDIDATE_CAP = 25


def source_trees(scan_config: dict[str, Any]) -> list[dict[str, Any]]:
    """One entry per mounted source target, with its diff-scope file list when active."""
    diff_scope = scan_config.get("diff_scope")
    changed: dict[str, list[str]] = {}
    if isinstance(diff_scope, dict) and diff_scope.get("active"):
        for repo in diff_scope.get("repos") or []:
            if repo.get("workspace_subdir"):
                changed[str(repo["workspace_subdir"])] = list(repo.get("analyzable_files") or [])
    trees: list[dict[str, Any]] = []
    for target in build_scope_context(scan_config)["authorized_targets"]:
        path = target.get("workspace_path")
        if target.get("type") not in WHITEBOX_TARGET_TYPES or not path:
            continue
        subdir = path.rstrip("/").rsplit("/", 1)[-1]
        tree: dict[str, Any] = {
            "workspace_path": path,
            "subdir": subdir,
            "identity": target.get("value") or path,
        }
        if subdir in changed:
            tree["only_files"] = changed[subdir]
        trees.append(tree)
    return trees


async def build_call_graphs(session: Any, trees: list[dict[str, Any]]) -> list[str]:
    """Build one graph per tree; set ``graph_path`` on each tree that got one."""
    from strix.tools.static_candidates.callgraph import build_call_graph

    paths: list[str] = []
    for tree in trees:
        graph_path = f"/workspace/.source-aware/{tree['subdir']}/callgraph.json"
        if await build_call_graph(session, tree["workspace_path"], graph_path) is not None:
            tree["graph_path"] = graph_path
            paths.append(graph_path)
    return paths


async def run_static_baseline(
    session: Any, trees: list[dict[str, Any]], settings: Any, scan_mode: str
) -> str:
    """Run the static tools, seed the ledger, and return the note for the root's task."""
    from strix.agents.fingerprint import prompt_fingerprint
    from strix.tools.static_candidates.components import mark_deepen
    from strix.tools.static_candidates.prepass import order_for_cap, run_static_prepass
    from strix.tools.static_candidates.tools import seed_candidates

    if not trees:
        return ""
    found = await run_static_prepass(session, trees)
    cap = settings.verification.static_max_candidates
    if scan_mode == "quick":
        cap = min(cap, _QUICK_MODE_CANDIDATE_CAP)
    # Scan mode decides which dependency CVEs are taken past `imported`.
    mark_deepen(found, scan_mode)
    found = order_for_cap(found, cap)
    report_state = get_global_report_state()
    counts = seed_candidates(
        found,
        max_candidates=cap,
        fingerprint=prompt_fingerprint(),
        run_id=report_state.run_id if report_state is not None else None,
    )
    logger.info("Static pre-pass seeded %s", counts)
    if not counts["tracked"]:
        return ""
    notes = [
        "STATIC BASELINE (run by the system before you started): opengrep, gitleaks (working "
        f"tree and every git ref) and trivy (dependency advisories and configuration checks) "
        f"produced {counts['tracked']} candidate(s) in the static candidate ledger."
    ]
    if any("only_files" in tree for tree in trees):
        notes.append("Only hits in the changed files are tracked (diff scope).")
    if counts["carried"]:
        notes.append(
            f"{counts['carried']} were closed in an earlier run on identical code and carried over."
        )
    if counts["rechecked"]:
        notes.append(
            f"{counts['rechecked']} earlier closure(s) were re-opened as a spot check; each "
            "shows its previous evidence in `recheck_of`. Confirm it still holds."
        )
    if counts["over_cap"]:
        notes.append(
            f"{counts['over_cap']} hit group(s) were over the cap and are not tracked "
            "(sample, fixture and test files and best-practice rules give way first, and "
            "dependency and configuration hits are held to a share of the cap)."
        )
    notes.append(
        "Raw output is in /workspace/.source-aware/. Every open candidate must be closed with "
        "close_static_candidates (confirmed / ruled_out / open_proof_gap / not_applicable) "
        "before finish_scan will accept. Each candidate's `reach` says whether the call graph "
        "found a path from an entry point (`no_path_found` is a lead, not proof); `facets_hint`, "
        "`component_reach` and `deepen` are starting values explained in the tool's `notes`. "
        "Assign "
        "candidates to subagents with list_static_candidates; do not re-run the baseline tools."
    )
    return " ".join(notes)
