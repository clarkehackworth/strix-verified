"""AI-free commands over a finished run: ``strix verify``, ``strix trace``, ``strix reprove``.

None of these call a model. ``verify`` checks that the run's artifacts agree
with each other, ``trace`` shows the model exchanges behind one finding, and
``reprove`` re-runs the stored PoCs in a fresh sandbox.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from strix.core.paths import latest_run_dir, run_dir_for, run_record_path
from strix.report.poc_verify import REJECTING_STATUSES, run_poc


def _resolve(run: str | None) -> Path:
    run_dir = run_dir_for(run) if run else latest_run_dir()
    if run_dir is None or not run_record_path(run_dir).is_file():
        raise SystemExit(f"no run found{f' named {run}' if run else ''} under ./strix_data/runs")
    return run_dir


def _load(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _audit_lines(run_dir: Path) -> list[dict[str, Any]] | None:
    path = run_dir / "llm_audit.jsonl"
    if not path.is_file():
        return None
    lines = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        try:
            lines.append(json.loads(raw))
        except json.JSONDecodeError:
            lines.append({"_corrupt": raw[:80]})
    return lines


# --- verify -----------------------------------------------------------------


def check_run(run_dir: Path) -> list[str]:  # noqa: PLR0912
    """Every inconsistency found in a run's artifacts. Pure over the files."""
    problems: list[str] = []
    record = _load(run_record_path(run_dir), {})
    reports = _load(run_dir / "vulnerabilities.json", [])
    if not isinstance(reports, list):
        return ["vulnerabilities.json is not a list"]
    finished = record.get("status") == "completed"

    ids = [r.get("id") for r in reports]
    if len(ids) != len(set(ids)):
        problems.append("vulnerabilities.json has duplicate report ids")

    for r in reports:
        rid = r.get("id")
        if r.get("finding_class") == "dependency_cve":
            continue
        poc = (r.get("poc_verification") or {}).get("status")
        if r.get("confidence") == "high" and poc in REJECTING_STATUSES:
            problems.append(f"{rid}: confidence high but the system PoC run was {poc}")
        if r.get("reachability") == "not_demonstrated" and not r.get("reachability_gap"):
            problems.append(f"{rid}: reachability not_demonstrated without a reachability_gap")
        facets = r.get("facets") if isinstance(r.get("facets"), dict) else {}
        precondition = facets.get("precondition")
        closed = any(
            isinstance(g, dict) and g.get("state") == "closed" for g in facets.get("gates") or []
        )
        if (
            precondition not in (None, "perimeter")
            and not closed
            and not facets.get("input_source")
        ):
            problems.append(
                f"{rid}: facets.precondition {precondition} with no closed gate and no input_source"
            )
        if finished and (r.get("validation") or {}).get("verdict") == "pending":
            problems.append(f"{rid}: validation still pending in a completed run")

    budget = record.get("max_budget_usd")
    cost = (record.get("llm_usage") or {}).get("cost")
    has_numbers = isinstance(budget, int | float) and isinstance(cost, int | float)
    if has_numbers and cost > budget * 1.05:
        problems.append(f"cost ${cost:.2f} exceeds the ${budget:.2f} budget by over 5%")
    # ponytail: no stop reason is recorded, so "ran out of budget" is inferred from cost.
    budget_ended = has_numbers and cost >= budget * 0.9

    candidates = _load(run_dir / "static_candidates.json", [])
    if finished and isinstance(candidates, list) and not budget_ended:
        still_open = [c.get("id") for c in candidates if c.get("state") == "open"]
        if still_open:
            problems.append(f"{len(still_open)} static candidate(s) still open: {still_open[:5]}")

    phases = record.get("phases")
    if finished and isinstance(phases, dict) and phases.get("current") != "report":
        problems.append(f"completed run ended in phase {phases.get('current')}, not report")

    audit = _audit_lines(run_dir)
    if audit is not None:
        if any("_corrupt" in line for line in audit):
            problems.append("llm_audit.jsonl has unparseable lines")
        agents = {line.get("agent_id") for line in audit}
        for r in reports:
            if r.get("agent_id") and r["agent_id"] not in agents:
                problems.append(f"{r.get('id')}: filing agent {r['agent_id']} has no audit lines")
    return problems


def run_verify(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="strix verify", description="Check a finished run's artifacts for consistency."
    )
    parser.add_argument("run", nargs="?", help="run name (default: latest)")
    args = parser.parse_args(argv)
    run_dir = _resolve(args.run)
    problems = check_run(run_dir)
    for problem in problems:
        print(f"FAIL  {problem}")
    print(f"{run_dir.name}: {len(problems)} problem(s)")
    return 1 if problems else 0


# --- trace ------------------------------------------------------------------


def _summarize_output(items: list[Any]) -> list[str]:
    out: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if item.get("type") == "function_call":
            out.append(f"  -> {item.get('name')}({str(item.get('arguments', ''))[:160]})")
        elif item.get("type") == "message":
            for part in item.get("content") or []:
                if isinstance(part, dict) and part.get("text"):
                    out.append(f"  .. {part['text'][:200]}")
    return out


def trace_lines(run_dir: Path, report_id: str) -> list[str]:
    reports = _load(run_dir / "vulnerabilities.json", [])
    report = next((r for r in reports if r.get("id") == report_id), None)
    if report is None:
        raise SystemExit(f"no report {report_id} in {run_dir.name}")
    audit = _audit_lines(run_dir)
    if audit is None:
        raise SystemExit("this run has no llm_audit.jsonl (STRIX_AUDIT_LOG was off)")
    agents = {
        report.get("agent_id"): "reporter",
        (report.get("validation") or {}).get("validator_agent_id"): "validator",
    }
    agents.pop(None, None)
    lines = [f"{report_id}: {report.get('title')}"]
    for line in audit:
        role = agents.get(line.get("agent_id"))
        if role:
            lines.append(
                f"[{line.get('ts')}] {role} {line.get('agent_name')} ({line.get('model')})"
            )
            lines.extend(_summarize_output(line.get("output") or []))
    return lines


def run_trace(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="strix trace", description="Show the model exchanges behind one finding."
    )
    parser.add_argument("run", nargs="?", help="run name (default: latest)")
    parser.add_argument("report_id")
    args = parser.parse_args(argv)
    print("\n".join(trace_lines(_resolve(args.run), args.report_id)))
    return 0


# --- reprove ----------------------------------------------------------------


def reprovable(reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        r
        for r in reports
        if r.get("poc_script_code")
        and r.get("finding_class") != "dependency_cve"
        and (r.get("poc_verification") or {}).get("status") != "not_rerun"
    ]


async def _reprove(run_dir: Path, timeout: int) -> list[dict[str, Any]]:
    from strix.config import load_settings
    from strix.runtime import session_manager
    from strix.tools.reporting.tool import poc_rerun_block, restricted_verdict

    results = []
    reports = []
    for r in reprovable(_load(run_dir / "vulnerabilities.json", [])):
        # No run config here, so a staging or production address is restricted by inference.
        blocked = poc_rerun_block(r.get("target"), r.get("endpoint"), r["poc_script_code"])
        if blocked:
            was = (r.get("poc_verification") or {}).get("status")
            results.append({"id": r.get("id"), "was": was, **restricted_verdict(blocked)})
        else:
            reports.append(r)
    if not reports:
        return results
    scan_id = f"reprove-{run_dir.name}"
    bundle = await session_manager.create_or_reuse(
        scan_id, image=load_settings().runtime.image, local_sources=[]
    )
    try:
        for r in reports:
            verdict = await run_poc(
                bundle["session"], r["poc_script_code"], timeout_seconds=timeout
            )
            was = (r.get("poc_verification") or {}).get("status")
            results.append({"id": r.get("id"), "was": was, **verdict})
    finally:
        await session_manager.cleanup(scan_id)
    return results


def run_reprove(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="strix reprove",
        description=(
            "Re-run a finished run's stored PoCs in a fresh sandbox, with no model calls. "
            "PoCs hit the original targets: only use it while you are still authorized to "
            "test them."
        ),
    )
    parser.add_argument("run", nargs="?", help="run name (default: latest)")
    parser.add_argument("--timeout", type=int, default=120, help="seconds per PoC")
    args = parser.parse_args(argv)
    run_dir = _resolve(args.run)
    results = asyncio.run(_reprove(run_dir, args.timeout))
    out = run_dir / "reprove.json"
    out.write_text(
        json.dumps(
            {"checked_at": datetime.now(UTC).isoformat(), "results": results},
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )
    changed = 0
    for res in results:
        # A PoC the environment's safety tier kept from running did not change.
        mark = "" if res["status"] in (res["was"], "not_rerun") else "  (changed)"
        changed += bool(mark)
        print(f"{res['id']}: {res['was']} -> {res['status']}{mark}")
    print(f"{len(results)} PoC(s) re-run, {changed} changed; written to {out}")
    return 1 if changed else 0
