"""Fork commands over finished runs and the knowledge store.

    strix funnel [RUN ...]            how many findings survive each check
    strix lost [RUN] [--against OLD]  where each prior finding was lost
    strix corroborate ...             repeat a scan and vote, or vote over existing runs
    strix knowledge verify|list       integrity checks and contents of ./strix_data/knowledge
    strix synthesize [RUN]            architecture, code review, refactoring, attack surface, I/O

Only ``corroborate -k`` (it runs scans) and ``synthesize`` call a model. This
module is the fork's single entry point for them: ``main.py`` dispatches here
with one hook line, and everything else lives in fork-only modules.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from typing import TYPE_CHECKING, Any

from strix.core.paths import latest_run_dir, run_dir_for, run_record_path
from strix.report import corroborate, delta, funnel, invariants, knowledge, synthesis


if TYPE_CHECKING:
    from pathlib import Path


COMMANDS = ("funnel", "lost", "corroborate", "knowledge", "synthesize")


def _resolve(run: str | None) -> Path:
    run_dir = run_dir_for(run) if run else latest_run_dir()
    if run_dir is None or not run_record_path(run_dir).is_file():
        raise SystemExit(f"no run found{f' named {run}' if run else ''} under ./strix_data/runs")
    return run_dir


def _emit(as_json: bool, data: Any, text: str) -> None:
    print(json.dumps(data, indent=1, default=str) if as_json else text)  # noqa: T201


def _funnel(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="strix funnel", description=funnel.__doc__)
    parser.add_argument("runs", nargs="*", help="run names (default: the latest run)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    funnels = [funnel.funnel(_resolve(run)) for run in args.runs or [None]]
    _emit(args.json, funnels, funnel.render(funnels))
    return 0


def _lost(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="strix lost", description=delta.__doc__)
    parser.add_argument("run", nargs="?", help="the later run (default: the latest run)")
    parser.add_argument(
        "--against", metavar="RUN", help="the earlier run (default: the run it continued)"
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    run_dir = _resolve(args.run)
    if args.against:
        prior = funnel._load(_resolve(args.against) / "vulnerabilities.json", [])
    else:
        record = funnel._load(run_dir / "run.json", {})
        snaps = knowledge.baseline_snapshots(record)
        if not snaps:
            raise SystemExit(
                f"{run_dir.name} did not continue a prior run (--since); name one with --against"
            )
        prior = knowledge.prior_findings(snaps)
    rows = delta.trace(run_dir, [f for f in prior if isinstance(f, dict)])
    _emit(args.json, rows, delta.render(rows))
    return 0


def _corroborate(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="strix corroborate",
        description=corroborate.__doc__,
        epilog="examples:\n  strix corroborate run-a run-b run-c\n"
        "  strix corroborate -k 3 -- -t ./app --scan-mode quick --max-budget 5",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("runs", nargs="*", help="existing runs of the same target to vote over")
    parser.add_argument(
        "-k", type=int, metavar="N", help="run the scan after -- this many times, then vote"
    )
    parser.add_argument("--json", action="store_true")
    scan_args: list[str] = []
    if "--" in argv:
        split = argv.index("--")
        argv, scan_args = argv[:split], argv[split + 1 :]
    args = parser.parse_args(argv)
    if args.k is not None:
        if args.k < 2 or not scan_args or args.runs:
            parser.error("-k needs N >= 2 and the scan's arguments after --, and no run names")
        run_dirs = corroborate.replicate(args.k, scan_args)
    else:
        if len(args.runs) < 2 or scan_args:
            parser.error("give at least two run names, or -k N -- <scan arguments>")
        run_dirs = [_resolve(run) for run in args.runs]
    tally = corroborate.vote(run_dirs)
    _emit(args.json, tally, corroborate.render(tally))
    return 0


def _knowledge(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="strix knowledge", description=invariants.__doc__)
    parser.add_argument("action", choices=["verify", "list"])
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.action == "list":
        knowledge.migrate()
        root = knowledge.projects_root()
        projects = sorted(p.name for p in root.iterdir() if p.is_dir()) if root.is_dir() else []
        snaps = [snap for project in projects for snap in knowledge.project_snapshots(project)]
        _emit(
            args.json,
            snaps,
            "\n".join(
                f"{s['project']}  {s['run']}  {s.get('branch')}  {s.get('status')}  "
                + ", ".join(f"{r.get('name')}@{str(r.get('sha'))[:12]}" for r in s["refs"])
                for s in snaps
            )
            or f"nothing stored under {root}",
        )
        return 0
    knowledge.migrate()
    results = invariants.verify()
    broken = [(inv, found) for inv, found in results if found]
    lines = []
    for inv, found in results:
        lines.append(f"{'FAIL' if found else 'ok  '}  {inv.id}  {inv.claim}")
        if found:
            lines.append(f"      why it matters: {inv.rationale}")
            lines.extend(f"      - {violation}" for violation in found)
    _emit(
        args.json,
        [{"id": inv.id, "claim": inv.claim, "violations": found} for inv, found in results],
        "\n".join(lines),
    )
    return 1 if broken else 0


def _synthesize(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="strix synthesize", description=synthesis.__doc__)
    parser.add_argument("run", nargs="?", help="run name (default: the latest run)")
    parser.add_argument(
        "--doc",
        action="append",
        choices=sorted(synthesis.DOCS),
        help="write only this document (repeatable; default: all)",
    )
    args = parser.parse_args(argv)
    run_dir = _resolve(args.run)
    try:
        written = asyncio.run(synthesis.synthesize(run_dir, args.doc or list(synthesis.DOCS)))
    except RuntimeError as error:
        raise SystemExit(f"synthesize: {error}") from error
    for path in written:
        print(path)  # noqa: T201
    return 0


def run(argv: list[str]) -> int:
    """Dispatch ``strix <command> ...``; ``argv[0]`` is the command."""
    handlers = {
        "funnel": _funnel,
        "lost": _lost,
        "corroborate": _corroborate,
        "knowledge": _knowledge,
        "synthesize": _synthesize,
    }
    return handlers[argv[0]](argv[1:])
