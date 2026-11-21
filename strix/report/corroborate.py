"""Corroboration by repeat-and-vote.

Identical scans of identical code do not file identical findings. That noise is
also a measurement: a finding filed by 3 of 3 runs differs from one filed by 1
of 3, and telling them apart needs no model to judge another model. This module
runs a scan k times (or takes runs you already have), matches findings across
them with the bench's fitted rule, and records the count on each finding.

It costs k scans. Fork code; see :mod:`strix.interface.insight_cli`.
"""

from __future__ import annotations

import json
import subprocess
import sys
from typing import TYPE_CHECKING, Any

from strix.bench.common import load_run, same_defect
from strix.bench.variance import cluster
from strix.core.paths import runs_base_dir
from strix.report import history
from strix.report.writer import atomic_write_text


if TYPE_CHECKING:
    from pathlib import Path


def _commits(run_dir: Path) -> tuple[str, ...]:
    try:
        record = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ()
    return tuple(
        str(ref.get("sha")) for ref in record.get("source_refs") or [] if isinstance(ref, dict)
    )


def vote(run_dirs: list[Path]) -> dict[str, Any]:
    """Match findings across runs, write ``corroboration.json`` into each, stamp the history.

    Returns the tally. ``warnings`` says when the runs are not true replicates
    (different commits or prompts), which makes agreement mean less.
    """
    runs = [load_run(run_dir) for run_dir in run_dirs]
    clusters = cluster(runs)
    total = len(runs)
    warnings = []
    if len({_commits(run_dir) for run_dir in run_dirs}) > 1:
        warnings.append("the runs tested different commits")
    if len({run["fingerprint"] for run in runs}) > 1:
        warnings.append("the runs used different prompts")

    for run, run_dir in zip(runs, run_dirs, strict=True):
        seen: dict[str, int] = {}
        for finding in run["findings"]:
            group = next(
                (c for c in clusters if _in_cluster(c, finding)),
                None,
            )
            if group is None:  # dependency CVEs are not clustered
                continue
            seen[str(finding.get("id"))] = len(group["runs"])
            history.set_corroboration(
                str(finding.get("finding_fingerprint") or history.fingerprint(finding)),
                len(group["runs"]),
                total,
            )
        atomic_write_text(
            run_dir / "corroboration.json",
            json.dumps(
                {
                    "of": total,
                    "runs": [r["name"] for r in runs],
                    "warnings": warnings,
                    "findings": seen,
                },
                indent=1,
            ),
        )
    return {
        "of": total,
        "warnings": warnings,
        "defects": sorted(
            (
                {
                    "title": c["title"],
                    "severity": c["representative"].get("severity"),
                    "seen": len(c["runs"]),
                    "runs": sorted(c["runs"]),
                }
                for c in clusters
            ),
            key=lambda d: -int(str(d["seen"])),
        ),
    }


def _in_cluster(group: dict[str, Any], finding: dict[str, Any]) -> bool:
    return group["representative"] is finding or same_defect(group["representative"], finding)


def replicate(count: int, scan_args: list[str]) -> list[Path]:
    """Run the same headless scan ``count`` times, one after another. Returns the run dirs.

    Each scan is its own ``strix`` process, so nothing leaks between replicates
    and the scan path itself is untouched.
    ponytail: sequential. Run them in parallel shells and pass the run names to
    ``strix corroborate`` if wall-clock matters more than rate limits.
    """
    if "-n" not in scan_args and "--non-interactive" not in scan_args:
        scan_args = ["-n", *scan_args]
    base = runs_base_dir()
    made: list[Path] = []
    for index in range(count):
        before = {p.name for p in base.iterdir()} if base.is_dir() else set()
        print(f"replicate {index + 1}/{count}: strix {' '.join(scan_args)}", flush=True)  # noqa: T201
        result = subprocess.run(  # noqa: S603
            [sys.executable, "-c", "from strix.interface.main import main; main()", *scan_args],
            check=False,
        )
        new = sorted({p.name for p in base.iterdir()} - before) if base.is_dir() else []
        # 0 clean, 2 findings. Anything else is a scan that did not finish.
        if result.returncode not in (0, 2) or len(new) != 1:
            raise RuntimeError(
                f"replicate {index + 1} failed (exit {result.returncode}, "
                f"{len(new)} new run dir(s)); {len(made)} finished: "
                f"{', '.join(p.name for p in made) or 'none'}"
            )
        made.append(base / new[0])
    return made


def render(tally: dict[str, Any]) -> str:
    lines = [f"WARNING: {warning}; agreement means less." for warning in tally["warnings"]]
    lines.extend(
        f"{d['seen']}/{tally['of']}  [{str(d['severity']).upper()}] {d['title']}"
        for d in tally["defects"]
    )
    every = sum(1 for d in tally["defects"] if d["seen"] == tally["of"])
    lines.append(
        f"{len(tally['defects'])} distinct defect(s) across {tally['of']} runs; "
        f"{every} found by every run."
    )
    return "\n".join(lines)
