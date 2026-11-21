"""How much do repeated scans of the same target agree?

Run the same scan k times (same target, mode, model, budget), then:

    python -m strix.bench.variance strix_data/runs/run-a strix_data/runs/run-b strix_data/runs/run-c

Reports findings per run, their coefficient of variation, the union of distinct
defects across runs, how much of that union each single run found, and how many
defects every run found. Previous research measured a CV of 52% and single-pass recall of
~30% of a five-pass union on its pipeline; without this number a prompt change
that "found more" cannot be told apart from noise.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Any

from strix.bench.common import load_run, same_defect


def cluster(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group findings across runs into distinct defects (greedy, first match wins)."""
    clusters: list[dict[str, Any]] = []
    for run in runs:
        for finding in run["findings"]:
            if finding.get("finding_class") == "dependency_cve":
                continue
            for c in clusters:
                if same_defect(c["representative"], finding):
                    c["runs"].add(run["name"])
                    break
            else:
                clusters.append(
                    {
                        "representative": finding,
                        "runs": {run["name"]},
                        "title": finding.get("title"),
                    }
                )
    return clusters


def analyze(runs: list[dict[str, Any]]) -> dict[str, Any]:
    clusters = cluster(runs)
    union = len(clusters)
    counts = [
        sum(1 for f in r["findings"] if f.get("finding_class") != "dependency_cve") for r in runs
    ]
    mean = statistics.mean(counts) if counts else 0.0
    cv = statistics.pstdev(counts) / mean if mean else None
    per_run = [
        {
            "run": r["name"],
            "findings": n,
            "share_of_union": round(sum(1 for c in clusters if r["name"] in c["runs"]) / union, 3)
            if union
            else None,
            "cost": r["cost"],
            "status": r["status"],
        }
        for r, n in zip(runs, counts, strict=True)
    ]
    fingerprints = {r["fingerprint"] for r in runs}
    return {
        "runs": len(runs),
        "findings_per_run": counts,
        "mean": round(mean, 2),
        "cv": round(cv, 3) if cv is not None else None,
        "union_distinct_defects": union,
        "found_by_every_run": sum(1 for c in clusters if len(c["runs"]) == len(runs)),
        "found_by_one_run": sum(1 for c in clusters if len(c["runs"]) == 1),
        "per_run": per_run,
        "same_prompts": len(fingerprints) == 1,
        "defects": [
            {"title": c["title"], "found_in": sorted(c["runs"])}
            for c in sorted(clusters, key=lambda c: -len(c["runs"]))
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("run_dirs", nargs="+", type=Path)
    args = parser.parse_args(argv)
    if len(args.run_dirs) < 2:
        parser.error("need at least two runs of the same scan")
    result = analyze([load_run(d) for d in args.run_dirs])
    if not result["same_prompts"]:
        print("WARNING: runs used different prompt fingerprints", file=sys.stderr)
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
