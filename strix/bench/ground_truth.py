"""Score scans against known security fixes: an instrument that is not a model's opinion.

A corpus lists maintainers' security-fix commits. Scanning the commit *before*
a fix should find the fixed site (recall); scanning the fix itself should not
still report it (a false-positive signal).

    # 1. print the checkout + scan commands for every case, run them
    python -m strix.bench.ground_truth commands corpus.yaml --workdir /tmp/gt

    # 2. score: map each case to the run dirs those scans produced
    python -m strix.bench.ground_truth score corpus.yaml \\
        --case sqli-1=strix_data/runs/run-aaa,strix_data/runs/run-bbb --tolerance 10

Corpus format (YAML)::

    cases:
      - id: sqli-1
        repo: https://github.com/<org>/<repo>
        vulnerable_ref: <sha before the fix>
        fixed_ref: <sha of the fix>
        sites:
          - {file: src/db.py, start_line: 40, end_line: 44, cwe: CWE-89}
"""

from __future__ import annotations

import argparse
import json
import shlex
from pathlib import Path
from typing import Any

import yaml

from strix.bench.common import load_run


def load_corpus(path: Path) -> list[dict[str, Any]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    cases = data.get("cases") or []
    for case in cases:
        missing = [k for k in ("id", "repo", "vulnerable_ref", "sites") if not case.get(k)]
        if missing:
            raise ValueError(f"case {case.get('id', '?')}: missing {', '.join(missing)}")
    return cases


def site_hit(site: dict[str, Any], findings: list[dict[str, Any]], tolerance: int) -> bool:
    """A finding whose code location overlaps the fixed lines, within ``tolerance``."""
    start = int(site["start_line"])
    end = int(site.get("end_line") or start)
    for f in findings:
        if site.get("cwe") and f.get("cwe") and f["cwe"] != site["cwe"]:
            continue
        for loc in f.get("code_locations") or []:
            if not isinstance(loc, dict) or not loc.get("start_line"):
                continue
            if Path(str(loc.get("file", ""))).as_posix().lstrip("./") != site["file"].lstrip("./"):
                continue
            ls = int(loc["start_line"])
            le = int(loc.get("end_line") or ls)
            if ls <= end + tolerance and start <= le + tolerance:
                return True
    return False


def score(
    cases: list[dict[str, Any]], runs: dict[str, tuple[Path, Path | None]], tolerance: int
) -> dict[str, Any]:
    per_case = []
    total_sites = hits = still_reported = fixed_sites = 0
    for case in cases:
        if case["id"] not in runs:
            continue
        vuln_dir, fixed_dir = runs[case["id"]]
        vuln = load_run(vuln_dir)["findings"]
        fixed = load_run(fixed_dir)["findings"] if fixed_dir else None
        sites = case["sites"]
        case_hits = [site_hit(s, vuln, tolerance) for s in sites]
        total_sites += len(sites)
        hits += sum(case_hits)
        row: dict[str, Any] = {"id": case["id"], "sites": len(sites), "hits": sum(case_hits)}
        if fixed is not None:
            residual = sum(site_hit(s, fixed, tolerance) for s in sites)
            fixed_sites += len(sites)
            still_reported += residual
            row["still_reported_after_fix"] = residual
        per_case.append(row)
    return {
        "tolerance_lines": tolerance,
        "cases_scored": len(per_case),
        "sites": total_sites,
        "recall": round(hits / total_sites, 3) if total_sites else None,
        "reported_after_fix_rate": round(still_reported / fixed_sites, 3) if fixed_sites else None,
        "per_case": per_case,
    }


def commands(
    cases: list[dict[str, Any]], workdir: Path, scan_mode: str, budget: float
) -> list[str]:
    lines = [f"mkdir -p {shlex.quote(str(workdir))}"]
    for case in cases:
        repo_dir = workdir / case["id"] / "repo"
        lines.append(f"git clone --quiet {shlex.quote(case['repo'])} {shlex.quote(str(repo_dir))}")
        for label in ("vulnerable", "fixed"):
            ref = case.get(f"{label}_ref")
            if not ref:
                continue
            tree = workdir / case["id"] / label
            lines.append(
                f"git -C {shlex.quote(str(repo_dir))} worktree add --detach "
                f"{shlex.quote(str(tree))} {shlex.quote(ref)}"
            )
            lines.append(
                f"strix -n -t {shlex.quote(str(tree))} --scan-mode {scan_mode} "
                f"--max-budget {budget}  # case {case['id']} ({label})"
            )
    return lines


def _parse_case_args(values: list[str]) -> dict[str, tuple[Path, Path | None]]:
    runs: dict[str, tuple[Path, Path | None]] = {}
    for value in values:
        case_id, _, dirs = value.partition("=")
        parts = [p for p in dirs.split(",") if p]
        if not case_id or not parts:
            raise ValueError(f"--case expects ID=VULN_RUN[,FIXED_RUN], got {value!r}")
        runs[case_id] = (Path(parts[0]), Path(parts[1]) if len(parts) > 1 else None)
    return runs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score scans against known security fixes.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("commands", help="print checkout and scan commands")
    c.add_argument("corpus", type=Path)
    c.add_argument("--workdir", type=Path, required=True)
    c.add_argument("--scan-mode", default="standard", choices=["quick", "standard", "deep"])
    c.add_argument("--budget", type=float, default=25.0)
    s = sub.add_parser("score", help="score finished runs")
    s.add_argument("corpus", type=Path)
    s.add_argument("--case", action="append", default=[], metavar="ID=VULN_RUN[,FIXED_RUN]")
    s.add_argument("--tolerance", type=int, default=10)
    args = parser.parse_args(argv)
    cases = load_corpus(args.corpus)
    if args.cmd == "commands":
        print("\n".join(commands(cases, args.workdir, args.scan_mode, args.budget)))
        return 0
    try:
        runs = _parse_case_args(args.case)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(score(cases, runs, args.tolerance), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
