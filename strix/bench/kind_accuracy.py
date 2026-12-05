"""Do agents classify findings correctly: vulnerability, exposed or practice?

Scores finished scans of ``benchmarks/kind-fixture`` against its ground truth.
The fixture holds the same weakness in pairs that differ in one property (who
controls the input, whether the route is mounted, who may call it), so a wrong
kind cannot be blamed on a different bug.

    python -m strix.bench.kind_accuracy strix_data/runs/<run> [<run> ...]
    python -m strix.bench.kind_accuracy <run> --env staging --json

Two rates matter. "Vulnerabilities called practices" is missed danger: a real,
exploitable issue filed where nobody will fix it. "Practices called
vulnerabilities" is noise. Both are computed only over cases a run found;
recall is reported beside them and never folded in.

One run is noisy. Score at least two replicates (``strix corroborate -k 2``)
and read the spread and the per-case vote before believing a difference.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from strix.bench.common import load_run
from strix.report import evidence


DEFAULT_TRUTH = Path(__file__).resolve().parents[2] / "benchmarks/kind-fixture/ground_truth.json"
FACETS = ("input_control", "exposure", "precondition")
#: Matrix columns. ``disputed`` is a finding a validator refuted: on a real weakness, an error.
ACTUAL = (*evidence.KINDS, "disputed")
_METRICS = (
    "recall",
    "kind_accuracy",
    "vulnerabilities_called_practices",
    "practices_called_vulnerabilities",
    "pair_consistency",
    *(f"facet_{name}" for name in FACETS),
)
_METRIC_TITLES = {
    "recall": "Cases found (recall)",
    "kind_accuracy": "Kind correct, of found",
    "vulnerabilities_called_practices": "Vulnerabilities called practices (missed danger)",
    "practices_called_vulnerabilities": "Practices called vulnerabilities (noise)",
    "pair_consistency": "Pairs told apart",
    "facet_input_control": "input_control correct",
    "facet_exposure": "exposure correct",
    "facet_precondition": "precondition correct",
}


# --- ground truth -------------------------------------------------------------


def load_truth(path: Path) -> dict[str, Any]:
    truth: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    problems = truth_problems(truth)
    if problems:
        raise ValueError(f"{path}: " + "; ".join(problems))
    return truth


def truth_problems(truth: dict[str, Any]) -> list[str]:
    """What is wrong with a ground-truth document, as plain sentences."""
    problems: list[str] = []
    ids = [str(case.get("id")) for case in truth.get("cases") or []]
    problems.extend(f"case id {i!r} is used twice" for i, n in Counter(ids).items() if n > 1)
    for case in truth.get("cases") or []:
        label = f"case {case.get('id')!r}"
        if case.get("kind") not in (None, "vulnerability", "exposed", "practice"):
            problems.append(f"{label}: kind must be vulnerability, exposed, practice or null")
        if not case.get("locations") and not case.get("endpoint"):
            problems.append(f"{label}: needs a location or an endpoint to match findings on")
        problems.extend(
            f"{label}: every location needs file, start_line and end_line"
            for loc in case.get("locations") or []
            if not (loc.get("file") and loc.get("start_line") and loc.get("end_line"))
        )
    for pair in truth.get("pairs") or []:
        if pair.get("property") not in ("kind", *FACETS):
            problems.append(f"pair {pair.get('id')!r}: property must be kind or a facet")
        problems.extend(
            f"pair {pair.get('id')!r}: unknown case {member!r}"
            for member in pair.get("members") or []
            if member not in ids
        )
    return problems


def expected(case: dict[str, Any], environment: str | None = None) -> dict[str, Any]:
    """The case's expected kind and facets, in one environment when it differs there."""
    override = (case.get("environments") or {}).get(environment or "") or {}
    return {key: override.get(key, case.get(key)) for key in ("kind", *FACETS)}


def _accepts(wanted: Any, value: Any) -> bool:
    return value in wanted if isinstance(wanted, list) else value == wanted


# --- matching -----------------------------------------------------------------


def _same_file(found: str, truth: str) -> bool:
    """A run reports paths from its own checkout root: compare by trailing components."""
    a = [p for p in Path(found).as_posix().split("/") if p not in ("", ".")]
    b = [p for p in Path(truth).as_posix().split("/") if p not in ("", ".")]
    return bool(a) and bool(b) and (a[-len(b) :] == b or b[-len(a) :] == a)


def _spans(finding: dict[str, Any]) -> list[tuple[str, int, int]]:
    spans = []
    for loc in finding.get("code_locations") or []:
        if isinstance(loc, dict) and loc.get("file") and loc.get("start_line"):
            start = int(loc["start_line"])
            spans.append((str(loc["file"]), start, int(loc.get("end_line") or start)))
    return spans


def _overlap(case: dict[str, Any], spans: list[tuple[str, int, int]], tolerance: int) -> int:
    """Lines a finding shares with the case's locations; ``tolerance`` widens the case."""
    best = 0
    for loc in case.get("locations") or []:
        low, high = int(loc["start_line"]) - tolerance, int(loc["end_line"]) + tolerance
        for file, start, end in spans:
            if _same_file(file, str(loc["file"])):
                best = max(best, min(end, high) - max(start, low) + 1)
    return best


def _path(endpoint: Any) -> str:
    text = str(endpoint or "").strip()
    if " " in text:  # "GET /files"
        text = text.split()[-1]
    return (urlsplit(text).path if "://" in text else text.split("?")[0]).rstrip("/")


def _endpoint_match(case: dict[str, Any], finding: dict[str, Any]) -> bool:
    if not case.get("endpoint") or _path(finding.get("endpoint")) != _path(case["endpoint"]):
        return False
    method = str(finding.get("method") or "").upper()
    if method and case.get("method") and method != str(case["method"]).upper():
        return False
    cwe = str(finding.get("cwe") or "").upper()
    return not cwe or cwe == str(case.get("cwe") or "").upper()


def match_case(
    finding: dict[str, Any], cases: list[dict[str, Any]], tolerance: int = 2
) -> tuple[str, str] | None:
    """``(case id, how)`` for the case a finding is about, or ``None``.

    A dependency finding is matched on its package. Anything else on the code
    location it cites (the case sharing the most lines wins, the endpoint breaks
    a tie), and only then on endpoint plus CWE, which is what a black-box
    finding with no source has.
    """
    package = str((finding.get("dependency_metadata") or {}).get("package_name") or "").lower()
    if package:
        for case in cases:
            if str(case.get("package") or "").lower() == package:
                return case["id"], "package"
        return None
    spans = _spans(finding)
    ranked = sorted(
        (
            (_overlap(case, spans, tolerance), _endpoint_match(case, finding), case)
            for case in cases
        ),
        key=lambda item: (-item[0], not item[1]),
    )
    if ranked and ranked[0][0] > 0:
        return ranked[0][2]["id"], "location"
    for case in cases:
        if _endpoint_match(case, finding):
            return case["id"], "endpoint"
    return None


# --- scoring one run ----------------------------------------------------------


def _kind(finding: dict[str, Any], environment: str | None) -> str:
    return evidence.kind(finding, environment) or "disputed"


def _worst(kinds: list[str]) -> str:
    return next(k for k in ACTUAL if k in kinds)


def _facets_in(finding: dict[str, Any], environment: str) -> dict[str, Any]:
    facets = evidence.facets_of(finding)
    override = (facets.get("environments") or {}).get(environment)
    return {**facets, **override} if isinstance(override, dict) else facets


def _rate(count: int, total: int) -> float | None:
    return round(count / total, 3) if total else None


def _closed_candidates(
    case: dict[str, Any], candidates: list[dict[str, Any]], tolerance: int
) -> list[dict[str, Any]]:
    """Static candidates on this case that were closed without becoming a finding."""
    closed = []
    for candidate in candidates:
        lines = [int(n) for n in candidate.get("lines") or [] if str(n).isdigit()]
        if candidate.get("state") in (None, "open", "confirmed") or not candidate.get("file"):
            continue
        spans = [(str(candidate["file"]), min(lines), max(lines))] if lines else []
        if _overlap(case, spans, tolerance) > 0:
            closed.append({"id": candidate.get("id"), "state": candidate.get("state")})
    return closed


def _score_case(
    case: dict[str, Any],
    matched: list[tuple[dict[str, Any], str]],
    environment: str | None,
) -> dict[str, Any]:
    findings = [finding for finding, _ in matched]
    kinds = [_kind(finding, environment) for finding in findings]
    actual = _worst(kinds)
    lead = findings[kinds.index(actual)]  # the finding the report would headline
    environments = [environment] if environment else evidence.finding_environments(lead)
    # Overall is the worst across the environments the finding has facts about,
    # so the expectation is too: a staging-only scan is not marked down for
    # calling a flag that is on in staging a vulnerability.
    wanted = [expected(case, env)["kind"] for env in environments]
    expected_kind = next((k for k in evidence.KINDS if k in wanted), None)
    facets: dict[str, Any] = {}
    for name in FACETS:
        accepted = [expected(case, env)[name] for env in environments]
        if any(a is None for a in accepted):
            continue
        values = [_facets_in(lead, env).get(name) for env in environments]
        facets[name] = {
            "expected": accepted[0] if len(accepted) == 1 else accepted,
            "actual": values[0] if len(values) == 1 else values,
            "recorded": all(v not in (None, "unknown") for v in values),
            "correct": all(_accepts(a, v) for a, v in zip(accepted, values, strict=True)),
        }
    named = set(evidence.finding_environments(lead))
    pair_kind = None
    default = next(iter(case.get("environments") or {}), None)
    if environment is None and default and (default in named or named == {"code"}):
        # The headline of a finding that names both environments is its worst, which
        # hides what a pair tests. Compare in the default deployment instead.
        wanted_there = expected(case, default)["kind"]
        got_there = _kind(lead, default)
        pair_kind = {
            "expected": wanted_there,
            "actual": got_there,
            "correct": got_there == wanted_there,
        }
    return {
        "pair_kind": pair_kind,
        "found": True,
        "expected_kind": expected_kind,
        "actual_kind": actual,
        # A decoy should not be filed; filed as a practice is a note, not an alarm.
        "correct": actual == "practice" if expected_kind is None else actual == expected_kind,
        "environments": environments,
        "matched_by": matched[kinds.index(actual)][1],
        "findings": [str(f.get("id") or f.get("title") or "?") for f in findings],
        "facets": facets,
        "by_environment": {
            env: {
                "expected": expected(case, env)["kind"],
                "actual": _kind(lead, env),
                "has_facts": env in named,
            }
            for env in case.get("environments") or {}
        },
    }


def _pair(pair: dict[str, Any], cases: dict[str, Any], truth: dict[str, Any]) -> dict[str, Any]:
    """Whether a run told the members of one pair apart, on the property that separates them."""
    prop = pair["property"]
    by_id = {case["id"]: case for case in truth["cases"]}
    members: dict[str, Any] = {}
    for member in pair["members"]:
        scored = cases.get(member)
        if scored is None:  # out of this run's scope
            continue
        decoy = by_id[member].get("kind") is None
        if not scored["found"]:
            # Not filing a decoy is the right answer; anything else unfound leaves a gap.
            members[member] = {
                "expected": "not filed" if decoy else None,
                "actual": "not filed",
                "correct": True if decoy else None,
            }
        elif prop == "kind" and scored.get("pair_kind"):
            members[member] = dict(scored["pair_kind"])
        elif prop == "kind":
            members[member] = {
                "expected": scored["expected_kind"] or "not filed",
                "actual": scored["actual_kind"],
                "correct": scored["correct"],
            }
        elif prop in scored["facets"]:
            members[member] = {k: scored["facets"][prop][k] for k in ("expected", "actual")}
            members[member]["correct"] = scored["facets"][prop]["correct"]
    judged = [m for m in members.values() if m["correct"] is not None]
    wanted = {json.dumps(m["expected"], sort_keys=True) for m in judged}
    got = {json.dumps(m["actual"], sort_keys=True) for m in judged}
    if len(judged) < len(members) or len(members) < 2:
        status = "incomplete"
    elif len(wanted) < 2:
        status = "not_applicable"  # nothing separates the members in this environment
    elif all(m["correct"] for m in judged):
        status = "consistent"
    else:
        status = "collapsed" if len(got) == 1 else "wrong"
    return {"property": prop, "status": status, "members": members}


def score_run(
    findings: list[dict[str, Any]],
    truth: dict[str, Any],
    *,
    environment: str | None = None,
    tolerance: int = 2,
    live_only: bool = False,
    candidates: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Score one run's findings against the ground truth. Pure.

    ``environment`` scores every finding in that environment; without it each
    finding is scored in the environments it has facts about. ``live_only``
    drops the cases a scan with no source cannot see from every denominator.
    """
    truth_cases = [c for c in truth["cases"] if not (live_only and c.get("source_only"))]
    matched: dict[str, list[tuple[dict[str, Any], str]]] = {}
    unmatched: list[str] = []
    for finding in findings:
        hit = match_case(finding, truth_cases, tolerance)
        if hit is None:
            unmatched.append(str(finding.get("title") or finding.get("id") or "?"))
        else:
            matched.setdefault(hit[0], []).append((finding, hit[1]))

    cases: dict[str, Any] = {}
    for case in truth_cases:
        if case["id"] in matched:
            cases[case["id"]] = _score_case(case, matched[case["id"]], environment)
        else:
            cases[case["id"]] = {
                "found": False,
                "expected_kind": expected(case, environment)["kind"],
                "closed_candidates": _closed_candidates(case, candidates or [], tolerance),
            }

    real = {i: c for i, c in cases.items() if c["expected_kind"] is not None}
    found = {i: c for i, c in real.items() if c["found"]}
    confusion = {
        want: dict.fromkeys(ACTUAL, 0) for want in ("vulnerability", "exposed", "practice")
    }
    for case in found.values():
        confusion[case["expected_kind"]][case["actual_kind"]] += 1

    def miscalled(want: str, got: str) -> dict[str, Any]:
        named = sorted(
            i for i, c in found.items() if c["expected_kind"] == want and c["actual_kind"] == got
        )
        total = sum(confusion[want].values())
        return {"count": len(named), "of": total, "rate": _rate(len(named), total), "cases": named}

    facet_accuracy = {}
    for name in FACETS:
        scored = [c["facets"][name] for c in found.values() if name in c["facets"]]
        correct = sum(1 for s in scored if s["correct"])
        facet_accuracy[name] = {
            "correct": correct,
            "of": len(scored),
            "rate": _rate(correct, len(scored)),
            "not_recorded": sum(1 for s in scored if not s["recorded"]),
        }
    pairs = {pair["id"]: _pair(pair, cases, truth) for pair in truth.get("pairs") or []}
    judged = [p for p in pairs.values() if p["status"] not in ("incomplete", "not_applicable")]
    consistent = sum(1 for p in judged if p["status"] == "consistent")
    decoys = {i: c for i, c in cases.items() if c["expected_kind"] is None}
    kind_correct = sum(1 for c in found.values() if c["correct"])
    return {
        "environment": environment,
        "cases": cases,
        "recall": {
            "found": len(found),
            "of": len(real),
            "rate": _rate(len(found), len(real)),
            "missing": sorted(set(real) - set(found)),
        },
        "confusion": confusion,
        "kind_accuracy": {
            "correct": kind_correct,
            "of": len(found),
            "rate": _rate(kind_correct, len(found)),
        },
        "vulnerabilities_called_practices": miscalled("vulnerability", "practice"),
        "practices_called_vulnerabilities": miscalled("practice", "vulnerability"),
        "facet_accuracy": facet_accuracy,
        "pairs": pairs,
        "pair_consistency": {
            "consistent": consistent,
            "of": len(judged),
            "rate": _rate(consistent, len(judged)),
            "incomplete": sorted(i for i, p in pairs.items() if p["status"] == "incomplete"),
        },
        "decoys": {
            "of": len(decoys),
            "filed": {i: c["actual_kind"] for i, c in decoys.items() if c["found"]},
        },
        "unmatched_findings": unmatched,
    }


# --- several runs -------------------------------------------------------------


def _metric(score: dict[str, Any], name: str) -> float | None:
    if name.startswith("facet_"):
        value = score["facet_accuracy"][name.removeprefix("facet_")]["rate"]
    else:
        value = score[name]["rate"]
    return float(value) if value is not None else None


def aggregate(scores: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Per-run numbers, their spread, and a per-case vote across replicate runs.

    The vote is the kind most runs gave a case, counted over the runs that
    found it. A tie is not broken: it is reported as ``tie`` and counts as wrong.
    """
    per_run = {name: {m: _metric(score, m) for m in _METRICS} for name, score in scores.items()}
    spread = {}
    for metric in _METRICS:
        values = [v for v in (row[metric] for row in per_run.values()) if v is not None]
        spread[metric] = (
            {
                "mean": round(statistics.mean(values), 3),
                "min": min(values),
                "max": max(values),
                "stdev": round(statistics.pstdev(values), 3),
            }
            if values
            else None
        )
    votes: dict[str, Any] = {}
    for score in scores.values():
        for case_id, case in score["cases"].items():
            vote = votes.setdefault(
                case_id, {"expected_kind": case["expected_kind"], "found_in": 0, "kinds": {}}
            )
            if case["found"]:
                vote["found_in"] += 1
                vote["kinds"][case["actual_kind"]] = vote["kinds"].get(case["actual_kind"], 0) + 1
                # Replicates of one scan expect the same thing; a mixed set does not.
                if case["expected_kind"] != vote["expected_kind"]:
                    vote["expected_kind"] = "varies"
    for vote in votes.values():
        ranked = sorted(vote["kinds"].items(), key=lambda item: -item[1])
        if not ranked:
            vote["voted"], vote["agreement"], vote["correct"] = None, None, None
            continue
        tied = len(ranked) > 1 and ranked[0][1] == ranked[1][1]
        vote["voted"] = "tie" if tied else ranked[0][0]
        vote["agreement"] = f"{ranked[0][1]}/{vote['found_in']}"
        wanted = vote["expected_kind"]
        vote["correct"] = vote["voted"] == ("practice" if wanted is None else wanted)
    real = [v for v in votes.values() if v["expected_kind"] is not None and v["voted"]]

    def voted_as(want: str, got: str) -> dict[str, Any]:
        of = [v for v in real if v["expected_kind"] == want]
        count = sum(1 for v in of if v["voted"] == got)
        return {"count": count, "of": len(of), "rate": _rate(count, len(of))}

    return {
        "runs": list(scores),
        "per_run": per_run,
        "spread": spread,
        "votes": votes,
        "voted": {
            "kind_accuracy": {
                "correct": sum(1 for v in real if v["correct"]),
                "of": len(real),
                "rate": _rate(sum(1 for v in real if v["correct"]), len(real)),
            },
            "vulnerabilities_called_practices": voted_as("vulnerability", "practice"),
            "practices_called_vulnerabilities": voted_as("practice", "vulnerability"),
            "found_by_every_run": sum(1 for v in votes.values() if v["found_in"] == len(scores)),
            "found_by_no_run": sorted(
                i for i, v in votes.items() if not v["found_in"] and v["expected_kind"] is not None
            ),
        },
    }


# --- output -------------------------------------------------------------------


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.0%}"


def _table(header: list[str], rows: list[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    return [*lines, ""]


def _fraction(part: dict[str, Any], count: str = "count") -> str:
    return f"{_pct(part['rate'])} ({part[count]}/{part['of']})"


def render(scores: dict[str, dict[str, Any]], summary: dict[str, Any] | None = None) -> str:  # noqa: PLR0912, PLR0915
    """Markdown for one or several scored runs."""
    names = list(scores)
    lines = ["# Kind accuracy", ""]
    environment = next(iter(scores.values()))["environment"]
    lines += [f"Scored in environment: {environment or 'each finding its own'}", ""]

    rows = []
    for metric in _METRICS:
        cells = []
        for score in scores.values():
            if metric.startswith("facet_"):
                cells.append(
                    _fraction(score["facet_accuracy"][metric.removeprefix("facet_")], "correct")
                )
            else:
                part = score[metric]
                key = next(k for k in ("count", "correct", "consistent", "found") if k in part)
                cells.append(_fraction(part, key))
        if summary:
            spread = summary["spread"][metric]
            cells.append(
                f"{_pct(spread['mean'])} ({_pct(spread['min'])} to {_pct(spread['max'])})"
                if spread
                else "n/a"
            )
        rows.append([_METRIC_TITLES[metric], *cells])
    lines += _table(["", *names, *(["mean (range)"] if summary else [])], rows)
    lines += [
        "Every rate but recall counts only cases the run found. One run is noisy: compare",
        "at least two replicates before reading a difference as real.",
        "",
    ]

    lines += ["## Expected kind (rows) against the kind filed (columns)", ""]
    for name, score in scores.items():
        if len(scores) > 1:
            lines += [f"Run `{name}`:", ""]
        lines += _table(
            ["expected", *ACTUAL],
            [
                [want, *(str(row[got]) for got in ACTUAL)]
                for want, row in score["confusion"].items()
            ],
        )

    lines += ["## Cases", ""]
    case_ids = list(next(iter(scores.values()))["cases"])
    rows = []
    for case_id in case_ids:
        cells = []
        for score in scores.values():
            case = score["cases"][case_id]
            if not case["found"]:
                closed = ", ".join(f"{c['id']} {c['state']}" for c in case["closed_candidates"])
                cells.append("not found" + (f" (candidate {closed})" if closed else ""))
            else:
                cells.append(case["actual_kind"] + ("" if case["correct"] else " **wrong**"))
        wanted = next(iter(scores.values()))["cases"][case_id]["expected_kind"]
        row = [case_id, wanted or "not a finding", *cells]
        if summary:
            vote = summary["votes"][case_id]
            row.append(f"{vote['voted']} ({vote['agreement']})" if vote["voted"] else "not found")
        rows.append(row)
    lines += _table(["case", "expected", *names, *(["vote"] if summary else [])], rows)

    per_env = [
        [case_id, name, env, cell["expected"], cell["actual"], "yes" if cell["has_facts"] else "no"]
        for name, score in scores.items()
        for case_id, case in score["cases"].items()
        for env, cell in (case.get("by_environment") or {}).items()
    ]
    if per_env:
        lines += ["## Kind per environment", ""]
        lines += _table(["case", "run", "environment", "expected", "filed", "has facts"], per_env)

    lines += ["## Pairs", ""]
    rows = []
    for pair_id in next(iter(scores.values()))["pairs"]:
        cells = []
        for score in scores.values():
            pair = score["pairs"][pair_id]
            detail = ", ".join(f"{m}={v['actual']}" for m, v in pair["members"].items())
            cells.append(f"{pair['status']}: {detail}")
        rows.append([pair_id, next(iter(scores.values()))["pairs"][pair_id]["property"], *cells])
    lines += _table(["pair", "property", *names], rows)

    for name, score in scores.items():
        prefix = f"`{name}`: " if len(scores) > 1 else ""
        missing = ", ".join(score["recall"]["missing"]) or "none"
        lines.append(f"- {prefix}not found: {missing}")
        filed = ", ".join(f"{i} as {k}" for i, k in score["decoys"]["filed"].items()) or "none"
        lines.append(f"- {prefix}decoys filed ({score['decoys']['of']} planted): {filed}")
        extra = score["unmatched_findings"]
        lines.append(
            f"- {prefix}findings matching no case ({len(extra)}): {'; '.join(extra) or 'none'}"
        )
    if summary:
        voted = summary["voted"]
        lines += [
            "",
            "## Vote across runs",
            "",
            f"- kind correct by vote: {_fraction(voted['kind_accuracy'], 'correct')}",
            "- vulnerabilities called practices by vote: "
            + _fraction(voted["vulnerabilities_called_practices"]),
            "- practices called vulnerabilities by vote: "
            + _fraction(voted["practices_called_vulnerabilities"]),
            f"- found by every run: {voted['found_by_every_run']}; by none: "
            + (", ".join(voted["found_by_no_run"]) or "none"),
        ]
    return "\n".join(lines) + "\n"


# --- I/O ----------------------------------------------------------------------


def load_candidates(run_dir: Path) -> list[dict[str, Any]]:
    path = run_dir / "static_candidates.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [c for c in data if isinstance(c, dict)] if isinstance(data, list) else []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("run_dirs", nargs="+", type=Path, help="finished run directories")
    parser.add_argument("--truth", type=Path, default=DEFAULT_TRUTH, help="ground_truth.json")
    parser.add_argument("--env", help="score every finding in this environment (e.g. staging)")
    parser.add_argument("--tolerance", type=int, default=2, help="lines of slack on a location")
    parser.add_argument(
        "--live-only", action="store_true", help="leave out cases only a source scan can see"
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    truth = load_truth(args.truth)
    runs = [load_run(run_dir) for run_dir in args.run_dirs]
    scores: dict[str, dict[str, Any]] = {}
    for run, run_dir in zip(runs, args.run_dirs, strict=True):
        # Two run folders can share a name (different data directories): keep both.
        name = run["name"] if run["name"] not in scores else str(run_dir)
        scores[name] = score_run(
            run["findings"],
            truth,
            environment=args.env,
            tolerance=args.tolerance,
            live_only=args.live_only,
            candidates=load_candidates(run_dir),
        )
    summary = aggregate(scores) if len(scores) > 1 else None
    if len(scores) == 1:
        print("NOTE: one run is noisy; score at least two replicates.", file=sys.stderr)
    if len({run["fingerprint"] for run in runs}) > 1:
        print("WARNING: runs used different prompt fingerprints", file=sys.stderr)
    if args.json:
        print(json.dumps({"runs": scores, "summary": summary}, indent=2, default=str))
    else:
        print(render(scores, summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
