"""The reduction funnel: how many findings survive each check.

A findings count says how much was filed. The funnel says how much of it holds
up: filed -> checked by a validator -> the weakness is real -> an attacker
controls the input -> the surface is exposed -> the system re-ran the PoC and it
worked. Every stage is read from
facts recorded on the finding (:mod:`strix.report.verification`), never prose.

Fork code; see :mod:`strix.interface.insight_cli` for the command.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from strix.report import evidence
from strix.report.verification import aggregate_verdicts, summary
from strix.report.writer import atomic_write_text


if TYPE_CHECKING:
    from pathlib import Path


#: In order; a finding counts toward a stage only if it passed every earlier one.
STAGES: tuple[tuple[str, str], ...] = (
    ("filed", "Filed"),
    ("validated", "Validator gave a verdict"),
    ("claim_correct", "Weakness is real"),
    ("attacker_input", "Attacker-controlled input"),
    ("exposed_surface", "Exposed surface"),
    ("proven", "PoC verified by the system"),
)


def stage_reached(report: dict[str, Any]) -> int:
    """Index into :data:`STAGES` of the last stage this finding passed."""
    verdicts = aggregate_verdicts(report.get("validation"))
    facets = evidence.facets_of(report)
    # A working exploit from an attacker's position shows both halves of reach at once.
    # So does the pre-facets record of one: the validator reached it and the filer did
    # not mark the path undemonstrated.
    reached = bool(evidence.positive_environments(report)) or (
        verdicts["reached"] == "yes" and report.get("reachability") != "not_demonstrated"
    )
    checks = (
        verdicts["verdict"] not in (None, "pending"),
        verdicts["claim_correct"] == "yes",
        reached or facets.get("input_control") in {"attacker", "attacker_indirect"},
        reached
        or facets.get("exposure") in {"unauthenticated", "authenticated", "internal_network"},
        bool(evidence.positive_environments(report)),
    )
    reached = 0
    for passed in checks:
        if not passed:
            break
        reached += 1
    return reached


def _load(path: Path, default: Any) -> Any:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default
    return data if isinstance(data, type(default)) else default


def funnel(run_dir: Path, findings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Stage counts for one run. Dependency CVEs are counted apart: nothing proves them."""
    if findings is None:
        findings = _load(run_dir / "vulnerabilities.json", [])
    findings = [f for f in findings if isinstance(f, dict)]
    code = [f for f in findings if f.get("finding_class") != "dependency_cve"]
    reached = [stage_reached(f) for f in code]
    votes = _load(run_dir / "corroboration.json", {})
    seen = votes.get("findings") if isinstance(votes.get("findings"), dict) else {}
    return {
        "run": run_dir.name,
        "stages": {key: sum(1 for r in reached if r >= i) for i, (key, _) in enumerate(STAGES)},
        # Counted on its own: with validators off, a verified PoC never enters the chain above.
        "poc_verified_any": sum(
            1 for f in code if (f.get("poc_verification") or {}).get("status") == "verified"
        ),
        "dependency_cves": len(findings) - len(code),
        "dispositions": summary(findings),
        "corroboration": (
            {
                "of": votes.get("of"),
                "seen_by_all": sum(1 for n in seen.values() if n == votes.get("of")),
                "seen_once": sum(1 for n in seen.values() if n == 1),
            }
            if seen
            else None
        ),
        "proven": [
            {"id": f.get("id"), "severity": f.get("severity"), "title": f.get("title")}
            for f, r in zip(code, reached, strict=True)
            if r == len(STAGES) - 1
        ],
    }


def write(run_dir: Path, findings: list[dict[str, Any]]) -> None:
    """Keep ``funnel.json`` beside the run's other artifacts (called on every save)."""
    if findings:
        atomic_write_text(run_dir / "funnel.json", json.dumps(funnel(run_dir, findings), indent=1))


def render(funnels: list[dict[str, Any]]) -> str:
    """A markdown table, one row per run plus a total, then the proven findings."""
    headers = ["Run", *(label for _, label in STAGES), "PoC verified (any)", "Dep. CVEs"]
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]

    def row(name: str, items: list[dict[str, Any]]) -> str:
        # .get: a funnel.json written before a stage existed has no count for it.
        cells = [str(sum(f["stages"].get(key, 0) for f in items)) for key, _ in STAGES]
        cells.append(str(sum(f["poc_verified_any"] for f in items)))
        cells.append(str(sum(f["dependency_cves"] for f in items)))
        return f"| {name} | " + " | ".join(cells) + " |"

    lines.extend(row(f["run"], [f]) for f in funnels)
    if len(funnels) > 1:
        lines.append(row("**Total**", funnels))
    if any(f["stages"]["filed"] and not f["stages"]["validated"] for f in funnels):
        lines.append("")
        lines.append(
            "A run with findings but no validator verdicts had validation off or cut short; "
            "its chain stops at Filed and 'PoC verified (any)' is the number to read."
        )
    for f in funnels:
        if f["corroboration"]:
            c = f["corroboration"]
            lines.append("")
            lines.append(
                f"{f['run']}: across {c['of']} replicate runs, {c['seen_by_all']} finding(s) "
                f"were found by every run and {c['seen_once']} by this run alone."
            )
    proven = [(f["run"], p) for f in funnels for p in f["proven"]]
    lines.append("")
    lines.append(f"Proven exploitable ({len(proven)}):")
    lines.extend(
        f"- [{str(p['severity']).upper()}] {p['title']} ({run} {p['id']})" for run, p in proven
    )
    return "\n".join(lines)
