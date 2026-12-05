"""Derive each finding's verification state from recorded facts, never from prose.

Inputs are the system's PoC run (``poc_verification``), the validator's verdict
(``validation``) and the reporter's reach claim (``reachability``). The mapping
is a pure function, so the same report always lands in the same band.
"""

from __future__ import annotations

from typing import Any


# Order is the order sections appear in the report.
DISPOSITIONS: dict[str, str] = {
    "confirmed": "PoC verified by the system and confirmed by an independent validator",
    "validated": "Confirmed by an independent validator; PoC not machine-verified",
    "poc_verified": "PoC verified by the system; no validator verdict",
    "needs_review": "The validator disputes the finding; a human should decide",
    "dormant": "Real, not exploitable now (a practice): the attacker path is not open",
    "unverified": "Neither the PoC nor a validator confirmed it",
}


DISPUTED_TITLE = "Disputed by validation (a human should decide)"

# Dispositions a machine check stands behind (``--fail-on-verified``).
VERIFIED_DISPOSITIONS = frozenset({"confirmed", "validated", "poc_verified"})


def _majority(values: list[str]) -> str:
    """Most common value, or the first value when tied."""
    if not values:
        return "inconclusive"
    counts: dict[str, int] = {}
    for v in values:
        counts[v] = counts.get(v, 0) + 1
    return max(counts, key=lambda k: counts[k])


def aggregate_verdicts(validation: dict[str, Any] | None) -> dict[str, str | None]:
    """Return ``(verdict, claim_correct, reached)`` from a validation record.

    Handles both the single-validator dict (verdict/claim_correct/reached at
    top level) and the panel format (``validators`` list + ``aggregate``).
    When an ``aggregate`` is already computed, trust it; otherwise compute
    from the validators list.
    """
    found = _aggregate(validation)
    if found["verdict"] == "unreached":
        # The verdict itself says both: the weakness is real, the attacker path is not shown.
        found["claim_correct"] = "yes"
        if found["reached"] != "yes":
            found["reached"] = "no"
    return found


def is_unreached(verdicts: dict[str, str | None]) -> bool:
    """Weakness real, attacker path not reached: a practice, never a refutation.

    Records written before the ``unreached`` verdict existed say the same thing
    as ``refuted`` with ``claim_correct: yes``.
    """
    return verdicts["verdict"] == "unreached" or (
        verdicts["verdict"] == "refuted" and verdicts["claim_correct"] == "yes"
    )


def shown_verdict(validation: dict[str, Any] | None) -> str:
    """The verdict as a report prints it; a real-but-unreached finding never reads "refuted"."""
    verdicts = aggregate_verdicts(validation)
    if is_unreached(verdicts):
        return "unreached"
    return str(verdicts["verdict"] or "")


def _aggregate(validation: dict[str, Any] | None) -> dict[str, str | None]:
    if not isinstance(validation, dict):
        return {"verdict": None, "claim_correct": None, "reached": None}
    # Panel format
    validators = validation.get("validators")
    if isinstance(validators, list):
        agg = validation.get("aggregate")
        if isinstance(agg, dict) and agg.get("verdict"):
            return {
                "verdict": agg.get("verdict"),
                "claim_correct": agg.get("claim_correct"),
                "reached": agg.get("reached"),
            }
        recorded = [v for v in validators if v.get("verdict") and v["verdict"] != "pending"]
        if not recorded:
            return {"verdict": "pending", "claim_correct": None, "reached": None}
        return {
            "verdict": _majority([v["verdict"] for v in recorded]),
            "claim_correct": _majority(
                [v["claim_correct"] for v in recorded if v.get("claim_correct")]
            ),
            "reached": _majority([v["reached"] for v in recorded if v.get("reached")]),
        }
    # Single-validator (backwards compat)
    return {
        "verdict": validation.get("verdict"),
        "claim_correct": validation.get("claim_correct"),
        "reached": validation.get("reached"),
    }


def disposition(report: dict[str, Any]) -> str:
    """The finding's verification status, read from the same facts as its kind.

    ``dormant`` is exactly a practice, so the status never contradicts the kind
    printed beside it. "PoC verified" means a PoC fired against current code.
    """
    from strix.report import evidence

    if report.get("finding_class") == "dependency_cve":
        return "dependency"
    agg = aggregate_verdicts(report.get("validation") or {})
    if agg["verdict"] == "refuted" and agg["claim_correct"] != "yes":
        return "needs_review"  # never deleted by a machine verdict alone
    if evidence.kind(report) == "practice":
        return "dormant"
    proven = evidence.weakness_proven(report)
    if agg["verdict"] == "confirmed":
        return "confirmed" if proven else "validated"
    if proven:
        return "poc_verified"
    return "unverified"


def is_verified(report: dict[str, Any]) -> bool:
    """Whether a machine check stands behind the finding (``--fail-on-verified``).

    Orthogonal to kind: a practice a validator confirmed is verified, and still a
    practice. A dependency is checked by its CVE database and counts once it is
    shown attacker-reachable, which is when its kind is ``vulnerability``.
    """
    from strix.report import evidence

    if report.get("finding_class") == "dependency_cve":
        return evidence.kind(report) == "vulnerability"
    agg = aggregate_verdicts(report.get("validation") or {})
    if agg["verdict"] == "refuted" and agg["claim_correct"] != "yes":
        return False
    return agg["verdict"] == "confirmed" or evidence.weakness_proven(report)


def summary(reports: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for report in reports:
        band = disposition(report)
        counts[band] = counts.get(band, 0) + 1
    return counts


def _cell(value: Any) -> str:
    return " ".join(str(value or "").split()).replace("|", "\\|")


def reachable_tiers(report: dict[str, Any]) -> list[str]:
    """Tiers the run can reach, which bound an internal-only finding's proof ceiling.

    The environments the run config declares, plus any this finding was already tested in.
    """
    from strix.config import run_config
    from strix.report import evidence

    tiers = {
        str(tier)
        for asset in run_config.current().get("assets") or []
        if isinstance(asset, dict)
        for tier in asset.get("environments") or {}
    }
    tiers.update(str(p.get("environment")) for p in evidence.proofs_of(report))
    return sorted(tiers)


def proof_line(report: dict[str, Any]) -> str:
    """``achieved / ceiling`` proof level, e.g. ``local / production``."""
    from strix.report import evidence

    progress = evidence.proof_progress(report, reachable_tiers(report))
    return f"{progress['achieved']} / {progress['ceiling']}"


def kind_label(report: dict[str, Any]) -> str:
    """The finding's kind as one word, ``disputed`` when the validator refuted the weakness."""
    from strix.report import evidence

    return evidence.kind(report) or "disputed"


def derived_grades(report: dict[str, Any]) -> dict[str, Any]:
    """Kind, fidelity and environment as computed now, for readers outside Strix.

    Written beside the stored facts in ``vulnerabilities.json`` and recomputed on
    every save. Never read back: the facts are the record, these are a view.
    """
    from strix.report import evidence
    from strix.report.proof import proof_fidelity

    return {
        "kind": kind_label(report),
        "kind_by_environment": {
            env: found or "disputed" for env, found in evidence.kind_matrix(report).items()
        },
        "action": evidence.action(report),
        "disposition": disposition(report),
        "proof_fidelity": proof_fidelity(report),
        "proven_in": evidence.positive_environments(report),
        "proof": evidence.proof_progress(report, reachable_tiers(report)),
    }


def _row(report: dict[str, Any]) -> str:
    from strix.report import evidence
    from strix.report.proof import proof_fidelity

    poc = report.get("poc_verification") or {}
    verdict = shown_verdict(report.get("validation")) or "none"
    if verdict == "pending":
        verdict = "no verdict recorded"
    proven = ", ".join(evidence.positive_environments(report)) or "-"
    return (
        f"| {report.get('id')} | {_cell(report.get('title'))} "
        f"| {str(report.get('severity', '')).upper()} "
        f"| {poc.get('status', 'not run')} | {verdict} | {evidence.action(report)} "
        f"| {proof_fidelity(report)} | {proof_line(report)} | {proven} |"
    )


def why_not_exploitable(report: dict[str, Any]) -> str:
    """Why a practice is not exploitable today: its precondition and the evidence for it."""
    from strix.report import evidence

    facets = evidence.facets_of(report)
    parts = []
    if facets.get("precondition"):
        parts.append(f"precondition `{facets['precondition']}`")
    parts += [
        f"gate `{_cell(gate.get('name'))}` closed ({_cell(gate.get('source'))})"
        for gate in facets.get("gates") or []
        if gate.get("state") == "closed"
    ]
    if facets.get("input_source"):
        parts.append(f"input from {_cell(facets['input_source'])}")
    if report.get("finding_class") == "dependency_cve":
        parts.append(f"component reach `{evidence.component_tier(report)}`")
    return "; ".join(parts) or "see report"


def _kind_sections(reports: list[dict[str, Any]]) -> list[str]:
    from strix.report import evidence

    lines: list[str] = []
    by_kind: dict[str | None, list[dict[str, Any]]] = {}
    for report in reports:
        by_kind.setdefault(evidence.kind(report), []).append(report)
    sections: list[tuple[str | None, str]] = [
        *evidence.KIND_TITLES.items(),
        (None, DISPUTED_TITLE),
    ]
    for kind, title in sections:
        rows = by_kind.get(kind)
        if not rows:
            continue
        lines += [f"## {title} ({len(rows)})", ""]
        lines += [
            "| ID | Title | Severity | PoC run | Validator | Action | Fidelity | Proof "
            "| Proven in |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        rows.sort(key=lambda r: float(r.get("priority_score") or 0), reverse=True)
        lines += [_row(r) for r in rows]
        notes = []
        for r in rows:
            if kind == "practice":
                notes.append(f"- **{r.get('id')}** not exploitable now: {why_not_exploitable(r)}")
            matrix = evidence.kind_matrix(r)
            if len(matrix) > 1:
                per_env = ", ".join(f"{env}: {k or 'disputed'}" for env, k in matrix.items())
                notes.append(f"- **{r.get('id')}** by environment: {per_env}")
        if notes:
            lines += ["", *notes]
        lines.append("")
    return lines


def render_section(reports: list[dict[str, Any]], static: dict[str, Any] | None = None) -> str:
    """Markdown appended to the executive report: how each finding was checked."""
    lines = ["# Finding Verification", ""]
    lines.append(
        "Generated by the scanner, not written by an agent. Each finding's section follows "
        "from recorded facts: its facets, the system's own PoC runs and an independent "
        "validator's verdict. Proof is shown as achieved / ceiling."
    )
    lines.append("")
    lines += _kind_sections(reports)
    # Proof fidelity summary
    if reports:
        from strix.report.proof import FIDELITY_DESCRIPTIONS, fidelity_summary

        counts = fidelity_summary(reports)
        if counts:
            lines += ["## Proof Fidelity", ""]
            lines += ["| Level | Count | Meaning |", "|---|---|---|"]
            for level, desc in FIDELITY_DESCRIPTIONS.items():
                n = counts.get(level, 0)
                if n:
                    lines.append(f"| {level} | {n} | {desc} |")
            lines.append("")

    if not reports:
        lines += ["No findings were filed.", ""]
    if static:
        states = static.get("states") or {}
        open_n = states.get("open", 0)
        lines += [
            "## Static baseline candidates",
            "",
            f"The static pre-pass grouped {static.get('total_found', 0)} hit(s); "
            f"{static.get('tracked', 0)} were tracked and "
            f"{static.get('over_cap', 0)} were over the cap.",
            "",
            "| State | Count |",
            "|---|---|",
            *[f"| {state} | {n} |" for state, n in sorted(states.items())],
            "",
        ]
        if open_n:
            lines += [
                f"**{open_n} candidate(s) were never reviewed** because the scan ended at its "
                "budget. They are listed in `static_candidates.json`.",
                "",
            ]
    return "\n".join(lines)
