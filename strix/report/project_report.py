"""The project branch's penetration test report: every run's findings in one document.

Rendered from stored data alone, with no model call, and rewritten on every
save: the consolidated findings (:func:`strix.report.knowledge.consolidate`),
human dispositions (``findings/history.json``), the latest completed run's
coverage ledger and each stored run's record. A run's own
``penetration_test_report.md`` covers only that run; this one covers them all.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from strix.report import history


_SEVERITIES = ("critical", "high", "medium", "low", "info")
_TEXT_LIMIT = 900
_MAX_FOLLOW_UPS = 40


def _load(path: Path, default: Any) -> Any:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default
    return data if isinstance(data, type(default)) else default


def _one_line(value: Any, limit: int = 200) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _cell(value: Any, limit: int = 120) -> str:
    return _one_line(value, limit).replace("|", "\\|")


def _excerpt(value: Any) -> str:
    text = str(value or "").strip()
    return text if len(text) <= _TEXT_LIMIT else text[:_TEXT_LIMIT].rstrip() + " …"


def _severity(finding: dict[str, Any]) -> str:
    severity = str(finding.get("severity") or "").lower()
    return severity if severity in _SEVERITIES else "info"


def _rank(finding: dict[str, Any]) -> tuple[int, float, str]:
    score = finding.get("priority_score")
    return (
        _SEVERITIES.index(_severity(finding)),
        -float(score) if isinstance(score, int | float) else 0.0,
        str(finding.get("title") or ""),
    )


def _verdict(finding: dict[str, Any]) -> str:
    validation = finding.get("validation")
    return str(validation.get("verdict") or "") if isinstance(validation, dict) else ""


def _date(value: Any) -> str:
    return str(value or "")[:10] or "?"


def _history_entry(store: dict[str, Any], finding: dict[str, Any]) -> dict[str, Any]:
    """The finding's history entry, under its fingerprint or one it was merged from."""
    for fp in [finding.get("finding_fingerprint"), *(finding.get("aliases") or [])]:
        entry = store.get(str(fp))
        if isinstance(entry, dict) and entry.get("disposition"):
            return entry
    return store.get(str(finding.get("finding_fingerprint"))) or {}


def _status(finding: dict[str, Any], entry: dict[str, Any]) -> str:
    if entry.get("disposition"):
        return "disposition"
    if finding.get("remediated"):
        return "remediated"
    if _verdict(finding) == "refuted":
        return "refuted"
    return "open"


def _repo_names(project: dict[str, Any]) -> dict[str, str]:
    return {
        str(repo.get("repo_id")): str(repo.get("name") or repo.get("repo_id"))
        for repo in project.get("repos") or []
        if isinstance(repo, dict)
    }


def _where(finding: dict[str, Any], repos: dict[str, str]) -> str:
    parts = []
    endpoint = _one_line(finding.get("endpoint"), 120)
    if endpoint:
        method = _one_line(finding.get("method"), 10)
        parts.append(f"`{method + ' ' if method else ''}{endpoint}`")
    repo = finding.get("repo_id")
    parts.append(f"repository `{repos.get(str(repo), repo)}`" if repo else "live target")
    locations = finding.get("code_locations")
    files = [
        f"`{_one_line(loc.get('file'), 120)}:{loc.get('start_line')}`"
        if loc.get("start_line")
        else f"`{_one_line(loc.get('file'), 120)}`"
        for loc in (locations if isinstance(locations, list) else [])[:3]
        if isinstance(loc, dict) and loc.get("file")
    ]
    return ", ".join(parts + files)


def _finding_section(
    finding: dict[str, Any], entry: dict[str, Any], repos: dict[str, str], runs: dict[str, str]
) -> list[str]:
    first, last = finding.get("first_seen_run"), finding.get("last_seen_run")
    filed = finding.get("runs") or []
    lines = [
        f"### [{_severity(finding).upper()}] {_one_line(finding.get('title'), 160)}",
        "",
        f"- **Where:** {_where(finding, repos)}",
    ]
    facts = []
    if finding.get("cwe"):
        facts.append(_one_line(finding.get("cwe"), 30))
    if isinstance(finding.get("cvss"), int | float):
        facts.append(f"CVSS {finding['cvss']}")
    if _verdict(finding):
        facts.append(f"validation: {_verdict(finding)}")
    if finding.get("reachability"):
        facts.append(f"reachability: {_one_line(finding.get('reachability'), 30)}")
    if facts:
        lines.append(f"- **Assessment:** {', '.join(facts)}")
    lines.append(
        f"- **History:** first seen in `{first}` ({_date(runs.get(str(first)))}), last seen in "
        f"`{last}` ({_date(runs.get(str(last)))}); filed by {len(filed)} run(s)"
    )
    not_reproduced = entry.get("not_reproduced")
    if isinstance(not_reproduced, dict):
        lines.append(
            f"- **Not reproduced** by `{not_reproduced.get('run')}` at "
            f"`{str(not_reproduced.get('commit'))[:12]}`, but not shown fixed: still open."
        )
    lines.append(f"- **Fingerprint:** `{finding.get('finding_fingerprint')}`")
    if finding.get("description"):
        lines.extend(["", _excerpt(finding.get("description"))])
    if finding.get("remediation_steps"):
        lines.extend(["", f"**Remediation:** {_excerpt(finding.get('remediation_steps'))}"])
    lines.append("")
    return lines


def _summary(rows: list[tuple[dict[str, Any], dict[str, Any], str]]) -> list[str]:
    statuses = ("open", "refuted", "remediated", "disposition")
    counts = Counter((_severity(finding), status) for finding, _, status in rows)
    lines = [
        "| Severity | Open | Refuted | Remediated | Closed by disposition |",
        "|---|---|---|---|---|",
    ]
    for severity in _SEVERITIES:
        if any(counts[severity, status] for status in statuses):
            cells = " | ".join(str(counts[severity, status]) for status in statuses)
            lines.append(f"| {severity.capitalize()} | {cells} |")
    totals = " | ".join(str(sum(1 for *_, s in rows if s == status)) for status in statuses)
    lines.append(f"| **Total** | {totals} |")
    return lines


def _risk_group(entry: dict[str, Any]) -> str:
    risk = " ".join(str(entry.get("risk_area") or "unknown").split()).lower()
    return "prior finding re-test" if risk.startswith("prior finding:") else risk


def _coverage(runs: list[dict[str, Any]]) -> list[str]:
    latest = next((run for run in runs if run.get("status") == "completed"), None)
    if latest is None:
        return ["No completed run yet, so there is no coverage to report."]
    ledger = _load(Path(latest["dir"]) / "coverage.json", {})
    entries = [entry for entry in ledger.values() if isinstance(entry, dict)]
    counts = Counter(str(entry.get("outcome") or "unknown") for entry in entries)
    lines = [
        f"From the latest completed run, `{latest['run']}` ({_date(latest.get('start_time'))}): "
        f"{len(entries)} surface(s) on its coverage ledger, including what it carried over.",
        "",
        ", ".join(f"{outcome}: {count}" for outcome, count in sorted(counts.items())) or "none",
    ]
    record = _load(Path(str(latest.get("run_dir") or "")) / "run.json", {})
    capped = record.get("follow_up_cap_reached")
    if isinstance(capped, dict):
        lines.extend(
            [
                "",
                f"> **Finished over open work.** This deep scan was refused "
                f"{capped.get('refusals')} time(s) without closing any of its "
                f"{capped.get('open')} open follow-up(s), so it was let finish with them "
                "unresolved (`STRIX_DEEP_FOLLOW_UP_REFUSALS`). They are listed below.",
            ]
        )
    follow_ups = [entry for entry in entries if entry.get("outcome") == "needs_follow_up"]
    if follow_ups:
        by_risk = Counter(_risk_group(entry) for entry in follow_ups)
        lines.extend(["", f"Still needing follow-up ({len(follow_ups)}), by risk area:", ""])
        lines.extend(f"- {_one_line(risk, 80)}: {count}" for risk, count in by_risk.most_common())
        follow_ups.sort(key=lambda entry: str(entry.get("risk_area") or "").lower())
        lines.extend(["", "Each one:", ""])
        lines.extend(
            f"- {_one_line(entry.get('surface'), 160)} ({_one_line(entry.get('risk_area'), 80)})"
            for entry in follow_ups[:_MAX_FOLLOW_UPS]
        )
        if len(follow_ups) > _MAX_FOLLOW_UPS:
            lines.append(f"- … and {len(follow_ups) - _MAX_FOLLOW_UPS} more")
    blocked = [entry for entry in entries if entry.get("outcome") == "blocked"]
    if blocked:
        lines.extend(
            [
                "",
                f"Could not be tested here ({len(blocked)}). Each is the agent's claim; check "
                "the reason before trusting the coverage it leaves out:",
                "",
            ]
        )
        lines.extend(
            f"- {_one_line(entry.get('surface'), 120)} ({_one_line(entry.get('risk_area'), 60)})"
            f": {_one_line(entry.get('evidence'), 240)}"
            for entry in blocked
        )
    return lines


def _run_history(runs: list[dict[str, Any]], repos: dict[str, str]) -> list[str]:
    lines = [
        "| Run | Started | Status | Commits | Findings | Tokens | Cost |",
        "|---|---|---|---|---|---|---|",
    ]
    for run in runs:
        record = _load(Path(str(run.get("run_dir") or "")) / "run.json", {})
        usage = record.get("llm_usage")
        cost = usage.get("cost") if isinstance(usage, dict) else None
        tokens = usage.get("total_tokens") if isinstance(usage, dict) else None
        commits = ", ".join(
            f"{repos.get(str(ref.get('repo_id')), ref.get('name'))}@{str(ref.get('sha'))[:8]}"
            for ref in run.get("refs") or []
            if isinstance(ref, dict)
        )
        filed = _load(Path(run["dir"]) / "vulnerabilities.json", [])
        lines.append(
            f"| `{run['run']}` | {_date(run.get('start_time'))} | {run.get('status') or '?'} | "
            f"{_cell(commits)} | {len(filed)} | "
            f"{f'{tokens / 1e6:,.1f}M' if isinstance(tokens, int | float) else '?'} | "
            f"{_cost(cost, tokens)} |"
        )
    return lines


def _cost(cost: Any, tokens: Any) -> str:
    if not isinstance(cost, int | float):
        return "?"
    if cost == 0 and isinstance(tokens, int | float) and tokens > 0:
        return "$0.00 (unpriced or local model)"
    return f"${cost:.2f}"


def render(
    *,
    project: dict[str, Any],
    branch: str,
    findings: list[dict[str, Any]],
    runs: list[dict[str, Any]],
) -> str:
    """The report for one project branch. ``runs`` are its stored runs, newest first."""
    repos = _repo_names(project)
    store = history.load_history()
    started = {str(run["run"]): str(run.get("start_time") or "") for run in runs}
    rows = sorted(
        (
            (finding, entry, _status(finding, entry))
            for finding in findings
            for entry in [_history_entry(store, finding)]
        ),
        key=lambda row: _rank(row[0]),
    )
    latest_refs = (runs[0].get("refs") if runs else None) or []
    covered = ", ".join(
        f"`{repos.get(str(ref.get('repo_id')), ref.get('name'))}` @ `{str(ref.get('sha'))[:12]}`"
        for ref in latest_refs
        if isinstance(ref, dict)
    )
    span = (
        f"{_date(runs[-1].get('start_time'))} to {_date(runs[0].get('start_time'))}" if runs else ""
    )
    lines = [
        f"# Penetration Test Report: {project.get('name')}",
        "",
        f"**Branch:** `{branch}`  ",
        f"**Repositories (latest run):** {covered or 'none recorded'}  ",
        f"**Runs:** {len(runs)}{f' ({span})' if span else ''}  ",
        f"**Generated:** {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
        "Every finding filed on this branch by any run, with its current status. Rebuilt "
        "from the stored runs on every save (no model is involved); each run's own report "
        "covers that run only.",
        "",
    ]
    missing = sorted(set(repos) - {str(ref.get("repo_id")) for ref in latest_refs})
    if missing and runs:
        lines.extend(
            [
                f"> The latest run did not include {', '.join(f'`{repos[m]}`' for m in missing)}; "
                "what is known about it comes from earlier runs.",
                "",
            ]
        )
    lines.extend(["## Summary", "", *_summary(rows), ""])
    groups = [
        ("Open findings", "open"),
        ("Refuted by validation", "refuted"),
    ]
    for heading, status in groups:
        members = [row for row in rows if row[2] == status]
        lines.extend([f"## {heading} ({len(members)})", ""])
        if not members:
            lines.extend(["None.", ""])
        for finding, entry, _ in members:
            lines.extend(_finding_section(finding, entry, repos, started))

    remediated = [row for row in rows if row[2] == "remediated"]
    lines.extend([f"## Remediated ({len(remediated)})", ""])
    if remediated:
        lines.extend(
            ["| Severity | Finding | Shown fixed by | Changed files |", "|---|---|---|---|"]
        )
        for finding, _, _ in remediated:
            fix = finding["remediated"]
            files = ", ".join(f"`{_cell(path, 80)}`" for path in (fix.get("files") or [])[:4])
            lines.append(
                f"| {_severity(finding)} | {_cell(finding.get('title'))} | "
                f"`{fix.get('run')}` | {files} |"
            )
    else:
        lines.append("None.")
    lines.append("")

    closed = [row for row in rows if row[2] == "disposition"]
    lines.extend([f"## Closed by disposition ({len(closed)})", ""])
    if closed:
        lines.extend(["| Severity | Finding | Disposition | Reason |", "|---|---|---|---|"])
        lines.extend(
            f"| {_severity(finding)} | {_cell(finding.get('title'))} | "
            f"{_cell(entry.get('disposition'), 30)} | {_cell(entry.get('disposition_reason'))} |"
            for finding, entry, _ in closed
        )
    else:
        lines.append("None.")
    lines.extend(["", "## Coverage", "", *_coverage(runs), ""])
    lines.extend(["## Run history", "", *_run_history(runs, repos), ""])
    return "\n".join(lines)
