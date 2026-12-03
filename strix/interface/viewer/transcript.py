"""Build the JSON payloads the viewer SPA consumes from a run directory."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from strix.core.paths import run_record_path
from strix.interface.tui.approval_history import read_approval_history
from strix.interface.tui.live_view import TuiLiveView
from strix.report import knowledge


logger = logging.getLogger(__name__)

_TERMINAL_STATUSES = {"completed", "stopped", "failed", "interrupted"}

_KNOWN_SEVERITIES = ("critical", "high", "medium", "low")


def severity_counts(vulns: list[Any]) -> dict[str, int]:
    """Bucket vulnerabilities into critical/high/medium/low counts.

    Mirrors the SPA's ``severityCounts``: severities are lowercased and
    trimmed, and anything outside the four known buckets (``info``,
    ``informational``, ``unknown``, missing, ...) folds into ``low`` so the
    shared UI renders cleanly.
    """
    counts = dict.fromkeys(_KNOWN_SEVERITIES, 0)
    for vuln in vulns:
        raw = vuln.get("severity") if isinstance(vuln, dict) else None
        severity = str(raw or "").lower().strip()
        if severity not in counts:
            severity = "low"
        counts[severity] += 1
    return counts


def build_run_state(run_dir: Path) -> dict[str, Any]:
    """Agent graph + full per-agent event/message stream.

    Reuses the shared ``TuiLiveView`` projection so the viewer and the TUI
    share one parser for ``agents.json`` + ``agents.db`` and never drift.
    """
    view = TuiLiveView()
    view.hydrate_from_run_dir(run_dir)
    usage = _load_json(run_record_path(run_dir), default={})
    llm_usage = usage.get("llm_usage") if isinstance(usage, dict) else None
    per_agent = llm_usage.get("agents") if isinstance(llm_usage, dict) else None
    for entry in per_agent if isinstance(per_agent, list) else []:
        agent = view.agents.get(str(entry.get("agent_id"))) if isinstance(entry, dict) else None
        if agent is not None:
            agent["input_tokens"] = entry.get("input_tokens")
            agent["output_tokens"] = entry.get("output_tokens")
    return {
        "agents": list(view.agents.values()),
        "events": view.events,
        "approval_history": read_approval_history(run_dir),
    }


def read_run_summary(run_dir: Path) -> dict[str, Any]:
    """The ``run.json`` record plus a computed ``finished`` flag."""
    record = _load_json(run_record_path(run_dir), default={})
    if not isinstance(record, dict):
        record = {}
    status = record.get("status")
    finished = status in _TERMINAL_STATUSES and bool(record.get("end_time"))
    # run.json is only rewritten at scan events; the progress file every few seconds.
    progress = _load_json(run_dir / "progress.json", default=None)
    if isinstance(progress, dict):
        record = {**record, "progress": progress}
    return {**record, "finished": finished}


def read_knowledge(run_dir: Path) -> dict[str, Any]:
    """The run's project branch documents (``*.md``), the generated report first."""
    record = read_run_summary(run_dir)
    refs = knowledge._refs(record)
    project = record.get("project") if isinstance(record.get("project"), str) else None
    known = knowledge.branch_knowledge(refs, project) if refs else None
    if not known:
        return {"docs": []}
    paths = sorted(
        Path(known["dir"]).glob("*.md"), key=lambda p: (p.name != knowledge.REPORT_NAME, p.name)
    )
    return {
        "project": Path(known["dir"]).parent.parent.name,
        "branch": known.get("branch"),
        "refs": known.get("refs"),
        "run": known.get("run"),
        "updated": known.get("updated"),
        "docs": [
            {"name": doc.name, "markdown": doc.read_text(encoding="utf-8", errors="replace")}
            for doc in paths
        ],
    }


def read_run_knowledge(run_dir: Path) -> dict[str, Any]:
    """The documents this run itself wrote, plus its ``strix synthesize`` output."""
    docs = knowledge.run_docs(run_dir)
    for path in sorted((run_dir / "synthesis").glob("*.md")):
        docs[path.name] = path.read_text(encoding="utf-8", errors="replace")
    return {
        "run": run_dir.name,
        "docs": [{"name": k, "markdown": v} for k, v in sorted(docs.items())],
    }


def primary_target(record: dict[str, Any]) -> str | None:
    """The first target's original string from a run record, or None."""
    targets = record.get("targets_info")
    if isinstance(targets, list):
        for entry in targets:
            if isinstance(entry, dict):
                original = entry.get("original")
                if isinstance(original, str) and original:
                    return original
    return None


def read_vulnerabilities(run_dir: Path) -> list[Any]:
    """The ``vulnerabilities.json`` list (empty until a scan writes it)."""
    data = _load_json(run_dir / "vulnerabilities.json", default=[])
    return data if isinstance(data, list) else []


def read_report_markdown(run_dir: Path) -> str:
    """The executive report markdown (empty until a scan writes it)."""
    report_path = run_dir / "penetration_test_report.md"
    try:
        return report_path.read_text(encoding="utf-8")
    except OSError:
        return ""


def _load_json(path: Path, *, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


__all__ = [
    "build_run_state",
    "primary_target",
    "read_report_markdown",
    "read_run_summary",
    "read_vulnerabilities",
    "severity_counts",
]
