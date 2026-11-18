"""Shared loading and matching for the bench scripts."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path


def load_run(run_dir: Path) -> dict[str, Any]:
    """Findings, cost, status and prompt fingerprint of one finished run."""
    record = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    vulns_path = run_dir / "vulnerabilities.json"
    findings = json.loads(vulns_path.read_text(encoding="utf-8")) if vulns_path.exists() else []
    usage = record.get("llm_usage") or {}
    return {
        "name": run_dir.name,
        "findings": findings,
        "cost": usage.get("cost") if isinstance(usage, dict) else None,
        "status": record.get("status"),
        "fingerprint": record.get("prompt_fingerprint"),
    }


def _tokens(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]+", text.lower()) if len(t) > 2}


def jaccard(a: str, b: str) -> float:
    ta, tb = _tokens(a), _tokens(b)
    return len(ta & tb) / len(ta | tb) if ta and tb else 0.0


def _locations(f: dict[str, Any]) -> list[tuple[str, int, int]]:
    out = []
    for loc in f.get("code_locations") or []:
        if isinstance(loc, dict) and loc.get("file") and loc.get("start_line"):
            start = int(loc["start_line"])
            out.append((str(loc["file"]), start, int(loc.get("end_line") or start)))
    return out


def same_defect(a: dict[str, Any], b: dict[str, Any], *, line_gap: int = 40) -> bool:
    """Whether two findings from different runs describe the same defect.

    The previous research's fitted rule, adapted: a shared location within ``line_gap``
    lines, or the same endpoint, AND (the same CWE or title-token Jaccard of at
    least 0.34). Conflicting CWEs never match.
    """
    cwe_a, cwe_b = a.get("cwe"), b.get("cwe")
    if cwe_a and cwe_b and cwe_a != cwe_b:
        return False
    near = any(
        fa == fb and sa <= eb + line_gap and sb <= ea + line_gap
        for fa, sa, ea in _locations(a)
        for fb, sb, eb in _locations(b)
    )
    same_endpoint = bool(a.get("endpoint")) and a.get("endpoint") == b.get("endpoint")
    if not (near or same_endpoint):
        return False
    return bool(cwe_a and cwe_a == cwe_b) or jaccard(a.get("title", ""), b.get("title", "")) >= 0.34
