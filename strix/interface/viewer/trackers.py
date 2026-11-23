"""File viewer findings into Jira or Linear using the operator's own credentials."""

from __future__ import annotations

import base64
import json
import re
import threading
import urllib.error
import urllib.request
from typing import TYPE_CHECKING, Any

from strix.config import load_settings
from strix.report import history
from strix.report.writer import atomic_write_text


if TYPE_CHECKING:
    from pathlib import Path


LINEAR_GRAPHQL_URL = "https://api.linear.app/graphql"
_TIMEOUT = 20
# Serializes check-then-create so two clicks can't file the same finding twice.
# ponytail: process-wide lock; fine for one local viewer, not for several
# viewers sharing a store (would need a file lock).
_sync_lock = threading.Lock()


class TrackerError(Exception):
    pass


def configured_trackers() -> list[str]:
    """Trackers whose required settings are all present."""
    s = load_settings().integrations
    out = []
    if s.jira_url and s.jira_api_token and s.jira_project_key:
        out.append("jira")
    if s.linear_api_key and s.linear_team_id:
        out.append("linear")
    return out


def issue_body(vuln: dict[str, Any], markdown: str | None) -> str:
    """The per-finding report markdown when available, else the key fields."""
    if markdown:
        return markdown
    parts = [f"**Severity:** {vuln.get('severity', 'unknown')}"]
    for key, label in (
        ("target", "Target"),
        ("endpoint", "Endpoint"),
        ("description", "Description"),
        ("impact", "Impact"),
        ("remediation_steps", "Remediation"),
    ):
        if vuln.get(key):
            parts.append(f"## {label}\n\n{vuln[key]}")
    return "\n\n".join(parts)


def _fingerprint(vuln: dict[str, Any]) -> str:
    # Stable across runs, so a re-scan's copy of a finding maps to the same issue.
    return str(vuln.get("finding_fingerprint") or history.fingerprint(vuln))


def _load_store(store: Path) -> dict[str, Any]:
    try:
        data = json.loads(store.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def synced_issues(store: Path, vulns: list[Any]) -> dict[str, dict[str, Any]]:
    """``{vuln_id: {provider: {"key", "url"}}}`` for findings already filed."""
    data = _load_store(store)
    out: dict[str, dict[str, Any]] = {}
    for v in vulns:
        if isinstance(v, dict) and v.get("id") and (entry := data.get(_fingerprint(v))):
            out[str(v["id"])] = entry
    return out


def sync_finding(
    store: Path, provider: str, vuln: dict[str, Any], body: str
) -> tuple[dict[str, str], bool]:
    """File ``vuln`` unless it already has an issue there. Returns (issue, created)."""
    fp = _fingerprint(vuln)
    with _sync_lock:
        data = _load_store(store)
        existing = (data.get(fp) or {}).get(provider)
        if existing:
            return existing, False
        issue = create_issue(provider, vuln, body)
        data.setdefault(fp, {})[provider] = issue
        store.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(store, json.dumps(data, indent=2))
        return issue, True


def create_issue(provider: str, vuln: dict[str, Any], body: str) -> dict[str, str]:
    """Create the issue and return ``{"key", "url"}``. Raises TrackerError."""
    if provider not in configured_trackers():
        raise TrackerError("not_configured")
    title = f"[Strix][{str(vuln.get('severity', '')).upper()}] {vuln.get('title', 'Finding')}"
    s = load_settings().integrations
    if provider == "jira":
        base = (s.jira_url or "").rstrip("/")
        token = s.jira_api_token or ""
        auth = (
            "Basic " + base64.b64encode(f"{s.jira_email}:{token}".encode()).decode()
            if s.jira_email
            else f"Bearer {token}"
        )
        # v2 accepts a plain-text description on both Cloud and Server/DC.
        data = _post(
            f"{base}/rest/api/2/issue",
            {
                "fields": {
                    "project": {"key": s.jira_project_key},
                    "summary": title[:255],
                    "description": markdown_to_jira(body),
                    "issuetype": {"name": s.jira_issue_type},
                }
            },
            auth,
        )
        key = str(data.get("key") or "")
        if not key:
            raise TrackerError("bad_response")
        return {"key": key, "url": f"{base}/browse/{key}"}

    data = _post(
        LINEAR_GRAPHQL_URL,
        {
            "query": "mutation($input: IssueCreateInput!) { issueCreate(input: $input)"
            " { success issue { identifier url } } }",
            "variables": {
                "input": {"teamId": s.linear_team_id, "title": title, "description": body}
            },
        },
        s.linear_api_key or "",
    )
    issue = ((data.get("data") or {}).get("issueCreate") or {}).get("issue") or {}
    if not issue.get("url"):
        raise TrackerError("bad_response")
    return {"key": str(issue.get("identifier") or ""), "url": str(issue["url"])}


def _post(url: str, payload: dict[str, Any], authorization: str) -> dict[str, Any]:
    req = urllib.request.Request(  # noqa: S310 - operator-configured https endpoint
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Authorization": authorization},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:  # noqa: S310  # nosec B310
            data = json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raise TrackerError(f"http_{exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise TrackerError("unavailable") from exc
    if not isinstance(data, dict):
        raise TrackerError("bad_response")
    return data


_FENCE = re.compile(r"^\s*```\s*([\w+-]*)\s*$")


def markdown_to_jira(md: str) -> str:
    """Translate the Markdown our reports use into Jira wiki markup (REST v2).

    Covers headings, bold/italic, inline code, links, lists, fenced code and
    pipe tables. ponytail: not a full CommonMark parser; nested emphasis and
    reference-style links pass through unchanged.
    """
    out: list[str] = []
    in_code = False
    for line in md.splitlines():
        fence = _FENCE.match(line)
        if fence:
            if in_code:
                out.append("{code}")
            else:
                lang = fence.group(1)
                out.append(f"{{code:{lang}}}" if lang else "{code}")
            in_code = not in_code
            continue
        if in_code:
            out.append(line)
            continue
        if re.match(r"^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$", line):
            # Table separator row: mark the previous row as the header.
            if out and out[-1].startswith("|"):
                out[-1] = "||" + "||".join(c.strip() for c in out[-1].strip("|").split("|")) + "||"
            continue
        if m := re.match(r"^(#{1,6})\s+(.*)$", line):
            out.append(f"h{len(m.group(1))}. {_inline(m.group(2))}")
            continue
        if m := re.match(r"^(\s*)[-*+]\s+(.*)$", line):
            out.append("*" * (len(m.group(1)) // 2 + 1) + " " + _inline(m.group(2)))
            continue
        if m := re.match(r"^(\s*)\d+[.)]\s+(.*)$", line):
            out.append("#" * (len(m.group(1)) // 2 + 1) + " " + _inline(m.group(2)))
            continue
        if line.lstrip().startswith("|"):
            out.append(
                "|" + "|".join(_inline(c.strip()) for c in line.strip().strip("|").split("|")) + "|"
            )
            continue
        out.append(_inline(line))
    if in_code:
        out.append("{code}")
    return "\n".join(out)


def _inline(text: str) -> str:
    codes: list[str] = []

    def stash(m: re.Match[str]) -> str:
        codes.append(m.group(1))
        return f"\x00{len(codes) - 1}\x00"

    text = re.sub(r"`([^`\n]+)`", stash, text)
    text = re.sub(r"(?<![*\w])\*(?!\*)([^*\n]+?)\*(?![*\w])", r"_\1_", text)
    text = re.sub(r"\*\*(.+?)\*\*", r"*\1*", text)
    text = re.sub(r"__(.+?)__", r"*\1*", text)
    text = re.sub(r"~~(.+?)~~", r"-\1-", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", r"[\1|\2]", text)
    return re.sub(r"\x00(\d+)\x00", lambda m: "{{" + codes[int(m.group(1))] + "}}", text)
