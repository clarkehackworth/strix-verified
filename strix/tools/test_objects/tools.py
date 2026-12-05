"""Per-run registry of objects the test owns — mirrored to {state_dir}/test_objects.json
and, for people, to test_objects.csv beside the report.

Agents register what they create on the target; the scan seeds the accounts it
was given. The action-approval guard reads it to tell the test's own objects
from pre-existing ones.

It is also the cleanup ledger: each created object carries how to remove it,
and whether it was removed (with the evidence) or knowingly left (with the
reason). ``finish_scan`` on production reads :func:`left_on_target`.
"""

from __future__ import annotations

import asyncio
import csv
import json
import logging
import re
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from strix.report import secrets
from strix.report.writer import csv_safe


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

_MIN_IDENTIFIER_CHARS = 3
_MAX_IDENTIFIER_CHARS = 200
_MAX_MATCHES = 20
_ISSUED_IDENTIFIER_RE = re.compile(r"[0-9@]")
_MAX_DETAILS = 20
_MAX_DETAIL_CHARS = 300
_MAX_NOTE_CHARS = 500
# The export is downloadable, so a credential an agent passes as a detail is dropped.
_SECRET_DETAIL_RE = re.compile(
    r"pass|pwd|secret|token|key|credential|cookie|session|auth|otp|signature", re.IGNORECASE
)

# A bare 201 status in tool output, not one inside an address, version or id.
_CREATED_RE = re.compile(r"(?<![\w.,:/-])201(?![\w.,:/-])")
_REGISTRATION_REMINDER = (
    "Note: this output shows HTTP 201 Created. If this test just created objects on the "
    "target, your next call must be register_test_object with every identifier returned, "
    "all in one call. Register identifiers only, never secrets, tokens or passwords. "
    "Ignore this if nothing was created or they are already registered."
)

_objects: dict[str, dict[str, Any]] = {}
_lock = threading.RLock()
_path: Path | None = None


def hydrate_test_objects_from_disk(state_dir: Path) -> None:
    global _path  # noqa: PLW0603
    _path = state_dir / "test_objects.json"
    with _lock:
        _objects.clear()
        if not _path.exists():
            return
        try:
            data = json.loads(_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception("test_objects.json at %s is unreadable; starting empty", _path)
            return
        # The file can sit where the agent writes, so nothing in it is taken as provisioned;
        # the scan seeds its provisioned accounts again on every start.
        for identifier, entry in data.items() if isinstance(data, dict) else ():
            if isinstance(entry, dict) and _ISSUED_IDENTIFIER_RE.search(str(identifier)):
                _objects[str(identifier)] = {**entry, "source": "agent"}


def _persist() -> None:
    if _path is None:
        return
    try:
        _path.parent.mkdir(parents=True, exist_ok=True)
        tmp = _path.with_name(f".{_path.name}.tmp")
        tmp.write_text(secrets.scrub(json.dumps(_objects, ensure_ascii=False)), encoding="utf-8")
        tmp.replace(_path)
    except OSError:
        logger.exception("test objects persist to %s failed", _path)


def _append_csv_row(identifier: str, entry: dict[str, Any]) -> None:
    """Add the object to test_objects.csv beside the report: what the test left on the target."""
    if _path is None:
        return
    path = _path.parent.parent / "test_objects.csv"
    try:
        new_file = not path.exists()
        with path.open("a", encoding="utf-8", newline="") as file:
            writer = csv.writer(file)
            if new_file:
                writer.writerow(["identifier", "kind", "source", "created_at", "agent", "details"])
            details = entry.get("details") or {}
            writer.writerow(
                csv_safe(secrets.scrub(str(value)))
                for value in (
                    identifier,
                    entry["kind"],
                    entry["source"],
                    entry["created_at"],
                    entry.get("agent_name") or "",
                    json.dumps(details, ensure_ascii=False) if details else "",
                )
            )
    except OSError:
        logger.exception("test objects export to %s failed", path)


def _clean_details(details: Any) -> dict[str, str]:
    """Keep the object's plain attributes; drop anything named like a credential."""
    if not isinstance(details, dict):
        return {}
    clean: dict[str, str] = {}
    for name, value in details.items():
        if len(clean) >= _MAX_DETAILS:
            break
        if not isinstance(name, str) or _SECRET_DETAIL_RE.search(name):
            continue
        text = (
            json.dumps(value, ensure_ascii=False)
            if isinstance(value, dict | list)
            else ""
            if value is None
            else str(value)
        )
        if text.strip():
            clean[name.strip()[:_MAX_DETAIL_CHARS]] = text[:_MAX_DETAIL_CHARS]
    return clean


def register(
    identifier: str,
    kind: str,
    source: str,
    agent_id: str | None = None,
    *,
    agent_name: str | None = None,
    details: Any = None,
    removal: str = "",
) -> bool:
    """Add one identifier; return False when it is unusable."""
    identifier = identifier.strip()
    if not _MIN_IDENTIFIER_CHARS <= len(identifier) <= _MAX_IDENTIFIER_CHARS:
        return False
    # An agent's entry must name one object the target issued (an id, an email, a numbered
    # name). A bare word such as "users" or "admin" names a whole table, route or role.
    if source == "agent" and not _ISSUED_IDENTIFIER_RE.search(identifier):
        return False
    with _lock:
        if identifier not in _objects:
            entry = {
                "kind": kind.strip() or "object",
                "source": source,
                "agent_id": agent_id,
                "agent_name": agent_name,
                "details": _clean_details(details),
                "created_at": datetime.now(UTC).isoformat(),
            }
            if removal.strip():
                entry["removal"] = removal.strip()[:_MAX_NOTE_CHARS]
            _objects[identifier] = entry
            _persist()
            _append_csv_row(identifier, entry)
    return True


def _settle(identifiers: list[str], field: str, note_field: str, note: str) -> list[str]:
    """Set ``field`` on the agent-created objects named; return the ones that were known."""
    settled: list[str] = []
    with _lock:
        for identifier in dict.fromkeys(i.strip() for i in identifiers):
            entry = _objects.get(identifier)
            if entry is None or entry.get("source") != "agent":
                continue
            entry[field] = True
            entry[note_field] = note.strip()[:_MAX_NOTE_CHARS]
            entry[f"{field}_at"] = datetime.now(UTC).isoformat()
            settled.append(identifier)
        if settled:
            _persist()
    return settled


def mark_removed(identifiers: list[str], evidence: str) -> list[str]:
    return _settle(identifiers, "removed", "removal_evidence", evidence)


def acknowledge_left(identifiers: list[str], reason: str) -> list[str]:
    return _settle(identifiers, "left_acknowledged", "left_reason", reason)


def left_on_target(*, include_acknowledged: bool = False) -> list[dict[str, Any]]:
    """Objects the scan created that are still on the target.

    By default only the unsettled ones: neither removed nor acknowledged as
    left. With ``include_acknowledged``, everything not removed, for the
    report's "Left on target" list.
    """
    with _lock:
        entries = [(identifier, dict(entry)) for identifier, entry in _objects.items()]
    return [
        {
            "identifier": identifier,
            **{
                key: entry[key]
                for key in ("kind", "created_at", "removal", "left_acknowledged", "left_reason")
                if entry.get(key)
            },
        }
        for identifier, entry in entries
        if entry.get("source") == "agent"
        and not entry.get("removed")
        and (include_acknowledged or not entry.get("left_acknowledged"))
    ]


def seed_provisioned_accounts(instructions: str) -> int:
    """Register the accounts named in a structured credentials block.

    Credentials written as prose cannot be told from the rest of the instructions,
    so the agent registers those itself before it first uses them.

    The block's passwords and tokens are the opposite case: registered as secrets,
    so no artifact repeats them.
    """
    secrets.register_instruction_secrets(instructions)
    names = re.findall(r"<username>\s*([^<\s][^<]*?)\s*</username>", instructions or "")
    return sum(register(name, "account", "provisioned") for name in names)


def matching_test_objects(text: str) -> list[dict[str, str]]:
    """Registered identifiers that appear in ``text`` as whole tokens."""
    with _lock:
        entries = list(_objects.items())
    matches = []
    for identifier, entry in entries:
        if re.search(rf"(?<![\w@.-]){re.escape(identifier)}(?![\w@-])", text):
            matches.append(
                {"identifier": identifier, "kind": entry["kind"], "source": entry["source"]}
            )
        if len(matches) >= _MAX_MATCHES:
            break
    return matches


def with_registration_reminder(result: Any) -> Any:
    """Append a registration reminder to shell output that reports a 201 Created."""
    if isinstance(result, str) and _CREATED_RE.search(result):
        return f"{result}\n{_REGISTRATION_REMINDER}"
    return result


@function_tool(timeout=30, strict_mode=False)
async def register_test_object(
    ctx: RunContextWrapper,
    identifiers: list[str],
    kind: str,
    details: dict[str, dict[str, Any]] | None = None,
    removal: dict[str, str] | None = None,
) -> str:
    """Record objects you just created on the target as this test's own.

    Call this right after a create succeeds (an account you registered, a
    record, file, role, key or tenant you added), with the identifiers the
    target returned. Later actions on registered objects are recognized as
    work on test data. Register only what this test created; never an object
    that existed before the test or belongs to someone else.

    Args:
        identifiers: IDs, emails, usernames or names exactly as the target uses them.
            Identifiers only, never secrets, tokens or passwords. A bare word with no
            digit or "@" (a table, route or role name) is not accepted.
        kind: What they are, e.g. "account", "record", "file", "role".
        details: What the target returned about each object, keyed by its identifier, so
            the scan's record shows what was left behind. Pass every plain attribute you
            know, e.g. {"qa7f3@example.com": {"username": "qa7f3", "email":
            "qa7f3@example.com", "user_id": "Xk29dLq0", "role": "customer",
            "created_via": "POST /api/users"}}. Never passwords, tokens or keys.
        removal: How to remove each object, keyed by its identifier: the request or a
            short instruction, e.g. {"qa7f3@example.com": "DELETE /api/users/Xk29dLq0 as
            an admin"}. Say "cannot be removed through the application" when that is so.
            On a staging or production target, give it for every object.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    agent_id = inner.get("agent_id") if isinstance(inner.get("agent_id"), str) else None
    names = getattr(inner.get("coordinator"), "names", None)
    agent_name = names.get(agent_id) if isinstance(names, dict) and agent_id else None
    per_object = details if isinstance(details, dict) else {}
    how = removal if isinstance(removal, dict) else {}

    def _run() -> list[str]:
        return [
            i
            for i in identifiers
            if register(
                i,
                kind,
                "agent",
                agent_id,
                agent_name=agent_name,
                details=per_object.get(i) or per_object.get(i.strip()),
                removal=str(how.get(i) or how.get(i.strip()) or ""),
            )
        ]

    added = await asyncio.to_thread(_run)
    return json.dumps({"success": bool(added), "registered": added})


@function_tool(timeout=30, strict_mode=False)
async def mark_test_object_removed(
    ctx: RunContextWrapper,
    identifiers: list[str],
    evidence: str,
) -> str:
    """Record that objects this test created have been removed from the target.

    Call it after the removal succeeded and you checked it (the delete returned
    success, and a read of the object now fails). Only objects registered with
    register_test_object can be marked.

    Args:
        identifiers: The registered identifiers that are gone.
        evidence: What shows they are gone, e.g. "DELETE /api/users/Xk29dLq0 -> 204, then
            GET -> 404".
    """
    if not evidence.strip():
        return json.dumps({"success": False, "error": "evidence is required"})
    removed = await asyncio.to_thread(mark_removed, identifiers, evidence)
    return json.dumps(
        {"success": bool(removed), "removed": removed, "still_on_target": len(left_on_target())}
    )


@function_tool(timeout=30, strict_mode=False)
async def acknowledge_test_object_left(
    ctx: RunContextWrapper,
    identifiers: list[str],
    reason: str,
) -> str:
    """Record that objects this test created stay on the target, and why.

    For an object that cannot be removed (no delete in the application, removal
    would need access the test does not have, or removing it would be riskier
    than leaving it). The report lists each one under "Left on target" with
    your reason and its removal instruction, for the owner to clean up. Remove
    what can be removed first and use mark_test_object_removed for those.

    Args:
        identifiers: The registered identifiers left behind.
        reason: Why each could not be removed, in one or two sentences.
    """
    if not reason.strip():
        return json.dumps({"success": False, "error": "reason is required"})
    left = await asyncio.to_thread(acknowledge_left, identifiers, reason)
    return json.dumps(
        {"success": bool(left), "acknowledged": left, "still_on_target": len(left_on_target())}
    )
