"""Opt-in verbatim log of every LLM exchange (``STRIX_AUDIT_LOG=1``).

``request_log`` records request metadata only. This records what the model was
actually sent and what it answered, so any finding can be traced back to the
exchange that produced it. Agent histories grow every turn, so each line logs
only the input items new since that conversation's previous call; a line with
``"full": true`` restarts the conversation (first call, or after compaction).

Fail-loud: if a line cannot be written the log is marked broken, and the
report tool refuses new findings, because a finding with a hole in its audit
trail is what this log exists to prevent.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.report.secrets import scrub


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

_lock = threading.Lock()
_path: Path | None = None
_broken = False
_seen_prompts: set[str] = set()
# conversation key -> (number of input items logged, hash of those items)
_conversations: dict[str, tuple[int, str]] = {}

_SECRET_PATTERNS = (
    re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s\"'\\]+"),
    re.compile(
        r"(?i)((?:api[_-]?key|access[_-]?token|secret|password|passwd)\"?\s*[:=]\s*\"?)[^\s\"'&\\]+"
    ),
    re.compile(r"(?i)((?:cookie|set-cookie)\s*:\s*)[^\r\n\"\\]+"),
    re.compile(r"()\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,})"),
)


def redact(text: str) -> str:
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(lambda m: f"{m.group(1)}[REDACTED]", text)
    return text


_agent: ContextVar[tuple[str, str | None] | None] = ContextVar("strix_audit_agent", default=None)


def bind_agent(agent_id: str, agent_name: str | None) -> None:
    """Tag this task's exchanges with the agent making them."""
    _agent.set((agent_id, agent_name))


def configure_audit_log(path: Path | None) -> None:
    global _path, _broken  # noqa: PLW0603
    with _lock:
        _path = path
        _broken = False
        _seen_prompts.clear()
        _conversations.clear()


def audit_failed() -> bool:
    return _broken


def _digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, ensure_ascii=False, default=str).encode()
    ).hexdigest()[:16]


def _to_plain(value: Any) -> Any:
    dump = getattr(value, "model_dump", None)
    return dump(exclude_none=True) if callable(dump) else value


def record_exchange(
    *, model: str, system_instructions: str | None, model_input: Any, output: Any
) -> None:
    """Append one exchange. No-op unless configured."""
    global _broken  # noqa: PLW0603
    if _path is None:
        return
    items = (
        [{"role": "user", "content": model_input}]
        if isinstance(model_input, str)
        else [_to_plain(i) for i in (model_input or [])]
    )
    agent = _agent.get()
    system = system_instructions or ""
    system_sha = _digest(system)
    # A conversation is one agent: its prompt plus its first message (the task).
    key = system_sha + _digest(items[:1])
    with _lock:
        prev_n, prev_hash = _conversations.get(key, (0, ""))
        extends = prev_n and len(items) >= prev_n and _digest(items[:prev_n]) == prev_hash
        new_items = items[prev_n:] if extends else items
        line: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "model": model,
            "agent_id": agent[0] if agent else None,
            "agent_name": agent[1] if agent else None,
            "conversation": key,
            "full": not extends,
            "system_sha": system_sha,
            "input": new_items,
            "output": [_to_plain(o) for o in (output or [])],
        }
        if system_sha not in _seen_prompts:
            line["system"] = system
        try:
            # The patterns guess; the values Strix itself handed out are known exactly.
            payload = scrub(redact(json.dumps(line, ensure_ascii=False, default=str)))
            _path.parent.mkdir(parents=True, exist_ok=True)
            with _path.open("a", encoding="utf-8") as f:
                f.write(payload + "\n")
        except OSError:
            _broken = True
            logger.exception("LLM audit log write to %s failed; findings are now refused", _path)
            return
        _seen_prompts.add(system_sha)
        # The answer becomes part of the next call's input, so count it as seen.
        _conversations[key] = (len(items), _digest(items))
