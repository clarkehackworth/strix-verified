"""Secret values this process resolved, replaced in every artifact it writes.

Strix knows the exact credentials it handed to agents: the passwords it read
from the environment for an identity, the ``${VAR}`` values it expanded, the
session tokens an agent stored. An agent can paste any of them into a finding,
a note or a PoC, and those end up in reports that get shared. Matching the
exact strings needs no guessing about what a secret looks like.

Credentials a user types into ``--instruction`` are found by
:func:`register_instruction_secrets`; that one does guess, from the documented
ways of writing them.

Process-wide on purpose: the values are never written to an artifact, and a
resumed run registers them again as it resolves them.

Where the real values still live on disk, because ``--resume`` reads them back
(all under ``<run>/.state/``, owner-only, never to be shared):

- ``instruction.json``: the instruction as typed, when ``run.json`` holds a
  redacted copy (:func:`strix.report.writer.write_run_record`).
- ``agents.db`` and ``agents.json``: the agents' conversations and mailboxes.
"""

from __future__ import annotations

import json
import os
import re
import threading
from typing import Any


REDACTED = "[redacted]"
#: Shorter values ("dev", "1234") appear in ordinary text; replacing them would wreck a report.
MIN_LENGTH = 6

_PLAIN_HEADERS = frozenset(
    {
        "accept",
        "accept-encoding",
        "accept-language",
        "content-type",
        "host",
        "origin",
        "referer",
        "user-agent",
    }
)
_AUTH_SCHEMES = frozenset({"bearer", "basic", "token"})

_values: set[str] = set()
#: Every form to replace, longest first; rebuilt by ``register``, read lock-free by ``scrub``.
_needles: tuple[str, ...] = ()
_lock = threading.Lock()

_PASSWORD_KEYS = r"password|passwd|passphrase|pwd|pass|secret"  # noqa: S105
_OTHER_KEYS = r"token|api[ _-]?key|access[ _-]?key|bearer|authorization|cookie|session"
# A header's name is not its value ("API key header: X-API-Key: abc123").
# key: value / key=value / "key": "value". The key may end an identifier (X-API-Key,
# client_secret) and carry a short suffix (session_id), but not sit inside a word (compass).
_KEY_VALUE_RE = re.compile(
    rf"(?i)(?<![A-Za-z])(?P<key>{_PASSWORD_KEYS}|{_OTHER_KEYS})"
    r"(?:[ _-]?(?:id|key|token|header|value))?"
    r"""["']?[ \t]*(?P<sep>[:=])[ \t]*(?:(?:bearer|basic|token)[ \t]+)?"""
    r"""(?:"(?P<dq>[^"\n]+)"|'(?P<sq>[^'\n]+)'|(?P<bare>(?![\w-]+:\s)[^\s"'`<>]+))"""
)
_TAG_RE = re.compile(
    r"(?is)<(?P<tag>pass|[\w-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key"
    r"|cookie|bearer|session|authorization)[\w-]*)>\s*(?P<value>.*?)\s*</(?P=tag)>"
)
_BEARER_RE = re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{16,})")
# "admin@example.com / AdminPass123", the credentials list the docs show.
_EMAIL_SLASH_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+[ \t]*/[ \t]*([^\s\"'`<>]+)")
_NOT_A_SECRET = frozenset(
    {"true", "false", "none", "null", "required", "optional", "yes", "no", "n/a", "tbd", "todo"}
)
_seen_instructions: set[int] = set()


def register(value: Any) -> None:
    """Remember ``value`` as a secret. Non-strings and short values are ignored."""
    global _needles  # noqa: PLW0603
    if isinstance(value, str) and len(value) >= MIN_LENGTH and value != REDACTED:
        with _lock:
            if value in _values:
                return
            _values.add(value)
            forms = set(_needles) | {value}
            # The same value as it appears inside a JSON string (quotes, backslashes, non-ASCII).
            forms.update(json.dumps(value, ensure_ascii=flag)[1:-1] for flag in (True, False))
            # A secret containing another goes whole.
            _needles = tuple(sorted(forms, key=len, reverse=True))


def register_leaves(value: Any) -> None:
    """Register every string inside a nested object (a stored session's cookies and headers).

    Ordinary request headers an agent saves beside the tokens are skipped:
    redacting ``application/json`` everywhere would wreck the reports.
    """
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() not in _PLAIN_HEADERS:
                register_leaves(item)
    elif isinstance(value, list | tuple):
        for item in value:
            register_leaves(item)
    elif isinstance(value, str):
        register(value)
        # "Bearer <token>": the token is also used on its own.
        scheme, _, token = value.partition(" ")
        if scheme.lower() in _AUTH_SCHEMES:
            register(token.strip())


def register_run_config_secrets(config: dict[str, Any] | None) -> int:
    """Register the value of every ``auth.secret_env`` an identity names. Returns how many."""
    found = 0
    for identity in (config or {}).get("identities") or []:
        auth = identity.get("auth") if isinstance(identity, dict) else None
        name = str(auth.get("secret_env") or "") if isinstance(auth, dict) else ""
        value = os.environ.get(name) if name else None
        if value and len(value) >= MIN_LENGTH:
            register(value)
            found += 1
    return found


def _instruction_candidates(text: str) -> list[tuple[str, bool]]:
    """``(value, from a password-like key)`` for everything that is written as a credential."""
    found: list[tuple[str, bool]] = [(match["value"], True) for match in _TAG_RE.finditer(text)]
    for match in _KEY_VALUE_RE.finditer(text):
        value = match["dq"] or match["sq"] or match["bare"]
        if match["bare"] and match["sep"] == "=":
            value = value.split("&", 1)[0]  # a query string: the next parameter is not the value
        elif match["bare"] and match["key"].lower() == "cookie" and "=" in value:
            # A Cookie header carries several: the rest of the line, split into pairs below.
            value = text[match.start("bare") :].split("\n", 1)[0]
        found.append((value, bool(re.fullmatch(_PASSWORD_KEYS, match["key"], re.IGNORECASE))))
    found.extend((match[1], True) for match in _BEARER_RE.finditer(text))
    found.extend((match[1], True) for match in _EMAIL_SLASH_RE.finditer(text))
    return found


def _is_placeholder(value: str, password_key: bool) -> bool:
    return (
        len(value) < MIN_LENGTH
        or value == REDACTED
        or value.lower() in _NOT_A_SECRET
        or value[0] in "<[{$%"  # <password>, ${VAR}, {{ var }}, [redacted]
        or len(set(value)) == 1  # xxxxxx, ******
        # "session: expired", "token: rotating": an ordinary word. A password may be one.
        or (not password_key and value.isalpha() and value.islower())
    )


def register_instruction_secrets(text: str | None) -> int:
    """Register the credentials typed into an instruction. Returns how many values.

    Recognised: ``<password>``-style tags, ``key: value`` and ``key=value`` for
    credential-named keys, ``Bearer <token>``, and ``email / password``.
    Placeholders and ordinary words are left alone: redacting ``required``
    everywhere would wreck the reports. The text itself is not changed; the
    agent still gets the real credentials.
    """
    if not text or not isinstance(text, str):
        return 0
    key = hash(text)
    if key in _seen_instructions:  # run.json is rewritten often; parse each text once
        return 0
    count = 0
    for raw, password_key in _instruction_candidates(text):
        value = raw.strip()
        # A sentence's punctuation is not part of the value, but a password may end in it.
        bare = value.rstrip(".,;:!?)]}")
        if not bare or _is_placeholder(bare, password_key):
            continue
        variants = {value, bare}
        # Cookie: a=b; c=d. Each cookie's value is used on its own too.
        for part in re.split(r"[;&]\s*", value):
            name, eq, rhs = part.partition("=")
            if eq and name and rhs.split():
                variants.add(rhs.split()[0])
        for variant in variants:
            if not _is_placeholder(variant, password_key):
                register(variant)
        count += 1
    _seen_instructions.add(key)
    return count


def scrub(text: str) -> str:
    """``text`` with every registered value replaced by ``[redacted]``.

    On hot paths (``progress.json`` every few seconds, every log line): nothing
    registered costs one check, and otherwise each needle is one substring scan.
    """
    needles = _needles
    if not needles or not text:
        return text
    for needle in needles:
        if needle in text:
            text = text.replace(needle, REDACTED)
    return text


def clear() -> None:
    global _needles  # noqa: PLW0603
    with _lock:
        _values.clear()
        _seen_instructions.clear()
        _needles = ()
