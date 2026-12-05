"""Per-run lease registry for identities, browsers and other single-user resources.

The run config (``--run-config``) declares *identities* (test accounts) and
*resources* (a browser profile, an API, a host command). An agent must hold a
lease before it uses one, so two agents never drive the same browser or act as
the same account at once.

An account is one lock, whatever form its access takes: the password, a
signed-in browser bound to it, and session tokens taken from that browser all
stand in for the same credentials, so each is reached only through the
identity's lease.

State is in memory only. Session tokens and passwords are never written to
disk by this module; a resumed run starts with no leases and no sessions.

Standard library only: :mod:`strix.core.agents` imports this to release a
stopped agent's leases.
"""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import UTC, datetime
from itertools import combinations
from pathlib import Path
from typing import Any


RUN_CONFIG_ENV = "STRIX_RUN_CONFIG"

_DEFAULT_TTL_MINUTES = 15
_MAX_TTL_MINUTES = 120
# A queue ticket nobody has asked about for this long is dropped, so an agent
# that gave up cannot hold the line.
_TICKET_SECONDS = 600
_AUTH_METHODS = ("password", "browser_session", "gateway", "token")
#: What a preflight check may report; ``unchecked`` is the state before any report.
HEALTH_STATUSES = ("ready", "signed_out", "unreachable")
_NOT_READY = ("signed_out", "unreachable")

_lock = threading.RLock()
_identities: dict[str, dict[str, Any]] = {}
_resources: dict[str, dict[str, Any]] = {}
_leases: dict[str, dict[str, Any]] = {}  # name -> {agent_id, purpose, ttl, expires}
_queue: list[dict[str, Any]] = []  # {agent_id, names, seen}; order is the line
_notes: dict[str, str] = {}  # name -> what the last holder left behind
_sessions: dict[str, dict[str, Any]] = {}  # identity -> stored session record
_health: dict[str, dict[str, Any]] = {}  # name -> {status, evidence, at, reported}
_used: dict[str, set[str]] = {}  # name -> agents that have held its lease in this run
_touched: dict[str, list[str]] = {}  # identity -> "METHOD /path" reported through its resources
_now = time.monotonic  # replaced in tests


class LeaseError(Exception):
    """A request the registry refuses; the message is shown to the agent."""


# --- run config ---------------------------------------------------------------


def load_run_config(path: str | Path | None = None) -> dict[str, Any]:
    """Read the run config from ``path`` or ``$STRIX_RUN_CONFIG``; ``{}`` when neither is set.

    Raises ``ValueError`` when the file is named but unusable: a run that was
    told to guard its browsers must not start without the guard.
    """
    source = path or os.environ.get(RUN_CONFIG_ENV)
    if not source:
        return {}
    try:
        data = json.loads(Path(source).expanduser().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"run config {source}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"run config {source}: expected a JSON object")  # noqa: TRY004
    if problems := validate(data):
        raise ValueError(f"run config {source}: " + "; ".join(problems))
    return data


_MARKER_KEYS = ("header", "value")


def _via_kind(resource: dict[str, Any]) -> str | None:
    via = resource.get("via")
    kinds = [k for k in ("mcp", "api", "command") if isinstance(via, dict) and k in via]
    return kinds[0] if len(kinds) == 1 else None


def validate(config: dict[str, Any]) -> list[str]:  # noqa: PLR0912
    """Every problem in the ``identities`` and ``resources`` lists, as plain sentences."""
    problems: list[str] = []
    identities = config.get("identities") or []
    resources = config.get("resources") or []
    if not isinstance(identities, list) or not isinstance(resources, list):
        return ["'identities' and 'resources' must be lists"]
    names: set[str] = set()
    for kind, entries in (("identity", identities), ("resource", resources)):
        for entry in entries:
            name = entry.get("name") if isinstance(entry, dict) else None
            if not isinstance(name, str) or not name.strip():
                problems.append(f"every {kind} needs a 'name'")
            elif name in names:
                problems.append(f"name {name!r} is used twice (identities and resources share one)")
            else:
                names.add(name)
    identity_names = {i["name"] for i in identities if isinstance(i, dict) and i.get("name")}
    for kind, entries in (("identity", identities), ("resource", resources)):
        problems.extend(
            f"{kind} {entry.get('name')!r}: 'required' must be true or false"
            for entry in entries
            if isinstance(entry, dict) and not isinstance(entry.get("required", False), bool)
        )
    for identity in (i for i in identities if isinstance(i, dict)):
        label = f"identity {identity.get('name')!r}"
        if identity.get("concurrency", "exclusive") not in ("exclusive", "shared"):
            problems.append(f"{label}: 'concurrency' must be 'exclusive' or 'shared'")
        auth = identity.get("auth") or {}
        if not isinstance(auth, dict) or auth.get("method") not in _AUTH_METHODS:
            problems.append(f"{label}: 'auth.method' must be one of {', '.join(_AUTH_METHODS)}")
        elif any(k in auth for k in ("password", "secret", "token")):
            # Secrets are named, never inline: the file gets committed and copied into run.json.
            problems.append(f"{label}: put the secret in an environment variable ('secret_env')")
    for resource in (r for r in resources if isinstance(r, dict)):
        label = f"resource {resource.get('name')!r}"
        via = _via_kind(resource)
        if via is None:
            problems.append(f"{label}: 'via' needs exactly one of 'mcp', 'api', 'command'")
            continue
        target = resource["via"][via]
        if via == "mcp" and not isinstance(target, str):
            problems.append(f"{label}: 'via.mcp' is the MCP connection name")
        if via == "api" and not (
            isinstance(target, dict)
            and str(target.get("base_url", "")).startswith(("http://", "https://"))
        ):
            problems.append(f"{label}: 'via.api.base_url' must be an http(s) URL")
        if via == "command" and not (
            isinstance(target, list) and target and all(isinstance(a, str) for a in target)
        ):
            problems.append(f"{label}: 'via.command' is a non-empty list of strings (argv)")
        bound = resource.get("identity")
        if bound is not None and bound not in identity_names:
            problems.append(f"{label}: identity {bound!r} is not declared")
        marker = resource.get("proxy_marker")
        if marker is not None and not (
            isinstance(marker, dict)
            and all(isinstance(marker.get(k), str) and marker[k].strip() for k in _MARKER_KEYS)
            and set(marker) == set(_MARKER_KEYS)
        ):
            problems.append(
                f'{label}: \'proxy_marker\' is {{"header": name, "value": value}}, both '
                "non-empty strings"
            )
    return problems


def configure(config: dict[str, Any] | None) -> None:
    """Replace the registry's contents with a validated run config (or clear it)."""
    with _lock:
        for store in (_identities, _resources, _leases, _notes, _sessions, _health, _used):
            store.clear()
        _touched.clear()
        _queue.clear()
        for identity in (config or {}).get("identities") or []:
            _identities[identity["name"]] = dict(identity)
        for resource in (config or {}).get("resources") or []:
            _resources[resource["name"]] = dict(resource)


def configured() -> bool:
    return bool(_identities or _resources)


def identity(name: str) -> dict[str, Any] | None:
    return _identities.get(name)


def resource(name: str) -> dict[str, Any] | None:
    return _resources.get(name)


# --- leases -------------------------------------------------------------------


def _exclusive(name: str) -> bool:
    return bool(_identities.get(name, {}).get("concurrency", "exclusive") == "exclusive")


def _purge_locked() -> None:
    now = _now()
    for name in [n for n, lease in _leases.items() if lease["expires"] <= now]:
        del _leases[name]
    _queue[:] = [t for t in _queue if now - t["seen"] < _TICKET_SECONDS]


def _closure_locked(names: list[str]) -> list[str]:
    """The locks a request really needs: a browser bound to an account locks the account too."""
    needed: list[str] = []
    for name in names:
        if name in _resources:
            needed.append(name)
            bound = _resources[name].get("identity")
            if bound and _exclusive(bound):
                needed.append(bound)
        elif name in _identities:
            if _exclusive(name):
                needed.append(name)
        else:
            known = ", ".join([*_resources, *_identities]) or "(none)"
            raise LeaseError(f"Unknown resource or identity {name!r}. Declared: {known}.")
    return list(dict.fromkeys(needed))


def _with_bound_locked(agent_id: str, names: list[str]) -> list[str]:
    """Giving up an account also gives up the browsers signed in to it."""
    out = _closure_locked(names)
    for name in list(out):
        if name in _identities:
            out.extend(
                r
                for r, spec in _resources.items()
                if spec.get("identity") == name and _leases.get(r, {}).get("agent_id") == agent_id
            )
    return list(dict.fromkeys(out))


def holds(agent_id: str, name: str) -> bool:
    """True when ``agent_id`` may use ``name`` now (a shared identity needs no lease)."""
    with _lock:
        _purge_locked()
        if name in _identities and not _exclusive(name):
            return True
        return _leases.get(name, {}).get("agent_id") == agent_id


def require(agent_id: str, name: str) -> None:
    """Raise unless the caller holds ``name``; a held lease is renewed by being used."""
    with _lock:
        if name not in _identities and name not in _resources:
            _closure_locked([name])
        if not holds(agent_id, name):
            holder = _leases.get(name, {}).get("agent_id")
            raise LeaseError(
                f"You do not hold a lease on {name!r}"
                + (f" (held by agent {holder})" if holder else "")
                + f'. Call acquire_resources(names=["{name}"], purpose=...) first.'
            )
        if lease := _leases.get(name):
            lease["expires"] = _now() + lease["ttl"]


def acquire(
    agent_id: str, names: list[str], purpose: str, ttl_minutes: float = _DEFAULT_TTL_MINUTES
) -> dict[str, Any]:
    """Grant every name or none. When any is busy the caller gets a place in line instead."""
    ttl = max(1.0, min(float(ttl_minutes or _DEFAULT_TTL_MINUTES), _MAX_TTL_MINUTES)) * 60
    with _lock:
        _purge_locked()
        needed = _closure_locked(names)
        busy = {
            n: _leases[n]["agent_id"]
            for n in needed
            if n in _leases and _leases[n]["agent_id"] != agent_id
        }
        mine = next((t for t in _queue if t["agent_id"] == agent_id), None)
        ahead = [
            t
            for t in (_queue[: _queue.index(mine)] if mine else _queue)
            if t["agent_id"] != agent_id and t["names"] & set(needed)
        ]
        if not busy and not ahead:
            if mine:
                _queue.remove(mine)
            for name in needed:
                _leases[name] = {
                    "agent_id": agent_id,
                    "purpose": purpose,
                    "ttl": ttl,
                    "expires": _now() + ttl,
                }
                _used.setdefault(name, set()).add(agent_id)
            return {
                "status": "granted",
                "leases": needed,
                "expires_in_minutes": round(ttl / 60, 1),
                "left_by_previous_holder": {n: _notes[n] for n in needed if n in _notes},
                "sessions": {n: session_status(n) for n in needed if n in _identities},
            }
        if mine:
            mine.update(names=set(needed), seen=_now())
        else:
            mine = {"agent_id": agent_id, "names": set(needed), "seen": _now()}
            _queue.append(mine)
        result: dict[str, Any] = {
            "status": "queued",
            "position": _queue.index(mine) + 1,
            "held_by": busy,
            "next": (
                "Nothing was granted. Do other work and call acquire_resources again with the "
                "same names; you keep your place for 10 minutes after each call."
            ),
        }
        held = {n for n, lease in _leases.items() if lease["agent_id"] == agent_id}
        waiting_on_me = [
            t["agent_id"] for t in _queue if t["agent_id"] in busy.values() and t["names"] & held
        ]
        if waiting_on_me:
            result["deadlock"] = (
                f"Agent(s) {', '.join(waiting_on_me)} hold what you want and are waiting for "
                f"what you hold ({', '.join(sorted(held))}). Release yours, then ask for "
                "everything in one acquire_resources call."
            )
        return result


def release(agent_id: str, names: list[str], state_note: str = "") -> list[str]:
    """Return leases the caller holds; the note is given to the next holder."""
    with _lock:
        _purge_locked()
        released = []
        for name in _with_bound_locked(agent_id, names):
            if _leases.get(name, {}).get("agent_id") == agent_id:
                del _leases[name]
                released.append(name)
                if state_note.strip():
                    _notes[name] = state_note.strip()[:1000]
        return released


def handoff(agent_id: str, names: list[str], to_agent: str, state_note: str = "") -> list[str]:
    """Move leases straight to another agent, skipping the line."""
    with _lock:
        _purge_locked()
        moving = _with_bound_locked(agent_id, names)
        missing = [n for n in moving if _leases.get(n, {}).get("agent_id") != agent_id]
        if missing:
            raise LeaseError(f"You do not hold: {', '.join(missing)}. Nothing was handed off.")
        for name in moving:
            lease = _leases[name]
            lease.update(agent_id=to_agent, expires=_now() + lease["ttl"])
            _used.setdefault(name, set()).add(to_agent)
            if state_note.strip():
                _notes[name] = state_note.strip()[:1000]
        return moving


def release_all(agent_id: str) -> None:
    """Drop everything an agent holds or waits for. Called when it stops."""
    with _lock:
        for name in [n for n, lease in _leases.items() if lease["agent_id"] == agent_id]:
            del _leases[name]
        _queue[:] = [t for t in _queue if t["agent_id"] != agent_id]


def check_mcp_call(
    agent_id: str | None, connection: str, tool: str, arguments: dict[str, Any]
) -> str | None:
    """Why this MCP call is refused, or ``None``. Connections no resource names are unguarded."""
    with _lock:
        guarded = [
            (name, spec)
            for name, spec in _resources.items()
            if _via_kind(spec) == "mcp" and spec["via"]["mcp"] == connection
        ]
        if not guarded:
            return None
        if any(tool in (spec["via"].get("unguarded_tools") or []) for _, spec in guarded):
            return None
        matching = [
            name
            for name, spec in guarded
            if all(arguments.get(k) == v for k, v in (spec["via"].get("match") or {}).items())
        ]
        for name in matching:
            if agent_id and holds(agent_id, name):
                require(agent_id, name)  # renew
                return None
        if matching:
            return (
                f"MCP connection {connection!r} is a guarded resource. This call uses "
                f"{' or '.join(repr(m) for m in matching)}, which you do not hold. Call "
                "acquire_resources first."
            )
        options = "; ".join(
            f"{name}: {json.dumps(spec['via'].get('match') or {})}" for name, spec in guarded
        )
        return (
            f"MCP connection {connection!r} is a guarded resource and this call's arguments "
            f"select none of the declared resources. Lease one and pass its arguments ({options})."
        )


# --- sessions -----------------------------------------------------------------


def session_status(name: str) -> str:
    """``none`` | ``valid`` | ``expired`` | ``invalid`` for an identity's stored session."""
    record = _sessions.get(name)
    if record is None:
        return "none"
    if not record["valid"]:
        return "invalid"
    if record["expires"] is not None and record["expires"] <= _now():
        return "expired"
    return "valid"


def _handoff_identity(agent_id: str, name: str) -> dict[str, Any]:
    spec = _identities.get(name)
    if spec is None:
        raise LeaseError(f"Unknown identity {name!r}.")
    require(agent_id, name)
    if not spec.get("allow_session_handoff"):
        raise LeaseError(
            f"Identity {name!r} does not allow its session to leave the browser "
            "('allow_session_handoff' is not set in the run config). Act as it by driving its "
            "leased browser, or by sending requests through that browser or call_resource."
        )
    return spec


def store_session(
    agent_id: str,
    name: str,
    session: Any,
    expires_in_minutes: float | None = None,
    source: str = "",
) -> dict[str, Any]:
    """Keep session material taken for an identity, replacing any earlier one."""
    with _lock:
        _handoff_identity(agent_id, name)
        generation = _sessions.get(name, {}).get("generation", 0) + 1
        _sessions[name] = {
            "session": session,
            "generation": generation,
            "source": source,
            "stored": _now(),
            "expires": _now() + expires_in_minutes * 60 if expires_in_minutes else None,
            "valid": True,
            "reason": "",
        }
        _set_health_locked(name, "ready", f"session stored ({source or 'no source given'})")
        return {"identity": name, "generation": generation, "status": "valid"}


def get_session(agent_id: str, name: str) -> dict[str, Any]:
    """The stored session, or its status and how to renew it when it is not usable."""
    with _lock:
        _handoff_identity(agent_id, name)
        status = session_status(name)
        record = _sessions.get(name)
        if status != "valid" or record is None:
            return {
                "identity": name,
                "status": status,
                "reason": (record or {}).get("reason", ""),
                "renew": renewal_steps(name),
            }
        return {
            "identity": name,
            "status": "valid",
            "generation": record["generation"],
            "session": record["session"],
            "source": record["source"],
            "age_minutes": round((_now() - record["stored"]) / 60, 1),
            "expires_in_minutes": (
                None if record["expires"] is None else round((record["expires"] - _now()) / 60, 1)
            ),
        }


def invalidate_session(agent_id: str, name: str, reason: str) -> dict[str, Any]:
    """Mark the stored session dead so nobody reuses it; return how to get a new one."""
    with _lock:
        if name not in _identities:
            raise LeaseError(f"Unknown identity {name!r}.")
        require(agent_id, name)
        if record := _sessions.get(name):
            record.update(valid=False, reason=reason.strip()[:500])
        _set_health_locked(name, "signed_out", f"session invalidated: {reason}")
        return {"identity": name, "status": "invalid", "renew": renewal_steps(name)}


def renewal_steps(name: str) -> list[str]:
    """Ordered ways to get a working session for an identity, cheapest first."""
    spec = _identities.get(name) or {}
    auth = spec.get("auth") or {}
    browsers = [r for r, s in _resources.items() if s.get("identity") == name]
    steps = []
    if browsers:
        steps.append(
            f"Lease {' or '.join(browsers)} and check it is still signed in (load a page only "
            "a signed-in user gets). If it is, take the session from it again and call "
            "store_session."
        )
    if auth.get("method") == "password":
        steps.append(
            "If it is signed out: call get_credentials and sign in again"
            + (f" at {auth['login_url']}" if auth.get("login_url") else "")
            + ", then store_session."
        )
    steps.append(
        "If neither works (MFA, CAPTCHA, a person signed in by hand): ask a person through "
        "wait_for_user or the browser's own human-intervention tool. In a headless run close "
        "the coverage entries that need this identity as 'blocked' and say why. An expired "
        "session is never evidence that a test did not reproduce."
    )
    return steps


# --- preflight health -----------------------------------------------------------


def _set_health_locked(name: str, status: str, evidence: str, *, reported: bool = False) -> None:
    _health[name] = {
        "status": status,
        "evidence": " ".join(evidence.split())[:300],
        "at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "reported": reported,
    }


def report_health(agent_id: str, name: str, status: str, evidence: str) -> dict[str, Any]:
    """Record a preflight check of an identity or resource the caller holds."""
    status = status.strip().lower()
    if status not in HEALTH_STATUSES:
        raise LeaseError(f"'status' must be one of {', '.join(HEALTH_STATUSES)}.")
    if not evidence.strip():
        raise LeaseError(
            "'evidence' is one line on what you saw: the signed-in-only request that "
            "succeeded, the sign-in page you were sent to, or the connection error."
        )
    with _lock:
        require(agent_id, name)
        _set_health_locked(name, status, evidence, reported=True)
        return {"name": name, "status": status, "required": _required(name)}


def _required(name: str) -> bool:
    return bool((_identities.get(name) or _resources.get(name) or {}).get("required"))


def health(name: str) -> str:
    """``unchecked`` | ``ready`` | ``signed_out`` | ``unreachable``."""
    return str(_health.get(name, {}).get("status") or "unchecked")


def preflight() -> dict[str, dict[str, Any]]:
    """Health of everything declared, for ``run.json``: ``{name: {status, evidence, at}}``."""
    with _lock:
        return {
            name: {
                "status": health(name),
                "evidence": _health.get(name, {}).get("evidence", ""),
                "at": _health.get(name, {}).get("at"),
            }
            for name in (*_identities, *_resources)
        }


def unchecked() -> list[str]:
    """Declared identities and resources nobody has checked yet."""
    with _lock:
        return [name for name in (*_identities, *_resources) if name not in _health]


def required_not_ready() -> list[str]:
    """Required entries a preflight check reported signed out or unreachable.

    Only a report counts: a session invalidated mid-test is renewed, not fatal.
    """
    with _lock:
        return [
            f"{name} ({record['status']}: {record['evidence']})"
            for name, record in _health.items()
            if record["reported"] and record["status"] in _NOT_READY and _required(name)
        ]


# --- identity pairs -------------------------------------------------------------

_PAIR_KINDS = ("horizontal", "vertical")


def identity_pairs(identities: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Every pair access control can be tested across, in declaration order. Pure.

    ``vertical``: different roles. ``horizontal``: the same role in different
    tenants, or, when a tenant is not given, two accounts that are each one
    lock (two holders of a shared account are not two users).
    """
    specs = list(_identities.values()) if identities is None else identities
    pairs: list[dict[str, Any]] = []
    for a, b in combinations(specs, 2):
        names = [a["name"], b["name"]]
        if a.get("role") != b.get("role"):
            pairs.append({"kind": "vertical", "identities": names})
        elif a.get("tenant") and b.get("tenant"):
            if a["tenant"] != b["tenant"]:
                pairs.append({"kind": "horizontal", "identities": names})
        elif all(i.get("concurrency", "exclusive") == "exclusive" for i in (a, b)):
            pairs.append({"kind": "horizontal", "identities": names})
    return pairs


def required_pairs(
    scan_mode: str, identities: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    """The pairs this scan mode must test: none (quick), one of each kind (standard), all (deep)."""
    mode = scan_mode.strip().lower()
    pairs = identity_pairs(identities)
    if mode == "deep":
        return pairs
    if mode != "standard":
        return []
    firsts = (next((p for p in pairs if p["kind"] == kind), None) for kind in _PAIR_KINDS)
    return [p for p in firsts if p is not None]


def has_used(agent_id: str, name: str) -> bool:
    """Whether the agent has held ``name`` in this run (a shared identity needs no lease)."""
    with _lock:
        return holds(agent_id, name) or agent_id in _used.get(name, set())


# --- requests made outside the proxy ----------------------------------------------


def identity_of(name: str) -> str | None:
    """The identity a name acts as: itself, or the one its resource is bound to."""
    if name in _identities:
        return name
    return _resources.get(name, {}).get("identity")


def note_touched(identity: str, requests: list[str]) -> None:
    """Remember ``METHOD /path`` requests an agent made as an identity through a resource."""
    with _lock:
        seen = _touched.setdefault(identity, [])
        seen.extend(r for r in dict.fromkeys(requests) if r not in seen)


def touched() -> dict[str, list[str]]:
    with _lock:
        return {identity: list(requests) for identity, requests in _touched.items()}


def identity_for_marker(headers: dict[str, Any]) -> str | None:
    """The identity whose resource declares a ``proxy_marker`` these request headers carry."""
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    for spec in _resources.values():
        marker = spec.get("proxy_marker")
        if marker and lowered.get(marker["header"].lower()) == marker["value"]:
            return spec.get("identity")
    return None


def proxy_markers() -> list[dict[str, str]]:
    """Declared markers that name an identity: ``{identity, header, value}`` each."""
    return [
        {"identity": spec["identity"], "header": marker["header"], "value": marker["value"]}
        for spec in _resources.values()
        if (marker := spec.get("proxy_marker")) and spec.get("identity")
    ]


def marker_identities() -> set[str]:
    """Identities whose browser traffic the proxy can attribute (a resource declares a marker)."""
    return {m["identity"] for m in proxy_markers()}


# --- views --------------------------------------------------------------------


def roster() -> dict[str, list[dict[str, Any]]]:
    """What is declared and who holds it. No secrets: safe for prompts and run records."""
    with _lock:
        _purge_locked()

        def lease_view(name: str) -> dict[str, Any]:
            lease = _leases.get(name)
            return {
                "held_by": lease["agent_id"] if lease else None,
                "purpose": lease["purpose"] if lease else None,
                "waiting": sum(1 for t in _queue if name in t["names"]),
            }

        return {
            "identities": [
                {
                    "name": name,
                    "role": spec.get("role"),
                    "tenant": spec.get("tenant"),
                    "concurrency": spec.get("concurrency", "exclusive"),
                    "auth_method": (spec.get("auth") or {}).get("method"),
                    "session_handoff": bool(spec.get("allow_session_handoff")),
                    "session": session_status(name),
                    "health": health(name),
                    "required": bool(spec.get("required")),
                    "notes": spec.get("notes"),
                    **lease_view(name),
                }
                for name, spec in _identities.items()
            ],
            "resources": [
                {
                    "name": name,
                    "kind": spec.get("kind"),
                    "identity": spec.get("identity"),
                    "via": _via_kind(spec),
                    "mcp_connection": spec["via"].get("mcp"),
                    "mcp_arguments": spec["via"].get("match"),
                    "health": health(name),
                    "required": bool(spec.get("required")),
                    "proxy_marker": spec.get("proxy_marker"),
                    "notes": spec.get("notes"),
                    **lease_view(name),
                }
                for name, spec in _resources.items()
            ],
        }
