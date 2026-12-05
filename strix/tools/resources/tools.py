"""Agent tools over the lease registry (:mod:`strix.tools.resources.registry`).

Registered on scan agents only when the run config declares an identity or a
resource. Validators never get them.

A resource is reached one of three ways, all behind the same lease:

- ``via.mcp``: the agent calls the connection with ``call_mcp``, which checks the lease.
- ``via.api``: ``call_resource`` sends the HTTP request from the host, adding the
  declared headers, so the API's token never enters the sandbox or the model.
- ``via.command``: ``call_resource`` runs the declared argv on the host with the
  agent's arguments appended. No shell.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from typing import Any

import requests
from agents import RunContextWrapper, function_tool

from strix.core.action_approvals import guard_function_tool
from strix.report import secrets as artifact_secrets
from strix.tools.resources import registry


_ENV_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"})
_DEFAULT_TIMEOUT_SECONDS = 60
_MAX_OUTPUT_CHARS = 60_000


def _agent_id(ctx: RunContextWrapper) -> str:
    context = ctx.context if isinstance(ctx.context, dict) else {}
    return str(context.get("agent_id") or "")


def _fail(message: str) -> str:
    return json.dumps({"success": False, "error": message})


def _poc_contract(identity: str) -> str:
    return (
        f"A PoC run as this identity prints 'STRIX_POC_POSITION: identity:{identity}', first "
        "proves the session is alive (exit 4 when it is not: a dead session is a precondition "
        "failure, never 'not reproduced'), and includes a denial control."
    )


def _record_preflight() -> list[str]:
    """Write health to run.json; return required entries a headless run cannot go on without."""
    from strix.core import phases  # noqa: PLC0415
    from strix.report.state import get_global_report_state  # noqa: PLC0415

    # Phases are tracked in headless runs only; interactively a person can sign in again.
    failed = registry.required_not_ready() if phases.active() and phases.in_first_phase() else []
    state = get_global_report_state()
    if state is not None:
        state.run_record["preflight"] = registry.preflight()
        if failed:
            state.run_record["preflight_failed"] = failed
        else:
            state.run_record.pop("preflight_failed", None)
        if requests_seen := registry.touched():
            state.run_record["identity_requests"] = requests_seen
        state.save_run_data()
    return failed


def _fold_touched(inner: dict[str, Any], names: list[str], touched: Any) -> dict[str, Any]:
    """Fold requests made through a resource outside the proxy into the endpoint inventory.

    The same seeding the proxy reconciliation uses, so each is a verified
    endpoint that still needs a coverage entry. Attributed to the identity the
    released names act as, or to the item's own ``identity``.
    """
    from urllib.parse import urlsplit  # noqa: PLC0415

    from strix.report import endpoints as inventory  # noqa: PLC0415
    from strix.tools.endpoints.tools import observed_source_seed  # noqa: PLC0415
    from strix.tools.proxy.tools import _host_of, _is_asset_path  # noqa: PLC0415

    if isinstance(touched, str):
        try:
            touched = json.loads(touched or "[]")
        except json.JSONDecodeError:
            touched = None
    if not isinstance(touched, list):
        return {"error": "'touched' must be a list of {method, url} objects."}
    hosts = {h for t in inner.get("scope_target_values") or () if (h := _host_of(str(t)))}
    acting = list(dict.fromkeys(i for n in names if (i := registry.identity_of(n))))
    default = acting[0] if len(acting) == 1 else None
    specs: list[dict[str, str]] = []
    by_identity: dict[str, list[str]] = {}
    skipped: list[str] = []
    for raw in touched:
        item = raw if isinstance(raw, dict) else {}
        method = str(item.get("method") or "").upper()
        url = urlsplit(str(item.get("url") or ""))
        path = url.path if url.scheme in ("http", "https") else ""
        host = (url.hostname or "").lower()
        if (
            method not in inventory.HTTP_METHODS
            or not path.startswith("/")
            or (hosts and host not in hosts)
            or _is_asset_path(path)
            or inventory.is_probe_path(path)
        ):
            skipped.append(f"{method} {item.get('url')}"[:200])
            continue
        path = inventory.normalize_observed_path(path)
        specs.append({"method": method, "path": path})
        identity = str(item.get("identity") or default or "")
        if registry.identity(identity) is not None:
            by_identity.setdefault(identity, []).append(f"{method} {path}")
    for identity, requests_made in by_identity.items():
        registry.note_touched(identity, requests_made)
    result: dict[str, Any] = {
        "endpoints_added": observed_source_seed(specs)["added"] if specs else 0,
        "attributed": {k: len(v) for k, v in by_identity.items()},
    }
    if skipped:
        result["skipped"] = skipped[:20]
        result["skipped_reason"] = (
            "not an absolute http(s) URL with a known method on an in-scope host, or a static asset"
        )
    return result


def _expand(value: str, secrets: list[str]) -> str:
    """Fill ``${VAR}`` from the host environment, remembering the values to scrub later."""

    def sub(match: re.Match[str]) -> str:
        found = os.environ.get(match.group(1))
        if found is None:
            raise registry.LeaseError(
                f"Environment variable {match.group(1)} named in the run config is not set."
            )
        secrets.append(found)
        artifact_secrets.register(found)
        return found

    return _ENV_REF_RE.sub(sub, value)


def _scrub(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[redacted]")
    return text[:_MAX_OUTPUT_CHARS]


@function_tool(timeout=30)
async def list_resources(ctx: RunContextWrapper) -> str:
    """List the test identities (accounts) and guarded resources (browsers, APIs,
    commands) declared for this run: who holds each, how many agents are waiting,
    whether an identity has a stored session, and each one's preflight ``health``
    (unchecked, ready, signed_out, unreachable).
    """
    return json.dumps(registry.roster())


@function_tool(timeout=30)
async def acquire_resources(
    ctx: RunContextWrapper, names: list[str], purpose: str, ttl_minutes: float = 15
) -> str:
    """Lease identities and resources before using them. All are granted or none.

    Ask for everything one test needs in a single call (a cross-account test
    needs both accounts). An account is one lock: its password, a browser signed
    in to it, and session tokens taken from it all need the identity's lease, and
    leasing a browser bound to an identity leases the identity too. When
    something is busy you get ``queued`` with a position: do other work, then
    call again with the same names. A lease is renewed each time you use it and
    expires after ``ttl_minutes`` unused.

    Args:
        names: Identity and resource names from list_resources.
        purpose: One line on what you will do, shown to agents that are waiting.
        ttl_minutes: Minutes the lease survives without use (1-120).
    """
    try:
        return json.dumps(registry.acquire(_agent_id(ctx), names, purpose, ttl_minutes))
    except registry.LeaseError as exc:
        return _fail(str(exc))


@function_tool(timeout=30, strict_mode=False)
async def release_resources(
    ctx: RunContextWrapper, names: list[str], state_note: str = "", touched: Any = None
) -> str:
    """Give leases back as soon as the test is done. Close tabs you opened first.

    After releasing an identity, stop using its session tokens and password:
    another agent may now be acting as that account.

    Args:
        names: What to release. Releasing an identity also releases its browsers you hold.
        state_note: What state you left it in (page open, data changed, still signed in or
            not). The next holder is shown this.
        touched: The requests you made to the target through these resources, e.g.
            [{"method": "GET", "url": "https://app.example/api/orders/42"}]. A browser or
            API outside the sandbox does not pass through the Strix proxy, so this list is
            the only record of what it sent: each request is added to the endpoint
            inventory, attributed to the resource's identity. When you release resources
            of several identities at once, add "identity" to each item.
    """
    try:
        released = registry.release(_agent_id(ctx), names, state_note)
    except registry.LeaseError as exc:
        return _fail(str(exc))
    result: dict[str, Any] = {"success": True, "released": released}
    if touched:
        inner = ctx.context if isinstance(ctx.context, dict) else {}
        result["touched"] = _fold_touched(inner, names, touched)
        _record_preflight()
    return json.dumps(result)


@function_tool(timeout=30)
async def report_resource_health(
    ctx: RunContextWrapper, name: str, status: str, evidence: str
) -> str:
    """Record the preflight check of an identity or resource you hold a lease on.

    Before the scan leaves its first phase every declared identity and resource
    is leased, checked and reported once: it answers, it is signed in as the
    declared identity (a request only that signed-in user gets succeeds), and
    the browser tool's own URL policy allows the target hosts.

    Args:
        name: The identity or resource name from list_resources.
        status: "ready", "signed_out" (it answers but is not signed in as the declared
            identity) or "unreachable" (it does not answer, or its URL policy refuses
            the target).
        evidence: One line on what you saw, e.g. "GET /api/me returned alice's profile".
    """
    try:
        result = registry.report_health(_agent_id(ctx), name, status, evidence)
    except registry.LeaseError as exc:
        return _fail(str(exc))
    failed = _record_preflight()
    if failed:
        result["fatal"] = (
            f"Required for this run and not ready: {'; '.join(failed)}. A headless run cannot "
            "sign in again, so the credentialed work cannot be done. Stop testing now: the "
            "root agent calls finish_scan and reports this as blocked. Tell the root agent if "
            "you are not it."
        )
    return json.dumps({"success": True, **result})


@function_tool(timeout=30)
async def handoff_resources(
    ctx: RunContextWrapper, names: list[str], to_agent: str, state_note: str = ""
) -> str:
    """Pass leases you hold straight to another agent, without the queue.

    Use it when another agent continues your work in the same signed-in state.
    Tell that agent (send_message_to_agent) what it now holds.

    Args:
        names: What to hand over; all must be held by you.
        to_agent: The receiving agent's id from view_agent_graph.
        state_note: What state you are leaving it in.
    """
    context = ctx.context if isinstance(ctx.context, dict) else {}
    statuses = getattr(context.get("coordinator"), "statuses", None)
    if isinstance(statuses, dict) and to_agent not in statuses:
        return _fail(f"Unknown agent {to_agent!r}. Use an agent id from view_agent_graph.")
    try:
        moved = registry.handoff(_agent_id(ctx), names, to_agent, state_note)
    except registry.LeaseError as exc:
        return _fail(str(exc))
    return json.dumps({"success": True, "handed_off": moved, "to_agent": to_agent})


@function_tool(timeout=30)
async def get_credentials(ctx: RunContextWrapper, identity: str) -> str:
    """Return the sign-in details of a password identity you hold a lease on.

    Use them only to sign in on the target. Never put the password in a note,
    a report, a todo or a message to another agent.

    Args:
        identity: The identity name.
    """
    spec = registry.identity(identity)
    if spec is None:
        return _fail(f"Unknown identity {identity!r}.")
    try:
        registry.require(_agent_id(ctx), identity)
    except registry.LeaseError as exc:
        return _fail(str(exc))
    auth = spec.get("auth") or {}
    if auth.get("method") != "password":
        return _fail(
            f"Identity {identity!r} signs in by {auth.get('method')!r}, not a password. "
            "Use its browser or gateway resource."
        )
    secret = os.environ.get(str(auth.get("secret_env") or ""))
    if secret is None:
        return _fail(f"Environment variable {auth.get('secret_env')!r} is not set on the host.")
    artifact_secrets.register(secret)  # whatever the agent does with it, no artifact carries it
    return json.dumps(
        {
            "identity": identity,
            "username": auth.get("username"),
            "password": secret,
            "login_url": auth.get("login_url"),
            "mfa_method": auth.get("mfa_method"),
            "notes": spec.get("notes"),
            "poc_contract": _poc_contract(identity),
        }
    )


@function_tool(timeout=30, strict_mode=False)
async def store_session(
    ctx: RunContextWrapper,
    identity: str,
    session: Any,
    expires_in_minutes: float | None = None,
    source: str = "",
) -> str:
    """Save session material (cookies, bearer token, CSRF token) you took for an
    identity you hold, so scripts and later holders can reuse it without signing
    in again. Replaces the previous one. Kept in memory for this run only.

    Session tokens stand in for the account's credentials: only the agent
    holding the identity's lease may read or use them.

    Args:
        identity: The identity the session belongs to.
        session: The material, e.g. {"cookies": {"sid": "..."}, "headers":
            {"Authorization": "Bearer ..."}}.
        expires_in_minutes: When it stops working, if you know (token lifetime, cookie
            expiry). Leave out if unknown.
        source: Where it came from, e.g. "browser-alice cookies" or "login as bob".
    """
    artifact_secrets.register_leaves(session)
    try:
        stored = registry.store_session(
            _agent_id(ctx), identity, session, expires_in_minutes, source
        )
    except registry.LeaseError as exc:
        return _fail(str(exc))
    _record_preflight()
    return json.dumps(stored)


@function_tool(timeout=30)
async def get_session(ctx: RunContextWrapper, identity: str) -> str:
    """Return the stored session of an identity you hold, or how to renew it.

    Before trusting a test result, prove the session is alive in the same run: a
    request only a signed-in user gets must succeed. A sign-in page returned with
    200 is a dead session, not a finding. When it is dead call invalidate_session.

    Args:
        identity: The identity name.
    """
    try:
        found = registry.get_session(_agent_id(ctx), identity)
    except registry.LeaseError as exc:
        return _fail(str(exc))
    return json.dumps({**found, "poc_contract": _poc_contract(identity)})


@function_tool(timeout=30)
async def invalidate_session(ctx: RunContextWrapper, identity: str, reason: str) -> str:
    """Mark an identity's stored session as dead (expired, signed out, revoked,
    rejected by the target) so nobody reuses it. Returns the steps to get a new
    one. You must hold the identity.

    Args:
        identity: The identity name.
        reason: What you saw, e.g. "401 on /api/me" or "redirected to /login".
    """
    try:
        result = registry.invalidate_session(_agent_id(ctx), identity, reason)
    except registry.LeaseError as exc:
        return _fail(str(exc))
    _record_preflight()
    return json.dumps(result)


def _api_call(api: dict[str, Any], request: dict[str, Any]) -> dict[str, Any]:
    method = str(request.get("method") or "GET").upper()
    path = str(request.get("path") or "/")
    if method not in _HTTP_METHODS:
        raise registry.LeaseError(f"Unsupported method {method!r}.")
    # The declared headers carry the API's token, so the request can only go to the
    # declared base URL: a relative path, and no redirects followed.
    if not path.startswith("/") or path.startswith("//") or "://" in path.split("?", 1)[0]:
        raise registry.LeaseError("'path' must be a path on the resource's API, starting with '/'.")
    secrets: list[str] = []
    headers = {str(k): str(v) for k, v in (request.get("headers") or {}).items()}
    headers.update({k: _expand(str(v), secrets) for k, v in (api.get("headers") or {}).items()})
    body = request.get("json")
    if api.get("fixed_json"):
        # Fields the run config pins (e.g. which browser profile) win over the agent's.
        body = {**(body if isinstance(body, dict) else {}), **api["fixed_json"]}
    response = requests.request(
        method,
        str(api["base_url"]).rstrip("/") + path,
        params=request.get("query") or None,
        headers=headers,
        json=body,
        data=request.get("body") if body is None else None,
        timeout=float(api.get("timeout_seconds") or _DEFAULT_TIMEOUT_SECONDS),
        allow_redirects=False,
    )
    return {
        "status": response.status_code,
        "content_type": response.headers.get("content-type"),
        "location": response.headers.get("location"),
        "body": _scrub(response.text, secrets),
    }


async def _command_call(spec: dict[str, Any], request: dict[str, Any]) -> dict[str, Any]:
    args = request.get("args") or []
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise registry.LeaseError("'args' must be a list of strings.")
    stdin = request.get("stdin")
    process = await asyncio.create_subprocess_exec(
        *spec["via"]["command"],
        *args,
        stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    timeout = float(spec["via"].get("timeout_seconds") or _DEFAULT_TIMEOUT_SECONDS)
    try:
        out, err = await asyncio.wait_for(
            process.communicate(str(stdin).encode() if stdin is not None else None), timeout
        )
    except TimeoutError:
        process.kill()
        await process.wait()
        raise registry.LeaseError(f"The command did not finish in {timeout:.0f}s.") from None
    return {
        "exit_code": process.returncode,
        "stdout": out.decode(errors="replace")[:_MAX_OUTPUT_CHARS],
        "stderr": err.decode(errors="replace")[:_MAX_OUTPUT_CHARS],
    }


@guard_function_tool
@function_tool(timeout=180, strict_mode=False)
async def call_resource(  # noqa: PLR0911
    ctx: RunContextWrapper, name: str, request: Any = None
) -> str:
    """Use a leased resource that is reached by an HTTP API or a host command.

    (A resource reached by MCP is used with call_mcp instead.) The call is made
    from the host; credentials the run config declares for the resource are
    added there and never shown to you.

    Args:
        name: The resource name from list_resources. You must hold its lease.
        request: For an API resource: {"method": "POST", "path": "/api/tools/navigate",
            "query": {...}, "headers": {...}, "json": {...}} (or "body" for raw text).
            "path" is relative to the resource's base URL. For a command resource:
            {"args": ["navigate", "https://..."], "stdin": "..."}; the args are appended
            to the declared command.
    """
    spec = registry.resource(name)
    if spec is None:
        return _fail(f"Unknown resource {name!r}. Call list_resources.")
    if isinstance(request, str):
        try:
            request = json.loads(request.strip() or "{}")
        except json.JSONDecodeError:
            return _fail("'request' must be a JSON object.")
    if request is not None and not isinstance(request, dict):
        return _fail("'request' must be a JSON object.")
    request = request or {}
    try:
        registry.require(_agent_id(ctx), name)
        via = spec["via"]
        if "mcp" in via:
            return _fail(
                f"Resource {name!r} is reached through MCP connection {via['mcp']!r}: use "
                f"call_mcp with arguments {json.dumps(via.get('match') or {})}."
            )
        if "api" in via:
            result = await asyncio.to_thread(_api_call, via["api"], request)
        else:
            result = await _command_call(spec, request)
    except registry.LeaseError as exc:
        return _fail(str(exc))
    except (requests.RequestException, OSError) as exc:
        return _fail(f"{type(exc).__name__}: {exc}")
    return json.dumps(result)


RESOURCE_TOOLS = (
    list_resources,
    acquire_resources,
    release_resources,
    handoff_resources,
    get_credentials,
    store_session,
    get_session,
    invalidate_session,
    report_resource_health,
    call_resource,
)
