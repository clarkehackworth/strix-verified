"""Host allowlist derived from the authorized targets.

The scope prompt used to be the only thing keeping traffic on target. This
turns the target list into hosts that tools check before acting. It covers the
tools Strix routes itself (proxy replays, filed reports). Raw shell traffic is
not filtered here; ``audit_proxy_hosts`` reports it after the fact.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Any
from urllib.parse import urlsplit


# Local services an agent starts from the source tree, and the host gateway.
# These are hostnames compared against request URLs; nothing binds to them.
_ALWAYS_ALLOWED = frozenset(
    {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}  # nosec B104
)
_HOST_TARGET_TYPES = frozenset({"web_application", "ip_address"})


def host_of(value: str | None) -> str | None:
    """Return the lowercase host in a URL or bare host[:port], or ``None``."""
    text = (value or "").strip()
    if not text:
        return None
    if "://" not in text:
        text = f"//{text}"
    try:
        host = urlsplit(text).hostname
    except ValueError:
        return None
    return host.lower().rstrip(".") if host else None


def allowed_hosts(authorized_targets: list[dict[str, Any]], extra: list[str]) -> frozenset[str]:
    """Hosts of the URL/IP targets plus ``extra``; each also covers its subdomains."""
    hosts = {h for h in (host_of(e) for e in extra) if h}
    for target in authorized_targets:
        if target.get("type") in _HOST_TARGET_TYPES:
            host = host_of(str(target.get("value") or ""))
            if host:
                hosts.add(host)
    return frozenset(hosts)


def host_in_scope(host: str | None, allowed: frozenset[str]) -> bool:
    if not host:
        return True  # nothing to check: a path, a file, or no network target
    host = host.lower().rstrip(".")
    if host in _ALWAYS_ALLOWED:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return any(host == h or host.endswith(f".{h}") for h in allowed)
    return ip.is_loopback or host in allowed


def scope_error(
    ctx_inner: dict[str, Any], *values: str | None, action: str = "act on"
) -> str | None:
    """Return a refusal when scope is enforced and any value names an outside host."""
    allowed = ctx_inner.get("scope_hosts")
    if allowed is None:  # enforcement off for this run
        return None
    # An authorized target named verbatim (a repository URL as a code finding's
    # target) is in scope even though its host is not a network target.
    exempt = tuple(ctx_inner.get("scope_target_values") or ())
    for value in values:
        if value and exempt and value.strip().startswith(exempt):
            continue
        host = host_of(value)
        if host and "://" in (value or "") and not host_in_scope(host, allowed):
            return (
                f"Refused to {action} {host}: it is outside the authorized targets "
                f"({', '.join(sorted(allowed)) or 'local services only'}). Only the user can "
                "widen scope (STRIX_SCOPE_EXTRA_HOSTS)."
            )
    return None


def audit_proxy_hosts(hosts: list[str], allowed: frozenset[str]) -> list[str]:
    """Hosts seen in proxy traffic that fall outside scope, sorted."""
    return sorted({h for h in (host_of(x) for x in hosts) if h and not host_in_scope(h, allowed)})


# host -> when the next request to it may leave (monotonic seconds).
_next_send: dict[str, float] = {}


async def throttle(ctx_inner: dict[str, Any], url: str | None) -> float:
    """Hold a request Strix sends itself to the environment's ``max_requests_per_second``.

    ``rate_limits`` (host -> requests per second) comes from the run config's
    ``safety`` block. Returns the seconds waited. Traffic an agent sends from
    its shell does not pass here; the limit is also stated in its scope.
    """
    host = host_of(url)
    rate = (ctx_inner.get("rate_limits") or {}).get(host or "")
    if not host or not rate or rate <= 0:
        return 0.0
    now = time.monotonic()
    # Claimed before sleeping, so concurrent agents queue instead of leaving together.
    send_at = max(now, _next_send.get(host, 0.0))
    _next_send[host] = send_at + 1.0 / float(rate)
    wait = send_at - now
    if wait > 0:
        await asyncio.sleep(wait)
    return wait
