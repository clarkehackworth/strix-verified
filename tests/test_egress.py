"""The egress allowlist: what is generated, when the run is refused, and the capability."""

from __future__ import annotations

import asyncio
import inspect
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

from strix.config import loader
from strix.core.scope_guard import host_in_scope
from strix.runtime import backends, egress, session_manager
from strix.runtime.docker_client import dropped_capabilities, sandbox_capabilities


DESTINATIONS = ["Shop.Example.com", "10.0.0.0/24", "::1", "bad host;rm -rf /", "203.0.113.9"]


def _chains(rules: list[list[str]]) -> tuple[list[list[str]], list[list[str]]]:
    v4 = [rule[1:] for rule in rules if rule[0] == "iptables"]
    v6 = [rule[1:] for rule in rules if rule[0] == "ip6tables"]
    return v4, v6


def _index(chain: list[list[str]], *needle: str) -> int:
    """Position of the first rule containing ``needle`` as consecutive arguments."""
    for position, rule in enumerate(chain):
        if any(tuple(rule[i : i + len(needle)]) == needle for i in range(len(rule))):
            return position
    raise AssertionError(f"no rule with {needle}")


def test_names_go_to_the_set_and_addresses_to_direct_rules() -> None:
    v4, v6 = _chains(egress.egress_rules(DESTINATIONS))

    direct = [rule[rule.index("-d") + 1] for rule in v4 if "-d" in rule and "owner" not in rule]
    assert direct == ["10.0.0.0/24", "203.0.113.9"]  # no hostname, and no unusable entry
    assert [r[r.index("-d") + 1] for r in v6 if "-d" in r and "owner" not in r] == ["::1"]
    assert [
        "-A",
        "STRIX_EGRESS_NEW",
        *("-m", "set", "--match-set", "strix_egress4", "dst", "-j", "ACCEPT"),
    ] in v4
    assert [
        "-A",
        "STRIX_EGRESS_NEW",
        *("-m", "set", "--match-set", "strix_egress6", "dst", "-j", "ACCEPT"),
    ] in v6
    assert egress.domains(DESTINATIONS) == ["shop.example.com"]
    # Only addresses: no set to match, so no set rule.
    assert not any("set" in rule for rule in egress.egress_rules(["10.0.0.1"]))


def test_chain_is_filled_before_it_is_hooked_and_reject_is_last() -> None:
    for chain in _chains(egress.egress_rules(DESTINATIONS, {"shop.example.com": 5})):
        assert chain[2] == ["-A", "STRIX_EGRESS_NEW", "-o", "lo", "-j", "ACCEPT"]  # Caido, DNS
        assert "ESTABLISHED,RELATED" in chain[3]  # replies to the host's connections
        hook = chain.index(["-I", "OUTPUT", "1", "-j", "STRIX_EGRESS_NEW"])
        reject = chain.index(["-A", "STRIX_EGRESS_NEW", "-j", "REJECT"])
        appends = [i for i, rule in enumerate(chain) if rule[0] == "-A"]
        assert max(appends) == reject < hook
        # The old chain goes only once the new one is in force, then the name moves.
        assert chain[hook + 1 :] == [
            ["-D", "OUTPUT", "-j", egress.CHAIN],
            ["-F", egress.CHAIN],
            ["-X", egress.CHAIN],
            ["-E", "STRIX_EGRESS_NEW", egress.CHAIN],
        ]
        # A ceiling rejects before the accept that would let the connection through.
        ceiling = _index(chain, "--hashlimit-above")
        assert ceiling < min(i for i in appends if "set" in chain[i] and "ACCEPT" in chain[i])


def test_dns_leaves_only_from_the_forwarder_to_the_original_resolvers() -> None:
    v4, _ = _chains(egress.egress_rules(["shop.example.com"]))
    dns = [rule for rule in v4 if "53" in rule]

    assert [rule[rule.index("-p") + 1] for rule in dns] == ["udp", "tcp"]
    for rule in dns:
        assert rule[rule.index("-d") + 1] == egress.UPSTREAM
        assert rule[rule.index("--uid-owner") + 1] == egress.DNS_USER
    script = egress.rules_script(["shop.example.com"])
    assert 'for server in $upstream4; do iptables -A STRIX_EGRESS_NEW -d "$server" -p udp' in script
    assert (
        'for server in $upstream6; do ip6tables -A STRIX_EGRESS_NEW -d "$server" -p tcp' in script
    )
    assert egress.UPSTREAM not in script


def test_rate_ceiling_is_per_target_on_new_connections() -> None:
    destinations = ["shop.example.com", "api.shop.example.com", "cdn.example.net", "203.0.113.9"]
    rates = {"shop.example.com": 5, "203.0.113.9": 0.5, "unlisted.example.org": 9, "cdn.x": 0}

    # A host below a limited host shares its number; an unrelated host has none.
    assert egress.connection_limits(destinations, rates) == {
        "shop.example.com": 5.0,
        "api.shop.example.com": 5.0,
        "203.0.113.9": 0.5,
    }
    v4, v6 = _chains(egress.egress_rules(destinations, rates))
    limits = [rule for rule in v4 if "hashlimit" in rule]
    assert len(limits) == 3
    for rule in limits:
        assert rule[rule.index("--ctstate") + 1] == "NEW"
        assert rule[-2:] == ["-j", "REJECT"]
        assert "--hashlimit-mode" not in rule  # one bucket per rule: per target, not per address
    assert limits[0][2:6] == ["-m", "set", "--match-set", "strix_rate0_4"]
    assert limits[0][limits[0].index("--hashlimit-above") + 1 :][:3] == [
        "5/second",
        "--hashlimit-burst",
        "5",
    ]
    assert limits[2][2:4] == ["-d", "203.0.113.9"]
    assert limits[2][limits[2].index("--hashlimit-above") + 1] == "30/minute"
    assert len([rule for rule in v6 if "hashlimit" in rule]) == 2  # the address is IPv4 only
    assert egress.set_names(destinations, rates) == ["strix_egress", "strix_rate0_", "strix_rate1_"]
    assert not [rule for rule in egress.egress_rules(destinations) if "hashlimit" in rule]


def test_forwarder_records_the_declared_host_and_below_never_the_parent() -> None:
    config = egress.forwarder_config(
        ["app.example.com", "10.0.0.1", "host.docker.internal"], {"app.example.com": 2}
    )

    lines = config.splitlines()
    assert "ipset=/app.example.com/strix_egress4,strix_egress6,strix_rate0_4,strix_rate0_6" in lines
    assert "ipset=/host.docker.internal/strix_egress4,strix_egress6" in lines
    assert not any(line.startswith("ipset=/example.com/") for line in lines)
    assert not any("10.0.0.1" in line for line in lines)
    # /etc/hosts is writable by root in the container; it must not feed the set.
    assert {"no-hosts", "no-poll", "listen-address=127.0.0.1", "user=dnsmasq"} <= set(lines)
    # The same rule the scope guard applies to a tool's request.
    allowed = frozenset({"app.example.com"})
    assert host_in_scope("x.app.example.com", allowed)
    assert not host_in_scope("example.com", allowed)


def test_script_is_valid_shell_and_does_things_in_a_safe_order() -> None:
    script = egress.rules_script(DESTINATIONS, {"shop.example.com": 3})

    subprocess.run(["sh", "-n"], input=script.encode(), check=True)  # noqa: S607
    order = [
        "is not installed in the sandbox image",
        "ipset create -exist strix_egress4 hash:ip family inet ",
        "dnsmasq --conf-file=",
        "} > /etc/resolv.conf",
        "iptables -N STRIX_EGRESS_NEW",
        "iptables -I OUTPUT 1 -j STRIX_EGRESS_NEW",
        "ip6tables -I OUTPUT 1 -j STRIX_EGRESS_NEW",
    ]
    positions = [script.index(step) for step in order]
    assert positions == sorted(positions)
    assert "rm -rf" not in script
    # IPv4 failing is a failure; IPv6 failing is one only where there is an IPv6 stack.
    assert "\n) || exit 1\n" in script
    assert "[ -e /proc/net/if_inet6 ] &&" in script
    assert script == egress.rules_script(DESTINATIONS, {"shop.example.com": 3})


class _Container:
    def __init__(self, exit_code: int, stdout: bytes, stderr: bytes = b"") -> None:
        self.result = (exit_code, (stdout, stderr))
        self.calls: list[dict[str, Any]] = []

    def exec_run(self, command: list[str], **kwargs: Any) -> Any:
        self.calls.append({"command": command, **kwargs})
        return self.result


def _docker_session(container: _Container) -> Any:
    return SimpleNamespace(_inner=SimpleNamespace(_container=container))


def test_apply_uses_a_privileged_exec_and_reports_tamper_resistance() -> None:
    container = _Container(0, b"NET_ADMIN absent\nSKIPPED ipv6\n")
    record = asyncio.run(
        egress.apply(_docker_session(container), ["shop.example.com"], {"shop.example.com": 4})
    )

    [call] = container.calls
    assert (call["privileged"], call["user"]) == (True, "root")
    assert call["command"][:2] == ["sh", "-c"]
    assert record == {
        "enabled": True,
        "applied": True,
        "allowed": ["shop.example.com"],
        "tamper_resistant": True,
        "skipped": ["ipv6"],
        "connection_rate_limits": {"shop.example.com": 4.0},
    }
    # A reused sandbox that still holds the capability: same rules, said plainly.
    reused = _Container(0, b"NET_ADMIN present\n")
    record = asyncio.run(egress.apply(_docker_session(reused), ["shop.example.com"]))
    assert (record["applied"], record["tamper_resistant"]) == (True, False)


def test_apply_refuses_to_start_when_the_rules_cannot_be_loaded() -> None:
    failed = _Container(1, b"NET_ADMIN absent\n", b"the DNS forwarder did not start: port in use")
    with pytest.raises(egress.EgressError) as refusal:
        asyncio.run(egress.apply(_docker_session(failed), ["shop.example.com"]))
    assert "the DNS forwarder did not start" in str(refusal.value)
    assert "STRIX_EGRESS_ALLOWLIST=0" in str(refusal.value)

    class _Broken:
        def exec_run(self, *_args: Any, **_kwargs: Any) -> Any:
            raise OSError("docker daemon went away")

    with pytest.raises(egress.EgressError, match="docker daemon went away"):
        asyncio.run(egress.apply(_docker_session(_Broken()), ["shop.example.com"]))  # type: ignore[arg-type]


def test_capability_follows_the_allowlist_decision(monkeypatch: pytest.MonkeyPatch) -> None:
    assert sandbox_capabilities(net_admin=True) == ("NET_ADMIN", "NET_RAW")
    # Under the allowlist neither is granted, and Docker's default NET_RAW is taken away:
    # a packet socket would send around the rules.
    assert sandbox_capabilities(net_admin=False) == ()
    assert dropped_capabilities(net_admin=False) == ("NET_RAW",)
    assert dropped_capabilities(net_admin=True) == ()
    assert "net_admin" in inspect.signature(backends.get_backend("docker")).parameters

    seen: list[dict[str, Any]] = []

    async def docker_like(*, net_admin: bool = True, **_options: Any) -> Any:
        seen.append({"net_admin": net_admin})
        raise RuntimeError("stop here")

    async def older(*, image: str, manifest: Any, exposed_ports: Any, bind_mounts: Any) -> Any:
        seen.append({"older": True, "options": (image, manifest, exposed_ports, bind_mounts)})
        raise RuntimeError("stop here")

    restricted, local = [{"restricted": True}], [{"restricted": False}]
    cases = [(None, restricted, False), (None, local, True), ("0", restricted, True)]
    for setting, environments, expected in cases:
        if setting is None:
            monkeypatch.delenv("STRIX_EGRESS_ALLOWLIST", raising=False)
        else:
            monkeypatch.setenv("STRIX_EGRESS_ALLOWLIST", setting)
        monkeypatch.setattr(loader, "_cached", None)
        monkeypatch.setattr(session_manager, "get_backend", lambda _name: docker_like)
        with pytest.raises(RuntimeError, match="stop here"):
            asyncio.run(
                session_manager.create_or_reuse(
                    f"egress-cap-{setting}-{expected}",
                    image="img",
                    local_sources=[],
                    net_admin=not egress.enabled(environments),
                )
            )
        assert seen[-1] == {"net_admin": expected}
    # A registered backend that predates the option is not handed it.
    monkeypatch.setattr(session_manager, "get_backend", lambda _name: older)
    with pytest.raises(RuntimeError, match="stop here"):
        asyncio.run(
            session_manager.create_or_reuse(
                "egress-cap-older", image="img", local_sources=[], net_admin=False
            )
        )
    assert seen[-1]["older"] is True
