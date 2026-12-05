"""Lease registry: accounts, browsers and the sessions taken from them."""

from __future__ import annotations

import json
import sys
from typing import Any

import pytest
from agents.tool_context import ToolContext

from strix.tools.resources import registry, tools


CONFIG: dict[str, Any] = {
    "identities": [
        {
            "name": "alice",
            "role": "user",
            "auth": {"method": "browser_session"},
            "allow_session_handoff": True,
        },
        {
            "name": "bob",
            "auth": {"method": "password", "username": "bob@x.test", "secret_env": "BOB_PW"},
        },
        {"name": "svc", "concurrency": "shared", "auth": {"method": "gateway"}},
    ],
    "resources": [
        {
            "name": "browser-alice",
            "identity": "alice",
            "via": {"mcp": "bp", "match": {"profile": "alice"}, "unguarded_tools": ["policy"]},
        },
        {"name": "browser-clean", "via": {"mcp": "bp", "match": {"profile": "clean"}}},
        {
            "name": "cli",
            "via": {"command": [sys.executable, "-c", "import sys; print(sys.argv[1:])"]},
        },
        {
            "name": "api",
            "via": {
                "api": {
                    "base_url": "http://gw.test",
                    "headers": {"Authorization": "Bearer ${GW_TOKEN}"},
                    "fixed_json": {"profile": "alice"},
                }
            },
        },
    ],
}


@pytest.fixture(autouse=True)
def _registry(monkeypatch: pytest.MonkeyPatch) -> Any:
    clock = [1000.0]
    monkeypatch.setattr(registry, "_now", lambda: clock[0])
    assert registry.validate(CONFIG) == []
    registry.configure(CONFIG)
    yield clock
    registry.configure(None)


def _ctx(agent_id: str) -> ToolContext[dict[str, Any]]:
    return ToolContext(
        context={"agent_id": agent_id}, tool_name="t", tool_call_id="c", tool_arguments="{}"
    )


async def _call(tool: Any, agent_id: str, **args: Any) -> Any:
    return json.loads(await tool.on_invoke_tool(_ctx(agent_id), json.dumps(args)))


def test_browser_lease_locks_its_account_and_is_all_or_nothing() -> None:
    assert registry.acquire("a1", ["browser-alice"], "idor")["leases"] == ["browser-alice", "alice"]
    # a2 wants alice and bob together: alice is busy, so bob is not taken either.
    queued = registry.acquire("a2", ["alice", "bob"], "x")
    assert queued["status"] == "queued"
    assert queued["held_by"] == {"alice": "a1"}
    assert not registry.holds("a2", "bob")
    # a3 arrives later for bob alone and must wait behind a2's ticket.
    assert registry.acquire("a3", ["bob"], "y")["status"] == "queued"
    registry.release("a1", ["alice"], "left on /orders")  # also frees browser-alice
    granted = registry.acquire("a2", ["alice", "bob"], "x")
    assert granted["status"] == "granted"
    assert granted["left_by_previous_holder"] == {"alice": "left on /orders"}
    assert not registry.holds("a1", "browser-alice")


def test_expiry_stop_and_handoff(_registry: list[float]) -> None:
    registry.acquire("a1", ["bob"], "p", ttl_minutes=1)
    _registry[0] += 61
    assert not registry.holds("a1", "bob")
    registry.acquire("a1", ["bob", "browser-clean"], "p")
    assert registry.handoff("a1", ["bob"], "a2") == ["bob"]
    assert registry.holds("a2", "bob")
    registry.release_all("a1")
    assert registry.acquire("a3", ["browser-clean"], "p")["status"] == "granted"
    with pytest.raises(registry.LeaseError):
        registry.handoff("a1", ["bob"], "a3")


def test_deadlock_is_named() -> None:
    registry.acquire("a1", ["alice"], "p")
    registry.acquire("a2", ["bob"], "p")
    registry.acquire("a1", ["alice", "bob"], "p")
    assert "deadlock" in registry.acquire("a2", ["alice", "bob"], "p")


def test_mcp_calls_need_the_matching_lease() -> None:
    check = registry.check_mcp_call
    assert check("a1", "other", "t", {}) is None  # unguarded connection
    assert check("a1", "bp", "policy", {}) is None  # declared lease-free tool
    assert "do not hold" in (check("a1", "bp", "nav", {"profile": "alice"}) or "")
    registry.acquire("a1", ["browser-alice"], "p")
    assert check("a1", "bp", "nav", {"profile": "alice", "url": "u"}) is None
    assert "do not hold" in (check("a1", "bp", "nav", {"profile": "clean"}) or "")
    # No profile argument could land on someone else's browser: refused.
    assert "select none" in (check("a1", "bp", "nav", {}) or "")
    assert "do not hold" in (check("a2", "bp", "nav", {"profile": "alice"}) or "")


def test_session_tokens_follow_the_identity_lease(_registry: list[float]) -> None:
    with pytest.raises(registry.LeaseError):
        registry.store_session("a1", "alice", {"sid": "1"})
    registry.acquire("a1", ["alice"], "p", ttl_minutes=120)
    registry.store_session("a1", "alice", {"sid": "1"}, expires_in_minutes=15, source="browser")
    assert registry.get_session("a1", "alice")["session"] == {"sid": "1"}
    with pytest.raises(registry.LeaseError):
        registry.get_session("a2", "alice")
    _registry[0] += 16 * 60
    expired = registry.get_session("a1", "alice")
    assert expired["status"] == "expired"
    assert "browser-alice" in expired["renew"][0]
    assert registry.store_session("a1", "alice", {"sid": "2"})["generation"] == 2
    assert registry.invalidate_session("a1", "alice", "401")["status"] == "invalid"
    assert registry.get_session("a1", "alice")["status"] == "invalid"
    # The session stays with the account: the next holder sees its state.
    registry.release("a1", ["alice"])
    assert registry.acquire("a2", ["alice"], "p")["sessions"] == {"alice": "invalid"}
    # bob never opted in to handing his session out.
    registry.acquire("a2", ["bob"], "p")
    with pytest.raises(registry.LeaseError, match="allow_session_handoff"):
        registry.store_session("a2", "bob", {"sid": "9"})


def test_validation_rejects_inline_secrets_and_bad_via() -> None:
    bad = {
        "identities": [{"name": "a", "auth": {"method": "password", "password": "hunter2"}}],
        "resources": [
            {"name": "a", "via": {"mcp": "x"}},
            {"name": "r", "via": {"mcp": "x", "api": {}}, "identity": "nobody"},
        ],
    }
    problems = " ".join(registry.validate(bad))
    for expected in (
        "used twice",
        "secret_env",
        "exactly one",
    ):
        assert expected in problems


async def test_tools_credentials_command_and_api(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BOB_PW", "s3cret")
    monkeypatch.setenv("GW_TOKEN", "tok-123")
    assert (await _call(tools.get_credentials, "a1", identity="bob"))["success"] is False
    await _call(tools.acquire_resources, "a1", names=["bob", "cli", "api"], purpose="p")
    assert (await _call(tools.get_credentials, "a1", identity="bob"))["password"] == "s3cret"  # noqa: S105

    out = await _call(tools.call_resource, "a1", name="cli", request={"args": ["go", "x; rm"]})
    assert out["exit_code"] == 0
    assert "['go', 'x; rm']" in out["stdout"]  # appended as argv, never through a shell
    assert (await _call(tools.call_resource, "a2", name="cli", request={}))["success"] is False

    sent: dict[str, Any] = {}

    class _Response:
        status_code = 200
        headers = {"content-type": "text/plain"}  # noqa: RUF012
        text = "echo tok-123"

    def fake_request(method: str, url: str, **kwargs: Any) -> _Response:
        sent.update(method=method, url=url, **kwargs)
        return _Response()

    monkeypatch.setattr(tools.requests, "request", fake_request)
    out = await _call(
        tools.call_resource,
        "a1",
        name="api",
        request={
            "method": "post",
            "path": "/api/tools/nav",
            "headers": {"Authorization": "mine"},
            "json": {"profile": "bob", "url": "u"},
        },
    )
    assert sent["url"] == "http://gw.test/api/tools/nav"
    assert sent["headers"]["Authorization"] == "Bearer tok-123"  # declared wins
    assert sent["json"] == {"profile": "alice", "url": "u"}  # pinned field wins
    assert sent["allow_redirects"] is False
    assert out["body"] == "echo [redacted]"
    for path in ("http://evil.test/x", "//evil.test/x"):
        refused = await _call(tools.call_resource, "a1", name="api", request={"path": path})
        assert refused["success"] is False
