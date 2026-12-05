"""Coverage and phase gates for credentialed testing and for practice claims."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.core import phases
from strix.report import class_seeds
from strix.report import endpoints as inventory
from strix.report import state as report_state
from strix.report.coverage import practice_recheck_gaps
from strix.tools.coverage.tools import (
    _record_impl,
    _update_impl,
    get_coverage_entries,
    hydrate_coverage_from_disk,
)
from strix.tools.endpoints.tools import get_endpoints, hydrate_endpoints_from_disk
from strix.tools.phases.tools import _identity_facts, _preflight_facts
from strix.tools.resources import registry
from strix.tools.resources import tools as resource_tools


if TYPE_CHECKING:
    from pathlib import Path


def _identity(name: str, role: str, tenant: str | None = None, **extra: Any) -> dict[str, Any]:
    spec = {"name": name, "role": role, "auth": {"method": "browser_session"}, **extra}
    return {**spec, "tenant": tenant} if tenant else spec


CONFIG: dict[str, Any] = {
    "identities": [
        _identity("alice", "member", "acme", required=True),
        _identity("bob", "member", "globex"),
        _identity("carol", "admin", "acme"),
    ],
    "resources": [
        {
            "name": "browser-alice",
            "identity": "alice",
            "via": {"mcp": "chrome"},
            "proxy_marker": {"header": "X-PwnFox-Color", "value": "blue"},
        }
    ],
}
ENDPOINTS = [
    {"id": "EP-0001", "method": "GET", "path": "/api/orders/:id", "auth": "bearer token"},
    {"id": "EP-0002", "method": "GET", "path": "/api/health", "auth": "none"},
]


@pytest.fixture(autouse=True)
def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    assert registry.validate(CONFIG) == []
    registry.configure(CONFIG)
    hydrate_coverage_from_disk(tmp_path)
    hydrate_endpoints_from_disk(tmp_path)
    state = SimpleNamespace(run_record={"scan_mode": "standard"}, vulnerability_reports=[], saves=0)
    state.save_run_data = lambda: setattr(state, "saves", state.saves + 1)
    monkeypatch.setattr(report_state, "_global_report_state", state)
    phases.init_phases([], 0.0)
    yield state
    registry.configure(None)
    phases._state.clear()


async def _call(tool: Any, agent_id: str, **args: Any) -> Any:
    ctx: ToolContext[dict[str, Any]] = ToolContext(
        context={"agent_id": agent_id, "scope_target_values": ("https://app.example",)},
        tool_name="t",
        tool_call_id="c",
        tool_arguments="{}",
    )
    return json.loads(await tool.on_invoke_tool(ctx, json.dumps(args)))


def _lease_all(agent_id: str = "a1") -> None:
    assert registry.acquire(agent_id, ["browser-alice", "bob", "carol"], "t")["status"] == "granted"


# --- preflight ------------------------------------------------------------------


def test_validation_of_required_and_proxy_marker() -> None:
    bad = {
        "identities": [_identity("x", "member", required="yes")],
        "resources": [
            {"name": "b", "via": {"mcp": "chrome"}, "proxy_marker": {"header": "x-color"}}
        ],
    }
    problems = " ".join(registry.validate(bad))
    assert "'required' must be true or false" in problems
    assert "'proxy_marker'" in problems
    assert registry.roster()["resources"][0]["proxy_marker"]["value"] == "blue"
    assert registry.identity_for_marker({"x-pwnfox-color": "blue"}) == "alice"
    assert registry.identity_for_marker({"x-pwnfox-color": "red"}) is None


async def test_first_gate_is_refused_until_everything_is_checked(_run: Any) -> None:
    facts = {"notes": 1, **_preflight_facts(_run)}
    assert facts["preflight_unchecked"] == ["alice", "bob", "carol", "browser-alice"]
    refused = phases.advance(facts, "mapped", 0.0)
    assert not refused["success"]
    assert "report_resource_health" in refused["unmet"][0]

    # The caller must hold the lease, and say what it saw.
    denied = await _call(
        resource_tools.report_resource_health, "a1", name="bob", status="ready", evidence="x"
    )
    assert not denied["success"]
    _lease_all()
    for name in ("alice", "bob", "carol", "browser-alice"):
        done = await _call(
            resource_tools.report_resource_health,
            "a1",
            name=name,
            status="ready",
            evidence="GET /api/me returned the declared user",
        )
        assert done["success"], done
        assert "fatal" not in done
    assert _run.run_record["preflight"]["bob"]["status"] == "ready"
    assert _run.run_record["preflight"]["bob"]["at"]
    assert {i["health"] for i in registry.roster()["identities"]} == {"ready"}

    facts = {"notes": 1, **_preflight_facts(_run)}
    assert phases.advance(facts, "mapped", 0.0)["success"]
    # Past the first phase a new unchecked entry no longer holds a gate.
    registry.configure(CONFIG)
    assert phases.preflight_failures(_preflight_facts(_run)) == []


async def test_required_identity_not_ready_ends_a_headless_run(_run: Any) -> None:
    _lease_all()
    # Not required: recorded, not fatal.
    bob = await _call(
        resource_tools.report_resource_health,
        "a1",
        name="bob",
        status="unreachable",
        evidence="connection refused",
    )
    assert "fatal" not in bob
    alice = await _call(
        resource_tools.report_resource_health,
        "a1",
        name="alice",
        status="signed_out",
        evidence="redirected to /login",
    )
    assert "finish_scan" in alice["fatal"]
    assert _run.run_record["preflight"]["alice"]["status"] == "signed_out"
    assert "alice" in _run.run_record["preflight_failed"][0]

    facts = _preflight_facts(_run)
    refused = phases.advance(facts, "mapped", 0.0)
    assert refused["preflight_failed"]
    assert "alice" in refused["error"]
    # finish_scan is not held by gates over work that can no longer be done.
    assert phases.report_blockers(facts) == []

    # Restored: the failure is withdrawn.
    await _call(
        resource_tools.report_resource_health,
        "a1",
        name="alice",
        status="ready",
        evidence="GET /api/me ok",
    )
    assert "preflight_failed" not in _run.run_record


def test_sessions_move_health_but_an_invalidated_one_is_not_fatal(_run: Any) -> None:
    spec = {**CONFIG, "identities": [{**CONFIG["identities"][0], "allow_session_handoff": True}]}
    spec["resources"] = []
    registry.configure(spec)
    registry.acquire("a1", ["alice"], "t")
    registry.store_session("a1", "alice", {"cookies": {"sid": "1"}}, source="login")
    assert registry.health("alice") == "ready"
    registry.invalidate_session("a1", "alice", "401 on /api/me")
    assert registry.health("alice") == "signed_out"
    assert registry.required_not_ready() == []


async def test_coverage_gate_off_turns_the_preflight_refusal_off(
    _run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_COVERAGE_GATE", "0")
    assert _preflight_facts(_run) == {}


async def test_poc_contract_is_handed_out_with_the_session() -> None:
    registry.acquire("a1", ["alice"], "t")
    got = await _call(resource_tools.get_session, "a1", identity="alice")
    assert not got["success"]  # no handoff allowed for alice: no session, no contract
    spec = {"identities": [{**CONFIG["identities"][1], "allow_session_handoff": True}]}
    registry.configure(spec)
    registry.acquire("a1", ["bob"], "t")
    got = await _call(resource_tools.get_session, "a1", identity="bob")
    assert "STRIX_POC_POSITION: identity:bob" in got["poc_contract"]
    assert "exit 4" in got["poc_contract"]


# --- identity pairs ---------------------------------------------------------------


def test_pairs_per_scan_mode() -> None:
    every = registry.identity_pairs()
    assert every == [
        {"kind": "horizontal", "identities": ["alice", "bob"]},
        {"kind": "vertical", "identities": ["alice", "carol"]},
        {"kind": "vertical", "identities": ["bob", "carol"]},
    ]
    assert registry.required_pairs("quick") == []
    assert registry.required_pairs("standard") == every[:2]
    assert registry.required_pairs("deep") == every

    # Same role, same tenant: not horizontal. No tenant: horizontal only between two locks.
    same = [_identity("a", "member", "acme"), _identity("b", "member", "acme")]
    assert registry.identity_pairs(same) == []
    untenanted = [_identity("a", "member"), _identity("b", "member")]
    assert registry.identity_pairs(untenanted)[0]["kind"] == "horizontal"
    untenanted[1]["concurrency"] = "shared"
    assert registry.identity_pairs(untenanted) == []
    assert registry.required_pairs("deep", [_identity("only", "member")]) == []


def _access_row(**extra: Any) -> dict[str, Any]:
    return {
        "surface": "GET /api/orders/:id",
        "risk_area": "IDOR / object-level authorization",
        "outcome": "no_issue_found",
        **extra,
    }


def _access_gaps(entries: list[dict[str, Any]], pairs: list[dict[str, Any]]) -> list[Any]:
    gaps = inventory.endpoint_gaps(ENDPOINTS, entries, pairs)
    return [g for g in gaps if g["kind"] == "endpoint_access_control_unchecked"]


def test_access_control_gap_needs_two_declared_identities() -> None:
    pairs = registry.required_pairs("standard")
    public = {**_access_row(), "surface": "GET /api/health"}

    # No pairs required: exactly as before.
    assert _access_gaps([_access_row(), public], []) == []

    (gap,) = _access_gaps([_access_row(), public], pairs)
    assert gap["surface"] == "GET /api/orders/:id"  # the public endpoint has no pairs
    assert gap["missing_pairs"] == ["alice+bob (horizontal)", "alice+carol (vertical)"]
    assert "alice+bob (horizontal)" in gap["detail"]

    (gap,) = _access_gaps([_access_row(identities=["alice"]), public], pairs)
    assert len(gap["missing_pairs"]) == 2

    (gap,) = _access_gaps([_access_row(identities=["alice", "bob"]), public], pairs)
    assert gap["missing_pairs"] == ["alice+carol (vertical)"]

    # A pair tested in an earlier revision of the row still counts.
    revised = _access_row(identities=["alice", "carol"], history=[{"identities": ["alice", "bob"]}])
    assert _access_gaps([revised, public], pairs) == []
    # Two revisions never add up to a pair neither tested.
    split = _access_row(identities=["alice"], history=[{"identities": ["bob", "carol"]}])
    assert len(_access_gaps([split, public], pairs)[0]["missing_pairs"]) == 2
    # Blocked is the way out for a pair that cannot be used here.
    assert _access_gaps([_access_row(outcome="blocked"), public], pairs) == []


def test_endpoint_gaps_default_to_the_runs_required_pairs(_run: Any) -> None:
    public = {**_access_row(), "surface": "GET /api/health"}
    assert len(inventory.endpoint_gaps(ENDPOINTS, [_access_row(), public])) == 1
    _run.run_record["scan_mode"] = "quick"
    assert inventory.endpoint_gaps(ENDPOINTS, [_access_row(), public]) == []


def test_record_coverage_identities_must_be_declared_and_leased() -> None:
    row = {
        "surface": "GET /api/orders/:id",
        "risk_area": "IDOR",
        "outcome": "no_issue_found",
        "evidence": "",
        "agent_name": "h",
    }
    unknown = _record_impl(**row, agent_id="a1", identities=["alice", "mallory"])
    assert "mallory" in unknown["errors"][0]
    unleased = _record_impl(**row, agent_id="a1", identities=["alice", "bob"])
    assert "not held a lease" in unleased["errors"][0]

    registry.acquire("a1", ["alice", "bob"], "idor")
    registry.release("a1", ["alice", "bob"])  # released before recording is fine
    done = _record_impl(**row, agent_id="a1", identities=["alice", "bob"])
    assert done["success"]
    assert get_coverage_entries()[0]["identities"] == ["alice", "bob"]

    registry.acquire("a2", ["alice", "carol"], "bfla")
    _update_impl(
        entry_id=done["entry_id"],
        outcome="no_issue_found",
        evidence="",
        agent_id="a2",
        agent_name="h2",
        identities=["alice", "carol"],
    )
    entry = get_coverage_entries()[0]
    assert entry["identities"] == ["alice", "carol"]
    assert entry["history"][0]["identities"] == ["alice", "bob"]


# --- state-change row ---------------------------------------------------------------


def test_state_change_row_is_opened_once_and_must_be_closed() -> None:
    assert _identity_facts([], "quick") == {}
    assert get_coverage_entries() == []

    facts = _identity_facts(get_coverage_entries(), "standard")
    (row,) = get_coverage_entries()
    assert row["surface"] == class_seeds.STATE_CHANGE_SURFACE
    assert row["outcome"] == "needs_follow_up"
    assert "restore step" in row["evidence"]
    assert "lease every identity" in row["evidence"]
    assert len(facts["open_state_change"]) == 1
    assert "state-change" in phases.coverage_failures(facts)[0]

    assert _identity_facts(get_coverage_entries(), "standard") == facts  # not opened twice
    assert len(get_coverage_entries()) == 1

    _update_impl(
        entry_id=row["entry_id"],
        outcome="not_applicable",
        evidence="No membership or role can be changed: single-user tenants.",
        agent_id="a1",
        agent_name="h",
    )
    assert _identity_facts(get_coverage_entries(), "standard") == {"open_state_change": []}


def test_fewer_than_two_identities_changes_nothing() -> None:
    registry.configure({"identities": [CONFIG["identities"][0]]})
    assert registry.required_pairs("deep") == []
    assert _identity_facts([], "deep") == {}
    assert get_coverage_entries() == []


# --- practice re-check ----------------------------------------------------------------


def _practice(report_id: str, **extra: Any) -> dict[str, Any]:
    return {
        "id": report_id,
        "title": f"weak hash {report_id}",
        "agent_id": "filer",
        "facets": {"precondition": "config"},
        **extra,
    }


def test_practice_sample_is_deterministic_and_closes() -> None:
    reports = [_practice(f"vuln-000{n}") for n in (4, 2, 1, 3, 5)]
    reports.append(_practice("vuln-0006", facets={"precondition": "perimeter"}))  # a vulnerability
    reports.append(_practice("vuln-0000", facets_validator={"precondition": "config"}))

    def ids(mode: str, entries: list[dict[str, Any]] | None = None, sample: int = 3) -> list[Any]:
        gaps = practice_recheck_gaps(reports, entries or [], scan_mode=mode, sample=sample)
        assert all(g["kind"] == "practice_unrechecked" for g in gaps)
        return [g["finding_id"] for g in gaps]

    assert ids("quick") == []
    assert ids("standard") == ["vuln-0001", "vuln-0002", "vuln-0003"]
    assert ids("standard") == ids("standard")
    assert ids("deep") == [f"vuln-000{n}" for n in range(1, 6)]
    assert ids("deep", sample=0) == []

    # The filer's own row does not re-check its claim; another agent's does.
    own = {"surface": "vuln-0001 reach", "agent_id": "filer"}
    assert "vuln-0001" in ids("standard", [own])
    other = {
        "surface": "reach of the weak hash",
        "evidence": "vuln-0001: not served",
        "agent_id": "b",
    }
    longer = {"surface": "vuln-00020", "agent_id": "b"}
    # The sample does not slide to the next finding once one is closed.
    assert ids("standard", [other, longer]) == ["vuln-0002", "vuln-0003"]

    reports[1]["validation"] = {"verdict": "pending"}
    assert "vuln-0002" in ids("standard")
    # Agreeing the weakness exists is not a re-check of the claim that nobody reaches it.
    reports[1]["validation"] = {"validators": [{"verdict": "confirmed"}]}
    assert ids("standard", [other]) == ["vuln-0002", "vuln-0003"]
    reports[1]["validation"] = {"validators": [{"verdict": "unreached"}]}
    assert ids("standard", [other]) == ["vuln-0003"]

    facts = {"practice_rechecks": ["vuln-0003: weak hash"]}
    assert "practice" in phases.coverage_failures(facts)[0]


# --- requests made outside the proxy ----------------------------------------------------


async def test_touched_requests_are_folded_into_the_inventory(_run: Any) -> None:
    registry.acquire("a1", ["browser-alice"], "t")
    result = await _call(
        resource_tools.release_resources,
        "a1",
        names=["browser-alice"],
        touched=[
            {"method": "get", "url": "https://app.example/api/orders/42?x=1"},
            {"method": "GET", "url": "https://app.example/api/orders/43"},
            {"method": "POST", "url": "https://app.example/api/orders"},
            {"method": "GET", "url": "https://cdn.other.example/lib.js"},
            {"method": "GET", "url": "https://app.example/static/app.css"},
            {"method": "GET", "url": "/relative/only"},
        ],
    )
    assert result["released"] == ["browser-alice", "alice"]
    assert result["touched"]["endpoints_added"] == 2
    assert result["touched"]["attributed"] == {"alice": 3}
    assert len(result["touched"]["skipped"]) == 3
    found = {(e["method"], e["path"]): e for e in get_endpoints()}
    assert set(found) == {("GET", "/api/orders/:id"), ("POST", "/api/orders")}
    assert all(e["verified"] and e["source"] == "observed" for e in found.values())
    assert _run.run_record["identity_requests"] == {
        "alice": ["GET /api/orders/:id", "POST /api/orders"]
    }
    # Still to be tested: observed is not covered.
    kinds = {g["kind"] for g in inventory.endpoint_gaps(get_endpoints(), [], [])}
    assert kinds == {"endpoint_untested"}
