"""The endpoint inventory: parsing, the join to the coverage ledger, the gates, the doc."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from strix.core import phases
from strix.report import endpoints as inventory
from strix.report import knowledge
from strix.report.coverage import (
    agents_from_graph,
    build_coverage_document,
    dispatch_coverage_gaps,
    risk_skill_limit_error,
    skill_coverage_gaps,
)
from strix.tools.coverage import tools as coverage_tools
from strix.tools.endpoints import tools as endpoint_tools
from strix.tools.endpoints.routes_sandbox import extract
from strix.tools.phases.tools import _coverage_facts


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _empty_state(tmp_path: Path) -> None:
    coverage_tools.hydrate_coverage_from_disk(tmp_path)
    endpoint_tools.hydrate_endpoints_from_disk(tmp_path)


def _endpoint(endpoint_id: str, method: str, path: str, **extra: Any) -> dict[str, Any]:
    return {"id": endpoint_id, "method": method, "path": path, "verified": True, **extra}


def _row(surface: str, risk_area: str = "SQL injection", **extra: Any) -> dict[str, Any]:
    return {"surface": surface, "risk_area": risk_area, "outcome": "no_issue_found", **extra}


PRODUCTS = [
    _endpoint("EP-0001", "GET", "/api/Products/:id"),
    _endpoint("EP-0002", "PUT", "/api/Products/:id"),
    _endpoint("EP-0003", "GET", "/rest/basket/:id"),
]


# --- parsing ---------------------------------------------------------------


def test_a_line_names_one_endpoint_per_method_with_its_fields() -> None:
    found, error = inventory.parse_endpoint_line(
        "GET,PUT /api/Products/{id}/ | none | path: id; body JSON: price | 200 JSON | server.ts:402"
    )

    assert error is None
    assert [(e["method"], e["path"]) for e in found] == [
        ("GET", "/api/Products/{id}"),
        ("PUT", "/api/Products/{id}"),
    ]
    assert found[1]["auth"] == "none"
    assert found[1]["inputs"] == "path: id; body JSON: price"
    assert found[1]["handler"] == "server.ts:402"


def test_a_line_without_a_known_method_is_refused() -> None:
    assert inventory.parse_endpoint_line("/api/Products")[1]
    assert inventory.parse_endpoint_line("FETCH /api/Products")[1]


def test_parameter_spelling_does_not_make_a_second_endpoint() -> None:
    assert inventory.endpoint_key("put", "/api/Products/:id") == inventory.endpoint_key(
        "PUT", "https://shop.test/api/products/{productId}/?x=1"
    )
    assert inventory.endpoint_key("GET", "/a/:id") != inventory.endpoint_key("PUT", "/a/:id")


def test_non_http_interfaces_are_endpoints_too() -> None:
    found, error = inventory.parse_endpoint_line("GRAPHQL Mutation.updateUser | user")

    assert error is None
    assert found == [{"method": "GRAPHQL", "path": "Mutation.updateUser", "auth": "user"}]


# --- the join to the ledger ------------------------------------------------


def test_a_row_naming_method_and_path_covers_that_endpoint_only() -> None:
    linked = inventory.links(PRODUCTS, [_row("PUT /api/Products/42 (server.ts:402)")])

    assert [k for k, rows in linked.items() if rows] == ["EP-0002"]


def test_a_path_without_a_method_does_not_cover_a_path_with_several() -> None:
    """The run that looked at /api/Products/:id and never tried the PUT."""
    row = _row("/api/Products/:id, /rest/basket/:id")
    linked = inventory.links(PRODUCTS, [row])

    assert [k for k, rows in linked.items() if rows] == ["EP-0003"]
    assert "GET, PUT" in inventory.unlinked_hints(PRODUCTS, row)[0]


def test_operations_name_the_endpoints_a_grouped_row_exercised() -> None:
    row = _row(
        "REST resources under /api", operations=["GET /api/Products/1", "PUT /api/Products/1"]
    )
    linked = inventory.links(PRODUCTS, [row])

    assert [k for k, rows in linked.items() if rows] == ["EP-0001", "EP-0002"]


def test_a_source_file_path_is_not_read_as_a_route() -> None:
    endpoints = [_endpoint("EP-0001", "GET", "/login.ts")]

    assert inventory.references("routes/login.ts:34 and src/app/login.ts") == []
    assert not inventory.links(endpoints, [_row("routes/login.ts:34")])["EP-0001"]


def test_a_named_operation_is_matched_by_name() -> None:
    endpoints = [_endpoint("EP-0001", "GRAPHQL", "Mutation.updateUser")]

    assert inventory.links(endpoints, [_row("GraphQL mutation.updateUser resolver")])["EP-0001"]
    assert not inventory.links(endpoints, [_row("GraphQL Mutation.updateUsers")])["EP-0001"]


# --- gaps ------------------------------------------------------------------


def test_gaps_separate_never_tested_from_never_checked_for_access_control() -> None:
    entries = [
        _row("PUT /api/Products/:id", "SQL injection"),
        _row("GET /rest/basket/:id", "IDOR / object-level authorization"),
    ]

    gaps = {g["surface"]: g["kind"] for g in inventory.endpoint_gaps(PRODUCTS, entries)}

    assert gaps == {
        "GET /api/Products/:id": "endpoint_untested",
        "PUT /api/Products/:id": "endpoint_access_control_unchecked",
    }


def test_a_removed_endpoint_is_not_a_gap() -> None:
    endpoints = [_endpoint("EP-0001", "GET", "/x", removed="client-side call, not a route")]

    assert inventory.endpoint_gaps(endpoints, []) == []


def test_coverage_document_carries_endpoint_gaps_and_counts() -> None:
    doc = build_coverage_document(
        run_record={"status": "completed"},
        entries=[],
        agent_graph={},
        vulnerability_reports=[],
        endpoints=PRODUCTS,
    )

    assert doc["summary"]["endpoints"]["untested"] == 3
    assert sum(1 for g in doc["gaps"] if g["kind"] == "endpoint_untested") == 3


# --- gates -----------------------------------------------------------------


def test_recon_does_not_close_without_an_inventory() -> None:
    facts = {"notes": 1, "endpoints_required": True, "endpoint_count": 0}

    assert any("inventory is empty" in f for f in phases.gate_failures("recon", facts))
    assert phases.gate_failures("recon", {**facts, "inventory_waived": True}) == []
    assert phases.gate_failures("recon", {**facts, "endpoints_required": False}) == []


def test_recon_does_not_close_over_unverified_seeds() -> None:
    facts = {"notes": 1, "endpoints_required": True, "endpoint_count": 5, "unverified_endpoints": 2}

    assert any("unverified" in f for f in phases.gate_failures("recon", facts))


def test_testing_does_not_close_over_untested_endpoints_or_unrecorded_classes() -> None:
    facts = {
        "endpoints_required": True,
        "endpoint_count": 3,
        "untested_endpoints": ["PUT /api/Products/:id"],
        "access_unchecked_endpoints": ["GET /rest/basket/:id"],
        "unrecorded_risk_classes": ["xss"],
    }

    failures = " ".join(phases.gate_failures("testing", facts))

    assert "PUT /api/Products/:id" in failures
    assert "GET /rest/basket/:id" in failures
    assert "xss" in failures
    assert phases.gate_failures("testing", {**facts, "budget_ended": True}) == []


def _facts(scan_mode: str, **record: Any) -> dict[str, Any]:
    state = SimpleNamespace(run_record={"scan_mode": scan_mode, **record})
    return asyncio.run(_coverage_facts({}, None, state))


def test_the_gate_reads_the_inventory_for_a_deep_scan_only() -> None:
    endpoint_tools.seed_endpoints([{"method": "PUT", "path": "/api/Products/:id"}], source="static")

    deep = _facts("deep")

    assert deep["untested_endpoints"] == ["PUT /api/Products/:id"]
    assert deep["unverified_endpoints"] == 1
    assert "sql injection" in deep["unattempted_core_classes"]
    assert _facts("quick") == {}
    assert "untested_endpoints" not in _facts("deep", diff_scope={"active": True})


def test_the_gate_can_be_switched_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_COVERAGE_GATE", "0")

    assert _facts("deep") == {}


# --- which rows disposition a risk class -----------------------------------


def _agents(**metadata: dict[str, Any]) -> list[dict[str, Any]]:
    graph = {
        "statuses": dict.fromkeys(metadata, "completed"),
        "names": {agent_id: agent_id for agent_id in metadata},
        "metadata": metadata,
    }
    return agents_from_graph(graph)


def test_a_surface_that_mentions_a_class_does_not_disposition_it() -> None:
    """vuln-0005: a leaked JWT key is not a test of JWT validation."""
    agents = _agents(hunter={"skills": ["authentication_jwt"]})
    entries = [_row("Hardcoded RSA key: JWT auth bypass", "secrets in source", agent_id="hunter")]

    assert [g["risk_area"] for g in skill_coverage_gaps(entries, agents)] == ["authentication jwt"]


def test_a_row_from_an_agent_without_the_skill_does_not_disposition_a_class() -> None:
    agents = _agents(other={"skills": ["xss"]})
    entries = [_row("POST /login", "SQL injection", agent_id="other")]

    gaps = {
        g["risk_area"]
        for g in dispatch_coverage_gaps(entries, agents, frozenset({"sql_injection"}))
    }

    assert gaps == {"sql injection"}


def test_not_applicable_or_a_carried_row_dispositions_a_class_for_anyone() -> None:
    only = frozenset({"xxe"})
    not_applicable = [{**_row("XML parsing", "XXE"), "outcome": "not_applicable"}]
    carried = [_row("POST /upload", "XXE", carried_from={"label": "run a", "stale": ""})]
    stale = [_row("POST /upload", "XXE", carried_from={"label": "run a", "stale": "upload.ts"})]

    assert dispatch_coverage_gaps(not_applicable, [], only) == []
    assert dispatch_coverage_gaps(carried, [], only) == []
    assert dispatch_coverage_gaps(stale, [], only)


def test_a_skill_an_agent_loaded_for_itself_makes_it_a_carrier() -> None:
    agents = _agents(hunter={"skills": [], "loaded_skills": ["csrf"]})
    entries = [_row("POST /profile", "CSRF", agent_id="hunter")]

    assert dispatch_coverage_gaps(entries, agents, frozenset({"csrf"})) == []
    assert skill_coverage_gaps(entries, agents) == []


def test_a_hunter_cannot_be_spread_over_many_classes() -> None:
    wide = ["sql_injection", "rce", "nosql_injection", "ssti"]

    assert "at most 2" in (risk_skill_limit_error(wide, "deep") or "")
    assert "at most 3" in (risk_skill_limit_error(wide, "standard") or "")
    assert risk_skill_limit_error(wide, "quick") is None
    assert risk_skill_limit_error(["sql_injection", "nosql_injection", "ffuf"], "deep") is None


# --- the store and its tools -----------------------------------------------


def test_recording_verifies_a_seed_and_a_seed_never_overrides_a_record() -> None:
    endpoint_tools.seed_endpoints(
        [{"method": "PUT", "path": "/api/Products/:id", "handler": "server.ts:402"}],
        source="static",
    )
    recorded = endpoint_tools._record_impl(
        "PUT /api/Products/{id} | none | body JSON: price", "recon"
    )
    endpoint_tools.seed_endpoints(
        [{"method": "PUT", "path": "/api/Products/:id", "auth": "admin"}], source="knowledge"
    )

    (endpoint,) = endpoint_tools.get_endpoints()
    assert recorded["updated"] == 1
    assert endpoint["verified"] is True
    assert endpoint["auth"] == "none"
    assert endpoint["handler"] == "server.ts:402"


def test_listing_shows_what_each_endpoint_was_tested_for() -> None:
    endpoint_tools._record_impl("GET /a\nPUT /a | none\nGET /b", "recon")
    recorded = coverage_tools._record_impl(
        surface="PUT /a",
        risk_area="function-level authorization",
        outcome="no_issue_found",
        evidence="401 without a token",
        agent_id="h",
        agent_name="hunter",
    )

    untested = endpoint_tools._list_impl("untested", "", 1)
    everything = endpoint_tools._list_impl("all", "/a", 1)

    assert recorded["endpoints_covered"] == ["PUT /a"]
    assert [e["path"] for e in untested["endpoints"]] == ["/a", "/b"]
    assert everything["endpoints"][1]["tested_for"] == [
        "function-level authorization: no_issue_found"
    ]
    assert everything["inventory"]["untested"] == 2


def test_recording_coverage_says_when_it_joins_nothing() -> None:
    endpoint_tools._record_impl("GET /a\nPUT /a", "recon")

    result = coverage_tools._record_impl(
        surface="/a", risk_area="XSS", outcome="no_issue_found", evidence="", agent_id=None,
        agent_name=None,
    )  # fmt: skip

    assert "endpoints_covered" not in result
    assert "GET, PUT" in result["endpoint_hints"][0]


def test_removing_needs_a_reason_and_keeps_the_record() -> None:
    endpoint_tools._record_impl("GET /a", "recon")

    assert not endpoint_tools._remove_impl(["EP-0001"], "", "recon")["success"]
    assert endpoint_tools._remove_impl(["ep-0001"], "axios call in the front end", "recon")[
        "success"
    ]
    assert endpoint_tools._list_impl("all", "", 1)["endpoints"] == []
    assert endpoint_tools._list_impl("removed", "", 1)["matching"] == 1


# --- static route extraction -----------------------------------------------


def test_routes_are_extracted_from_source(tmp_path: Path) -> None:
    (tmp_path / "server.ts").write_text(
        "app.put('/api/Products/:id', isAuthorized())\n"
        "router.route('/items').get(list).post(create)\n"
        "this.http.get('/rest/client-call')\n",
        encoding="utf-8",
    )
    (tmp_path / "views.py").write_text(
        "@app.route('/login', methods=['GET', 'POST'])\ndef login(): ...\n"
        "@router.delete('/users/{user_id}')\ndef remove(): ...\n",
        encoding="utf-8",
    )
    (tmp_path / "Api.java").write_text(
        '@RestController\n@RequestMapping("/v1")\npublic class Api {\n'
        '  @PostMapping("/orders")\n  void create() {}\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "openapi.yml").write_text(
        "openapi: 3.0.0\npaths:\n  /pets/{id}:\n"
        "    get:\n      summary: x\n    patch:\n      summary: y\n",
        encoding="utf-8",
    )
    tests = tmp_path / "test"
    tests.mkdir()
    (tests / "api.spec.ts").write_text("app.get('/only-in-tests', h)\n", encoding="utf-8")

    found = {f"{r['method']} {r['path']}": r for r in extract(str(tmp_path))}

    assert set(found) == {
        "PUT /api/Products/:id",
        "GET /items",
        "POST /items",
        "GET /login",
        "POST /login",
        "DELETE /users/{user_id}",
        "POST /v1/orders",
        "GET /pets/{id}",
        "PATCH /pets/{id}",
    }
    assert found["PUT /api/Products/:id"]["handler"] == "server.ts:1"


# --- the knowledge document ------------------------------------------------


def test_the_document_lists_every_endpoint_with_what_tested_it() -> None:
    endpoints = [
        _endpoint("EP-0001", "PUT", "/api/Products/:id", auth="none", inputs="body JSON: price"),
        _endpoint("EP-0002", "GET", "/metrics", verified=False, source="static"),
    ]

    doc = inventory.render_markdown(endpoints, [_row("PUT /api/Products/1", "BFLA")], "run 'r1'")

    assert "| `PUT /api/Products/:id` | none | body JSON: price |" in doc
    assert "BFLA: no_issue_found" in doc
    assert "**not tested**" in doc
    assert "unverified, from static analysis" in doc


def _saved_branch(tmp_path: Path) -> Path:
    known = tmp_path / "branch"
    known.mkdir()
    endpoints = [
        _endpoint("EP-0007", "GET", "/a", handler="routes/a.ts:3", recorded_by="recon"),
        _endpoint("EP-0008", "PUT", "/b", handler="routes/b.ts:9"),
        _endpoint("EP-0009", "GET", "/gone", removed="deleted route"),
    ]
    (known / inventory.ENDPOINTS_JSON).write_text(json.dumps(endpoints), encoding="utf-8")
    return known


def test_the_next_run_starts_from_the_saved_inventory(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"

    carried = knowledge.seed_endpoints(
        run_dir, _saved_branch(tmp_path), "run 'r1'", {"routes/b.ts"}
    )
    endpoint_tools.hydrate_endpoints_from_disk(knowledge.runtime_state_dir(run_dir))
    by_path = {e["path"]: e for e in endpoint_tools.get_endpoints()}

    assert carried == 2
    assert by_path["/a"]["verified"] is True
    assert by_path["/b"]["verified"] is False  # its handler changed since
    assert by_path["/a"]["source"] == "knowledge"
    assert "/gone" not in by_path


def test_an_unknown_change_set_trusts_nothing_and_a_resume_is_left_alone(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    known = _saved_branch(tmp_path)

    knowledge.seed_endpoints(run_dir, known, "run 'r1'", None)
    endpoint_tools.hydrate_endpoints_from_disk(knowledge.runtime_state_dir(run_dir))

    assert not any(e["verified"] for e in endpoint_tools.get_endpoints())
    assert knowledge.seed_endpoints(run_dir, known, "run 'r1'", set()) == 0


def test_a_run_writes_the_document_among_its_knowledge_docs(tmp_path: Path) -> None:
    state_dir = knowledge.runtime_state_dir(tmp_path)
    state_dir.mkdir(parents=True)
    endpoint_tools.hydrate_endpoints_from_disk(state_dir)
    endpoint_tools._record_impl("GET /a | none", "recon")

    docs = knowledge.run_docs(tmp_path)

    assert "`GET /a`" in docs[inventory.ENDPOINTS_DOC]


# --- item 2: state-changing endpoints need their input exercised -------------


def test_a_write_endpoint_checked_only_for_access_control_is_input_unchecked() -> None:
    endpoints = [
        _endpoint("EP-0001", "PUT", "/api/Products/:id"),
        _endpoint("EP-0002", "GET", "/api/Products/:id"),
    ]
    entries = [
        _row("PUT /api/Products/:id", "IDOR / object-level authorization"),
        _row("GET /api/Products/:id", "IDOR / object-level authorization"),
    ]

    gaps = {g["surface"]: g["kind"] for g in inventory.endpoint_gaps(endpoints, entries)}

    # The write needs its body exercised; the read is cleared by the authz check.
    assert gaps == {"PUT /api/Products/:id": "endpoint_input_unchecked"}


def test_a_write_endpoint_with_an_injection_row_but_no_authz_is_access_unchecked() -> None:
    endpoints = [_endpoint("EP-0001", "POST", "/api/Products")]
    entries = [_row("POST /api/Products", "SQL injection")]

    gaps = {g["kind"] for g in inventory.endpoint_gaps(endpoints, entries)}

    assert gaps == {"endpoint_access_control_unchecked"}


def test_a_write_endpoint_with_both_an_authz_and_an_input_row_is_clean() -> None:
    endpoints = [_endpoint("EP-0001", "POST", "/api/Products")]
    entries = [
        _row("POST /api/Products", "function-level authorization"),
        _row("POST /api/Products", "mass assignment / input validation"),
    ]

    assert inventory.endpoint_gaps(endpoints, entries) == []


def test_the_input_unchecked_gate_names_the_endpoints() -> None:
    failures = phases.gate_failures(
        "testing", {"input_unchecked_endpoints": ["PUT /api/Products/:id"]}
    )

    assert any("PUT /api/Products/:id" in f and "state-changing" in f for f in failures)


# --- item 5a: an injection row is not an access-control check -----------------


def test_an_authentication_bypass_via_injection_is_not_an_access_control_row() -> None:
    assert not inventory.is_access_control_row(
        {"risk_area": "SQL injection / authentication bypass"}
    )
    assert not inventory.is_access_control_row({"risk_area": "NoSQL injection, unauthorized read"})
    assert inventory.is_access_control_row({"risk_area": "Authentication / session testing"})
    assert inventory.is_access_control_row({"risk_area": "IDOR (object-level authorization)"})


# --- item 5b: a contradicted not_applicable is refused ------------------------


def test_not_applicable_for_prompt_injection_is_refused_when_a_chat_endpoint_exists() -> None:
    endpoint_tools._record_impl("POST /rest/chatbot/respond | user", "recon")

    refused = coverage_tools._record_impl(
        surface="LLM features",
        risk_area="LLM prompt injection",
        outcome="not_applicable",
        evidence="no LLM anywhere",
        agent_id="h",
        agent_name="hunter",
    )
    ok = coverage_tools._record_impl(
        surface="XML parsing",
        risk_area="XXE",
        outcome="not_applicable",
        evidence="no XML parser",
        agent_id="h",
        agent_name="hunter",
    )

    assert refused["success"] is False
    assert "chatbot" in refused["error"].lower() or "chat" in refused["error"].lower()
    assert ok["success"] is True


# --- item 3: a sample of cleared write negatives needs a second agent ---------


def test_a_cleared_write_negative_needs_an_independent_recheck() -> None:
    endpoints = [_endpoint("EP-0001", "POST", "/api/BasketItems")]
    cleared = {
        **_row("POST /api/BasketItems", "business logic"),
        "outcome": "no_issue_found",
        "agent_id": "a",
        "entry_id": "c1",
    }

    gaps = inventory.negative_recheck_gaps(endpoints, [cleared], sample=5)

    assert [g["surface"] for g in gaps] == ["POST /api/BasketItems"]


def test_a_second_agent_confirming_the_negative_clears_the_recheck() -> None:
    endpoints = [_endpoint("EP-0001", "POST", "/api/BasketItems")]
    rechecked = {
        **_row("POST /api/BasketItems", "business logic"),
        "outcome": "no_issue_found",
        "agent_id": "b",
        "entry_id": "c1",
        "history": [{"agent_id": "a", "outcome": "no_issue_found"}],
    }

    assert inventory.is_independently_rechecked(rechecked)
    assert inventory.negative_recheck_gaps(endpoints, [rechecked], sample=5) == []


def test_recheck_sampling_is_deterministic_and_skips_reads() -> None:
    endpoints = [_endpoint(f"EP-{i:04d}", "POST", f"/w{i}") for i in range(6)] + [
        _endpoint("EP-0100", "GET", "/r")
    ]
    entries = [
        {
            **_row(f"POST /w{i}", "input validation"),
            "outcome": "no_issue_found",
            "agent_id": "a",
            "entry_id": f"c{i}",
        }
        for i in range(6)
    ] + [{**_row("GET /r", "idor"), "outcome": "no_issue_found", "agent_id": "a", "entry_id": "cr"}]

    first = [g["surface"] for g in inventory.negative_recheck_gaps(endpoints, entries, sample=3)]
    again = [g["surface"] for g in inventory.negative_recheck_gaps(endpoints, entries, sample=3)]

    assert first == again == ["POST /w0", "POST /w1", "POST /w2"]  # stable, writes only


def test_the_negative_recheck_gate_names_the_rows() -> None:
    failures = phases.gate_failures(
        "testing", {"negative_rechecks": ["POST /a was cleared (no_issue_found) ..."]}
    )

    assert any("independently re-tested" in f for f in failures)


# --- item 1: observed proxy traffic is folded into the inventory --------------


def test_observed_traffic_adds_new_endpoints_as_verified_leads() -> None:
    endpoint_tools._record_impl("GET /a | none", "recon")

    counts = endpoint_tools.observed_source_seed(
        [
            {"method": "POST", "path": "/api/Products"},
            {"method": "GET", "path": "/a"},  # already on record: ignored
        ]
    )
    by_label = {inventory.label(e): e for e in endpoint_tools.get_endpoints()}

    assert counts["added"] == 1
    assert by_label["POST /api/Products"]["source"] == "observed"
    assert by_label["POST /api/Products"]["verified"] is True


def test_observed_traffic_never_resurrects_a_removed_endpoint() -> None:
    endpoint_tools._record_impl("GET /gone", "recon")
    endpoint_tools._remove_impl(["EP-0001"], "a client-side call, not a route", "recon")

    endpoint_tools.observed_source_seed([{"method": "GET", "path": "/gone"}])

    assert endpoint_tools._list_impl("all", "", 1)["endpoints"] == []


# --- item 4: the new core classes are backed by skills ------------------------


def test_the_new_vulnerability_classes_exist_and_are_core() -> None:
    from strix.report.coverage import (
        CORE_WEB_CLASSES,
        WHITEBOX_CORE_CLASSES,
        _risk_skill_names,
        core_classes_for,
    )

    names = _risk_skill_names()
    assert {"cryptographic_weakness", "vulnerable_components"} <= names
    assert "cryptographic_weakness" in CORE_WEB_CLASSES
    assert "vulnerable_components" in WHITEBOX_CORE_CLASSES
    assert "vulnerable_components" not in CORE_WEB_CLASSES  # black-box can't read a manifest
    assert "vulnerable_components" in core_classes_for({"targets_info": [{"type": "local_code"}]})


# --- item 1 (round 2): mounts, generated REST, and SPA routes ----------------


def test_app_use_mounts_and_generated_rest_and_spa_routes_are_extracted(tmp_path: Path) -> None:
    (tmp_path / "server.ts").write_text(
        "app.use('/ftp', serveIndex('ftp'))\n"
        "app.use('/assets/img', express.static('x'))\n"  # asset mount: skipped
        "const autoModels = [{ name: 'Product', model: P }, { name: 'Feedback', model: F }]\n"
        "for (const { name, model } of autoModels) {\n"
        "  finale.resource({ model, endpoints: [`/api/${name}s`, `/api/${name}s/:id`] })\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "app.routing.ts").write_text(
        "const routes: Routes = [\n"
        "  { path: 'administration', component: A },\n"
        "  { path: '**', redirectTo: '/' },\n"  # wildcard: skipped
        "]\n",
        encoding="utf-8",
    )
    found = {f"{r['method']} {r['path']}" for r in extract(str(tmp_path))}

    assert "ANY /ftp" in found
    assert not any(p.startswith("ANY /assets") for p in found)
    # finale expands each model to collection (GET/POST) and item (GET/PUT/DELETE)
    assert {
        "GET /api/Products",
        "POST /api/Products",
        "GET /api/Products/:id",
        "PUT /api/Products/:id",
        "DELETE /api/Products/:id",
    } <= found
    assert "GET /api/Feedbacks" in found
    assert "SPA #/administration" in found
    assert not any("**" in p for p in found)


def test_a_spa_route_only_needs_a_coverage_row_not_access_control() -> None:
    endpoints = [_endpoint("EP-0001", "SPA", "#/administration")]

    assert [g["kind"] for g in inventory.endpoint_gaps(endpoints, [])] == ["endpoint_untested"]
    row = _row("SPA #/administration", "client-side access control")
    assert inventory.endpoint_gaps(endpoints, [row]) == []  # a row clears it; no authz/input gate


def test_the_source_scan_finds_manifests_and_weak_crypto_sinks(tmp_path: Path) -> None:
    from strix.tools.endpoints.routes_sandbox import scan

    (tmp_path / "package.json").write_text('{"dependencies":{}}', encoding="utf-8")
    (tmp_path / "go.mod").write_text("module x\n", encoding="utf-8")
    (tmp_path / "insecurity.ts").write_text(
        "export const hash = (d) => crypto.createHash('md5').update(d).digest('hex')\n"
        "const sig = crypto.createHmac('sha256', k)  // strong: not a sink\n"
        "const ids = new Hashids('salt', 60)\n",
        encoding="utf-8",
    )
    result = scan(str(tmp_path))

    assert set(result["manifests"]) == {"go.mod", "package.json"}
    kinds = {s["kind"] for s in result["crypto_sinks"]}
    assert any("MD5" in k for k in kinds)
    assert any("Hashids" in k for k in kinds)
    assert not any("sha256" in k.lower() for k in kinds)


# --- items 2 & 4: per-instance class seeds + the gate ------------------------


def test_class_seeds_open_one_row_per_manifest_and_per_sink() -> None:
    from strix.report import class_seeds

    rows = class_seeds.seed_rows(
        ["package.json", "go.mod"],
        [{"file": "lib/a.ts", "line": 41, "kind": "weak hash (MD5/SHA1)"}],
    )

    surfaces = [r["surface"] for r in rows]
    assert "dependency manifest: package.json" in surfaces
    assert "crypto sink: lib/a.ts:41 (weak hash (MD5/SHA1))" in surfaces
    assert all(r["outcome"] == "needs_follow_up" for r in rows)
    assert all(r["risk_area"] for r in rows)


def test_one_crypto_pattern_cannot_flood_the_seeds() -> None:
    from strix.report import class_seeds

    sinks = [{"file": f"f{i}.ts", "line": i, "kind": "Math.random"} for i in range(50)]
    rows = class_seeds.crypto_rows(sinks)

    assert len(rows) == 12  # capped per kind


def test_unresolved_class_seeds_block_testing_until_moved() -> None:
    from strix.report import class_seeds

    seeded = [
        {"surface": "dependency manifest: package.json", "outcome": "needs_follow_up"},
        {"surface": "crypto sink: lib/a.ts:41 (weak hash)", "outcome": "no_issue_found"},
        {"surface": "POST /api/Users", "outcome": "needs_follow_up"},  # not a seed
    ]

    open_seeds = class_seeds.unresolved_seeds(seeded)
    assert open_seeds == ["dependency manifest: package.json"]

    failures = phases.gate_failures("testing", {"unresolved_class_seeds": open_seeds})
    assert any("seeded review target" in f and "package.json" in f for f in failures)


# --- item 3 (round 2): rechecks cover reads and scale with the surface --------


def test_negative_rechecks_cover_reads_and_order_writes_first() -> None:
    endpoints = [
        _endpoint("EP-0001", "POST", "/w"),
        _endpoint("EP-0002", "GET", "/r"),
    ]
    entries = [
        {**_row("GET /r", "idor"), "outcome": "no_issue_found", "agent_id": "a", "entry_id": "r"},
        {**_row("POST /w", "logic"), "outcome": "no_issue_found", "agent_id": "a", "entry_id": "w"},
    ]

    gaps = inventory.negative_recheck_gaps(endpoints, entries, sample=5)

    assert [g["surface"] for g in gaps] == ["POST /w", "GET /r"]  # reads included, writes first


def test_the_recheck_sample_scales_with_a_fraction_and_is_capped() -> None:
    endpoints = [_endpoint(f"EP-{i:04d}", "GET", f"/r{i}") for i in range(100)]
    entries = [
        {
            **_row(f"GET /r{i}", "info disclosure"),
            "outcome": "no_issue_found",
            "agent_id": "a",
            "entry_id": f"c{i}",
        }
        for i in range(100)
    ]

    # fraction 0.2 of 100 = 20 (beats the flat sample of 5); cap keeps it <= 25.
    assert len(inventory.negative_recheck_gaps(endpoints, entries, sample=5, fraction=0.2)) == 20
    assert (
        len(inventory.negative_recheck_gaps(endpoints, entries, sample=5, fraction=0.5, cap=25))
        == 25
    )


def test_compact_rows_keep_the_worklist_fields_and_drop_the_rest() -> None:
    row = {
        "id": "EP-0001",
        "method": "PUT",
        "path": "/api/Products/:id",
        "auth": "admin",
        "handler": "routes/products.ts",
        "notes": "seen in proxy traffic",
        "tested_for": ["xss: ruled_out", "authz: reported"],
    }
    assert (
        endpoint_tools._compact_row(row)
        == "EP-0001 PUT /api/Products/:id [auth: admin] | tested: xss: ruled_out; authz: reported"
    )
    assert endpoint_tools._compact_row({"id": "EP-2", "method": "GET", "path": "/a"}) == (
        "EP-2 GET /a"
    )


def test_gate_refusal_samples_endpoint_lists_and_names_the_filter() -> None:
    untested = [f"GET /e/{n}" for n in range(60)]
    (message,) = phases.coverage_failures({"untested_endpoints": untested})
    assert "GET /e/9 ... (+50 more)" in message
    assert "GET /e/10" not in message

    (message,) = phases.coverage_failures({"input_unchecked_endpoints": ["POST /a"]})
    assert "no_input_check" in message
    assert "no_input_check" in endpoint_tools._FILTERS


def test_observed_payload_paths_fold_onto_the_route() -> None:
    assert (
        inventory.normalize_observed_path("/rest/track-order/1%27%20%7c%7c%20sleep%285000%29")
        == "/rest/track-order/:id"
    )
    assert inventory.normalize_observed_path("/ftp/legal.md%00") == "/ftp/:id"
    assert inventory.normalize_observed_path("/.well-known/../etc") == "/.well-known/:id/etc"
    # A long route word is not an id; a long token with a digit is.
    assert (
        inventory.normalize_observed_path("/rest/user/authentication-details")
        == "/rest/user/authentication-details"
    )
    assert inventory.normalize_observed_path("/r/abcdefghij0123456789") == "/r/:id"


def test_a_row_counts_for_the_most_specific_route_only() -> None:
    endpoints = [
        {"id": "EP-1", "method": "GET", "path": "/metrics"},
        {"id": "EP-2", "method": "GET", "path": "/:id"},
    ]
    rows = [{"surface": "GET /metrics", "risk_area": "information disclosure"}]
    linked = inventory.links(endpoints, rows)
    assert (len(linked["EP-1"]), len(linked["EP-2"])) == (1, 0)
    rows = [{"surface": "GET /other", "risk_area": "information disclosure"}]
    assert len(inventory.links(endpoints, rows)["EP-2"]) == 1


def test_endpoints_doc_lists_each_risk_area_once() -> None:
    endpoints = [{"id": "EP-1", "method": "GET", "path": "/a", "verified": True}]
    rows = [
        {"surface": "GET /a", "risk_area": "information disclosure", "outcome": "no_issue_found"},
        {"surface": "GET /a", "risk_area": "Information  disclosure", "outcome": "ruled_out"},
        {"surface": "GET /a", "risk_area": "authorization", "outcome": "needs_follow_up"},
    ]
    doc = inventory.render_markdown(endpoints, rows)
    assert "information disclosure: no_issue_found/ruled_out; authorization: needs_follow_up" in doc
    open_only = [{**rows[2]}]
    assert "1 tested only as needs_follow_up" in inventory.render_markdown(endpoints, open_only)
