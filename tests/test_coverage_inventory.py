from __future__ import annotations

from typing import Any

import pytest

from strix.tools.coverage import tools as coverage
from strix.tools.coverage.inventory import INVENTORY_RISK_AREA, _seed, graphql_reference_operations


def _t(kind: str, name: str | None = None, of: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"kind": kind, "name": name, "ofType": of}


SCHEMA = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "types": [
                {
                    "kind": "OBJECT",
                    "name": "Mutation",
                    "fields": [
                        {
                            "name": "updateTransactionSplit",
                            "args": [
                                {
                                    "name": "input",
                                    "type": _t("NON_NULL", of=_t("INPUT_OBJECT", "SplitInput")),
                                }
                            ],
                        },
                        {
                            "name": "setTheme",
                            "args": [{"name": "theme", "type": _t("SCALAR", "String")}],
                        },
                        {
                            "name": "deleteCategory",
                            "args": [{"name": "id", "type": _t("NON_NULL", of=_t("SCALAR", "ID"))}],
                        },
                    ],
                },
                {
                    "kind": "INPUT_OBJECT",
                    "name": "SplitInput",
                    "inputFields": [
                        {"name": "transactionId", "type": _t("SCALAR", "String")},
                        {"name": "amount", "type": _t("SCALAR", "Float")},
                        {
                            "name": "splits",
                            "type": _t("LIST", of=_t("INPUT_OBJECT", "SplitData")),
                        },
                    ],
                },
                {
                    "kind": "INPUT_OBJECT",
                    "name": "SplitData",
                    "inputFields": [
                        {"name": "id", "type": _t("SCALAR", "UUID")},
                        {"name": "savingsGoalId", "type": _t("SCALAR", "String")},
                    ],
                },
                {
                    "kind": "OBJECT",
                    "name": "Query",
                    "fields": [
                        {"name": "account", "args": [{"name": "id", "type": _t("SCALAR", "ID")}]}
                    ],
                },
            ],
        }
    }
}


def test_inventory_finds_nested_reference_ids_in_mutations() -> None:
    ops = graphql_reference_operations(SCHEMA)

    assert [o["name"] for o in ops] == ["updateTransactionSplit", "deleteCategory"]
    assert ops[0]["references"] == [
        "input.transactionId",
        "input.splits.id",
        "input.splits.savingsGoalId",
    ]
    queries = graphql_reference_operations(SCHEMA, include_queries=True)
    assert ("query", "account") in {(o["kind"], o["name"]) for o in queries}


@pytest.fixture
def ledger(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    storage: dict[str, Any] = {}
    monkeypatch.setattr(coverage, "_coverage_storage", storage)
    monkeypatch.setattr(coverage, "_coverage_path", None)
    return storage


def test_seed_opens_one_row_per_operation_and_skips_existing(ledger: dict[str, Any]) -> None:
    ops = graphql_reference_operations(SCHEMA)

    first = _seed(ops, None, "Recon")
    again = _seed(ops, None, "Recon")

    assert first["seeded"] == 2
    assert again == {"seeded": 0, "already_recorded": 2, "operations": []}
    rows = list(ledger.values())
    assert {r["outcome"] for r in rows} == {"needs_follow_up"}
    assert {r["risk_area"] for r in rows} == {INVENTORY_RISK_AREA}
    assert "input.splits.savingsGoalId" in rows[0]["evidence"]


def test_grouped_surface_needs_operations_to_be_cleared(ledger: dict[str, Any]) -> None:
    grouped = "GraphQL account query/mutation resolvers (account_mutation, cashflow, snapshot)"

    refused = coverage._record_impl(
        surface=grouped,
        risk_area="IDOR",
        outcome="ruled_out",
        evidence="household check in resolver",
        agent_id=None,
        agent_name=None,
    )
    assert not refused["success"]
    assert "operations" in refused["errors"][0]

    accepted = coverage._record_impl(
        surface=grouped,
        risk_area="IDOR",
        outcome="ruled_out",
        evidence="household check in resolver",
        agent_id=None,
        agent_name=None,
        operations=["updateAccount", "deleteAccount"],
    )
    assert accepted["success"]
    assert ledger[accepted["entry_id"]]["operations"] == ["updateAccount", "deleteAccount"]

    # Follow-up is always allowed: it claims nothing is clean.
    open_row = coverage._record_impl(
        surface="revokeConnectedApp + createTransaction ownerUserId binding",
        risk_area="IDOR",
        outcome="needs_follow_up",
        evidence="not seeded",
        agent_id=None,
        agent_name=None,
    )
    assert open_row["success"]
    # Moving it to ruled_out needs the operations too.
    moved = coverage._update_impl(
        entry_id=open_row["entry_id"],
        outcome="ruled_out",
        evidence="owner checked",
        agent_id=None,
        agent_name=None,
    )
    assert not moved["success"]


@pytest.mark.parametrize(
    ("surface", "grouped"),
    [
        ("POST /auth/login/ (BaseAuthLoginView)", False),
        ("monarch/service/transaction/split.py", False),
        ("updateTransactionSplit", False),
        ("All webhooks", True),
        ("MCP write tools (monarch/mcp/tools/*.py)", True),
        ("updateAccount, updateAccounts", True),
    ],
)
def test_is_grouped_surface(surface: str, grouped: bool) -> None:
    assert coverage.is_grouped_surface(surface) is grouped
