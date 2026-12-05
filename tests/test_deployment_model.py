"""The deployment model: validation on save, the store, and what findings derive from it."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.agents.factory import _BASE_TOOLS, _VALIDATOR_TOOLS
from strix.config import run_config
from strix.core.paths import runtime_state_dir
from strix.report import evidence, history, knowledge
from strix.tools.deployment import model as deployment
from strix.tools.deployment import tools


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


def _model() -> dict[str, Any]:
    return {
        "environments": {
            "production": {
                "components": [
                    {
                        "name": "api",
                        "exposure": "internet",
                        "edge_auth": "none",
                        "routes": ["/api/*"],
                        "evidence": "infra/k8s/prod/ingress.yaml:12",
                    },
                    {
                        "name": "partner",
                        "exposure": "internet",
                        "edge_auth": "mtls",
                        "routes": ["/api/partner/*"],
                        "evidence": "infra/k8s/prod/ingress.yaml:30",
                    },
                    {"name": "admin", "exposure": "vpn", "evidence": "infra/tf/prod/sg.tf:40"},
                    {
                        "name": "worker",
                        "exposure": "none",
                        "routes": ["/jobs/*"],
                        "evidence": "cloud:kubectl get svc worker -n prod",
                    },
                ],
                "flags": {
                    "ENABLE_LEGACY_EXPORT": {
                        "value": "false",
                        "evidence": "infra/helm/values-prod.yaml:88",
                    },
                    "DEBUG_ROUTES": {"value": "0", "evidence": "cloud:ssm get /prod/DEBUG_ROUTES"},
                },
                "edge_controls": [{"kind": "waf", "evidence": "infra/tf/prod/waf.tf:1"}],
            },
            "staging": {
                "components": [
                    {
                        "name": "api",
                        "exposure": "internal",
                        "routes": ["/api/*"],
                        "evidence": "infra/k8s/staging/ingress.yaml:9",
                    }
                ],
                "flags": {
                    "ENABLE_LEGACY_EXPORT": {
                        "value": True,
                        "evidence": "infra/helm/values-staging.yaml:70",
                    }
                },
            },
        }
    }


@pytest.fixture(autouse=True)
def _clean(tmp_path: Path) -> Iterator[None]:
    run_config.configure(None)
    tools.hydrate_deployment_model_from_disk(tmp_path / ".state")
    yield
    run_config.configure(None)


def _problems(model: dict[str, Any]) -> str:
    result = tools._save_impl(model, None, "recon")
    assert result["success"] is False
    return " | ".join(result["problems"])


# --- validation on save ----------------------------------------------------


def test_a_fact_without_evidence_is_rejected() -> None:
    for key, index in (("components", 0), ("flags", "ENABLE_LEGACY_EXPORT"), ("edge_controls", 0)):
        model = _model()
        model["environments"]["production"][key][index]["evidence"] = "  "
        assert "needs 'evidence'" in _problems(model)
    model = _model()
    del model["environments"]["production"]["components"][0]["evidence"]
    assert "production component 'api': needs 'evidence'" in _problems(model)
    assert tools.current_model() == {}


def test_evidence_must_be_a_location() -> None:
    model = _model()
    model["environments"]["production"]["components"][0]["evidence"] = "the ingress manifest"
    assert "is not a location" in _problems(model)
    model["environments"]["production"]["components"][0]["evidence"] = "cloud:"
    assert "must say what was queried" in _problems(model)


def test_environment_names_are_tiers_and_exposure_is_closed_set() -> None:
    model = _model()
    model["environments"]["prod-eu"] = model["environments"].pop("production")
    assert "environment 'prod-eu' must be one of" in _problems(model)

    model = _model()
    model["environments"]["production"]["components"][0]["exposure"] = "public"
    assert "component 'api': exposure must be one of" in _problems(model)


def test_an_environment_the_run_config_does_not_declare_is_rejected() -> None:
    run_config.configure(
        {"assets": [{"name": "api", "environments": {"staging": {"url": "https://stg.x.test"}}}]}
    )
    assert "environment 'production' is not declared in the run config" in _problems(_model())
    model = _model()
    del model["environments"]["production"]
    assert tools._save_impl(model, None, "recon")["success"] is True


def test_drift_needs_both_evidences() -> None:
    drift = [{"fact": "WAF attached to the ALB", "repository_evidence": "infra/tf/prod/waf.tf:1"}]
    result = tools._save_impl(_model(), drift, "recon")
    assert result["success"] is False
    assert "'cloud_evidence' must be 'cloud:<what was queried>'" in result["problems"][0]

    drift[0]["cloud_evidence"] = "cloud:wafv2 list-resources-for-web-acl"
    del drift[0]["repository_evidence"]
    assert "'repository_evidence'" in tools._save_impl(_model(), drift, "recon")["problems"][0]

    drift[0]["repository_evidence"] = "infra/tf/prod/waf.tf:1"
    assert tools._save_impl(_model(), drift, "recon")["drift"] == 1
    assert tools.current_model()["drift"] == drift


# --- the store -------------------------------------------------------------


def test_save_persists_and_a_resumed_run_hydrates_it(tmp_path: Path) -> None:
    assert tools._get_impl()["found"] is False
    assert tools._save_impl(_model(), None, "recon")["success"] is True
    on_disk = json.loads((tmp_path / ".state" / "deployment.json").read_text())
    assert on_disk["written_by"] == "recon"
    # A JSON boolean from a values file is stored as its string form.
    assert on_disk["environments"]["staging"]["flags"]["ENABLE_LEGACY_EXPORT"]["value"] == "true"

    tools._MODEL.clear()
    tools.hydrate_deployment_model_from_disk(tmp_path / ".state")
    assert tools._get_impl()["model"] == on_disk

    tools.hydrate_deployment_model_from_disk(tmp_path / "another-run")
    assert tools._get_impl()["found"] is False


def test_amend_replaces_by_name_and_keeps_the_rest() -> None:
    assert tools._amend_impl({"production": {}}, None, "a")["success"] is False  # nothing saved
    tools._save_impl(_model(), None, "recon")
    patch = {
        "production": {
            "components": [
                {"name": "admin", "exposure": "internet", "evidence": "cloud:describe-sg sg-1"}
            ],
            "flags": {"NEW": {"value": "on", "evidence": "infra/helm/values-prod.yaml:90"}},
        }
    }
    drift = [
        {
            "fact": "admin security group",
            "repository_evidence": "infra/tf/prod/sg.tf:40",
            "cloud_evidence": "cloud:describe-sg sg-1",
        }
    ]
    assert tools._amend_impl(patch, drift, "cloud-check")["success"] is True
    production = tools.current_model()["environments"]["production"]
    assert [c["name"] for c in production["components"]] == ["api", "partner", "worker", "admin"]
    assert production["components"][-1]["exposure"] == "internet"
    assert set(production["flags"]) == {"ENABLE_LEGACY_EXPORT", "DEBUG_ROUTES", "NEW"}
    assert production["edge_controls"] == [{"kind": "waf", "evidence": "infra/tf/prod/waf.tf:1"}]

    bad = {"production": {"flags": {"X": {"value": "1"}}}}
    assert tools._amend_impl(bad, None, "a")["success"] is False
    assert "X" not in tools.current_model()["environments"]["production"]["flags"]


def test_get_returns_facets_for_a_route_and_a_flag() -> None:
    tools._save_impl(_model(), None, "recon")
    facets = tools._get_impl("/api/export?id=1", "ENABLE_LEGACY_EXPORT")["facets"]
    assert facets["environments"] == {
        "production": {"exposure": "unauthenticated"},
        "staging": {"exposure": "internal_network"},
    }
    assert [(g["environment"], g["state"]) for g in facets["gates"]] == [
        ("production", "closed"),
        ("staging", "open"),
    ]
    assert "facets" not in tools._get_impl()


def test_tools_are_registered() -> None:
    for tool in (
        tools.get_deployment_model,
        tools.save_deployment_model,
        tools.amend_deployment_model,
    ):
        assert tool in _BASE_TOOLS
    assert tools.get_deployment_model in _VALIDATOR_TOOLS
    assert tools.save_deployment_model not in _VALIDATOR_TOOLS


# --- reading ---------------------------------------------------------------


def test_gate_from_flag() -> None:
    model = _model()
    assert deployment.gate_from_flag(model, "production", "ENABLE_LEGACY_EXPORT") == {
        "kind": "feature_flag",
        "name": "ENABLE_LEGACY_EXPORT",
        "state": "closed",
        "source": "infra/helm/values-prod.yaml:88",
        "verified_by": "deployment_model",
        "environment": "production",
    }
    staging = deployment.gate_from_flag(model, "staging", "ENABLE_LEGACY_EXPORT")
    assert staging["state"] == "open"
    cloud = deployment.gate_from_flag(model, "production", "DEBUG_ROUTES")
    assert (cloud["state"], cloud["verified_by"]) == ("closed", "cloud")
    # A flag nobody recorded is unknown, never closed.
    missing = deployment.gate_from_flag(model, "production", "NOPE")
    assert missing["state"] == "unknown"
    assert "source" not in missing


@pytest.mark.parametrize(
    ("value", "state"),
    [("false", "closed"), ("0", "closed"), ("OFF", "closed"), ("Disabled", "closed"),
     ("", "closed"), ("true", "open"), ("1", "open"), ("v2", "open")],
)  # fmt: skip
def test_flag_truthiness(value: str, state: str) -> None:
    model = {"environments": {"dev": {"flags": {"F": {"value": value, "evidence": "a.env:1"}}}}}
    assert deployment.gate_from_flag(model, "dev", "F")["state"] == state


def test_component_exposure_matches_route_globs() -> None:
    model = _model()
    exposure = deployment.component_exposure
    assert exposure(model, "production", "/api/users/1") == "unauthenticated"
    assert exposure(model, "production", "/api") == "unauthenticated"
    # The longer glob is the more specific mount.
    assert exposure(model, "production", "/api/partner/orders") == "authenticated"
    assert exposure(model, "production", "admin") == "internal_network"
    assert exposure(model, "production", "/jobs/run") == "not_exposed"
    assert exposure(model, "production", "/health") == "unknown"
    assert exposure(model, "staging", "/api/users/1") == "internal_network"
    assert exposure(model, "dev", "/api/users/1") == "unknown"
    assert exposure({}, "production", "/api") == "unknown"


def test_derived_facets_pass_validation_and_make_the_kind_per_environment() -> None:
    model = _model()
    raw = {
        "input_control": "attacker",
        "exposure": "unauthenticated",
        "precondition": "perimeter",
        "environments": {
            **deployment.environment_facets(model, "/api/export"),
            "production": {"exposure": "unauthenticated", "precondition": "deploy"},
        },
        "gates": deployment.flag_gates(model, "ENABLE_LEGACY_EXPORT"),
    }
    facets, errors = evidence.validate_facets(raw)
    assert errors == []
    assert facets is not None
    assert facets["environments"]["staging"] == {"exposure": "internal_network"}
    assert {g["environment"]: g["verified_by"] for g in facets["gates"]} == {
        "production": "deployment_model",
        "staging": "deployment_model",
    }

    # A closed gate from the model is the evidence a non-perimeter precondition needs.
    practice = {
        "precondition": "deploy",
        "environments": deployment.environment_facets(model, "/jobs/run"),
        "gates": [deployment.gate_from_flag(model, "production", "ENABLE_LEGACY_EXPORT")],
    }
    facets, errors = evidence.validate_facets(practice)
    assert errors == []
    assert facets is not None
    assert facets["environments"] == {"production": {"exposure": "not_exposed"}}

    # No component for the route: nothing is asserted, so nothing is overridden.
    assert deployment.environment_facets(model, "/health") == {}


def test_model_evidence_files() -> None:
    model = _model()
    model["drift"] = [
        {
            "fact": "x",
            "repository_evidence": "infra/tf/prod/alb.tf:3-9",
            "cloud_evidence": "cloud:elbv2 describe-listeners",
        }
    ]
    assert deployment.model_evidence_files(model) == {
        "infra/k8s/prod/ingress.yaml",
        "infra/tf/prod/sg.tf",
        "infra/helm/values-prod.yaml",
        "infra/tf/prod/waf.tf",
        "infra/k8s/staging/ingress.yaml",
        "infra/helm/values-staging.yaml",
        "infra/tf/prod/alb.tf",
    }
    assert deployment.model_evidence_files({}) == set()


# --- between runs ----------------------------------------------------------


def test_the_branch_keeps_the_model_for_the_next_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(history, "_STORE_DIR", tmp_path / "findings")
    monkeypatch.setattr(history, "_STORE_PATH", tmp_path / "findings" / "history.json")
    monkeypatch.setattr(knowledge, "_ROOT", tmp_path / "knowledge")
    run_dir = tmp_path / "strix_data/runs" / "run-1"
    tools.hydrate_deployment_model_from_disk(runtime_state_dir(run_dir))
    tools._save_impl(_model(), None, "recon")
    record: dict[str, Any] = {
        "status": "completed",
        "source_refs": [
            {
                "repo_id": "a" * 16,
                "sha": "1" * 40,
                "ref": "main",
                "origin": "/src/api",
                "source_path": "/src/api",
                "workspace_subdir": "api",
            }
        ],
    }

    knowledge.snapshot(run_dir, record, [])
    knowledge.update_branch(run_dir, record)

    assert (knowledge.projects_root() / "api/runs/run-1/deployment.json").is_file()
    branch = knowledge.branch_dir(record["source_refs"])
    stored = json.loads(knowledge.branch_doc(record, "deployment.json"))
    assert deployment.model_evidence_files(stored) == deployment.model_evidence_files(_model())
    # The .md is what the next run is handed under /workspace/knowledge/, and it
    # carries the model whole so the agent can review and save it again.
    document = (branch / "deployment.md").read_text()
    assert "| api | internet | none | /api/* | `infra/k8s/prod/ingress.yaml:12` |" in document
    block = document.split("```json\n", 1)[1].split("\n```", 1)[0]
    tools.hydrate_deployment_model_from_disk(tmp_path / "next-run" / ".state")
    assert tools._save_impl(json.loads(block), None, "recon")["success"] is True
