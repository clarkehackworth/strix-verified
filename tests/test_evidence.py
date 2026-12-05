"""Evidence model: facets in, kind / proofs / ceiling / tier out."""

from __future__ import annotations

from typing import Any

from strix.config import run_config
from strix.report import evidence
from strix.report.poc_verify import classify_poc_run, declared_markers


def _finding(**fields: Any) -> dict[str, Any]:
    return {"id": "v1", "title": "t", "severity": "high", **fields}


def test_practice_needs_positive_evidence() -> None:
    _, errors = evidence.validate_facets({"precondition": "config", "input_control": "operator"})
    assert "needs evidence" in errors[0]
    facets, errors = evidence.validate_facets(
        {
            "precondition": "deploy",
            "exposure": "not_exposed",
            "gates": [
                {"kind": "feature_flag", "name": "LEGACY", "state": "closed", "source": "c.yaml:4"}
            ],
        }
    )
    assert errors == []
    assert evidence.kind(_finding(facets=facets)) == "practice"
    assert evidence.action(_finding(facets=facets)) == "harden"
    _, errors = evidence.validate_facets(
        {"gates": [{"name": "LEGACY", "state": "closed"}], "precondition": "deploy"}
    )
    assert any("source" in e for e in errors)
    _, errors = evidence.validate_facets({"precondition": "perimeter", "input_control": "operator"})
    assert "contradicts" in errors[0]
    assert evidence.validate_facets({"exposure": "public"})[1]


def test_kind_order() -> None:
    perimeter = {"precondition": "perimeter", "input_control": "attacker"}
    assert evidence.kind(_finding()) == "unclassified"
    assert evidence.counts_toward_fail_on(_finding())  # unknown is not practice
    assert evidence.kind(_finding(facets=perimeter)) == "vulnerability"
    # Perimeter wins over existence; existence wins over a practice precondition.
    assert evidence.kind(_finding(cwe="CWE-798", facets=perimeter)) == "vulnerability"
    assert evidence.kind(_finding(cwe="CWE-798")) == "exposed"
    host = {"precondition": "host", "input_source": "needs shell on the box"}
    assert evidence.kind(_finding(facets=host)) == "practice"
    assert evidence.action(_finding(facets=host)) == "limit blast radius"
    assert not evidence.counts_toward_fail_on(_finding(facets=host))
    disputed = _finding(facets=perimeter, validation={"verdict": "refuted", "claim_correct": "no"})
    assert evidence.kind(disputed) is None
    # Real but unreached is a practice, never a refutation.
    unreached = _finding(
        facets=host, validation={"verdict": "refuted", "claim_correct": "yes", "reached": "no"}
    )
    assert evidence.kind(unreached) == "practice"


def test_legacy_reports_map_on_read() -> None:
    dormant = _finding(reachability="not_demonstrated", reachability_gap="route is not mounted")
    assert evidence.kind(dormant) == "practice"
    assert "facets" not in dormant  # stored data is not rewritten
    proven = _finding(reachability="demonstrated", poc_verification={"status": "verified"})
    assert evidence.kind(proven) == "vulnerability"


def test_signed_proofs_and_per_environment_kind() -> None:
    gated = {
        "precondition": "deploy",
        "gates": [
            {"name": "F", "state": "closed", "source": "prod.yaml:1", "environment": "production"}
        ],
        "environments": {"staging": {"precondition": "perimeter"}},
    }
    facets, errors = evidence.validate_facets(gated)
    assert errors == []
    finding = _finding(facets=facets)
    assert evidence.kind_matrix(finding) == {"staging": "vulnerability", "production": "practice"}
    assert evidence.kind(finding) == "vulnerability"  # headline is the worst

    finding = _finding(facets={"precondition": "host", "input_source": "x"})
    evidence.add_proof(finding, {"environment": "local", "result": "positive", "commit": "a1"})
    evidence.add_proof(finding, {"environment": "staging", "result": "negative", "commit": "a1"})
    assert finding["proven_in"] == ["local"]  # the staging negative removes nothing
    assert evidence.kind(finding, "local") == "vulnerability"
    assert evidence.kind(finding, "staging") == "practice"
    # A proof that only works as an admin shows the weakness, not attacker control.
    admin = _finding()
    evidence.add_proof(admin, {"environment": "local", "result": "positive", "privileged": True})
    assert admin["proven_in"] == []
    assert evidence.proof_result("precondition_unmet") == "not_attempted"
    assert evidence.proof_result("timeout") == "not_attempted"
    assert evidence.proof_result("not_reproduced") == "negative"


def test_proof_ceiling() -> None:
    secret = _finding(cwe="CWE-798")
    assert evidence.proof_progress(secret) == {
        "achieved": "inspection",
        "ceiling": "inspection",
        "at_ceiling": True,
    }
    internal = _finding(facets={"precondition": "perimeter", "exposure": "internal_network"})
    assert evidence.proof_ceiling(internal, ["local", "staging"]) == "staging"
    web = _finding(facets={"precondition": "perimeter"})
    evidence.add_proof(web, {"environment": "staging", "result": "positive"})
    assert evidence.proof_progress(web)["achieved"] == "staging"
    assert not evidence.proof_progress(web)["at_ceiling"]


def test_tier_inference() -> None:
    cases = {
        "http://localhost:3000": "local",
        "http://10.0.0.5/app": "local",
        "https://shop.local": "local",
        "http://juice-shop:3000": "local",
        "https://staging.shop.example.com": "staging",
        "https://shop-stg.example.com": "staging",
        "https://example.com/uat/login": "staging",
        "https://dev.example.com": "dev",
        "https://pr-42.preview.example.com": "dev",
        "https://shop.example.com": "production",
        "https://devices.example.com": "production",  # "dev" inside a word is not a label
        "https://8.8.8.8": "production",
    }
    assert {target: evidence.infer_tier(target) for target in cases} == cases


def test_component_tiers() -> None:
    def dep(**meta: str) -> dict[str, Any]:
        return _finding(finding_class="dependency_cve", dependency_metadata=meta)

    assert evidence.kind(dep()) == "unclassified"
    assert evidence.kind(dep(reachability="not_reachable")) == "practice"
    assert evidence.kind(dep(reachability="reachable")) == "practice"  # called, not attacker-fed
    assert evidence.kind(dep(component_reach="attacker_reachable")) == "vulnerability"


def test_poc_position_and_safety_markers() -> None:
    out = (
        "STRIX_POC_START\nSTRIX_POC_POSITION: identity:alice\nSTRIX_POC_SAFETY: read_only\n"
        "STRIX_POC_CONTROL: ok\nSTRIX_POC_EVIDENCE: read bob's order\n"
    )
    verdict = classify_poc_run(0, out)
    assert (verdict["status"], verdict["position"], verdict["safety"]) == (
        "verified",
        "identity:alice",
        "read_only",
    )
    assert declared_markers('print("STRIX_POC_SAFETY: read_only")')["safety"] == "read_only"
    assert declared_markers("print('hi')") == {"position": "unauthenticated", "safety": "mutating"}


def test_run_config_environments() -> None:
    config = {
        "assets": [
            {
                "name": "shop-api",
                "source": "./api",
                "environments": {
                    "staging": {"url": "https://shop-test.example.com", "deployed_ref": "v2"},
                    "production": {"url": "https://shop.example.com"},
                },
            }
        ],
        "context": [{"source": "./infra", "role": "infrastructure"}],
    }
    assert "authorization" in run_config.validate(config)[0]
    config["assets"][0]["environments"]["production"]["authorization"] = "SEC-1"
    assert run_config.validate(config) == []
    run_config.configure(config)
    try:
        # A declaration beats the guess ("test" in the host would say dev).
        staging = run_config.environment_for("https://shop-test.example.com/login")
        assert (staging["tier"], staging["source"], staging["asset"]) == (
            "staging",
            "declared",
            "shop-api",
        )
        assert staging["safety"]["poc_rerun"] == "read_only"
        guessed = run_config.environment_for("https://other.example.com")
        assert run_config.tier_label(guessed) == "production (inferred)"
        assert guessed["restricted"]
        assert not run_config.environment_for("http://localhost:3000")["restricted"]
        assert run_config.asset_for("/home/u/work/api") == "shop-api"
        assert run_config.context_sources() == ["./infra"]
    finally:
        run_config.configure(None)
