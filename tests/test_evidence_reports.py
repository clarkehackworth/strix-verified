"""Everything derived from a finding's recorded facts when rendering and gating."""

from __future__ import annotations

import importlib
import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.report import axes, evidence, funnel, project_report, secrets, verification
from strix.report.proof import proof_fidelity
from strix.report.sarif import build_sarif_report, write_sarif
from strix.report.writer import (
    atomic_write_text,
    render_left_on_target,
    render_vulnerability_md,
    write_executive_report,
    write_run_record,
)


if TYPE_CHECKING:
    from pathlib import Path

cli_main: Any = importlib.import_module("strix.interface.main")

CLOSED_GATE = {
    "kind": "feature_flag",
    "name": "ENABLE_IMPORT",
    "state": "closed",
    "source": "config/flags.py:12",
    "verified_by": "static_trace",
}
PRACTICE = {"precondition": "config", "input_control": "operator", "gates": [CLOSED_GATE]}
PERIMETER = {"precondition": "perimeter", "input_control": "attacker", "exposure": "authenticated"}
UNREACHED = {"verdict": "unreached"}
LEGACY_UNREACHED = {"verdict": "refuted", "claim_correct": "yes", "reached": "no"}
DISPUTED = {"verdict": "refuted", "claim_correct": "no"}


def _finding(ident: str, severity: str = "high", **extra: Any) -> dict[str, Any]:
    return {
        "id": ident,
        "title": f"finding {ident}",
        "severity": severity,
        "timestamp": "2026-12-04T10:00:00Z",
        **extra,
    }


@pytest.fixture(autouse=True)
def _no_secrets() -> Any:
    secrets.clear()
    yield
    secrets.clear()


def _sections(text: str) -> dict[str, str]:
    """Markdown body under each ``## `` heading, keyed by the heading without its count."""
    found: dict[str, str] = {}
    for block in text.split("\n## ")[1:]:
        heading, _, body = block.partition("\n")
        found[heading.rsplit(" (", 1)[0]] = body
    return found


# --- kind precedence and the unreached verdict --------------------------------


def test_validator_facets_outrank_the_filers() -> None:
    report = _finding("v1", facets=PERIMETER, facets_validator=PRACTICE)
    assert evidence.kind(report) == "practice"
    assert evidence.kind(_finding("v2", facets=PERIMETER)) == "vulnerability"


@pytest.mark.parametrize("validation", [UNREACHED, LEGACY_UNREACHED])
def test_unreached_is_a_practice_never_refuted(validation: dict[str, str]) -> None:
    bare = _finding("v1", validation=validation)
    assert verification.disposition(bare) == "dormant"
    assert verification.shown_verdict(validation) == "unreached"
    assert evidence.kind(bare) == "practice"
    # A filer's unproven "perimeter" does not survive the validator not reaching it.
    assert evidence.kind(_finding("v2", facets=PERIMETER, validation=validation)) == "practice"
    # A working exploit does.
    proven = _finding("v3", validation=validation, poc_verification={"status": "verified"})
    assert evidence.kind(proven) == "vulnerability"


def test_unreached_panel_majority_is_dormant() -> None:
    panel = {"validators": [{"verdict": "unreached"}, {"verdict": "unreached"}, DISPUTED]}
    assert verification.aggregate_verdicts(panel) == {
        "verdict": "unreached",
        "claim_correct": "yes",
        "reached": "no",
    }
    assert verification.disposition(_finding("v1", validation=panel)) == "dormant"


# --- the run report's verification section ------------------------------------


def test_render_section_places_each_finding_by_kind() -> None:
    reports = [
        _finding("vuln", facets=PERIMETER, poc_verification={"status": "verified"}),
        _finding("secret", cwe="CWE-798"),
        _finding("unknown"),
        _finding("gated", facets=PRACTICE),
        _finding("unreached", validation=UNREACHED),
        _finding("legacy", validation=LEGACY_UNREACHED),
        _finding("disputed", validation=DISPUTED),
    ]
    sections = _sections(verification.render_section(reports))

    def ids(title: str) -> set[str]:
        return {r["id"] for r in reports if f"| {r['id']} |" in sections[title]}

    titles = evidence.KIND_TITLES
    assert ids(titles["vulnerability"]) == {"vuln"}
    assert ids(titles["exposed"]) == {"secret"}
    assert ids(titles["unclassified"]) == {"unknown"}
    assert ids(titles["practice"]) == {"gated", "unreached", "legacy"}
    assert ids(verification.DISPUTED_TITLE) == {"disputed"}
    assert "| refuted |" not in sections[titles["practice"]]
    assert "gate `ENABLE_IMPORT` closed (config/flags.py:12)" in sections[titles["practice"]]
    row = "| fix now | verified_poc | isolation / production | code |"
    assert row in sections[titles["vulnerability"]]
    assert "Proof Fidelity" in sections


def test_render_section_shows_kind_per_environment() -> None:
    report = _finding(
        "v1",
        facets={
            **PRACTICE,
            "environments": {
                "staging": {"precondition": "perimeter"},
                "production": {"precondition": "config"},
            },
        },
    )
    text = verification.render_section([report])
    assert "by environment: staging: vulnerability, production: practice" in text
    assert f"## {evidence.KIND_TITLES['vulnerability']} (1)" in text  # the worst is the headline


# --- pentest_report.md --------------------------------------------------------


def test_project_report_sections_follow_kind() -> None:
    def row(ident: str, **extra: Any) -> dict[str, Any]:
        return _finding(ident, finding_fingerprint=f"fp-{ident}", runs=["r1"], **extra)

    findings = [
        row("vuln", facets=PERIMETER, proven_in=["staging"]),
        row("unreached", validation=UNREACHED),
        row("legacy", validation=LEGACY_UNREACHED),
        row("disputed", validation=DISPUTED),
        row(
            "exposed-now",
            facets=PERIMETER,
            newly_exposed={
                "from_kind": "practice",
                "to_kind": "vulnerability",
                "commit_range": "aaa111..bbb222",
            },
        ),
    ]
    text = project_report.render(
        project={"name": "p", "repos": []}, branch="main", findings=findings, runs=[]
    )
    sections = _sections(text)
    refuted = sections["Refuted by validation"]
    assert "finding disputed" in refuted
    assert "unreached" not in refuted
    assert "legacy" not in refuted
    practices = sections["Open findings"].split(f"### {evidence.KIND_TITLES['practice']}")[1]
    assert "finding unreached" in practices
    assert "finding legacy" in practices
    assert "validation: unreached" in practices
    assert "validation: refuted" not in practices
    assert "## Open findings (4)" in text
    assert "## Refuted by validation (1)" in text
    assert "proven in: staging" in text
    assert "proof (achieved / ceiling): none / production" in text
    assert text.index("## Newly exposed (1)") < text.index("## Open findings")
    assert "practice to vulnerability in `aaa111..bbb222`" in sections["Newly exposed"]


# --- per-finding markdown and the executive report ----------------------------


def test_finding_markdown_shows_kind_facets_and_proofs() -> None:
    report = _finding(
        "v1",
        facets={**PRACTICE, "exposure": "internal_network"},
        proofs=[
            {
                "environment": "staging",
                "environment_source": "declared",
                "result": "negative",
                "commit": "a1b2c3d4e5f6a7b8",
                "position": "unauthenticated",
                "safety": "read_only",
                "at": "2026-12-04T10:12:00Z",
            }
        ],
    )
    text = render_vulnerability_md(report)
    assert "**Kind:** practice" in text
    assert "**Action:** harden" in text
    assert "**Input control:** operator" in text
    assert "**Exposure:** internal_network" in text
    assert "**Precondition:** config" in text
    assert (
        "| ENABLE_IMPORT | feature_flag | closed | - | config/flags.py:12 | static_trace |" in text
    )
    assert (
        "| staging (declared) | negative | a1b2c3d4e5f6 | unauthenticated | read_only "
        "| 2026-12-04 |" in text
    )
    assert "**Proof (achieved / ceiling):** none / isolation" in text
    assert "## Verification" not in render_vulnerability_md(_finding("old"))


def test_left_on_target_lists_what_the_scan_created(tmp_path: Path) -> None:
    assert render_left_on_target(tmp_path) == ""
    write_executive_report(tmp_path, "body")
    assert "Left on target" not in (tmp_path / "penetration_test_report.md").read_text()

    state = tmp_path / ".state"
    state.mkdir()
    (state / "test_objects.json").write_text(
        json.dumps(
            {
                "user-41@example.com": {
                    "kind": "account",
                    "source": "agent",
                    "created_at": "2026-12-04T10:00:00Z",
                    "removal": "DELETE /api/users/41",
                },
                "key-77": {"kind": "api_key", "source": "agent"},
                "gone-9": {"kind": "record", "source": "agent", "removed": True},
                "given@example.com": {"kind": "account", "source": "provisioned"},
            }
        )
    )
    write_executive_report(tmp_path, "body")
    text = (tmp_path / "penetration_test_report.md").read_text()
    assert "# Left on target" in text
    assert (
        "| user-41@example.com | account | 2026-12-04T10:00:00Z | - | DELETE /api/users/41 |"
        in text
    )
    assert "| key-77 | api_key | - | - | not recorded |" in text
    assert "gone-9" not in text
    assert "given@example.com" not in text


# --- SARIF --------------------------------------------------------------------


def test_sarif_practice_is_a_note_with_its_facts() -> None:
    reports = [
        _finding("p1", "critical", facets=PRACTICE),
        _finding(
            "v1",
            "critical",
            facets=PERIMETER,
            proofs=[{"environment": "staging", "result": "positive"}],
        ),
    ]
    by_id = {
        result["properties"]["strix"]["id"]: result
        for result in build_sarif_report(reports)["runs"][0]["results"]
    }
    assert by_id["p1"]["level"] == "note"
    assert by_id["v1"]["level"] == "error"
    practice = by_id["p1"]["properties"]["strix"]["verification"]
    assert practice["kind"] == "practice"
    assert practice["action"] == "harden"
    assert practice["precondition"] == "config"
    assert practice["input_control"] == "operator"
    assert practice["gates"] == [CLOSED_GATE]
    assert (practice["proof_achieved"], practice["proof_ceiling"]) == ("none", "isolation")
    proven = by_id["v1"]["properties"]["strix"]["verification"]
    assert proven["kind"] == "vulnerability"
    assert proven["exposure"] == "authenticated"
    assert proven["proven_in"] == ["staging"]
    assert (proven["proof_achieved"], proven["proof_ceiling"]) == ("staging", "production")


def test_sarif_never_calls_an_unreached_finding_refuted() -> None:
    result = build_sarif_report([_finding("v1", validation=LEGACY_UNREACHED)])["runs"][0]
    found = result["results"][0]
    assert found["level"] == "note"
    assert found["properties"]["strix"]["verification"]["validator_verdict"] == "unreached"


# --- funnel -------------------------------------------------------------------


def test_funnel_splits_reach_into_input_and_surface() -> None:
    confirmed = {"verdict": "confirmed", "claim_correct": "yes", "reached": "no"}
    keys = [key for key, _ in funnel.STAGES]
    assert keys == [
        "filed",
        "validated",
        "claim_correct",
        "attacker_input",
        "exposed_surface",
        "proven",
    ]

    def stage(**extra: Any) -> str:
        return keys[funnel.stage_reached(_finding("v", validation=confirmed, **extra))]

    assert stage() == "claim_correct"
    assert stage(facets={"input_control": "operator", "exposure": "unauthenticated"}) == (
        "claim_correct"
    )
    assert stage(facets={"input_control": "attacker", "exposure": "not_exposed"}) == (
        "attacker_input"
    )
    assert stage(facets={"input_control": "attacker_indirect", "exposure": "internal_network"}) == (
        "exposed_surface"
    )
    # A positive proof from an attacker's position counts as both, and as proven.
    assert stage(proofs=[{"environment": "local", "result": "positive"}]) == "proven"
    # An exploit that only works with privileges proves the weakness, not the reach.
    assert stage(proofs=[{"environment": "local", "result": "positive", "privileged": True}]) == (
        "claim_correct"
    )
    legacy = _finding(
        "v",
        validation={"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"},
        reachability="demonstrated",
    )
    assert keys[funnel.stage_reached(legacy)] == "exposed_surface"


def test_funnel_renders_both_stages(tmp_path: Path) -> None:
    result = funnel.funnel(tmp_path, [_finding("v1", facets=PERIMETER)])
    assert result["stages"]["attacker_input"] == 0  # no validator verdict: stops at filed
    table = funnel.render([result])
    assert "Attacker-controlled input | Exposed surface" in table
    # A funnel.json written before the split still renders.
    assert funnel.render([{**result, "stages": {"filed": 1, "validated": 0, "triggerable": 0}}])


# --- axes ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("exposure", "scope"),
    [
        ("unauthenticated", "remote_unauthenticated"),
        ("authenticated", "remote_authenticated"),
        ("internal_network", "local"),
        ("not_exposed", "local"),
    ],
)
def test_scope_reads_exposure_not_the_title(exposure: str, scope: str) -> None:
    # The title would make the old heuristic say "authenticated".
    report = _finding("v1", endpoint="/api/token", facets={"exposure": exposure})
    assert axes.classify(report)["scope"] == scope


def test_scope_falls_back_to_the_heuristic_when_exposure_is_unknown() -> None:
    report = _finding("v1", endpoint="/api/token", facets={"exposure": "unknown"})
    assert axes.classify(report)["scope"] == "remote_authenticated"
    assert axes.classify(_finding("v2", endpoint="/api/items"))["scope"] == "remote_unauthenticated"


def test_a_proven_vulnerability_outranks_a_practice_of_equal_severity() -> None:
    practice = axes.classify_and_score(_finding("p1", "critical", facets=PRACTICE))
    proven = axes.classify_and_score(_finding("v1", "critical", facets=PERIMETER))
    assert (practice["latent_severity"], practice["current_severity"]) == ("critical", "info")
    assert (proven["latent_severity"], proven["current_severity"]) == ("critical", "critical")
    assert practice["axes"]["severity"] == "critical"  # the filed severity is kept
    assert proven["priority_score"] > practice["priority_score"]


# --- proof fidelity -----------------------------------------------------------


def test_full_exploit_needs_a_vulnerability() -> None:
    confirmed = {"verdict": "confirmed", "claim_correct": "yes", "reached": "yes"}
    verified = {"status": "verified"}
    legacy = _finding("v1", validation=confirmed, poc_verification=verified)
    assert proof_fidelity(legacy) == "full_exploit"
    # The only proof ran with privileges, so reach from an attacker's position is not shown.
    privileged = _finding(
        "v2",
        validation=confirmed,
        poc_verification=verified,
        facets=PRACTICE,
        proofs=[{"environment": "local", "result": "positive", "privileged": True}],
    )
    assert proof_fidelity(privileged) == "verified_poc"


# --- --fail-on ----------------------------------------------------------------


def test_fail_on_counts_by_kind() -> None:
    fails = cli_main.findings_fail_build
    practice = _finding("p1", "critical", facets=PRACTICE)
    unreached = _finding("p2", "critical", validation=UNREACHED)
    disputed = _finding("d1", "critical", validation=DISPUTED)
    for counted in (
        _finding("v1", "high", facets=PERIMETER),
        _finding("e1", "high", cwe="CWE-798"),
        _finding("u1", "high"),
    ):
        assert fails([counted], "high")
        assert not fails([counted], "critical")
    assert not fails([practice, unreached, disputed], "low")
    assert fails([practice, unreached, disputed, _finding("u1", "low")], "low")


def test_fail_on_practice_opts_practices_in() -> None:
    fails = cli_main.findings_fail_build
    practice = _finding("p1", "high", facets=PRACTICE)
    assert fails([practice], "low", fail_on_practice="high")
    assert not fails([practice], "low", fail_on_practice="critical")
    assert fails([practice], None, fail_on_practice="high")
    assert not fails([practice], None, fail_on_practice="critical")
    # Without --fail-on, every finding of another kind still fails.
    assert fails([practice, _finding("u1", "info")], None, fail_on_practice="critical")
    # With no threshold at all, any finding exits 2, as before.
    assert fails([practice], None)


def test_fail_on_verified_still_filters_first() -> None:
    fails = cli_main.findings_fail_build
    unverified = _finding("v1", "critical", facets=PERIMETER)
    verified = _finding("v2", "critical", facets=PERIMETER, poc_verification={"status": "verified"})
    assert not fails([unverified], "high", verified_only=True)
    assert fails([unverified, verified], "high", verified_only=True)
    # A practice a validator confirmed is verified, and still a practice.
    practice = _finding("p1", "critical", facets=PRACTICE, validation={"verdict": "confirmed"})
    assert not fails([practice], "high", verified_only=True)
    assert fails([practice], "high", verified_only=True, fail_on_practice="high")


# --- secret scrub -------------------------------------------------------------

SECRET = 'hunter2-"quoted"-pass'  # noqa: S105


def test_scrub_replaces_registered_values_only() -> None:
    secrets.register("abc")  # too short to be worth the damage to ordinary text
    secrets.register(None)
    secrets.register("token-abcdef")
    secrets.register("token-abcdef-longer")
    assert secrets.scrub("abc token-abcdef-longer token-abcdef") == "abc [redacted] [redacted]"
    secrets.clear()
    assert secrets.scrub("token-abcdef") == "token-abcdef"


def test_every_artifact_is_scrubbed(tmp_path: Path) -> None:
    secrets.register(SECRET)
    secrets.register_leaves(
        {
            "cookies": {"sid": "session-0123456789"},
            "headers": {"Authorization": "Bearer Bearer-xyz1", "Content-Type": "application/json"},
        }
    )
    assert secrets.scrub("application/json") == "application/json"
    atomic_write_text(tmp_path / "note.md", f"login with {SECRET} then session-0123456789")
    assert (tmp_path / "note.md").read_text() == "login with [redacted] then [redacted]"

    # Inside JSON the value is escaped; it is found in that form too.
    write_run_record(tmp_path, {"instruction": f"password is {SECRET}", "n": 1})
    record = json.loads((tmp_path / "run.json").read_text())
    assert record == {"instruction": "password is [redacted]", "n": 1}

    write_executive_report(tmp_path, f"signed in with {SECRET}")
    write_sarif(tmp_path, [_finding("v1", description=f"use {SECRET} and Bearer-xyz1")])
    for name in ("penetration_test_report.md", "findings.sarif"):
        text = (tmp_path / name).read_text()
        assert "hunter2" not in text
        assert "Bearer-xyz1" not in text
        assert "[redacted]" in text
    json.loads((tmp_path / "findings.sarif").read_text())


def test_run_config_secrets_are_registered(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALICE_PASSWORD", "correct-horse-battery")
    monkeypatch.delenv("BOB_PASSWORD", raising=False)
    config = {
        "identities": [
            {"name": "alice", "auth": {"method": "password", "secret_env": "ALICE_PASSWORD"}},
            {"name": "bob", "auth": {"method": "password", "secret_env": "BOB_PASSWORD"}},
            {"name": "carol", "auth": {"method": "browser"}},
        ]
    }
    assert secrets.register_run_config_secrets(config) == 1
    assert secrets.register_run_config_secrets(None) == 0
    assert secrets.scrub("pw=correct-horse-battery") == "pw=[redacted]"
