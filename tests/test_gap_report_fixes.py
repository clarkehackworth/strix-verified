"""Guards for the misses found comparing old and new DVGA / Juice Shop runs.

Each test names the regression it pins down; the run evidence is in the gap
report (juice-shop_f1dc vs juice-shop_8c6d, DVGA ebd3 vs 49ce).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from strix.report import class_seeds
from strix.report.finding_match import endpoints_of, match, score
from strix.report.state import ReportState, set_global_report_state
from strix.tools.coverage.tools import (
    _record_impl,
    _update_impl,
    get_coverage_entries,
    hydrate_coverage_from_disk,
    premise_candidates,
    reopen_rows_citing,
)
from strix.tools.validation.tools import _do_record


@pytest.fixture(autouse=True)
def coverage_store(tmp_path: Path) -> Path:
    hydrate_coverage_from_disk(tmp_path)
    return tmp_path


@pytest.fixture
def whitebox_state() -> Any:
    state = ReportState(run_name="test-run")
    state.run_record["targets_info"] = [{"type": "local_code", "details": {}}]
    state.vulnerability_reports.append({"id": "vuln-0031", "title": "cookie flags"})
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


def _rec(surface: str, risk: str, outcome: str, evidence: str) -> dict[str, Any]:
    return _record_impl(
        surface=surface,
        risk_area=risk,
        outcome=outcome,
        evidence=evidence,
        agent_id=None,
        agent_name="t",
    )


# --- static extraction (fixes 1, 3, 7) ---------------------------------------


def test_extractor_finds_workflows_unlocked_manifests_sinks_and_socket_events(
    tmp_path: Path,
) -> None:
    root = tmp_path / "app"
    (root / ".github/workflows").mkdir(parents=True)
    (root / ".github/workflows/release.yml").write_text("on: release\n")
    (root / "package.json").write_text("{}")
    (root / "routes").mkdir()
    (root / "routes/erase.ts").write_text("res.render('done', { ...req.body })\n")
    (root / "routes/items.ts").write_text("const b = JSON.parse(req.rawBody)\n")
    (root / "lib").mkdir()
    (root / "lib/ws.ts").write_text("socket.on('verifyX', (data) => data.includes('a'))\n")
    (root / "src").mkdir()
    (root / "src/search.ts").write_text("this.sanitizer.bypassSecurityTrustHtml(q)\n")
    (root / "data/static/codefixes").mkdir(parents=True)
    (root / "data/static/codefixes/x_1.ts").write_text("bypassSecurityTrustHtml(q)\n")
    script = Path(__file__).parents[1] / "strix/tools/endpoints/routes_sandbox.py"

    out = json.loads(subprocess.check_output([sys.executable, "-I", str(script), str(root)]))  # noqa: S603

    assert out["workflows"] == [".github/workflows/release.yml"]
    assert out["unlocked_manifests"] == ["package.json"]
    kinds = {(s["kind"], s["file"]) for s in out["technique_sinks"]}
    assert ("DOM XSS sink", "src/search.ts") in kinds
    assert ("template render with request data", "routes/erase.ts") in kinds
    assert ("request body parsed twice", "routes/items.ts") in kinds
    assert ("socket.io event handler", "lib/ws.ts") in kinds
    assert not any("codefixes" in f for _k, f in kinds)  # sample code is not the app
    assert {"method": "EVENT", "path": "/socket.io/verifyX"}.items() <= next(
        r for r in out["routes"] if r["method"] == "EVENT"
    ).items()


def test_seed_rows_cover_workflows_techniques_and_mark_unlocked_manifests() -> None:
    rows = class_seeds.seed_rows(
        ["package.json"],
        [],
        unlocked=["package.json"],
        workflows=[".github/workflows/ci.yml"],
        technique_sinks=[{"file": "a.ts", "line": 3, "kind": "DOM XSS sink", "risk_area": "dom"}],
    )
    surfaces = [r["surface"] for r in rows]
    assert "dependency manifest: package.json (no lockfile)" in surfaces
    assert "ci workflow: .github/workflows/ci.yml" in surfaces
    assert "technique sink: a.ts:3 (DOM XSS sink)" in surfaces
    assert all(class_seeds.is_seed_surface(s) for s in surfaces)


def test_mode_rows_only_when_the_target_has_several_modes() -> None:
    assert class_seeds.mode_rows(["easy"]) == []
    rows = class_seeds.mode_rows(["easy", "hard", "hard"])
    assert [r["surface"] for r in rows] == ["security mode: easy", "security mode: hard"]
    assert class_seeds.is_seed_surface(rows[1]["surface"])


# --- coverage refusals (fixes 1b, 3b, 4, 6) ----------------------------------


@pytest.mark.usefixtures("whitebox_state")
def test_reported_must_cite_a_filed_finding() -> None:
    rejected = _rec("POST /reset", "rate limit", "reported", "spoofable X-Forwarded-For")
    assert rejected["success"] is False and "vuln-XXXX" in rejected["error"]
    unknown = _rec("POST /reset", "rate limit", "reported", "filed as vuln-0999")
    assert unknown["success"] is False and "vuln-0999" in unknown["error"]
    assert _rec("POST /reset", "rate limit", "reported", "filed vuln-0031")["success"]


def test_ci_cannot_be_not_applicable_when_workflows_exist() -> None:
    _rec("ci workflow: .github/workflows/ci.yml", class_seeds.CI_RISK, "needs_follow_up", "seed")
    result = _rec(".github/workflows", "CI/CD pipeline security", "not_applicable", "ephemeral")
    assert result["success"] is False and "workflow" in result["error"]


def test_unlocked_manifest_needs_a_version_source_besides_trivy_fs() -> None:
    seeded = _rec(
        "dependency manifest: package.json (no lockfile)", "components", "needs_follow_up", "s"
    )
    entry = seeded["entry_id"]
    refused = _update_impl(
        entry_id=entry,
        outcome="ruled_out",
        evidence="trivy fs baseline returned zero Results",
        agent_id=None,
        agent_name="t",
    )
    assert refused["success"] is False
    ok = _update_impl(
        entry_id=entry,
        outcome="ruled_out",
        evidence="checked trivy-rootfs.json and OSV for every installed package@version",
        agent_id=None,
        agent_name="t",
    )
    assert ok["success"] is True


def test_hardcoded_key_cannot_clear_a_crypto_sink() -> None:
    result = _rec(
        "crypto sink: lib/insecurity.ts:41 (weak hash/HMAC)",
        "cryptographic weakness",
        "ruled_out",
        "HMAC-SHA256 is not weak; the weakness is the hardcoded key",
    )
    assert result["success"] is False


@pytest.mark.usefixtures("whitebox_state")
def test_deployment_gate_does_not_clear_code_in_a_whitebox_scan() -> None:
    result = _rec(
        "POST /b2b/v2/orders",
        "RCE",
        "ruled_out",
        "handler skips orderLinesData unless RCE challenge enabled (isChallengeEnabled)",
    )
    assert result["success"] is False and "practice" in result["error"]
    set_global_report_state(None)  # black-box: the deployment is the target
    assert _rec("POST /b2b/v2/orders", "RCE", "ruled_out", "challenge is disabled in docker")[
        "success"
    ]


# --- premise recheck (fix 5) -------------------------------------------------


def test_premise_candidates_find_a_clearance_the_finding_contradicts() -> None:
    for i in range(30):  # background rows so rare words stay rare
        _rec(
            f"GET /api/thing{i}", f"idor {i}", "no_issue_found", f"two tenants got 403 on thing{i}"
        )
    csrf = _rec(
        "POST /dataerasure",
        "CSRF",
        "ruled_out",
        "authenticates via req.cookies.token only, but the server never issues a token cookie "
        "(res.cookie unreachable)",
    )["entry_id"]

    found = premise_candidates(
        "Session token cookie without HttpOnly: Set-Cookie: token=<jwt> via res.cookie('token')",
        exclude_id="vuln-0031",
    )

    assert csrf in [c["entry_id"] for c in found]


def test_refuted_finding_reopens_rows_that_cite_it() -> None:
    entry = _rec(
        "POST /graphql (nested depth)", "depth limit", "no_issue_found", "dead code per vuln-0004"
    )["entry_id"]
    _rec("POST /graphql (other)", "query cost", "no_issue_found", "unrelated, cost guard holds")

    assert reopen_rows_citing("vuln-0004", "was refuted") == [entry]
    row = next(e for e in get_coverage_entries() if e["entry_id"] == entry)
    assert row["outcome"] == "needs_follow_up"


# --- strix lost matching ------------------------------------------------------


def test_busy_endpoint_alone_does_not_pair_unrelated_findings() -> None:
    old = [
        {"title": "GraphQL password field returns plaintext passwords", "endpoint": "/graphql",
         "cwe": "CWE-863"},
        *({"title": f"filler {i}", "endpoint": "/graphql"} for i in range(5)),
    ]  # fmt: skip
    new = [{"title": "Query-protection middleware never executes", "endpoint": "POST /graphql",
            "cwe": "CWE-863"}]  # fmt: skip
    assert 0 not in match(old, new)


def test_reworded_finding_matches_on_endpoint_from_title_and_html_unescape() -> None:
    old = {"title": "Persistent mode flip via X-DVGA-MODE and GET /difficulty/&lt;level&gt;",
           "cwe": "CWE-863"}  # fmt: skip
    new = {"title": "Unauthenticated global difficulty toggle via GET /difficulty/{level}",
           "endpoint": "/difficulty/{level}", "cwe": "CWE-306"}  # fmt: skip
    assert endpoints_of(old) == endpoints_of(new) == {"/difficulty/{}"}
    assert match([old], [new]) == {0: new}


def test_same_sink_matches_across_repo_prefixed_paths() -> None:
    old = {"title": "SQL injection in pastes filter", "cwe": "CWE-89",
           "code_locations": [{"file": "core/views.py", "start_line": 318}]}  # fmt: skip
    new = {"title": "Unauthenticated SQLi in Query.pastes", "cwe": "CWE-89",
           "code_locations": [{"file": "DVGA/core/views.py", "start_line": 320}]}  # fmt: skip
    assert score(old, new) >= 6


def test_one_new_finding_can_report_several_old_ones() -> None:
    old = [
        {"title": "editPaste updates any paste with no owner check", "endpoint": "/api/paste/{id}"},
        {
            "title": "deletePaste destroys any paste with no owner check",
            "endpoint": "/api/paste/{id}",
        },
    ]
    new = [{"title": "Any caller can edit or delete any paste: no owner check",
            "endpoint": "/api/paste/:id"}]  # fmt: skip
    assert set(match(old, new)) == {0, 1}


def test_validator_refutation_reopens_rows_citing_the_finding(whitebox_state: Any) -> None:
    whitebox_state.vulnerability_reports.append(
        {"id": "vuln-0004", "title": "middleware dead", "severity": "high", "cvss": 7.3}
    )
    whitebox_state.save_run_data = lambda *_a, **_k: None  # no run directory in this test
    entry = _rec("POST /graphql (depth)", "depth limit", "no_issue_found", "no cap: vuln-0004")[
        "entry_id"
    ]

    result = _do_record(
        assigned_report_id="vuln-0004",
        agent_id="v1",
        report_id="vuln-0004",
        verdict="refuted",
        claim_correct="no",
        reached="no",
        reasoning="middleware runs via MiddlewareManager",
        evidence="X-DVGA-MODE: Expert blocks introspection",
    )

    assert result["coverage_reopened"] == [entry]


# --- second gap pass: walkthrough / companion-guide misses --------------------


def test_extractor_seeds_extension_checks_client_credentials_and_seeded_accounts(
    tmp_path: Path,
) -> None:
    root = tmp_path / "app"
    (root / "routes").mkdir(parents=True)
    (root / "routes/fileServer.ts").write_text("return f.endsWith('.md') || f.endsWith('.pdf')\n")
    (root / "scripts").mkdir()
    (root / "scripts/pack.ts").write_text("if (f.endsWith('.zip')) {}\n")  # build tooling
    (root / "frontend/src/app/login").mkdir(parents=True)
    (root / "frontend/src/app/login/login.component.ts").write_text(
        "public testingPassword = 'IamUsedForTesting'\n"
    )
    (root / "data/static").mkdir(parents=True)
    (root / "data/static/users.yml").write_text("- email: admin\n  password: 'admin123'\n")
    script = Path(__file__).parents[1] / "strix/tools/endpoints/routes_sandbox.py"

    out = json.loads(subprocess.check_output([sys.executable, "-I", str(script), str(root)]))  # noqa: S603

    got = {(s["kind"], s["file"], s["line"]) for s in out["technique_sinks"]}
    assert ("file extension check", "routes/fileServer.ts", 1) in got
    assert sum(1 for k, f, _ in got if f == "routes/fileServer.ts") == 1  # one row per line
    assert not any(f.startswith("scripts/") for _k, f, _ in got)
    assert ("client-side credential", "frontend/src/app/login/login.component.ts", 1) in got
    assert ("seeded account credentials", "data/static/users.yml", 2) in got


def test_spa_routes_cannot_be_waived_or_cleared_in_bulk() -> None:
    bulk = "SPA #/administration, SPA #/accounting, SPA #/web3-sandbox"
    waived = _rec(bulk, "client-side route guards", "not_applicable", "guards are UX only")
    assert waived["success"] is False and "not not_applicable" in waived["error"]
    cleared = _record_impl(
        surface=bulk,
        risk_area="client-side route guards",
        outcome="no_issue_found",
        evidence="each view loaded and its API calls were authorized",
        operations=["SPA #/administration", "SPA #/accounting", "SPA #/web3-sandbox"],
        agent_id=None,
        agent_name="t",
    )
    assert cleared["success"] is False and "one row per route" in cleared["error"]
    assert _rec("SPA #/web3-sandbox", "hidden feature", "no_issue_found", "only a stub")["success"]


def test_weak_hash_over_passwords_cannot_be_cleared() -> None:
    result = _rec(
        "crypto sink: lib/insecurity.ts:41 (weak hash/HMAC (MD5/SHA1))",
        "cryptographic weakness",
        "ruled_out",
        "security.hash() MD5 is used for password hashing (models/user.ts:73)",
    )
    assert result["success"] is False and "passwords" in result["error"]


def test_graphql_technique_cannot_be_cleared_on_another_findings_claim() -> None:
    leaning = _rec(
        "POST /graphql (nested field depth)",
        "GraphQL abuse technique — query depth",
        "no_issue_found",
        "No depth cap applies: the middleware is dead code (vuln-0004)",
    )
    assert leaning["success"] is False
    assert _rec(
        "POST /graphql (field suggestions)",
        "GraphQL abuse technique — field suggestion",
        "ruled_out",
        "misspelled fields return no 'Did you mean' hint with introspection off",
    )["success"]


def test_coverage_row_correcting_a_finding_holds_the_scan_until_revised(
    whitebox_state: Any,
) -> None:
    whitebox_state.vulnerability_reports.append(
        {"id": "vuln-0004", "title": "middleware never executes", "severity": "high"}
    )
    whitebox_state.save_run_data = lambda *_a, **_k: None

    result = _rec(
        "GET /graphiql (env cookie gate)",
        "client-controlled cookie gate",
        "reported",
        "Corrected mechanism: graphql-core applies middleware via MiddlewareManager, so the "
        "claim in vuln-0004 is wrong; the gate is bypassed by setting env=graphiql:enable",
    )

    assert result["findings_to_correct"] == ["vuln-0004"]
    report = whitebox_state.vulnerability_reports[-1]
    assert report["premise_disputed"]["entry_id"] == result["entry_id"]
