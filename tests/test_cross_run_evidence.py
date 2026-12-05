"""A finding's identity and proofs across runs: assets, merged proofs, staleness, tripwires."""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.config import run_config
from strix.report import history, invariants, knowledge
from strix.report.state import ReportState


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


REPO = "a" * 16
SHA1, SHA2, SHA3 = "1" * 40, "2" * 40, "3" * 40
LOCAL, STAGING = "http://localhost:3000", "https://staging.shop.example.com"
ASSETS = {
    "assets": [
        {
            "name": "shop",
            "environments": {"local": {"url": LOCAL}, "staging": {"url": STAGING}},
        }
    ]
}
PRACTICE = {
    "precondition": "config",
    "gates": [
        {
            "kind": "feature_flag",
            "name": "LEGACY_EXPORT",
            "state": "closed",
            "verified_by": "static_trace",
            "source": "config/flags.py:12",
        }
    ],
}


@pytest.fixture(autouse=True)
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(history, "_STORE_DIR", tmp_path / "findings")
    monkeypatch.setattr(history, "_STORE_PATH", tmp_path / "findings" / "history.json")
    monkeypatch.setattr(knowledge, "_ROOT", tmp_path / "knowledge")
    run_config.configure(None)
    yield tmp_path
    run_config.configure(None)


def _refs(sha: str) -> list[dict[str, Any]]:
    return [
        {
            "repo_id": REPO,
            "sha": sha,
            "ref": "main",
            "origin": "/src/shop",
            "source_path": "/src/shop",
            "workspace_subdir": "shop",
        }
    ]


def _finding(title: str = "SQL injection in search", **extra: Any) -> dict[str, Any]:
    return {
        "id": "vuln-0001",
        "title": title,
        "severity": "high",
        "cwe": "CWE-89",
        "endpoint": "/search",
        "code_locations": [{"file": "app/search.py", "start_line": 10, "end_line": 12}],
        "evidence": "response contained the injected row",
        **extra,
    }


def _proof(environment: str, result: str, commit: str | None, at: str = "") -> dict[str, Any]:
    return {"environment": environment, "result": result, "commit": commit, "at": at}


def _save(
    tmp_path: Path,
    name: str,
    sha: str,
    findings: list[dict[str, Any]],
    changed_since: dict[str, list[str]] | None = None,
) -> tuple[Path, dict[str, Any]]:
    run_dir = tmp_path / "strix_data/runs" / name
    (run_dir / ".state").mkdir(parents=True, exist_ok=True)
    for finding in findings:
        history.record_finding(name, finding, sha)
    (run_dir / "vulnerabilities.json").write_text(json.dumps(findings))
    record = {
        "run_name": name,
        "status": "completed",
        "start_time": f"2026-11-0{name[-1]}T00:00:00+00:00",
        "source_refs": _refs(sha),
        "changed_since": changed_since or {},
    }
    knowledge.on_save(run_dir, record, findings)
    return run_dir, record


def _consolidated(sha: str = SHA1) -> list[dict[str, Any]]:
    index = knowledge.findings_dir(_refs(sha)) / "vulnerabilities.json"
    return list(json.loads(index.read_text()))


# --- identity -------------------------------------------------------------------


def test_fingerprint_without_an_asset_is_unchanged() -> None:
    report = {"target": STAGING, "cwe": "CWE-89", "endpoint": "/Search", "title": "SQL Injection"}
    raw = f"{STAGING}|cwe-89|/search|injection sql"
    assert history.fingerprint(report) == hashlib.sha256(raw.encode()).hexdigest()[:24]
    assert history.fingerprint(report) == history.legacy_fingerprint(report)


def test_one_asset_is_one_identity_across_its_environments() -> None:
    run_config.configure(ASSETS)
    local = _finding(target=LOCAL, endpoint=f"{LOCAL}/search")
    staging = _finding(target=STAGING, endpoint=f"{STAGING}/search")
    assert history.fingerprint(local) == history.fingerprint(staging)
    assert history.fingerprint(local) == history.fingerprint(_finding(target=LOCAL))
    assert history.legacy_fingerprint(local) != history.legacy_fingerprint(staging)
    # A target no asset declares keeps the old identity.
    other = _finding(target="https://other.example.com")
    assert history.fingerprint(other) == history.legacy_fingerprint(other)


def test_legacy_entry_is_linked_not_orphaned() -> None:
    old = _finding(target=STAGING)
    history.record_finding("run-1", old, SHA1)
    legacy = old["finding_fingerprint"]
    history.set_disposition(legacy, "risk_accepted", "behind the WAF", "sam")
    first_seen = history.load_history()[legacy]["first_seen"]

    run_config.configure(ASSETS)
    new = _finding(target=LOCAL)
    entry = history.record_finding("run-2", new, SHA2)
    fp = new["finding_fingerprint"]
    assert fp != legacy
    assert "aliases" not in entry  # the localhost URL was never filed under its own fingerprint

    entry = history.record_finding("run-3", _finding(target=STAGING), SHA2)
    assert entry["aliases"] == [legacy]
    assert entry["disposition"] == "risk_accepted"
    assert entry["first_seen"] == first_seen
    assert entry["first_seen_commit"] == SHA1
    assert entry["runs"] == ["run-1", "run-2", "run-3"]
    store = history.load_history()
    assert store[legacy]["superseded_by"] == fp
    # The fingerprint someone wrote down still works.
    assert history.set_disposition(legacy, "false_positive")
    assert history.load_history()[fp]["disposition"] == "false_positive"
    assert history.get_entry(legacy) == history.load_history()[fp]
    # Linking happens once.
    again = history.record_finding("run-4", _finding(target=STAGING), SHA2)
    assert again["aliases"] == [legacy]


# --- consolidated proofs -----------------------------------------------------------


def test_proofs_merge_across_runs_and_negative_does_not_downgrade(store: Path) -> None:
    _save(store, "run-1", SHA1, [_finding(proofs=[_proof("local", "positive", SHA1, "t1")])])
    _save(
        store,
        "run-2",
        SHA1,
        [
            _finding(
                proofs=[_proof("staging", "positive", None, "t2")],
                facets={"precondition": "perimeter"},
            )
        ],
    )
    (entry,) = _consolidated()
    assert {(p["environment"], p["result"]) for p in entry["proofs"]} == {
        ("local", "positive"),
        ("staging", "positive"),
    }
    assert entry["proven_in"] == ["staging", "local"]
    assert entry["facets"] == {"precondition": "perimeter"}

    # A negative replaces only its own environment and commit.
    _save(store, "run-3", SHA1, [_finding(proofs=[_proof("staging", "negative", None, "t3")])])
    (entry,) = _consolidated()
    assert entry["proven_in"] == ["local"]
    assert len(entry["proofs"]) == 2
    assert not entry.get("remediated")
    assert "validation" not in entry
    # A negative against another commit leaves the positive there alone.
    _save(store, "run-4", SHA1, [_finding(proofs=[_proof("local", "negative", SHA2, "t4")])])
    (entry,) = _consolidated()
    assert entry["proven_in"] == ["local"]
    assert len(entry["proofs"]) == 3


def test_reports_without_proofs_or_facets_still_consolidate(store: Path) -> None:
    _save(store, "run-1", SHA1, [_finding(poc_verification={"status": "verified"})])
    _save(store, "run-2", SHA2, [_finding()], {SHA1: ["app/search.py"]})
    (entry,) = _consolidated()
    assert "proofs" not in entry
    assert "newly_exposed" not in entry


# --- carry-over and staleness ------------------------------------------------------


def test_proof_carries_when_code_is_unchanged_and_goes_stale_when_not(store: Path) -> None:
    proofs = [_proof("code", "positive", SHA1), _proof("staging", "positive", None)]
    _save(store, "run-1", SHA1, [_finding(proofs=proofs)])
    fp = _consolidated()[0]["finding_fingerprint"]

    _save(store, "run-2", SHA2, [], {SHA1: ["README.md"]})
    (entry,) = _consolidated()
    code, staging = entry["proofs"]
    assert code["carried_from"] == SHA1
    assert code["carried_to"] == SHA2
    assert "stale" not in code
    assert entry["proven_in"] == ["staging", "code"]
    # No commit, so nothing can be said about it on code grounds.
    assert staging == _proof("staging", "positive", None)
    assert fp not in knowledge.retest([], set(), _refs(SHA2))

    _save(store, "run-3", SHA3, [], {SHA1: ["app/search.py"]})
    (entry,) = _consolidated()
    code, staging = entry["proofs"]
    assert code["stale"] is True
    assert "carried_from" not in code
    assert "stale" not in staging
    assert entry["proven_in"] == ["staging"]
    assert not entry.get("remediated")
    # Queued for re-test until a run proves it again.
    assert knowledge.retest([], set(), _refs(SHA3)) == {fp: SHA3}

    _save(store, "run-4", SHA3, [_finding(proofs=[_proof("code", "positive", SHA3)])])
    (entry,) = _consolidated()
    assert entry["proven_in"] == ["staging", "code"]
    assert knowledge.retest([], set(), _refs(SHA3)) == {}


def test_proof_with_no_recorded_diff_is_left_alone(store: Path) -> None:
    _save(store, "run-1", SHA1, [_finding(proofs=[_proof("code", "positive", SHA1)])])
    _save(store, "run-2", SHA2, [])
    (proof,) = _consolidated()[0]["proofs"]
    assert "stale" not in proof
    assert "carried_from" not in proof


# --- tripwires ------------------------------------------------------------------------


def test_changed_gate_source_reopens_a_practice(store: Path) -> None:
    _save(store, "run-1", SHA1, [_finding(facets=PRACTICE)])
    fp = _consolidated()[0]["finding_fingerprint"]
    snaps = knowledge.snapshots(REPO)
    assert knowledge.retest(snaps, {"docs/index.md"}, _refs(SHA2)) == {}
    assert knowledge.retest(snaps, {"config/flags.py"}, _refs(SHA2)) == {fp: SHA2}


def test_newly_exposed_is_set_then_cleared(store: Path) -> None:
    _save(store, "run-1", SHA1, [_finding(facets=PRACTICE)])
    assert "newly_exposed" not in _consolidated()[0]

    exposed = _finding(facets={"precondition": "perimeter"})
    run_dir, record = _save(store, "run-2", SHA2, [exposed])
    expected = {
        "from_kind": "practice",
        "to_kind": "vulnerability",
        "commit_range": f"{SHA1}..{SHA2}",
    }
    assert _consolidated()[0]["newly_exposed"] == expected
    # A later save of the same run still compares against the run before it.
    knowledge.on_save(run_dir, record, [exposed])
    assert _consolidated()[0]["newly_exposed"] == expected

    _save(store, "run-3", SHA3, [_finding(facets={"precondition": "perimeter"})])
    assert "newly_exposed" not in _consolidated()[0]


def test_newly_exposed_is_cleared_by_a_run_that_does_not_file_it(store: Path) -> None:
    _save(store, "run-1", SHA1, [_finding(facets=PRACTICE)])
    _save(store, "run-2", SHA2, [_finding(proofs=[_proof("local", "positive", SHA2)])])
    assert _consolidated()[0]["newly_exposed"]["to_kind"] == "vulnerability"
    _save(store, "run-3", SHA3, [])
    assert "newly_exposed" not in _consolidated()[0]


# --- ambiguous matches ---------------------------------------------------------------


def test_live_finding_matching_two_is_not_merged(store: Path) -> None:
    def live(fid: str, title: str) -> dict[str, Any]:
        return {"id": fid, "title": title, "severity": "high", "cwe": "CWE-639", "endpoint": "/o"}

    first = [live("vuln-0001", "Order read by another user"), live("vuln-0002", "Order deleted")]
    _save(store, "run-1", SHA1, first)
    _save(store, "run-2", SHA1, [live("vuln-0001", "IDOR on the orders endpoint")])
    entries = {e["title"]: e for e in _consolidated()}
    assert len(entries) == 3
    assert sorted(entries["IDOR on the orders endpoint"]["possibly_same_as"]) == sorted(
        f["finding_fingerprint"] for f in first
    )


# --- strix knowledge verify ------------------------------------------------------------


def _violations() -> dict[str, list[str]]:
    return {inv.id: found for inv, found in invariants.verify() if found}


def test_verify_reports_unbacked_proofs(store: Path) -> None:
    _save(store, "run-1", SHA1, [_finding(proofs=[_proof("local", "positive", SHA1)])])
    assert not {"K009", "K010", "K011"} & set(_violations())

    index = knowledge.findings_dir(_refs(SHA1)) / "vulnerabilities.json"
    entry = _consolidated()[0]
    entry["proven_in"] = ["production", "local"]
    entry["proofs"] = [
        {**_proof("local", "positive", SHA1), "stale": True},
        _proof("prod", "negative", None),
    ]
    entry.pop("evidence")
    index.write_text(json.dumps([entry]))
    found = _violations()
    assert len(found["K009"]) == 2  # production has no proof, local's is stale
    assert "'production'" in found["K009"][0]
    assert len(found["K010"]) == 1
    assert "'prod'" in found["K011"][0]


# --- re-scoring -----------------------------------------------------------------------


def test_report_is_rescored_when_its_kind_changes() -> None:
    state = ReportState("run-1")
    report_id = state.add_vulnerability_report(
        title="SQL injection in search", severity="high", cwe="CWE-89", facets=PRACTICE
    )
    report = state.vulnerability_reports[0]
    assert (report["latent_severity"], report["current_severity"]) == ("high", "info")
    before = report["priority_score"]

    state.set_system_fields(report_id, {"proofs": [_proof("local", "positive", SHA1)]})
    assert (report["latent_severity"], report["current_severity"]) == ("high", "high")
    assert report["priority_score"] > before

    state.update_vulnerability_report(report_id, {"facets": PRACTICE, "severity": "critical"})
    assert report["latent_severity"] == "critical"
