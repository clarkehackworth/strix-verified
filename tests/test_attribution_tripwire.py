"""Proxy-marker attribution of requests to identities, and the infrastructure-change tripwire."""

from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface import git_state
from strix.report import delta, history, knowledge
from strix.report import endpoints as inventory
from strix.report import state as report_state
from strix.tools.coverage.tools import hydrate_coverage_from_disk
from strix.tools.endpoints import tools as endpoint_tools
from strix.tools.proxy import caido_api
from strix.tools.proxy import tools as proxy_tools
from strix.tools.resources import registry
from strix.tools.resources import tools as resource_tools


if TYPE_CHECKING:
    from pathlib import Path


# --- A: marker attribution ----------------------------------------------------


def _identity(name: str, tenant: str) -> dict[str, Any]:
    return {"name": name, "role": "member", "tenant": tenant, "auth": {"method": "browser_session"}}


def _browser(identity: str, colour: str | None) -> dict[str, Any]:
    marker = {"proxy_marker": {"header": "X-PwnFox-Color", "value": colour}} if colour else {}
    return {"name": f"browser-{identity}", "identity": identity, "via": {"mcp": "chrome"}, **marker}


CONFIG: dict[str, Any] = {
    "identities": [_identity("alice", "acme"), _identity("bob", "globex")],
    "resources": [_browser("alice", "blue"), _browser("bob", "red")],
}
PAIR = [{"kind": "horizontal", "identities": ["alice", "bob"]}]
# (method, host, path, raw request headers) as the proxy logged them.
REQUESTS = [
    ("GET", "app.test", "/api/orders/1", "x-pwnfox-color: blue"),
    ("GET", "app.test", "/api/orders/2", "X-PwnFox-Color: red"),
    ("POST", "app.test", "/api/orders", "X-PwnFox-Color: blue"),
    ("GET", "app.test", "/api/health", ""),
    ("GET", "app.test", "/static/app.js", "X-PwnFox-Color: blue"),
    ("GET", "other.test", "/api/orders/3", "X-PwnFox-Color: red"),
]


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    assert registry.validate(CONFIG) == []
    registry.configure(CONFIG)
    hydrate_coverage_from_disk(tmp_path)
    endpoint_tools.hydrate_endpoints_from_disk(tmp_path)
    state = SimpleNamespace(run_record={"scan_mode": "standard"}, vulnerability_reports=[], saves=0)
    state.save_run_data = lambda: setattr(state, "saves", state.saves + 1)
    monkeypatch.setattr(report_state, "_global_report_state", state)
    yield state
    registry.configure(None)


@pytest.fixture
def proxy(monkeypatch: pytest.MonkeyPatch) -> list[str | None]:
    """A Caido stand-in: serves REQUESTS, applying ``req.raw.cont`` case-insensitively."""
    filters: list[str | None] = []

    async def list_requests(_client: Any, *, httpql_filter: str | None = None, **_: Any) -> Any:
        filters.append(httpql_filter)
        needle = httpql_filter.split('"')[1].lower() if httpql_filter else ""
        edges = [
            SimpleNamespace(node=SimpleNamespace(request=SimpleNamespace(method=m, host=h, path=p)))
            for m, h, p, raw in REQUESTS
            if needle in raw.lower()
        ]
        return SimpleNamespace(
            edges=edges, page_info=SimpleNamespace(has_next_page=False, end_cursor=None)
        )

    monkeypatch.setattr(caido_api, "list_requests_with_client", list_requests)
    return filters


INNER = {"caido_client": object(), "scope_target_values": ["https://app.test"]}


async def test_marked_requests_are_attributed_with_a_server_side_filter(
    run: Any, proxy: list[str | None]
) -> None:
    observed = await proxy_tools.observed_endpoints(INNER)

    assert proxy == [
        None,
        'req.raw.cont:"X-PwnFox-Color: blue"',
        'req.raw.cont:"X-PwnFox-Color: red"',
    ]
    assert observed == [
        {"method": "GET", "path": "/api/health"},
        {"method": "GET", "path": "/api/orders/:id", "identities": ["alice", "bob"]},
        {"method": "POST", "path": "/api/orders", "identities": ["alice"]},
    ]

    counts = endpoint_tools.observed_source_seed(observed or [])
    seen = {inventory.label(e): e.get("identities_seen") for e in endpoint_tools.get_endpoints()}

    assert counts == {"added": 3, "attributed": 3}
    assert seen == {
        "GET /api/health": None,
        "GET /api/orders/:id": ["alice", "bob"],
        "POST /api/orders": ["alice"],
    }
    assert run.run_record["identity_requests"] == {
        "alice": ["GET /api/orders/:id", "POST /api/orders"],
        "bob": ["GET /api/orders/:id"],
    }
    assert run.saves == 1


async def test_no_marker_declared_changes_nothing(run: Any, proxy: list[str | None]) -> None:
    registry.configure({**CONFIG, "resources": [_browser("alice", None)]})

    observed = await proxy_tools.observed_endpoints(INNER)

    assert proxy == [None]
    assert all("identities" not in spec for spec in observed or [])
    assert endpoint_tools.observed_source_seed(observed or [])["attributed"] == 0
    assert "identity_requests" not in run.run_record
    assert "Seen used by" not in inventory.render_markdown(endpoint_tools.get_endpoints(), [])


def test_the_marker_filter_escapes_quotes() -> None:
    assert proxy_tools._marker_filter("X-Tab", 'a"b\\') == r'req.raw.cont:"X-Tab: a\"b\\"'


@pytest.mark.usefixtures("run")
def test_identities_seen_merges_across_reconciliations_and_existing_endpoints() -> None:
    endpoint_tools._record_impl("GET /api/orders/:id | bearer token", "recon")
    spec = {"method": "GET", "path": "/api/orders/:id"}

    endpoint_tools.observed_source_seed([{**spec, "identities": ["bob"]}])
    endpoint_tools.observed_source_seed([{**spec, "identities": ["alice", "mallory"]}])
    endpoint_tools.observed_source_seed([spec])  # a later pass with nothing marked removes nothing
    (endpoint,) = endpoint_tools.get_endpoints()

    assert endpoint["identities_seen"] == ["alice", "bob"]  # an undeclared name is dropped
    assert endpoint["source"] != "observed"  # the record itself was not replaced
    assert endpoint["auth"] == "bearer token"


@pytest.mark.usefixtures("run")
def test_agent_reported_and_marker_paths_record_the_same_thing() -> None:
    result = resource_tools._fold_touched(
        dict(INNER), ["browser-bob"], [{"method": "GET", "url": "https://app.test/api/orders/7"}]
    )
    endpoint_tools.observed_source_seed(
        [{"method": "GET", "path": "/api/orders/:id", "identities": ["alice"]}]
    )
    (endpoint,) = endpoint_tools.get_endpoints()

    assert result["attributed"] == {"bob": 1}
    assert endpoint["identities_seen"] == ["alice", "bob"]
    assert registry.touched() == {
        "bob": ["GET /api/orders/:id"],
        "alice": ["GET /api/orders/:id"],
    }


def _endpoint(seen: list[str] | None) -> dict[str, Any]:
    extra = {"identities_seen": seen} if seen else {}
    return {"id": "EP-0001", "method": "POST", "path": "/api/orders", "auth": "bearer", **extra}


def _access_row(identities: list[str]) -> dict[str, Any]:
    return {
        "surface": "POST /api/orders",
        "risk_area": "authorization (IDOR)",
        "outcome": "no_issue_found",
        "identities": identities,
    }


def test_a_named_pair_seen_from_one_side_is_noted_on_the_gap() -> None:
    rows = [_access_row(["alice", "bob"])]
    both = {"alice", "bob"}

    gaps = inventory.endpoint_gaps([_endpoint(["alice"])], rows, PAIR, both)
    # The write endpoint's input gap is the one open; the pair gate itself is satisfied.
    assert [g["kind"] for g in gaps] == ["endpoint_input_unchecked"]
    assert "only alice was seen, not bob" in gaps[0]["identity_evidence"]
    assert gaps[0]["identity_evidence"] in gaps[0]["detail"]
    assert "only alice was seen, not bob" in inventory.one_sided_note(
        _endpoint(["alice"]), inventory.one_sided_pairs(_endpoint(["alice"]), rows, PAIR, both)
    )

    unchanged = [
        inventory.endpoint_gaps([_endpoint(["alice", "bob"])], rows, PAIR, both),  # both seen
        inventory.endpoint_gaps([_endpoint(None)], rows, PAIR, both),  # nothing attributed
        inventory.endpoint_gaps([_endpoint(["alice"])], rows, PAIR, {"alice"}),  # bob: no marker
        inventory.endpoint_gaps([_endpoint(["alice"])], rows, PAIR, set()),  # no marker at all
    ]
    for result in unchanged:
        assert [g["kind"] for g in result] == ["endpoint_input_unchecked"]
        assert "identity_evidence" not in result[0]
        assert "was seen" not in result[0]["detail"]


def test_the_note_does_not_stand_in_for_a_pair_no_row_names() -> None:
    gaps = inventory.endpoint_gaps(
        [_endpoint(["alice"])], [_access_row(["alice"])], PAIR, {"alice", "bob"}
    )

    access = next(g for g in gaps if g["kind"] == "endpoint_access_control_unchecked")
    assert access["missing_pairs"] == ["alice+bob (horizontal)"]
    assert "identity_evidence" not in access


def test_endpoints_md_shows_who_was_seen(run: Any) -> None:
    run.run_record["scan_mode"] = "deep"
    text = inventory.render_markdown([_endpoint(["alice"])], [_access_row(["alice", "bob"])])

    assert "Seen used by: alice." in text
    assert "only alice was seen, not bob" in text


# --- B: a change in the infrastructure repository -----------------------------


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _init(path: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (path / name).parent.mkdir(parents=True, exist_ok=True)
        (path / name).write_text(text)
    _git(path, "init", "-q", "-b", "main")
    _git(path, "config", "user.email", "t@example.com")
    _git(path, "config", "user.name", "t")
    _git(path, "add", ".")
    _git(path, "commit", "-q", "-m", "first")
    return path


INFRA_FILES = {
    "helm/values-prod.yaml": "ENABLE_LEGACY_EXPORT: false\n",
    "tf/prod/waf.tf": "resource waf {}\n",
}
MODEL = {
    "environments": {
        "production": {
            "flags": {
                "ENABLE_LEGACY_EXPORT": {
                    "value": "false",
                    "evidence": "/workspace/infra/helm/values-prod.yaml:1",
                }
            }
        }
    }
}


@pytest.fixture
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(history, "_STORE_DIR", tmp_path / "findings")
    monkeypatch.setattr(history, "_STORE_PATH", tmp_path / "findings" / "history.json")
    monkeypatch.setattr(knowledge, "_ROOT", tmp_path / "knowledge")
    (tmp_path / "app").mkdir()
    _init(tmp_path / "app", {"export.py": "def export(): ...\n", "b.py": "one\n"})
    (tmp_path / "infra").mkdir()
    return tmp_path


def _code_refs(root: Path) -> list[dict[str, Any]]:
    target = {
        "type": "local_code",
        "details": {"target_path": str(root / "app"), "workspace_subdir": "app"},
    }
    return git_state.source_refs([target])


def _context_source(root: Path) -> list[dict[str, Any]]:
    return [
        {
            "source_path": str(root / "infra"),
            "workspace_subdir": "infra",
            "read_only": True,
            "role": "infrastructure",
        },
        # A code target is a local source too, and is not a context source.
        {"source_path": str(root / "app"), "workspace_subdir": "app"},
    ]


def _practice(title: str, source: str) -> dict[str, Any]:
    return {
        "id": title,
        "title": title,
        "severity": "medium",
        "endpoint": "/export",
        "code_locations": [{"file": "export.py", "start_line": 1}],
        "facets": {
            "gates": [
                {
                    "kind": "feature_flag",
                    "name": "ENABLE_LEGACY_EXPORT",
                    "state": "closed",
                    "verified_by": "deployment_model",
                    "source": source,
                }
            ]
        },
    }


FINDINGS = [
    _practice("legacy export (workspace path)", "/workspace/infra/helm/values-prod.yaml:88"),
    _practice("legacy export (relative path)", "infra/helm/values-prod.yaml:88"),
    _practice("waf bypass", "infra/tf/prod/waf.tf:1"),
]


def _finished_run(root: Path, context: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A completed run that filed FINDINGS and saved a deployment model."""
    refs = _code_refs(root)
    run_dir = root / "strix_data/runs" / "run-old"
    state = run_dir / ".state"
    state.mkdir(parents=True)
    for finding in FINDINGS:
        history.record_finding("run-old", finding, refs[0]["sha"])
    (run_dir / "vulnerabilities.json").write_text(json.dumps(FINDINGS))
    (state / "deployment.json").write_text(json.dumps(MODEL))
    (state / "coverage.json").write_text(
        json.dumps(
            {
                "c1": {
                    "surface": "GET /export",
                    "outcome": "ruled_out",
                    "evidence": "flag off in /workspace/infra/helm/values-prod.yaml:88",
                },
                "c2": {"surface": "b.py", "outcome": "no_issue_found", "evidence": "ok"},
            }
        )
    )
    record = {
        "run_name": "run-old",
        "status": "completed",
        "start_time": "2026-11-01T00:00:00+00:00",
        "source_refs": refs,
        "context_refs": context,
    }
    knowledge.snapshot(run_dir, record, FINDINGS)
    knowledge.update_branch(run_dir, record)
    knowledge.consolidate(run_dir, record, FINDINGS)
    return refs


def _retested(baseline: dict[str, Any]) -> set[str]:
    by_fp = {history.fingerprint(f): f["title"] for f in FINDINGS}
    return {by_fp[fp] for fp in baseline["record"]["retest"]}


def test_a_git_context_source_records_its_commit(store: Path) -> None:
    infra = _init(store / "infra", INFRA_FILES)

    (ref,) = git_state.context_refs(_context_source(store))

    assert ref["sha"] == _git(infra, "rev-parse", "HEAD")
    assert (ref["ref"], ref["dirty"], ref["role"]) == ("main", False, "infrastructure")
    assert (ref["origin"], ref["workspace_subdir"]) == (str(infra), "infra")
    assert "files" not in ref


def test_a_plain_directory_is_hashed_tree_first_then_what_the_model_cites(store: Path) -> None:
    for name, text in INFRA_FILES.items():
        (store / "infra" / name).parent.mkdir(parents=True, exist_ok=True)
        (store / "infra" / name).write_text(text)
    (store / "infra" / "node_modules").mkdir()
    (store / "infra" / "node_modules" / "x.js").write_text("skipped")

    (tree,) = git_state.context_refs(_context_source(store))
    (cited,) = git_state.context_refs(_context_source(store), MODEL)

    assert "sha" not in tree
    assert tree["hashed"] == "tree"
    assert sorted(tree["files"]) == ["helm/values-prod.yaml", "tf/prod/waf.tf"]
    assert (cited["hashed"], list(cited["files"])) == ("cited", ["helm/values-prod.yaml"])
    assert cited["content_hash"] != tree["content_hash"]

    (store / "infra" / "helm/values-prod.yaml").write_text("ENABLE_LEGACY_EXPORT: true\n")
    (store / "infra" / "tf/prod/waf.tf").unlink()
    now = git_state.context_refs(_context_source(store))

    assert git_state.context_changed([tree], now)[0][1] == [
        "helm/values-prod.yaml",
        "tf/prod/waf.tf",
    ]
    assert git_state.context_changed([cited], now)[0][1] == ["helm/values-prod.yaml"]
    assert git_state.context_changed([], now)[0][1] is None  # never recorded: unknown, not "none"


def test_the_tree_hash_is_bounded(store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(git_state, "_CONTEXT_MAX_FILES", 2)
    monkeypatch.setattr(git_state, "_CONTEXT_MAX_FILE_BYTES", 4)
    for name in ("a", "b", "c"):
        (store / "infra" / name).write_text("longer than four bytes")

    (ref,) = git_state.context_refs(_context_source(store))

    assert ref["files"] == {"a": "size:22", "b": "size:22"}
    assert ref["truncated"] is True


@pytest.mark.parametrize("tracked_by", ["git", "hash"])
def test_a_changed_helm_values_file_reopens_the_findings_whose_gate_cites_it(
    store: Path, tracked_by: str
) -> None:
    infra = store / "infra"
    if tracked_by == "git":
        _init(infra, INFRA_FILES)
    else:
        for name, text in INFRA_FILES.items():
            (infra / name).parent.mkdir(parents=True, exist_ok=True)
            (infra / name).write_text(text)
    refs = _finished_run(store, git_state.context_refs(_context_source(store)))
    run_dir = store / "strix_data/runs" / "run-new"

    # The flag is flipped on in production; the application code is untouched.
    (infra / "helm/values-prod.yaml").write_text("ENABLE_LEGACY_EXPORT: true\n")
    if tracked_by == "git":
        _git(infra, "commit", "-qam", "enable legacy export")
    context = git_state.context_refs(_context_source(store))
    baseline = git_state.load_baseline("", refs, run_dir, None, context)

    # Both spellings of the path are caught; the finding gated by waf.tf is not.
    assert _retested(baseline) == {
        "legacy export (workspace path)",
        "legacy export (relative path)",
    }
    assert baseline["record"]["context_changed"] == ["helm/values-prod.yaml"]
    assert "infrastructure context (not a target): helm/values-prod.yaml" in baseline["instruction"]
    coverage = json.loads((run_dir / ".state" / "coverage.json").read_text())
    assert coverage["c1"]["outcome"] == "needs_follow_up"
    assert coverage["c1"]["evidence"].startswith("[STALE: helm/values-prod.yaml changed since")
    assert coverage["c2"]["outcome"] == "no_issue_found"

    # Each finding to re-test gets its own open coverage entry, and deployment.md is flagged.
    loaded = git_state.load_context(
        refs, run_dir, set(baseline["record"]["retest"]), context=context
    )
    assert loaded is not None
    coverage = json.loads((run_dir / ".state" / "coverage.json").read_text())
    assert sum(1 for e in coverage.values() if e.get("prior_finding")) == 2
    assert (
        "/workspace/infra (infrastructure context): files changed since (1): "
        "helm/values-prod.yaml. deployment.md was written before these changes and cites "
        "helm/values-prod.yaml"
    ) in loaded["instruction"]

    # The delta no longer calls such a finding "carried" on the strength of unchanged code.
    record = {"baseline": baseline["record"], "diff_scope": {"active": True, "repos": []}}
    assert delta._classify(FINDINGS[0], record, [], set())[0] != "carried"
    assert delta._classify(FINDINGS[2], record, [], set())[0] == "carried"


def test_an_unrelated_context_change_reopens_nothing(store: Path) -> None:
    infra = _init(store / "infra", {**INFRA_FILES, "README.md": "infra\n"})
    refs = _finished_run(store, git_state.context_refs(_context_source(store)))
    run_dir = store / "strix_data/runs" / "run-new"

    (infra / "README.md").write_text("infra, documented\n")
    _git(infra, "commit", "-qam", "docs")
    context = git_state.context_refs(_context_source(store))
    baseline = git_state.load_baseline("", refs, run_dir, None, context)

    assert baseline["record"]["retest"] == {}
    assert baseline["record"]["context_changed"] == ["README.md"]
    coverage = json.loads((run_dir / ".state" / "coverage.json").read_text())
    assert coverage["c1"]["outcome"] == "ruled_out"
    loaded = git_state.load_context(refs, run_dir, set(), context=context)
    assert loaded is not None
    assert (
        "files changed since (1): README.md. deployment.md was written before these changes:"
        in (loaded["instruction"])
    )


def test_no_context_source_leaves_the_record_and_baseline_as_before(store: Path) -> None:
    refs = _finished_run(store, [])
    run_dir = store / "strix_data/runs" / "run-new"

    baseline = git_state.load_baseline("", refs, run_dir)

    assert git_state.context_refs([{"source_path": str(store / "app")}]) == []
    assert baseline["record"]["retest"] == {}
    assert baseline["record"]["context_changed"] == []
    branch = knowledge.branch_knowledge(refs)
    assert branch is not None
    assert "context_refs" not in branch
