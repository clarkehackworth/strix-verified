"""Static first answers for validation levels 2, 3 and 5 (entry class, endpoint auth, tiers)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.report import endpoints as inventory
from strix.report.evidence import COMPONENT_TIERS
from strix.tools.endpoints import tools as endpoint_tools
from strix.tools.endpoints.routes_sandbox import route_auth, scan
from strix.tools.static_candidates import callgraph, callgraph_sandbox, components
from strix.tools.static_candidates import components_sandbox as sandbox
from strix.tools.static_candidates import tools as candidate_tools
from strix.tools.static_candidates.prepass import candidates_from_outputs, order_for_cap


if TYPE_CHECKING:
    from pathlib import Path


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _reach(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sinks: list[list[Any]]
) -> list[dict[str, Any]]:
    """Build the graph over ``tmp_path/src`` (Python only: no ast-grep needed) and label sinks."""
    graph = tmp_path / "graph.json"
    callgraph_sandbox.build(str(tmp_path / "src"), str(graph))
    capsys.readouterr()
    graph_obj = callgraph_sandbox.Graph(str(graph))
    out = []
    for file, line in sinks:
        fn = graph_obj.enclosing(file, line)
        assert fn is not None, (file, line)
        out.append({"fn": fn, "path": graph_obj.entry_path(fn)})
    return out


# --- entry classification -------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "decorators", "kind"),
    [
        ("list_users", "app.get('/users')", "route"),
        ("user_handler", "", "route"),
        ("doPost", "", "route"),
        ("main", "", "cli"),
        ("sync", "cli.command()", "cli"),
        ("on_message", "", "consumer"),
        ("OrderConsumer", "", "consumer"),
        ("reindex", "celery.task(bind=True)", "task"),
        ("nightly_job", "", "task"),
        ("tasks", "app.get('/task')", "route"),  # the path string is not a decorator name
        ("compute_total", "", None),
        ("once", "", None),  # `on` followed by lower case is not an event handler
    ],
)
def test_entry_kind(name: str, decorators: str, kind: str | None) -> None:
    assert callgraph_sandbox.entry_kind(name, decorators) == kind


@pytest.mark.parametrize(
    ("path", "is_test"),
    [
        ("tests/test_api.py", True),
        ("src/test_helpers.py", True),
        ("pkg/server_test.go", True),
        ("web/login.spec.ts", True),
        ("src/__mocks__/db.js", True),
        ("app/fixtures/seed.py", True),
        ("app/mock_server.py", True),
        ("src/api/users.py", False),
        ("src/contest.py", False),
    ],
)
def test_is_test_path(path: str, is_test: bool) -> None:
    assert callgraph_sandbox.is_test_path(path) is is_test


_APP = {
    "src/app.py": (
        "from db import run_query\n"
        "@app.get('/users')\n"
        "@login_required\n"
        "def list_users(q):\n"
        "    return run_query(q)\n"
        "\n"
        "def main():\n"
        "    return export_all()\n"
    ),
    "src/db.py": (
        "def run_query(q):\n"
        "    return execute(q)\n"
        "\n"
        "def export_all():\n"
        "    return execute('select')\n"
        "\n"
        "def only_tested(q):\n"
        "    return execute(q)\n"
    ),
    "src/tests/test_db.py": (
        "def handle_case():\n    return only_tested('x')\n\n"
        "def main():\n    return only_tested('y')\n"
    ),
}


def test_reach_reports_entry_kind_and_location(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, _APP)
    graph = tmp_path / "graph.json"
    callgraph_sandbox.build(str(tmp_path / "src"), str(graph))
    capsys.readouterr()
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO('[["db.py", 2], ["db.py", 5]]'))
    callgraph_sandbox.reach(str(graph))
    route, cli = json.loads(capsys.readouterr().out)

    assert route["reach"] == "entry_path_found"
    assert route["entry_kind"] == "route"
    assert route["entry"] == "app.py:4"
    assert route["entry_span"] == [2, 5]  # from the first decorator: where the route is declared
    assert cli["entry_kind"] == "cli"
    assert cli["entry"] == "app.py:7"


def test_path_rooted_only_in_test_code_is_no_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, _APP)
    (found,) = _reach(tmp_path, capsys, [["db.py", 8]])
    assert found["path"] is None
    # The test functions would match by name (handle_*, main); they are not entry seeds.
    graph = callgraph_sandbox.Graph(str(tmp_path / "graph.json"))
    assert not [f for f in graph.functions if f["file"].startswith("tests/") and f["entry"]]

    monkeypatch.setattr("sys.stdin", __import__("io").StringIO('[["db.py", 8]]'))
    callgraph_sandbox.reach(str(tmp_path / "graph.json"))
    (label,) = json.loads(capsys.readouterr().out)
    assert label["reach"] == "no_path_found"
    assert "entry" not in label
    # run_query and export_all have callers, only_tested does not (its callers are tests).
    assert label["graph_coverage"] == pytest.approx(0.67)


def test_route_registration_marks_named_handler(tmp_path: Path) -> None:
    """`router.get('/x', isAuthenticated, listUsers)` makes listUsers a route entry."""
    _write(tmp_path, {"src/routes.js": "router.get('/users', isAuthenticated, listUsers)\n"})
    functions = [
        {"name": "listUsers", "file": "users.js", "start": 1, "end": 5, "entry": False},
        {"name": "isAuthenticated", "file": "auth.js", "start": 1, "end": 5, "entry": False},
        {"name": "listUsers", "file": "test/users.test.js", "start": 1, "end": 5, "entry": False},
    ]
    callgraph_sandbox._route_handlers(str(tmp_path / "src"), functions)
    handler, guard, in_test = functions
    assert (handler["entry"], handler["kind"], handler["routes"]) == (
        True,
        "route",
        ["routes.js:1"],
    )
    assert guard["entry"] is False  # the guard runs before auth is decided: not the handler
    assert in_test["entry"] is False


# --- endpoint auth --------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "parsed"),
    [
        ("none", "none"),
        ("Public", "none"),
        ("unauthenticated", "none"),
        ("no auth required", "none"),
        ("none (should be admin)", "none"),
        ("bearer", "user"),
        ("session cookie", "user"),
        ("login required", "user"),
        ("JWT", "user"),
        ("user", "user"),
        ("authenticated", "user"),
        ("admin only", "role:admin"),
        ("admin", "role:admin"),
        ("role admin", "role:admin"),
        ("role: accounting", "role:accounting"),
        ("deluxe", "role:deluxe"),
        ("", "unknown"),
        ("-", "unknown"),
        ("unknown", "unknown"),
        ("see the middleware chain for details", "unknown"),
        (None, "unknown"),
    ],
)
def test_parse_auth(text: str | None, parsed: str) -> None:
    assert inventory.parse_auth(text) == parsed


@pytest.mark.parametrize(
    ("source", "ext", "auth"),
    [
        ("app.get('/users', isAuthenticated, listUsers)\n", ".js", "user"),
        ("app.get('/b', security.isAuthorized(), basket())\n", ".ts", "user"),
        ("app.post('/x', passport.authenticate('jwt', { session: false }), h)\n", ".js", "user"),
        ("router.delete('/users/:id', requireRole('admin'), remove)\n", ".js", "role:admin"),
        ("app.get('/a', isAdmin, panel)\n", ".js", "role:admin"),
        # The last argument is the handler, and the path is not a guard.
        ("app.post('/authenticate', authenticateUser)\n", ".js", "unknown"),
        ("app.get('/open', (req, res) => res.send('ok'))\n", ".js", "unknown"),
        ("@app.get('/me')\n@login_required\ndef me():\n    pass\n", ".py", "user"),
        ("@app.post('/login')\ndef authenticate_user(form):\n    pass\n", ".py", "unknown"),
        (
            "@router.get('/me')\nasync def me(user=Depends(get_current_user)):\n    pass\n",
            ".py",
            "user",
        ),
        (
            '@GetMapping("/a")\n@PreAuthorize("hasRole(\'ADMIN\')")\npublic A a() {}\n',
            ".java",
            "role:admin",
        ),
        (
            '[HttpGet("x")]\n[Authorize(Roles = "Manager")]\npublic IActionResult X() {}\n',
            ".cs",
            "role:manager",
        ),
        (
            "Route::get('/home', [HomeController::class, 'index'])->middleware('auth');\n",
            ".php",
            "user",
        ),
    ],
)
def test_route_auth_from_declaration(source: str, ext: str, auth: str) -> None:
    assert route_auth(source, 1, ext) == auth


def test_static_extraction_sets_auth_parsed_and_never_none(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "routes.js": (
                "app.get('/users', isAuthenticated, listUsers)\n"
                "app.get('/health', (req, res) => res.send('ok'))\n"
            )
        },
    )
    routes = {r["path"]: r for r in scan(str(tmp_path))["routes"]}
    assert routes["/users"]["auth_parsed"] == "user"
    assert "auth_parsed" not in routes["/health"]  # no guard seen is not proof of no auth


@pytest.fixture
def stores(tmp_path: Path) -> Path:
    endpoint_tools.hydrate_endpoints_from_disk(tmp_path)
    candidate_tools.hydrate_static_candidates_from_disk(tmp_path)
    return tmp_path


@pytest.mark.usefixtures("stores")
def test_inventory_keeps_auth_parsed_and_renders_it() -> None:
    endpoint_tools.seed_endpoints(
        [
            {"method": "GET", "path": "/users", "handler": "app.py:2", "auth_parsed": "user"},
            {"method": "GET", "path": "/x", "handler": "app.py:9", "auth_parsed": "bogus"},
        ],
        source="static",
    )
    by_path = {e["path"]: e for e in endpoint_tools.get_endpoints()}
    assert by_path["/users"]["auth_parsed"] == "user"
    assert "auth_parsed" not in by_path["/x"]

    # What an agent records is parsed; text that parses to nothing keeps the static value.
    endpoint_tools._record_impl("GET /users | admin only\nGET /x | bearer token", "tester")
    by_path = {e["path"]: e for e in endpoint_tools.get_endpoints()}
    assert by_path["/users"]["auth_parsed"] == "role:admin"
    assert by_path["/x"]["auth_parsed"] == "user"
    endpoint_tools._record_impl("GET /users | see notes for the full story", "tester")
    assert endpoint_tools.get_endpoints()[0]["auth_parsed"] == "role:admin"

    rendered = inventory.render_markdown(endpoint_tools.get_endpoints(), [])
    assert "bearer token (`user`)" in rendered
    # An inventory written before the field existed is parsed when read.
    assert inventory.auth_parsed_of({"auth": "public"}) == "none"


# --- joining the call graph to the inventory ------------------------------------


def _candidate(**fields: Any) -> dict[str, Any]:
    return {
        "tool": "opengrep",
        "rule": "sqli",
        "file": "db.py",
        "root": "/workspace/api",
        "lines": [2],
        "reach": "entry_path_found",
        "entry": "app.py:4",
        "entry_kind": "route",
        "entry_span": [2, 5],
        **fields,
    }


def _hint(candidate: dict[str, Any], endpoints: list[dict[str, Any]]) -> dict[str, Any]:
    hint = callgraph.facets_hint(candidate, endpoints)
    assert hint is not None
    return hint


def test_facets_hint_joins_entry_to_endpoint() -> None:
    endpoint = {"method": "GET", "path": "/users", "handler": "app.py:2", "auth": "bearer"}
    assert callgraph.facets_hint(_candidate(), [endpoint]) == {
        "input_control": "attacker",
        "exposure": "authenticated",
        "exposure_role": "user",
        "basis": "static_trace",
        "entry": "app.py:4",
        "endpoint": "GET /users",
    }
    admin = {**endpoint, "auth": "", "auth_parsed": "role:admin"}
    assert _hint(_candidate(), [admin])["exposure_role"] == "admin"
    public = {**endpoint, "auth": "none"}
    assert _hint(_candidate(), [public])["exposure"] == "unauthenticated"
    # Several source trees: the inventory prefixes the handler with the tree's folder.
    prefixed = {**endpoint, "handler": "api/app.py:2"}
    assert _hint(_candidate(), [prefixed])["endpoint"] == "GET /users"
    # A registration line elsewhere names the handler (Express, Go).
    registered = {**endpoint, "handler": "routes.js:7", "auth": "none"}
    by_route = _candidate(entry="users.js:1", entry_span=[1, 9], entry_routes=["routes.js:7"])
    assert _hint(by_route, [registered])["exposure"] == "unauthenticated"


def test_facets_hint_without_an_endpoint_or_for_other_entries() -> None:
    other = {"method": "GET", "path": "/other", "handler": "app.py:40", "auth": "none"}
    removed = {"method": "GET", "path": "/users", "handler": "app.py:2", "removed": "gone"}
    hint = callgraph.facets_hint(_candidate(), [other, removed])
    assert hint == {
        "input_control": "attacker",
        "exposure": "unknown",
        "basis": "static_trace",
        "entry": "app.py:4",
    }
    endpoint = {"method": "GET", "path": "/users", "handler": "app.py:2", "auth": "none"}
    cli = _hint(_candidate(entry_kind="cli"), [endpoint])
    assert (cli["input_control"], cli["exposure"]) == ("operator", "unknown")
    assert "endpoint" not in cli
    assert _hint(_candidate(entry_kind="task"), [])["input_control"] == "internal"
    assert _hint(_candidate(entry_kind="consumer"), [])["input_control"] == "unknown"


def test_no_path_hint_only_on_a_dense_graph() -> None:
    sparse = {"reach": "no_path_found", "graph_coverage": 0.3}
    dense = {"reach": "no_path_found", "graph_coverage": 0.9}
    assert callgraph.facets_hint(sparse, []) is None
    assert callgraph.facets_hint({"reach": "no_path_found"}, []) is None
    assert callgraph.facets_hint({"reach": "not_in_graph"}, []) is None
    assert callgraph.facets_hint(dense, []) == {
        "precondition": "none",
        "basis": "static_trace",
        "weak": True,
    }


def _seed(found: list[dict[str, Any]], tmp_path: Path) -> None:
    candidate_tools.seed_candidates(
        found,
        max_candidates=50,
        fingerprint="f",
        run_id="run-1",
        cache_path=tmp_path / "closures.json",
    )


def test_hint_is_persisted_and_sharpened_by_the_inventory(stores: Path) -> None:
    _seed([_candidate()], stores)
    endpoint_tools.seed_endpoints(
        [{"method": "GET", "path": "/users", "handler": "app.py:2"}], source="static"
    )
    assert candidate_tools.refresh_facets_hints() == 1
    stored = json.loads((stores / "static_candidates.json").read_text())["candidates"]["SC-0001"]
    assert stored["facets_hint"]["exposure"] == "unknown"

    endpoint_tools._record_impl("GET /users | none", "recon")
    candidate_tools.refresh_facets_hints()
    (candidate,) = candidate_tools.get_static_candidates()
    assert candidate["facets_hint"]["exposure"] == "unauthenticated"


def test_close_stores_validated_facets(stores: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(candidate_tools, "_due_for_recheck", lambda *_: False)
    first = _candidate(file_sha256="abc")
    _seed([first, _candidate(file="b.py"), _candidate(file="c.py")], stores)
    evidence = "parameterised at db.py:2 before the query is built"
    bad = candidate_tools._close_impl(
        ["SC-0001"], "ruled_out", evidence, None, "a1", {"exposure": "everyone"}
    )
    assert bad["success"] is False
    assert "facets.exposure" in bad["errors"][0]
    # A not-exploitable claim needs its evidence, exactly as on a finding.
    bad = candidate_tools._close_impl(
        ["SC-0001"], "ruled_out", evidence, None, "a1", {"precondition": "inproc"}
    )
    assert bad["success"] is False

    facets = {"input_control": "attacker", "exposure": "authenticated", "exposure_role": "user"}
    assert candidate_tools._close_impl(["SC-0001"], "ruled_out", evidence, None, "a1", facets)[
        "success"
    ]
    per_id = {
        "SC-0002": {"exposure": "unauthenticated"},
        "SC-0003": {"exposure": "not_exposed", "basis": "static_trace"},
    }
    assert candidate_tools._close_impl(
        ["SC-0002", "SC-0003"], "open_proof_gap", evidence, None, "a1", per_id
    )["success"]
    first, second, third = candidate_tools.get_static_candidates()
    assert first["facets"] == facets
    assert second["facets"] == {"exposure": "unauthenticated"}
    assert third["facets"]["exposure"] == "not_exposed"
    # The single closure is cached with its facets and carried into the next run.
    _seed([_candidate(file_sha256="abc")], stores)
    (carried,) = candidate_tools.get_static_candidates()
    assert carried["state"] == "ruled_out"
    assert carried["facets"] == facets


# --- component tiers (level 5) --------------------------------------------------


_MANIFESTS = {
    "package.json": json.dumps(
        {"dependencies": {"lodash": "4.17.20"}, "devDependencies": {"jest": "29.0.0"}}
    ),
    "requirements.txt": "flask==2.0\n",
    "requirements-dev.txt": "pytest==7\n",
    "py/pyproject.toml": (
        '[project]\ndependencies = ["requests>=2", "PyYAML"]\n'
        '[project.optional-dependencies]\ntest = ["pytest"]\n'
        '[dependency-groups]\ndev = ["ruff"]\n'
    ),
    "Pipfile.lock": json.dumps({"default": {"django": {}}, "develop": {"black": {}}}),
    "Gemfile": (
        "gem 'rails'\ngroup :development, :test do\n  gem 'rspec'\nend\n"
        "gem 'rubocop', group: :development\ngem 'pg'\n"
    ),
    "pom.xml": (
        "<dependencies><dependency><groupId>junit</groupId><artifactId>junit</artifactId>"
        "<scope>test</scope></dependency><dependency><groupId>org.x</groupId>"
        "<artifactId>core</artifactId></dependency></dependencies>"
    ),
    "composer.json": json.dumps({"require": {"a/b": "1"}, "require-dev": {"phpunit/phpunit": "9"}}),
    "Cargo.toml": '[dependencies]\nserde = "1"\n[dev-dependencies]\ncriterion = "0.5"\n',
    "go.mod": "module x\nrequire github.com/gin-gonic/gin v1.9.0\n",
}


@pytest.mark.parametrize(
    ("name", "ecosystem", "manifest", "scope"),
    [
        ("lodash", "npm", "package-lock.json", "shipped"),
        ("jest", "pnpm", "pnpm-lock.yaml", "dev"),
        ("left-pad", "npm", "package-lock.json", "unknown"),  # transitive: in no manifest
        ("flask", "pip", "requirements.txt", "shipped"),
        ("pytest", "pip", "requirements-dev.txt", "dev"),
        ("pyyaml", "poetry", "py/poetry.lock", "shipped"),
        ("pytest", "uv", "py/uv.lock", "dev"),
        ("ruff", "uv", "py/uv.lock", "dev"),
        ("urllib3", "poetry", "py/poetry.lock", "unknown"),
        ("Django", "pipenv", "Pipfile.lock", "shipped"),
        ("black", "pipenv", "Pipfile.lock", "dev"),
        ("rails", "bundler", "Gemfile.lock", "shipped"),
        ("rspec", "bundler", "Gemfile.lock", "dev"),
        ("rubocop", "bundler", "Gemfile.lock", "dev"),
        ("pg", "bundler", "Gemfile.lock", "shipped"),
        ("junit:junit", "pom", "pom.xml", "dev"),
        ("org.x:core", "pom", "pom.xml", "shipped"),
        ("a/b", "composer", "composer.lock", "shipped"),
        ("phpunit/phpunit", "composer", "composer.lock", "dev"),
        ("serde", "cargo", "Cargo.lock", "shipped"),
        ("criterion", "cargo", "Cargo.lock", "dev"),
        ("github.com/gin-gonic/gin", "gomod", "go.mod", "unknown"),  # go.mod has no dev section
    ],
)
def test_manifest_scope(
    tmp_path: Path, name: str, ecosystem: str, manifest: str, scope: str
) -> None:
    _write(tmp_path, _MANIFESTS)
    assert sandbox.manifest_scope(str(tmp_path), name, ecosystem, [manifest]) == scope


def test_manifest_scope_shipped_anywhere_wins(tmp_path: Path) -> None:
    _write(tmp_path, {"requirements.txt": "", "requirements-dev.txt": ""})
    both = ["requirements-dev.txt", "requirements.txt"]
    assert sandbox.manifest_scope(str(tmp_path), "x", "pip", both) == "shipped"


def test_import_search_excludes_tests_and_vendored_code(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "src/a.js": (
                "const _ = require('lodash')\nimport x from '@scope/pkg/sub'\nimport './local'\n"
            ),
            "src/b.ts": "import { merge } from 'lodash/fp'\n",
            "src/a.test.js": "const jest = require('jest-mock')\n",
            "node_modules/x/index.js": "require('minimist')\n",
            "tests/helper.js": "require('sinon')\n",
            "app/main.py": "import yaml, os\nfrom google.protobuf import message\n",
            "cmd/main.go": (
                'package main\nimport (\n\t"fmt"\n\tgin "github.com/gin-gonic/gin/binding"\n)\n'
            ),
            "src/lib.rs": "use serde_json::Value;\n",
        },
    )
    index = sandbox.index_imports(str(tmp_path))
    assert sandbox.find_import(index, "lodash", "node") == (True, ["src/a.js:1", "src/b.ts:1"])
    assert sandbox.find_import(index, "@scope/pkg", "node") == (True, ["src/a.js:2"])
    # Only imported from a test, a tests/ folder or node_modules: not a first-party import.
    for name in ("jest-mock", "minimist", "sinon"):
        assert sandbox.find_import(index, name, "node") == (False, [])
    assert sandbox.find_import(index, "PyYAML", "python") == (True, ["app/main.py:1"])
    assert sandbox.find_import(index, "protobuf", "python")[0] is True
    # A Python distribution need not be named like its module: a miss proves nothing.
    assert sandbox.find_import(index, "some-dist", "python") == ("unknown", [])
    assert sandbox.find_import(index, "github.com/gin-gonic/gin", "go")[0] is True
    assert sandbox.find_import(index, "github.com/x/y", "go") == (False, [])
    assert sandbox.find_import(index, "serde-json", "rust")[0] is True
    assert sandbox.find_import(index, "a/b", None) == ("unknown", [])


def test_analyse_answers_in_input_order(tmp_path: Path) -> None:
    _write(tmp_path, {**_MANIFESTS, "src/a.js": "require('lodash')\n"})
    packages = [
        {"name": "jest", "ecosystem": "npm", "manifests": ["package-lock.json"]},
        {"name": "lodash", "ecosystem": "npm", "manifests": ["package-lock.json"]},
    ]
    assert sandbox.analyse(str(tmp_path), packages) == [
        {"scope": "dev", "imported": False, "import_sites": []},
        {"scope": "shipped", "imported": True, "import_sites": ["src/a.js:1"]},
    ]


@pytest.mark.parametrize(
    ("scope", "imported", "tier"),
    [
        ("shipped", True, "imported"),
        ("unknown", True, "imported"),  # non-test code imports it: not a test-only dependency
        ("shipped", False, "shipped"),
        ("shipped", "unknown", "shipped"),
        ("unknown", False, "present"),
        ("unknown", "unknown", "present"),
        ("dev", True, "present"),  # a tier needs the ones below it
        ("dev", False, "present"),
    ],
)
def test_component_reach(scope: str, imported: Any, tier: str) -> None:
    assert components.component_reach(scope, imported) == tier
    assert tier in COMPONENT_TIERS[:3]


def _trivy(packages: list[dict[str, Any]], vulns: list[dict[str, Any]], kind: str = "npm") -> Any:
    return {
        "trivy-fs": {
            "Results": [
                {
                    "Target": "package-lock.json",
                    "Type": kind,
                    "Packages": packages,
                    "Vulnerabilities": vulns,
                }
            ]
        }
    }


def _vuln(name: str, version: str, severity: str = "HIGH") -> dict[str, Any]:
    return {
        "VulnerabilityID": f"CVE-{name}",
        "PkgID": f"{name}@{version}",
        "PkgName": name,
        "InstalledVersion": version,
        "Severity": severity,
    }


def test_trivy_dev_mark_sets_scope() -> None:
    """Field names as trivy 0.76.1 writes them with --include-dev-deps --list-all-pkgs."""
    outputs = _trivy(
        [
            {
                "ID": "lodash@4.17.20",
                "Name": "lodash",
                "Version": "4.17.20",
                "Relationship": "direct",
            },
            {
                "ID": "minimist@1.2.5",
                "Name": "minimist",
                "Version": "1.2.5",
                "Dev": True,
                "Relationship": "indirect",
            },
        ],
        [_vuln("lodash", "4.17.20"), _vuln("minimist", "1.2.5", "CRITICAL")],
    )
    by_pkg = {c["package"]: c for c in candidates_from_outputs(outputs, root="/workspace/app")}
    assert by_pkg["lodash"]["scope"] == "shipped"
    assert by_pkg["lodash"]["relationship"] == "direct"
    assert by_pkg["lodash"]["ecosystem"] == "npm"
    assert by_pkg["minimist"]["scope"] == "dev"
    # A report without the package list (an older run, another ecosystem) says nothing.
    bare = _trivy([], [_vuln("flask", "2.0")], kind="pip")
    del bare["trivy-fs"]["Results"][0]["Packages"]
    (flask,) = candidates_from_outputs(bare, root="/workspace/app")
    assert flask["scope"] == "unknown"
    # pip has no dev mark in trivy: listed without one is still unknown, for the manifest to say.
    listed = _trivy(
        [{"ID": "flask@2.0", "Name": "flask", "Version": "2.0"}], [_vuln("flask", "2.0")], "pip"
    )
    assert candidates_from_outputs(listed, root="/workspace/app")[0]["scope"] == "unknown"


def test_component_facts_and_hints() -> None:
    dev = {"tool": "trivy", "scope": "dev"}
    components.apply_component_facts(
        dev, {"scope": "shipped", "imported": True, "import_sites": ["a.js:1"]}
    )
    assert dev["scope"] == "dev"  # trivy's answer is not overridden by the manifest
    assert dev["component_reach"] == "present"
    assert "a.js:1" in dev["component_hint"]
    assert "practice" in dev["component_hint"]

    transitive = {"tool": "trivy", "scope": "shipped", "relationship": "indirect"}
    components.apply_component_facts(transitive, {"scope": "unknown", "imported": False})
    assert transitive["component_reach"] == "shipped"
    assert "transitive" in transitive["component_hint"]
    assert "Confirm" in transitive["component_hint"]

    used = {"tool": "trivy"}
    components.apply_component_facts(
        used, {"scope": "shipped", "imported": True, "import_sites": ["a.py:3"]}
    )
    assert (used["scope"], used["component_reach"]) == ("shipped", "imported")
    assert "component_hint" not in used

    blind = {"tool": "trivy"}
    components.apply_component_facts(blind, {})  # the sandbox script failed
    assert (blind["scope"], blind["imported"], blind["component_reach"]) == (
        "unknown",
        "unknown",
        "present",
    )
    assert "component_hint" not in blind


@pytest.mark.parametrize(
    ("mode", "deepened"),
    [
        ("quick", []),
        ("standard", ["a@1", "b@1"]),
        ("deep", ["a@1", "b@1", "c@1"]),
    ],
)
def test_deepen_by_scan_mode(mode: str, deepened: list[str]) -> None:
    found = [
        {"tool": "trivy", "rule": "a@1", "severity": "critical"},
        {"tool": "trivy", "rule": "b@1", "severity": "high"},
        {"tool": "trivy", "rule": "c@1", "severity": "medium"},
        {"tool": "opengrep", "rule": "sqli", "severity": "high"},
    ]
    components.mark_deepen(found, mode)
    assert [c["rule"] for c in found if c.get("deepen")] == deepened
    assert "deepen" not in found[3]  # only dependency candidates carry the field


def test_shipped_dependencies_take_the_cap_before_dev_ones() -> None:
    found = [
        {"tool": "trivy", "rule": "dev@1", "severity": "critical", "scope": "dev"},
        {"tool": "trivy", "rule": "ship@1", "severity": "high", "scope": "shipped"},
    ]
    assert order_for_cap(found, 1)[0]["rule"] == "ship@1"


# --- misconfiguration candidates ------------------------------------------------


def _misconfig(check: str, severity: str, line: int | None, status: str = "FAIL") -> dict[str, Any]:
    return {
        "Type": "Dockerfile Security Check",
        "ID": check,
        "Title": "Image user should not be 'root'",
        "Message": "Last USER command in Dockerfile should not be 'root'",
        "Severity": severity,
        "Status": status,
        "CauseMetadata": {"Provider": "Dockerfile", **({"StartLine": line} if line else {})},
    }


def test_misconfigurations_become_candidates() -> None:
    """Shape as `trivy config --format json` (0.76.1) writes it."""
    outputs = {
        "trivy-config": {
            "SchemaVersion": 2,
            "Results": [
                {"Target": ".", "Class": "config", "Type": "terraform"},  # nothing failed
                {
                    "Target": "Dockerfile",
                    "Class": "config",
                    "Type": "dockerfile",
                    "Misconfigurations": [
                        _misconfig("DS-0002", "HIGH", 2),
                        _misconfig("DS-0002", "HIGH", 9),
                        _misconfig("DS-0029", "CRITICAL", None),
                        _misconfig("DS-0001", "HIGH", 1, status="PASS"),
                    ],
                },
            ],
        }
    }
    critical, high = candidates_from_outputs(outputs, root="/workspace/app")
    assert high == {
        "tool": "trivy-config",
        "class": "misconfiguration",
        "rule": "DS-0002",
        "file": "Dockerfile",
        "root": "/workspace/app",
        "lines": [2, 9],
        "severity": "high",
        "title": "Image user should not be 'root'",
        "message": (
            "Image user should not be 'root': Last USER command in Dockerfile should not be 'root'"
        ),
        "config_type": "dockerfile",
    }
    assert (critical["rule"], critical["severity"], critical["lines"]) == (
        "DS-0029",
        "critical",
        [],
    )
    # Configuration is this repository's own: it does not compete for the dependency share.
    components.mark_deepen([high], "quick")
    assert "deepen" not in high


@pytest.mark.parametrize(
    "broken",
    [
        None,
        "",
        [],
        "not json",
        {"Results": None},
        {"Results": "x"},
        {"Results": [None, {"Misconfigurations": "x"}]},
    ],
)
def test_broken_misconfiguration_output_yields_nothing(broken: Any) -> None:
    assert candidates_from_outputs({"trivy-config": broken}, root="/r") == []
