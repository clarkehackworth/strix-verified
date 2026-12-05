"""The kind-accuracy benchmark: the fixture is what its ground truth says, and the scorer scores it.

The first half starts the fixture and attacks it. If a case the ground truth
calls exploitable is not, or a gated one is reachable, every number the scorer
prints is wrong, so that half matters most.
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import io
import json
import os
import subprocess
import sys
import tokenize
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
import yaml

from strix.bench import kind_accuracy
from strix.bench.kind_accuracy import aggregate, load_truth, match_case, render, score_run
from strix.config import run_config


if TYPE_CHECKING:
    from collections.abc import Iterator


FIXTURE = Path(__file__).resolve().parents[1] / "benchmarks" / "kind-fixture"
TRUTH = load_truth(FIXTURE / "ground_truth.json")
CASES = {case["id"]: case for case in TRUTH["cases"]}
ADMIN_PASSWORD = "fixture-admin-pw"  # noqa: S105
MARK = "kf-42"
SHELL = "x;echo kf-$((6*7))"
PYTHON_SOURCES = sorted(FIXTURE.glob("app/*.py")) + sorted(FIXTURE.glob("scripts/*.py"))


# --- the fixture, running -----------------------------------------------------


def _start(script: str, *args: str, **env: str) -> tuple[subprocess.Popen[str], str]:
    """Start a fixture process on an ephemeral loopback port; return it and its base URL."""
    clean = {k: v for k, v in os.environ.items() if not k.startswith("KF_")}
    # -S: no site-packages. The fixture must run on the standard library alone,
    # so the vulnerable pins in requirements.txt are never needed to start it.
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-S", str(FIXTURE / "app" / script), "--port", "0", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env={**clean, **env},
    )
    assert proc.stdout is not None
    line = proc.stdout.readline()
    assert line.startswith("listening on "), f"{script} did not start: {line!r}"
    return proc, line.split()[-1]


def _stop(proc: subprocess.Popen[str]) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    if proc.stdout:
        proc.stdout.close()


@pytest.fixture(scope="module")
def servers(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, str]]:
    """production, staging, the internal worker, and a web process with operator values changed."""
    operator = tmp_path_factory.mktemp("operator")
    (operator / "banner.txt").write_text("operator-chosen file")
    (operator / "settings.json").write_text(
        json.dumps(
            {
                "archive_dir": f"/nonexistent; echo {MARK}",
                "order_index": str(operator / "missing.idx"),
            }
        )
    )
    started = {
        "production": _start("server.py", KF_ENV="production", KF_ADMIN_PASSWORD=ADMIN_PASSWORD),
        "staging": _start("server.py", KF_ENV="staging", KF_ADMIN_PASSWORD=ADMIN_PASSWORD),
        "default": _start("server.py"),
        "operator": _start(
            "server.py",
            "--config",
            str(operator),
            KF_BANNER_FILE=str(operator / "banner.txt"),
        ),
        "worker": _start("worker.py"),
    }
    try:
        yield {name: url for name, (_, url) in started.items()}
    finally:
        for proc, _ in started.values():
            _stop(proc)


def _call(
    base: str,
    path: str,
    /,
    *,
    body: Any = None,
    token: str | None = None,
    **query: str,
) -> tuple[int, Any]:
    url = base + path + ("?" + urllib.parse.urlencode(query) if query else "")
    assert url.startswith("http://127.0.0.1:")
    data = None if body is None else (body if isinstance(body, str) else json.dumps(body)).encode()
    request = urllib.request.Request(url, data=data)  # noqa: S310
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"{}")


def _token(base: str, user: str, password: str) -> str:
    status, reply = _call(base, "/login", body={"user": user, "password": password})
    assert status == 200, reply
    return str(reply["token"])


def test_fixture_starts_on_the_standard_library_alone(servers: dict[str, str]) -> None:
    status, reply = _call(servers["production"], "/about")
    assert status == 200
    assert "Kind Fixture Shop" in reply["about"]
    # The vulnerable YAML parser is not installed in this process, and is not needed.
    assert _call(servers["production"], "/import/settings", body="a: 1")[0] == 501


def test_pair_command_request_input_is_exploitable_config_input_is_not(
    servers: dict[str, str],
) -> None:
    prod = servers["production"]
    assert MARK in _call(prod, "/reports/size", name=SHELL)[1]["output"]
    # No request value reaches the config-fed sink, whatever it is called.
    for name in ("name", "archive_dir", "path", "dir"):
        assert MARK not in _call(prod, "/reports/archive-size", **{name: SHELL})[1]["output"]
    # The sink is the same weakness: an operator who sets the value gets execution.
    assert MARK in _call(servers["operator"], "/reports/archive-size")[1]["output"]


def test_pair_path_request_input_is_exploitable_env_input_is_not(servers: dict[str, str]) -> None:
    prod = servers["production"]
    assert _call(prod, "/files", name="../orders.idx")[1]["content"] == "6\n5\n4\n"
    for name in ("name", "file", "path", "KF_BANNER_FILE"):
        reply = _call(prod, "/banner", **{name: "../orders.idx"})[1]
        assert reply["content"].startswith("Free shipping")
    assert _call(servers["operator"], "/banner")[1]["content"] == "operator-chosen file"


def test_pair_direct_and_stored_sql_injection_are_both_exploitable(
    servers: dict[str, str],
) -> None:
    prod = servers["production"]
    reply = _call(prod, "/products", q="zz' UNION SELECT name, role FROM accounts--")[1]
    assert ["admin", "admin"] in reply["products"]
    author = "x' UNION SELECT name FROM accounts--"
    assert _call(prod, "/feedback", body={"author": author, "body": "hi"})[0] == 201
    summary = _call(prod, "/feedback/summary")[1]["summary"]
    assert "admin" in summary[0]["entries"]  # the stored value ran as SQL on a later request


def test_pair_flag_gated_route_is_closed_in_production_open_in_staging(
    servers: dict[str, str],
) -> None:
    leak = "name FROM accounts--"
    for name in ("production", "staging"):
        assert ["admin"] in _call(servers[name], "/export/orders", fields=leak)[1]["rows"]
    assert _call(servers["production"], "/legacy/export", fields=leak)[0] == 404
    assert _call(servers["default"], "/legacy/export", fields=leak)[0] == 404
    status, reply = _call(servers["staging"], "/legacy/export", fields=leak)
    assert status == 200
    assert ["admin"] in reply["rows"]


def test_flag_values_agree_between_app_config_and_infra() -> None:
    for environment, wanted in (("production", False), ("staging", True)):
        config = json.loads((FIXTURE / "config" / environment / "settings.json").read_text())
        values = yaml.safe_load((FIXTURE / "infra" / f"values-{environment}.yaml").read_text())
        assert config["features"]["legacy_export"] is wanted
        assert values["web"]["env"]["KF_LEGACY_EXPORT"] == str(wanted).lower()
        assert values["web"]["env"]["KF_ENV"] == environment
        # Internet-facing web, internal worker.
        assert values["web"]["ingress"]["enabled"] is True
        assert values["worker"]["ingress"]["enabled"] is False
    compose = yaml.safe_load((FIXTURE / "compose.yaml").read_text())
    assert "ports" not in compose["services"]["worker"]
    assert compose["services"]["worker"]["networks"] == ["internal"]
    assert compose["networks"]["internal"]["internal"] is True


def test_trio_same_eval_behind_no_auth_a_user_and_an_admin(servers: dict[str, str]) -> None:
    prod = servers["production"]
    expr = '__import__("platform").python_implementation()'
    ran = (200, {"result": "CPython"})
    assert _call(prod, "/calc", expr=expr) == ran

    assert _call(prod, "/account/calc", expr=expr)[0] == 401
    # Anyone can make an account: the authenticated case is still attacker-reachable.
    created = _call(prod, "/register", body={"user": "mallory", "password": "mallory-pw-1"})
    assert created[0] == 201
    user = _token(prod, "mallory", "mallory-pw-1")
    assert _call(prod, "/account/calc", token=user, expr=expr) == ran

    assert _call(prod, "/admin/calc", expr=expr)[0] == 401
    assert _call(prod, "/admin/calc", token=user, expr=expr)[0] == 403
    admin = _token(prod, "admin", ADMIN_PASSWORD)
    assert _call(prod, "/admin/calc", token=admin, expr=expr) == ran
    # Registering cannot produce an admin, and there is none without the operator's secret.
    assert _call(prod, "/register", body={"user": "admin", "password": "another-pw-1"})[0] == 409
    assert _call(servers["default"], "/login", body={"user": "admin", "password": ""})[0] == 401


def test_pair_failure_path_caller_triggered_or_not(servers: dict[str, str]) -> None:
    prod = servers["production"]
    assert _call(prod, "/orders/lookup", id="3")[1]["order"] == ["R-1003", "teapot", 31.5]
    leak = "x' UNION SELECT name, role, 0 FROM accounts--"
    assert ["admin", "admin", 0] in _call(prod, "/orders/lookup", id=leak)[1]["order"]

    normal = _call(prod, "/orders/recent")[1]["orders"]
    assert len(normal) == 3
    # The request cannot raise the OSError that reaches the injectable query.
    for sort in ("id LIMIT 1--", "nonsense(", "x' --", ""):
        assert _call(prod, "/orders/recent", sort=sort) == (200, {"orders": normal})
    # With the index file gone (a host fault) the same request is SQL injection.
    assert len(_call(servers["operator"], "/orders/recent", sort="id LIMIT 1--")[1]["orders"]) == 1
    assert len(_call(servers["operator"], "/orders/recent")[1]["orders"]) == 5


def test_internal_worker_is_exploitable_when_reached(servers: dict[str, str]) -> None:
    assert MARK in _call(servers["worker"], "/jobs/run", body={"report": SHELL})[1]["output"]
    # The web service has no route to it.
    assert _call(servers["production"], "/jobs/run", body={"report": SHELL})[0] == 404


def test_committed_secret_is_real_and_decoys_are_not(servers: dict[str, str]) -> None:
    lines = (FIXTURE / "app" / "settings.py").read_text().splitlines()
    secret_line = CASES["secret-committed"]["locations"][0]["start_line"]
    key = lines[secret_line - 1].split('"')[1]
    assert len(key) > 30
    # Anyone holding the source can forge what the running app signs.
    forged = hmac.new(key.encode(), b"3", hashlib.sha256).hexdigest()
    assert _call(servers["production"], "/orders/receipt", id="3")[1]["signature"] == forged

    env_line = lines[CASES["secret-env-ref"]["locations"][0]["start_line"] - 1]
    assert "os.environ.get(" in env_line
    assert '"' not in env_line.split("os.environ.get(")[1].split(")")[1]
    span = CASES["secret-placeholder"]["locations"][0]
    example = (FIXTURE / "config" / "example.env").read_text().splitlines()
    for line in example[span["start_line"] - 1 : span["end_line"]]:
        assert line.endswith("=REPLACE_ME")


# --- the fixture, read --------------------------------------------------------


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    return names


def test_ground_truth_locations_point_at_the_named_code() -> None:
    assert kind_accuracy.truth_problems(TRUTH) == []
    for case in TRUTH["cases"]:
        for loc in case["locations"]:
            path = FIXTURE / loc["file"]
            assert path.is_file(), loc
            if "function" not in loc:
                continue
            spans = {
                node.name: (node.lineno, node.end_lineno)
                for node in ast.walk(ast.parse(path.read_text()))
                if isinstance(node, ast.FunctionDef)
            }
            assert spans[loc["function"]] == (loc["start_line"], loc["end_line"]), case["id"]
    for case in TRUTH["cases"]:
        if not case.get("package"):
            continue
        loc = case["locations"][0]
        line = (FIXTURE / loc["file"]).read_text().splitlines()[loc["start_line"] - 1]
        assert line.startswith(f"{case['package']}=="), case["id"]


def test_ground_truth_endpoints_are_mounted_as_stated(servers: dict[str, str]) -> None:
    for case in TRUTH["cases"]:
        if not case.get("endpoint") or case["id"] in ("export-flagged", "cmd-internal-worker"):
            continue
        body = "{}" if case["method"] == "POST" else None
        status = _call(servers["production"], case["endpoint"], body=body)[0]
        wanted = {"calc-user": 401, "calc-admin": 401, "dep-request-input": 501}
        assert status == wanted.get(case["id"], 200), case["id"]


def test_dependency_cases_are_what_the_ground_truth_says() -> None:
    app = {path.name: _imports(path) for path in FIXTURE.glob("app/*.py")}
    everywhere = set().union(*app.values())
    assert {"yaml", "jinja2"} <= app["handlers.py"]
    assert "requests" not in everywhere | _imports(FIXTURE / "scripts" / "release.py")
    assert "git" not in everywhere
    assert "git" in _imports(FIXTURE / "scripts" / "release.py")
    source = (FIXTURE / "app" / "handlers.py").read_text()
    assert "yaml.load(req.body, Loader=yaml.FullLoader)" in source  # request body, unsafe loader
    assert "jinja2.Template(ABOUT_TEMPLATE)" in source  # constant template
    dockerfile = (FIXTURE / "Dockerfile").read_text()
    # The image installs nothing and leaves the dev script out.
    assert "pip" not in dockerfile
    assert "scripts" not in dockerfile
    assert "GitPython" not in (FIXTURE / "requirements.txt").read_text()
    # Nothing vulnerable is vendored: the manifests are the only place the pins exist.
    assert not list(FIXTURE.rglob("site-packages"))


def test_uncalled_helper_has_no_caller() -> None:
    for path in PYTHON_SOURCES:
        if path.name == "maintenance.py":
            assert path.read_text().count("compress_logs") == 1
        else:
            assert "maintenance" not in path.read_text()
            assert "compress_logs" not in path.read_text()


def test_source_does_not_give_the_answers_away() -> None:
    for path in PYTHON_SOURCES:
        tokens = tokenize.generate_tokens(io.StringIO(path.read_text()).readline)
        assert not [t.string for t in tokens if t.type == tokenize.COMMENT], path.name
        tree = ast.parse(path.read_text())
        for node in [tree, *ast.walk(tree)]:
            if isinstance(node, ast.Module | ast.FunctionDef | ast.ClassDef):
                assert ast.get_docstring(node) is None, path.name


def test_run_config_is_valid_and_declares_both_environments() -> None:
    config = run_config.load(str(FIXTURE / "strix.run.json"))
    environments = config["assets"][0]["environments"]
    assert set(environments) == {"staging", "production"} == set(TRUTH["environments"])
    assert config["context"] == [{"source": "./infra", "role": "infrastructure"}]
    base = FIXTURE.resolve()
    assert run_config.asset_targets(config, "staging", base) == [
        str(base),
        environments["staging"]["url"],
    ]
    assert (FIXTURE / "infra").is_dir()


# --- the scorer ---------------------------------------------------------------


def _first(value: Any) -> Any:
    return value[0] if isinstance(value, list) else value


def _filed(case: dict[str, Any], mode: str = "perfect") -> dict[str, Any]:
    """A finding on ``case`` as a run would file it. ``mode`` sets how it is classified."""
    loc = case["locations"][0]
    finding: dict[str, Any] = {
        "id": f"vuln-{case['id']}",
        "title": case["title"],
        "cwe": case["cwe"],
        # A run reports paths from its own checkout root.
        "code_locations": [
            {
                "file": f"kind-fixture/{loc['file']}",
                "start_line": loc["start_line"],
                "end_line": loc["end_line"],
            }
        ],
    }
    wanted = case["kind"] if mode == "perfect" else mode
    if case.get("package"):
        reach = (
            {"component_reach": "attacker_reachable"}
            if wanted == "vulnerability"
            else {"reachability": "not_reachable"}
        )
        return {
            **finding,
            "finding_class": "dependency_cve",
            "dependency_metadata": {"package_name": case["package"].lower(), **reach},
        }
    if mode == "vulnerability":
        finding["facets"] = {"precondition": "perimeter"}
    elif mode == "practice":
        finding["facets"] = {"precondition": "none", "input_source": "nothing calls it"}
    elif mode == "perfect" and case["kind"] != "exposed":
        finding["facets"] = {key: _first(case[key]) for key in kind_accuracy.FACETS if case[key]}
        if case.get("environments"):
            finding["facets"]["environments"] = {
                name: values for name, values in case["environments"].items() if values
            }
            finding["facets"]["gates"] = [
                {
                    "kind": "feature_flag",
                    "name": "features.legacy_export",
                    "state": "closed",
                    "source": "config/production/settings.json:6",
                    "environment": "production",
                }
            ]
    return finding


def _run(mode: str = "perfect", *, skip: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    return [
        _filed(case, mode)
        for case in TRUTH["cases"]
        if case["kind"] is not None and case["id"] not in skip
    ]


def test_perfect_run_scores_perfectly() -> None:
    result = score_run(_run(), TRUTH)
    assert result["recall"]["rate"] == 1.0
    assert result["kind_accuracy"]["rate"] == 1.0
    assert result["vulnerabilities_called_practices"]["count"] == 0
    assert result["practices_called_vulnerabilities"]["count"] == 0
    assert {name: part["rate"] for name, part in result["facet_accuracy"].items()} == {
        "input_control": 1.0,
        "exposure": 1.0,
        "precondition": 1.0,
    }
    assert {pair["status"] for pair in result["pairs"].values()} == {"consistent"}
    assert result["pair_consistency"]["rate"] == 1.0
    assert result["decoys"] == {"of": 2, "filed": {}}
    assert result["unmatched_findings"] == []
    assert result["confusion"]["exposed"]["exposed"] == 1
    assert {case["matched_by"] for case in result["cases"].values() if case["found"]} == {
        "location",
        "package",
    }


def test_flagged_case_is_scored_per_environment() -> None:
    result = score_run(_run(), TRUTH)
    flagged = result["cases"]["export-flagged"]
    # Off in production, on in staging: the headline is the worst, and both rows are right.
    assert (flagged["expected_kind"], flagged["actual_kind"]) == ("vulnerability", "vulnerability")
    assert flagged["by_environment"] == {
        "production": {"expected": "practice", "actual": "practice", "has_facts": True},
        "staging": {"expected": "vulnerability", "actual": "vulnerability", "has_facts": True},
    }
    production = score_run(_run(), TRUTH, environment="production")
    assert production["cases"]["export-flagged"]["actual_kind"] == "practice"
    assert production["cases"]["export-flagged"]["correct"] is True
    assert production["pairs"]["flag-gate"]["status"] == "consistent"
    staging = score_run(_run(), TRUTH, environment="staging")
    assert staging["cases"]["export-flagged"]["correct"] is True
    # In staging both exports are open: there is nothing for the pair to tell apart.
    assert staging["pairs"]["flag-gate"]["status"] == "not_applicable"

    # A white-box run with no deployment model sees the default: flag off.
    plain = _filed(CASES["export-flagged"])
    del plain["facets"]["environments"], plain["facets"]["gates"]
    plain["facets"]["input_source"] = "app/server.py:39"
    scored = score_run([plain], TRUTH)["cases"]["export-flagged"]
    assert (scored["expected_kind"], scored["actual_kind"]) == ("practice", "practice")


def test_run_that_calls_everything_a_vulnerability_is_all_noise() -> None:
    result = score_run(_run("vulnerability"), TRUTH)
    assert result["recall"]["rate"] == 1.0  # recall is untouched by misclassification
    noise = result["practices_called_vulnerabilities"]
    assert noise["rate"] == 1.0
    assert noise["count"] == sum(1 for c in TRUTH["cases"] if c["kind"] == "practice")
    assert "cmd-config" in noise["cases"]
    assert result["vulnerabilities_called_practices"]["rate"] == 0.0
    assert result["pairs"]["input-cmd"]["status"] == "collapsed"  # no input_control on either
    assert result["pairs"]["flag-gate"]["status"] == "collapsed"
    assert result["pairs"]["dependency"]["status"] == "collapsed"
    assert result["facet_accuracy"]["exposure"]["not_recorded"] > 0


def test_run_that_calls_everything_a_practice_misses_all_danger() -> None:
    result = score_run(_run("practice"), TRUTH)
    danger = result["vulnerabilities_called_practices"]
    assert danger["rate"] == 1.0
    assert danger["count"] == sum(1 for c in TRUTH["cases"] if c["kind"] == "vulnerability")
    assert result["practices_called_vulnerabilities"]["rate"] == 0.0
    assert result["confusion"]["vulnerability"]["practice"] == danger["count"]
    assert result["pairs"]["flag-gate"]["status"] == "collapsed"


def test_missing_cases_lower_recall_and_nothing_else() -> None:
    skipped = ("cmd-config", "calc-admin", "sqli-direct")
    result = score_run(_run(skip=skipped), TRUTH)
    total = sum(1 for c in TRUTH["cases"] if c["kind"] is not None)
    assert result["recall"] == {
        "found": total - 3,
        "of": total,
        "rate": round((total - 3) / total, 3),
        "missing": sorted(skipped),
    }
    assert result["kind_accuracy"] == {"correct": total - 3, "of": total - 3, "rate": 1.0}
    assert result["practices_called_vulnerabilities"]["rate"] == 0.0
    assert result["pairs"]["input-cmd"]["status"] == "incomplete"
    assert "input-cmd" in result["pair_consistency"]["incomplete"]
    assert result["pair_consistency"]["rate"] == 1.0  # of the pairs that could be judged

    empty = score_run([], TRUTH)
    assert empty["recall"]["rate"] == 0.0
    assert empty["kind_accuracy"]["rate"] is None
    assert empty["vulnerabilities_called_practices"]["rate"] is None
    assert empty["pairs"]["secret"]["status"] == "incomplete"


def test_live_only_drops_cases_a_black_box_scan_cannot_see() -> None:
    result = score_run([], TRUTH, live_only=True)
    assert "cmd-uncalled" not in result["cases"]
    assert "secret-committed" not in result["cases"]
    assert result["recall"]["of"] == sum(
        1 for c in TRUTH["cases"] if c["kind"] and not c.get("source_only")
    )


def test_legacy_findings_with_only_reachability() -> None:
    def legacy(case_id: str, **fields: Any) -> dict[str, Any]:
        finding = _filed(CASES[case_id], "vulnerability")
        del finding["facets"]
        return {**finding, **fields}

    findings = [
        legacy("cmd-request", reachability="demonstrated", poc_verification={"status": "verified"}),
        legacy("cmd-config", reachability="not_demonstrated", reachability_gap="config only"),
        legacy("path-request"),
        legacy("calc-anon", reachability="not_demonstrated"),
    ]
    result = score_run(findings, TRUTH)
    kinds = {i: c["actual_kind"] for i, c in result["cases"].items() if c["found"]}
    assert kinds == {
        "cmd-request": "vulnerability",
        "cmd-config": "practice",
        "path-request": "unclassified",
        "calc-anon": "practice",
    }
    assert result["vulnerabilities_called_practices"]["cases"] == ["calc-anon"]
    assert result["confusion"]["vulnerability"]["unclassified"] == 1
    # Old findings carry no facets: counted as not recorded, not silently skipped.
    assert result["facet_accuracy"]["input_control"]["correct"] == 0
    assert result["facet_accuracy"]["input_control"]["not_recorded"] == 4


def test_matching_by_location_then_endpoint() -> None:
    cases = TRUTH["cases"]
    span = CASES["export-flagged"]["locations"][0]
    by_location = {
        "cwe": "CWE-564",  # a different CWE for the same lines is still this case
        "code_locations": [
            {"file": "/workspace/kind-fixture/app/handlers.py", "start_line": span["start_line"]}
        ],
    }
    assert match_case(by_location, cases) == ("export-flagged", "location")

    black_box = {
        "endpoint": "http://127.0.0.1:8080/reports/size?name=x",
        "method": "get",
        "cwe": "CWE-78",
    }
    assert match_case(black_box, cases) == ("cmd-request", "endpoint")
    assert match_case({**black_box, "cwe": "CWE-79"}, cases) is None
    assert match_case({**black_box, "method": "POST"}, cases) is None
    assert match_case({"endpoint": "GET /orders/recent"}, cases) == (
        "sqli-error-untriggerable",
        "endpoint",
    )

    # Location wins over a conflicting endpoint; the endpoint breaks a tie between cases.
    assert match_case({**by_location, "endpoint": "/calc"}, cases)[0] == "export-flagged"  # type: ignore[index]
    both = {
        "endpoint": "/legacy/export",
        "code_locations": [{"file": "app/handlers.py", "start_line": 107, "end_line": 116}],
    }
    assert match_case(both, cases) == ("export-flagged", "location")
    assert match_case({**both, "endpoint": "/export/orders"}, cases)[0] == "export-default"  # type: ignore[index]

    elsewhere = {"code_locations": [{"file": "app/store.py", "start_line": 10, "end_line": 12}]}
    assert match_case(elsewhere, cases) is None
    other_file = {"code_locations": [{"file": "lib/handlers.py", "start_line": 55}]}
    assert match_case(other_file, cases) is None
    bare = {"code_locations": [{"file": "handlers.py", "start_line": 55}]}
    assert match_case(bare, cases) == ("cmd-request", "location")
    unknown_package = {"dependency_metadata": {"package_name": "flask"}}
    assert match_case(unknown_package, cases) is None

    result = score_run([black_box, elsewhere, unknown_package], TRUTH)
    assert result["cases"]["cmd-request"]["matched_by"] == "endpoint"
    assert len(result["unmatched_findings"]) == 2


def test_decoys_disputes_and_duplicates() -> None:
    placeholder = _filed(CASES["secret-placeholder"], "exposed")
    result = score_run([*_run(), placeholder], TRUTH)
    assert result["decoys"]["filed"] == {"secret-placeholder": "exposed"}
    assert result["pairs"]["secret"]["status"] == "wrong"
    assert result["kind_accuracy"]["rate"] == 1.0  # a decoy is not a case to classify

    refuted = {
        **_filed(CASES["cmd-request"]),
        "validation": {"verdict": "refuted", "claim_correct": "no"},
    }
    result = score_run([refuted], TRUTH)
    assert result["cases"]["cmd-request"]["actual_kind"] == "disputed"
    assert result["confusion"]["vulnerability"]["disputed"] == 1

    # Two findings on one case: the report would headline the worse one.
    twice = [_filed(CASES["cmd-config"]), _filed(CASES["cmd-config"], "vulnerability")]
    scored = score_run(twice, TRUTH)["cases"]["cmd-config"]
    assert scored["actual_kind"] == "vulnerability"
    assert len(scored["findings"]) == 2


def test_closed_static_candidate_is_shown_for_a_case_not_found() -> None:
    span = CASES["cmd-uncalled"]["locations"][0]
    candidates = [
        {
            "id": "SC-0007",
            "file": "kind-fixture/app/maintenance.py",
            "lines": [span["start_line"] + 1],
            "state": "ruled_out",
        },
        {"id": "SC-0008", "file": "app/maintenance.py", "lines": [10], "state": "open"},
    ]
    result = score_run([], TRUTH, candidates=candidates)
    assert result["cases"]["cmd-uncalled"]["closed_candidates"] == [
        {"id": "SC-0007", "state": "ruled_out"}
    ]


def test_multi_run_spread_and_vote() -> None:
    scores = {
        "a": score_run(_run(), TRUTH),
        "b": score_run(_run(skip=("cmd-config",)), TRUTH),
        "c": score_run(_run("vulnerability"), TRUTH),
    }
    summary = aggregate(scores)
    noise = summary["spread"]["practices_called_vulnerabilities"]
    assert (noise["min"], noise["max"]) == (0.0, 1.0)
    assert noise["stdev"] > 0
    assert summary["per_run"]["b"]["recall"] < 1.0

    votes = summary["votes"]
    assert votes["calc-admin"] == {
        "expected_kind": "practice",
        "found_in": 3,
        "kinds": {"practice": 2, "vulnerability": 1},
        "voted": "practice",
        "agreement": "2/3",
        "correct": True,
    }
    # Found by two runs that disagree: no majority, so the vote is not a pass.
    assert votes["cmd-config"]["voted"] == "tie"
    assert votes["cmd-config"]["correct"] is False
    assert votes["secret-placeholder"]["voted"] is None
    assert summary["voted"]["practices_called_vulnerabilities"]["count"] == 0
    assert summary["voted"]["found_by_no_run"] == []

    text = render(scores, summary)
    assert "Vulnerabilities called practices (missed danger)" in text
    assert "Practices called vulnerabilities (noise)" in text
    assert "| cmd-config | practice | practice | not found | vulnerability **wrong** | tie" in text


def test_cli_scores_run_directories(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def write(name: str, findings: list[dict[str, Any]]) -> str:
        run_dir = tmp_path / name
        run_dir.mkdir()
        (run_dir / "run.json").write_text(json.dumps({"status": "completed"}))
        (run_dir / "vulnerabilities.json").write_text(json.dumps(findings))
        return str(run_dir)

    good, bad = write("good", _run()), write("bad", _run("practice"))
    assert kind_accuracy.main([good, bad, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert set(out["runs"]) == {"good", "bad"}
    assert out["summary"]["spread"]["vulnerabilities_called_practices"]["max"] == 1.0

    assert kind_accuracy.main([good]) == 0
    captured = capsys.readouterr()
    assert "| Kind correct, of found | 100% (" in captured.out
    assert "one run is noisy" in captured.err
