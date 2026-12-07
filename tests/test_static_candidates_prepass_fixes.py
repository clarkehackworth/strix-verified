from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.tools.static_candidates import callgraph
from strix.tools.static_candidates.prepass import (
    candidates_from_outputs,
    merge_by_severity,
    order_for_cap,
)


if TYPE_CHECKING:
    import io
    from pathlib import Path


class _Result:
    def __init__(self, stdout: bytes) -> None:
        self.stdout = stdout
        self.stderr = b""

    def ok(self) -> bool:
        return True


class _Session:
    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.commands: list[str] = []

    async def write(self, path: Path, data: io.BytesIO) -> None:
        self.files[str(path)] = data.read()

    async def exec(self, *command: str, **_kwargs: Any) -> _Result:
        self.commands.append(command[-1])
        return _Result(json.dumps([{"reach": "reachable"}] * 5000).encode())


@pytest.mark.asyncio
async def test_label_candidates_sends_large_stdin_through_a_file() -> None:
    session = _Session()
    candidates = [{"file": f"/workspace/apps/f{i}.ts", "lines": [i]} for i in range(5000)]

    await callgraph.label_candidates(session, "/workspace/.source-aware/g.json", candidates)

    (command,) = session.commands
    (stdin_path,) = session.files
    # The payload is in a file the command redirects from, never inline in argv.
    assert len(command) < 1000
    assert f"< {stdin_path}" in command
    assert f"rm -f {stdin_path}" in command
    assert json.loads(session.files[stdin_path])[0] == ["/workspace/apps/f0.ts", 0]
    assert all(c["reach"] == "reachable" for c in candidates)


def test_merge_by_severity_shares_the_cap_between_sources() -> None:
    apps = [{"id": f"apps-high-{i}", "severity": "high"} for i in range(200)]
    api = [{"id": "api-critical", "severity": "critical"}] + [
        {"id": f"api-high-{i}", "severity": "high"} for i in range(50)
    ]

    merged = merge_by_severity([apps, api])

    assert len(merged) == 251
    assert merged[0]["id"] == "api-critical"
    # Within one severity the sources take turns, so a cap of 150 reaches both.
    top = [c["id"] for c in merged[:150]]
    assert sum(i.startswith("api-") for i in top) == 51
    assert top[1:5] == ["apps-high-0", "api-high-0", "apps-high-1", "api-high-1"]


def test_trivy_hits_group_per_package_across_manifests() -> None:
    vuln = {"PkgName": "axios", "InstalledVersion": "0.19.1", "VulnerabilityID": "CVE-1"}
    outputs = {
        "trivy-fs": {
            "Results": [
                {"Target": "pnpm-lock.yaml", "Vulnerabilities": [{**vuln, "Severity": "HIGH"}]},
                {
                    "Target": "packages/web/package-lock.json",
                    "Vulnerabilities": [
                        {**vuln, "VulnerabilityID": "CVE-2", "Severity": "CRITICAL"}
                    ],
                },
            ]
        }
    }

    (cand,) = candidates_from_outputs(outputs, root="/workspace/apps")

    assert cand["rule"] == "axios@0.19.1"
    assert cand["file"] == "pnpm-lock.yaml"
    assert cand["manifests"] == ["pnpm-lock.yaml", "packages/web/package-lock.json"]
    assert cand["severity"] == "critical"
    assert cand["advisories"] == ["CVE-1", "CVE-2"]


def test_history_secrets_become_candidates_unless_still_in_tree() -> None:
    live = {"RuleID": "generic-api-key", "File": "config.prod", "Secret": "aaa", "StartLine": 3}
    outputs = {
        "gitleaks": [live],
        "gitleaks-history": [
            {**live, "Commit": "1111111111111111"},
            {
                "RuleID": "sentry-token",
                "File": "sentry.properties",
                "Secret": "bbb",
                "Commit": "abcdef0123456789",
                "Description": "Sentry token",
            },
        ],
    }

    cands = candidates_from_outputs(outputs, root="/workspace/apps")

    tools = sorted((c["tool"], c["file"]) for c in cands)
    assert tools == [("gitleaks", "config.prod"), ("gitleaks-history", "sentry.properties")]
    (hist,) = [c for c in cands if c["tool"] == "gitleaks-history"]
    assert hist["commits"] == ["abcdef012345"]
    assert "git history" in hist["message"]
    assert "bbb" not in json.dumps(hist)


def test_order_for_cap_keeps_dependency_hits_from_crowding_out_code() -> None:
    sca = [{"id": f"cve-{i}", "tool": "trivy", "severity": "critical"} for i in range(300)]
    code = [{"id": f"code-{i}", "tool": "opengrep", "severity": "medium"} for i in range(200)]

    ordered = order_for_cap(sca + code, 150)

    head = ordered[:150]
    assert sum(c["tool"] == "trivy" for c in head) == 30
    assert sum(c["tool"] == "opengrep" for c in head) == 120
    assert len(ordered) == 500  # nothing dropped: the over-cap count stays true
    assert head[0]["tool"] == "trivy"  # severity order within the tracked set


def test_order_for_cap_gives_unused_share_to_the_other_side() -> None:
    sca = [{"tool": "trivy", "severity": "high"} for _ in range(100)]
    code = [{"tool": "opengrep", "severity": "high"} for _ in range(10)]

    head = order_for_cap(sca + code, 150)[:150]

    assert sum(c["tool"] == "opengrep" for c in head) == 10
    assert sum(c["tool"] == "trivy" for c in head) == 100


def test_order_for_cap_keeps_iac_samples_from_displacing_code_sinks() -> None:
    # The juice-shop_8c6d regression: 30 HIGH trivy-config hits on sample .tf files
    # and best-practice rules pushed a MEDIUM notevil sink over the cap.
    config = [
        {"tool": "trivy-config", "rule": f"AVD-{i}", "severity": "high",
         "file": f"data/static/codefixes/iac_{i}.tf"}
        for i in range(30)
    ]  # fmt: skip
    samples = [
        {"tool": "opengrep", "rule": "x.sequelize-raw-query", "severity": "high",
         "file": f"data/static/codefixes/sqli_{i}.ts"}
        for i in range(140)
    ]  # fmt: skip
    sink = {"tool": "opengrep", "rule": "x.express-detect-notevil-usage", "severity": "medium",
            "file": "routes/b2bOrder.ts"}  # fmt: skip

    head = order_for_cap([*config, *samples, sink], 150)[:150]

    assert sink in head
    assert sum(c["tool"] == "trivy-config" for c in head) == 15
    assert head[0] is sink  # real code first, whatever the severity
