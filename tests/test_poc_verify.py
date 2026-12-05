"""The PoC oracle: the verdict comes from exit code and markers, not prose."""

from __future__ import annotations

import asyncio
from typing import Any

from agents.sandbox.types import ExecResult

from strix.report.poc_verify import (
    classify_poc_run,
    detect_interpreter,
    enforcement_error,
    run_poc,
)
from strix.tools.reporting.tool import _do_create


OK = "STRIX_POC_START\nSTRIX_POC_CONTROL: ok\nSTRIX_POC_EVIDENCE: admin row returned\n"


def test_classify_covers_every_outcome() -> None:
    assert classify_poc_run(0, OK)["status"] == "verified"
    assert classify_poc_run(0, "STRIX_POC_START\n")["status"] == "not_reproduced"
    assert classify_poc_run(3, "STRIX_POC_START\n")["status"] == "not_reproduced"
    assert classify_poc_run(4, "STRIX_POC_START\n")["status"] == "precondition_unmet"
    assert classify_poc_run(1, "STRIX_POC_START\nTraceback")["status"] == "error"
    assert classify_poc_run(0, "STRIX_POC_EVIDENCE: x\n")["status"] == "no_contract"
    failed_control = OK.replace("CONTROL: ok", "CONTROL: failed")
    assert classify_poc_run(0, failed_control)["status"] == "not_reproduced"
    assert classify_poc_run(0, OK)["evidence_line"] == "admin row returned"


def test_detect_interpreter() -> None:
    assert detect_interpreter("```python\nprint(1)\n```")[:2] == ("python3", "py")  # type: ignore[index]
    assert detect_interpreter("```bash\ncurl x\n```")[:2] == ("bash", "sh")  # type: ignore[index]
    assert detect_interpreter("import requests\nprint(1)")[:2] == ("python3", "py")  # type: ignore[index]
    assert detect_interpreter("GET /search?q=<script> HTTP/1.1") is None
    assert detect_interpreter("```http\nGET / HTTP/1.1\n```") is None


class _FakeSession:
    def __init__(self, exit_code: int, stdout: str) -> None:
        self.result = ExecResult(stdout=stdout.encode(), stderr=b"", exit_code=exit_code)
        self.written: dict[str, bytes] = {}
        self.commands: list[tuple[Any, ...]] = []

    async def write(self, path: Any, data: Any) -> None:
        self.written[str(path)] = data.read()

    async def exec(self, *command: Any, **_: Any) -> ExecResult:
        self.commands.append(command)
        return self.result


def test_run_poc_executes_in_the_sandbox() -> None:
    session = _FakeSession(0, OK)
    verdict = asyncio.run(run_poc(session, "```python\nprint('x')\n```", timeout_seconds=30))
    assert verdict["status"] == "verified"
    assert verdict["interpreter"] == "python3"
    [(path, code)] = session.written.items()
    assert path.endswith("/poc.py") and code == b"print('x')"
    assert (
        asyncio.run(run_poc(_FakeSession(124, ""), "print(1)", timeout_seconds=5))["status"]
        == "timeout"
    )
    assert asyncio.run(run_poc(None, "print(1)", timeout_seconds=5))["status"] == "infra_error"


def test_enforcement_rules() -> None:
    assert enforcement_error({"status": "verified"}, confidence="high", mode="enforce") is None
    assert enforcement_error({"status": "error"}, confidence="low", mode="enforce")
    assert (
        enforcement_error({"status": "not_executable"}, confidence="medium", mode="enforce") is None
    )
    assert enforcement_error({"status": "not_executable"}, confidence="high", mode="enforce")
    assert enforcement_error({"status": "error"}, confidence="high", mode="warn") is None
    # Infra failures never block a finding.
    assert enforcement_error({"status": "infra_error"}, confidence="high", mode="enforce") is None


def _create_kwargs(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "title": "SQLi in /search",
        "description": "d",
        "impact": "i",
        "target": "https://app.example.com",
        "technical_analysis": "t",
        "poc_description": "1. run it",
        "poc_script_code": "```python\nprint('x')\n```",
        "remediation_steps": "r",
        "evidence": "e",
        "assumptions": "a",
        "counterevidence": "checked for a WAF and parameterization; none on this path",
        "confidence": "high",
        "severity_change_conditions": "s",
        "fix_effort": "low",
        "cvss_breakdown": {
            "attack_vector": "N",
            "attack_complexity": "L",
            "privileges_required": "N",
            "user_interaction": "N",
            "scope": "U",
            "confidentiality": "H",
            "integrity": "N",
            "availability": "N",
        },
        "endpoint": None,
        "method": None,
        "cve": None,
        "cwe": None,
        "code_locations": None,
    }
    base.update(overrides)
    return base


def test_create_refuses_a_poc_that_does_not_demonstrate() -> None:
    async def runner(_code: str) -> dict[str, Any]:
        return classify_poc_run(3, "STRIX_POC_START\n")

    # A local target: an undeclared public address is inferred production, where a
    # PoC with no STRIX_POC_SAFETY: read_only line is not re-run at all.
    kwargs = _create_kwargs(target="http://localhost:3000")
    result = asyncio.run(_do_create(**kwargs, poc_runner=runner, poc_mode="enforce"))
    assert result["success"] is False
    assert result["poc_verification"]["status"] == "not_reproduced"


def test_create_requires_a_gap_for_unreached_weakness() -> None:
    result = asyncio.run(_do_create(**_create_kwargs(reachability="not_demonstrated")))
    assert result["success"] is False
    assert any("reachability_gap" in e for e in result["errors"])


def test_create_rejects_out_of_scope_target() -> None:
    result = asyncio.run(_do_create(**_create_kwargs(), scope_error="Refused: evil.example"))
    assert result["success"] is False
    assert "Refused: evil.example" in result["errors"]
