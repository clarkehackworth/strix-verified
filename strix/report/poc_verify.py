"""Re-run a filed PoC in the sandbox and decide from its output, not from prose.

A report's ``poc_script_code`` is otherwise only text: nothing checks that it
works. This module executes it under a small contract and turns the exit code
and two output markers into a verdict, so "the PoC demonstrates the finding"
becomes something the system observed rather than something an agent asserted.

The contract (also stated in the report tool's docstring):

- print ``STRIX_POC_START`` before doing anything else;
- run a control case (the same request without the exploit, or as the
  legitimate user) and print ``STRIX_POC_CONTROL: ok`` when it shows the
  effect is absent, or ``STRIX_POC_CONTROL: failed`` when it does not;
- print ``STRIX_POC_EVIDENCE: <one line>`` once the security effect is seen;
- optionally print ``STRIX_POC_POSITION: unauthenticated`` or
  ``STRIX_POC_POSITION: identity:<name>`` (who the exploit ran as) and
  ``STRIX_POC_SAFETY: read_only | mutating | destructive`` (what it does to the
  target). A PoC with no safety line is treated as ``mutating``;
- exit ``0`` when demonstrated, ``3`` when not demonstrated, ``4`` when a
  precondition is unmet (target down, credential missing). Other exit codes,
  including ``1`` (any uncaught crash), mean the PoC itself broke.
"""

from __future__ import annotations

import io
import logging
import re
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from strix.report.writer import parse_fenced_code


logger = logging.getLogger(__name__)

START_MARKER = "STRIX_POC_START"
EVIDENCE_MARKER = "STRIX_POC_EVIDENCE:"
CONTROL_MARKER = "STRIX_POC_CONTROL:"
POSITION_MARKER = "STRIX_POC_POSITION:"
SAFETY_MARKER = "STRIX_POC_SAFETY:"
SAFETY_CLASSES = ("read_only", "mutating", "destructive")
_DECLARED_RE = re.compile(r"STRIX_POC_(POSITION|SAFETY):\s*([A-Za-z_]+(?::[\w.@-]+)?)")


def declared_markers(poc_script_code: str) -> dict[str, str]:
    """Position and safety a PoC declares, read from its source before it runs.

    A production run decides whether to re-run a PoC from this, so it cannot
    depend on output. No safety line means ``mutating``: the careful reading.
    """
    found = {kind.lower(): value.lower() for kind, value in _DECLARED_RE.findall(poc_script_code)}
    safety = found.get("safety")
    return {
        "position": found.get("position") or "unauthenticated",
        "safety": safety if safety in SAFETY_CLASSES else "mutating",
    }


EXIT_DEMONSTRATED = 0
EXIT_NOT_DEMONSTRATED = 3
EXIT_PRECONDITION_UNMET = 4

_POC_ROOT = "/workspace/.strix-poc"
_OUTPUT_TAIL_CHARS = 4000

# Statuses an ``enforce`` run refuses outright: the PoC ran and showed the
# finding is not demonstrated, or the PoC itself is broken.
REJECTING_STATUSES = frozenset({"not_reproduced", "no_contract", "error"})
# Statuses that leave the finding unproven by the system: accepted, but never
# at ``confidence: high``.
UNPROVEN_STATUSES = frozenset({"not_executable", "timeout", "precondition_unmet", "not_rerun"})


def not_rerun_verdict(reason: str) -> dict[str, Any]:
    """The verdict for a PoC the reporter declared unsafe or impossible to run twice."""
    return {
        "status": "not_rerun",
        "reason": f"declared not re-runnable: {reason.strip()[:300]}",
        "checked_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


_INTERPRETERS: dict[str, tuple[str, str]] = {
    "python": ("python3", "py"),
    "py": ("python3", "py"),
    "python3": ("python3", "py"),
    "bash": ("bash", "sh"),
    "sh": ("bash", "sh"),
    "shell": ("bash", "sh"),
    "zsh": ("bash", "sh"),
    "javascript": ("node", "js"),
    "js": ("node", "js"),
    "node": ("node", "js"),
}


def detect_interpreter(poc_script_code: str) -> tuple[str, str, str] | None:
    """Return ``(interpreter, extension, code)`` or ``None`` when not runnable.

    Uses the fence language when present, then a shebang, then whether the code
    compiles as Python (unfenced PoCs are Python by convention). Raw HTTP
    requests, curl transcripts without a shell fence, and prose are not run.
    """
    language, code = parse_fenced_code(poc_script_code or "")
    code = code.strip("\n")
    if not code.strip():
        return None
    if language:
        found = _INTERPRETERS.get(language.lower())
        return (*found, code) if found else None
    first = code.lstrip().splitlines()[0] if code.strip() else ""
    if first.startswith("#!"):
        for name in ("python", "node", "bash", "sh"):
            if name in first:
                return (*_INTERPRETERS[name], code)
        return None
    try:
        compile(code, "<poc>", "exec")
    except SyntaxError:
        return None
    return ("python3", "py", code)


def classify_poc_run(exit_code: int, output: str) -> dict[str, Any]:
    """Map one run's exit code and combined output to a verdict.

    Pure: the same output always yields the same verdict, so it can be
    re-derived from a stored run.
    """
    started = START_MARKER in output
    evidence = None
    control = None
    position = None
    safety = None
    for line in output.splitlines():
        if line.startswith(EVIDENCE_MARKER) and evidence is None:
            evidence = line[len(EVIDENCE_MARKER) :].strip()[:500]
        elif line.startswith(CONTROL_MARKER):
            control = line[len(CONTROL_MARKER) :].strip().lower() or None
        elif line.startswith(POSITION_MARKER):
            position = line[len(POSITION_MARKER) :].strip()[:120] or None
        elif line.startswith(SAFETY_MARKER):
            declared = line[len(SAFETY_MARKER) :].strip().lower()
            safety = declared if declared in SAFETY_CLASSES else None

    if not started:
        status = "no_contract"
        reason = f"output never printed {START_MARKER}; the PoC does not follow the contract"
    elif exit_code == EXIT_PRECONDITION_UNMET:
        status = "precondition_unmet"
        reason = "the PoC reported an unmet precondition (exit 4)"
    elif exit_code == EXIT_NOT_DEMONSTRATED:
        status = "not_reproduced"
        reason = "the PoC ran and reported the effect was not demonstrated (exit 3)"
    elif exit_code != EXIT_DEMONSTRATED:
        status = "error"
        reason = f"the PoC crashed or used an undefined exit code ({exit_code})"
    elif not evidence:
        status = "not_reproduced"
        reason = f"exit 0 without a {EVIDENCE_MARKER} line"
    elif control == "failed":
        status = "not_reproduced"
        reason = "the control case shows the same effect, so the exploit is not what causes it"
    else:
        status = "verified"
        reason = "exit 0 with evidence" + (" and a passing control" if control == "ok" else "")
    return {
        "status": status,
        "reason": reason,
        "exit_code": exit_code,
        "evidence_line": evidence,
        "control": control,
        "position": position,
        "safety": safety,
    }


def _tail(text: str) -> str:
    return text if len(text) <= _OUTPUT_TAIL_CHARS else "…" + text[-_OUTPUT_TAIL_CHARS:]


async def run_poc(session: Any, poc_script_code: str, *, timeout_seconds: int) -> dict[str, Any]:
    """Execute the PoC in ``session`` and return a verdict record.

    Infrastructure failures (no session, the sandbox refusing the write) come
    back as ``infra_error`` so a broken sandbox never blocks a finding.
    """
    checked_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    detected = detect_interpreter(poc_script_code)
    if detected is None:
        return {
            "status": "not_executable",
            "reason": "poc_script_code is not a runnable python/bash/node script",
            "checked_at": checked_at,
        }
    if session is None:
        return {"status": "infra_error", "reason": "no sandbox session", "checked_at": checked_at}

    interpreter, ext, code = detected
    run_dir = f"{_POC_ROOT}/{uuid.uuid4().hex[:12]}"
    path = f"{run_dir}/poc.{ext}"
    started = time.monotonic()
    try:
        await session.write(Path(path), io.BytesIO(code.encode("utf-8")))
        result = await session.exec(
            "sh",
            "-c",
            'cd "$1" && exec timeout -k 5 "$2" "$3" "$4"',
            "sh",
            run_dir,
            str(timeout_seconds),
            interpreter,
            path,
            timeout=timeout_seconds + 30,
            shell=False,
        )
    except TimeoutError:
        return {
            "status": "timeout",
            "reason": f"no result within {timeout_seconds}s",
            "interpreter": interpreter,
            "checked_at": checked_at,
        }
    except Exception as exc:  # noqa: BLE001
        logger.warning("PoC execution failed in the sandbox", exc_info=True)
        return {"status": "infra_error", "reason": str(exc)[:300], "checked_at": checked_at}

    output = result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")
    # ``timeout`` exits 124 (or 137 after the kill) when it had to stop the PoC.
    if result.exit_code in (124, 137):
        verdict: dict[str, Any] = {
            "status": "timeout",
            "reason": f"killed after {timeout_seconds}s",
            "exit_code": result.exit_code,
        }
    else:
        verdict = classify_poc_run(result.exit_code, output)
    verdict.update(
        interpreter=interpreter,
        duration_s=round(time.monotonic() - started, 2),
        output_tail=_tail(output),
        checked_at=checked_at,
    )
    return verdict


def enforcement_error(
    verdict: dict[str, Any], *, confidence: str, mode: str, captured_evidence: bool = False
) -> str | None:
    """Return why ``enforce`` mode refuses this report, or ``None``.

    ``captured_evidence`` is true when the report cites proxy exchanges: a PoC
    that can only run once keeps ``confidence: high`` when that one run was
    captured.
    """
    if mode != "enforce":
        return None
    if verdict.get("status") == "not_rerun" and captured_evidence:
        return None
    status = verdict.get("status")
    if status in REJECTING_STATUSES:
        return (
            f"PoC verification failed ({status}): {verdict.get('reason')}. "
            "Fix the PoC so it follows the contract and demonstrates the finding, "
            "or keep testing; the output tail is attached."
        )
    if status in UNPROVEN_STATUSES and confidence == "high":
        return (
            f"confidence 'high' requires a PoC the system verified, but this one is "
            f"{status} ({verdict.get('reason')}). Make the PoC runnable under the contract, "
            "or file at confidence 'medium' with the gap in confidence_rationale."
        )
    return None
