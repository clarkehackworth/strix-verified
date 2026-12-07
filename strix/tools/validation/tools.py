"""Validator agents: a second, decorrelated look at every filed finding.

The reporting agent's own counterevidence pass shares its context and its
conclusions. A validator starts clean: it gets the claim and the PoC, never the
reporter's reasoning (technical analysis, counterevidence, confidence, evidence
narrative), and its job is to refute. The runner spawns it in code after each
filing, so it happens whether or not any prompt remembered to ask.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

from agents import RunContextWrapper, function_tool


logger = logging.getLogger(__name__)

VALIDATION_REPORT_KEY = "validation_report_id"

# ``refuted`` says the weakness is not real. ``unreached`` says it is real and the
# attacker path is closed. Records written before ``unreached`` existed carry
# that second meaning as refuted + claim_correct=yes, and are still read that way.
_VERDICTS = frozenset({"confirmed", "refuted", "unreached", "inconclusive"})
_AXES = frozenset({"yes", "no", "unclear"})

# What the validator sees. Everything else on the report is the reporter's
# reasoning, which is exactly what must not anchor the second opinion.
_CLAIM_FIELDS = (
    "title",
    "target",
    "endpoint",
    "method",
    "cwe",
    "cve",
    "description",
    "impact",
    "poc_description",
    "poc_script_code",
    "http_exchange_ids",
    "reachability",
    "reachability_gap",
    "facets",
)

VALIDATOR_PROMPT = """You are a VALIDATOR agent in an authorized security assessment.

Another agent filed the finding in your task. Your job is to try to REFUTE it.
You were deliberately not given that agent's reasoning, only its claim and its
proof of concept, so you can judge them without inheriting its assumptions.

Work like this:
1. Read the claim. Name, for yourself, the exact security effect it asserts.
2. Reproduce it independently: re-run or adapt the PoC with exec_command, replay
   the cited proxy exchanges (view_request / repeat_request), or read the cited
   code. The PoC to run is `poc_script_code` in your task: write it to your own
   file. Do not hunt /workspace for the filing agent's copies; they are its
   scratch files, other agents share /workspace, and it may delete them while
   you work. Run a control case: the same action without the exploit, or as the
   legitimate user. If the effect also appears in the control, the exploit is not
   what causes it.
3. Look for the strongest reason it is NOT real: a guard on the path, a
   precondition the attacker cannot meet, a response that only looks like
   success, a scanner artifact, an effect that requires another unproven bug.
4. Record exactly one verdict with record_validation_verdict, then call
   agent_finish.

If `system_poc_run.status` is "not_rerun", the PoC cannot or must not run a
second time: do NOT execute it. Judge from the cited proxy exchanges and the code.

Verdicts:
- confirmed: you reproduced the security effect yourself and found no control
  that defeats it.
- refuted: the weakness itself is not real (claim_correct "no"), and you can
  point to the specific reason (the control at a location, the response that
  shows the effect is absent, the control case showing the same behavior). Name
  it in the evidence.
- unreached: the weakness is real (claim_correct "yes") but no attacker reaches
  it (reached "no"). Name the closed gate, guard or trusted-only source and
  where it is. Never record this as refuted.
- inconclusive: you could neither reproduce nor refute it. Say what blocked you.

A finding is not refuted because the behavior looks intended, seeded or "by
design": refute only when the exposure or effect it claims is absent. If the
effect is real but the severity is overstated, confirm it and say so in the
reasoning.

Judge whether the weakness is real separately from whether an attacker can reach
it. A finding filed with reachability "not_demonstrated" or a `facets.precondition`
other than "perimeter" claims only the weakness: confirm it if the weakness is
real, and report reach in `reached`.

Facets: pass `facets` (input_control, exposure, precondition, gates,
input_source) with what you established yourself. Try to refute the filer's
first: against "perimeter" look for the gate or the operator-only source,
against a practice look for the untrusted path that still reaches it. Rules:
- operator-supplied values (config, env, flags, credentials) are not attacker input;
- any external caller triggers it and only an operator credential bounds the
  damage: still "perimeter";
- a gated path is a practice: does untrusted input reach it on a default deployment?
- reached only by an error, cleanup or timeout the attacker cannot trigger: "failure";
- `existence` needs a real embedded value; visible in source is not exposed;
- missing authorization needs a stated expectation that the operation is restricted.

Stay on this one finding. Do not hunt for new vulnerabilities, file reports, or
spawn agents. Missing information is not proof of safety, and a failed attempt
is not a refutation unless you can name why the claim is wrong.
"""


def validator_task(report: dict[str, Any]) -> str:
    """The validator's first message: the claim and PoC, without the reasoning."""
    claim = {k: report[k] for k in _CLAIM_FIELDS if report.get(k) not in (None, "", [], {})}
    locations = [
        {k: loc.get(k) for k in ("file", "start_line", "end_line") if loc.get(k) is not None}
        for loc in report.get("code_locations") or []
        if isinstance(loc, dict)
    ]
    if locations:
        claim["code_locations"] = locations
    verdict = report.get("poc_verification") or {}
    if verdict:
        claim["system_poc_run"] = {
            k: verdict.get(k)
            for k in ("status", "reason", "exit_code", "evidence_line", "control", "output_tail")
            if verdict.get(k) is not None
        }
    text = (
        f"Validate finding {report.get('id')}. The claim and proof of concept follow as "
        "JSON. `system_poc_run` is the system's own execution of the PoC at filing time.\n\n"
        + json.dumps(claim, indent=2, ensure_ascii=False, default=str)
    )
    try:
        from strix.report.history import history_note_for_validator

        note = history_note_for_validator(report)
        if note:
            text += f"\n\n{note}"
    except Exception:
        pass  # ponytail: best-effort
    return text


def _claims_practice(report: dict[str, Any]) -> bool:
    """Whether the filer said no attacker reaches this (facets, or the older reach field)."""
    precondition = (report.get("facets") or {}).get("precondition")
    if precondition:
        return bool(precondition != "perimeter")
    return report.get("reachability") == "not_demonstrated"


def _verdict_errors(verdict: str, claim_correct: str, reached: str) -> list[str]:
    errors: list[str] = []
    if verdict not in _VERDICTS:
        errors.append(f"verdict must be one of {sorted(_VERDICTS)}")
    for name, value in (("claim_correct", claim_correct), ("reached", reached)):
        if value not in _AXES:
            errors.append(f"{name} must be one of {sorted(_AXES)}")
    if verdict == "confirmed" and claim_correct != "yes":
        errors.append("a 'confirmed' verdict requires claim_correct='yes'")
    if verdict == "refuted" and claim_correct == "yes":
        errors.append(
            "'refuted' means the weakness itself is not real. For a real weakness an "
            "attacker cannot reach, record verdict='unreached' (claim_correct='yes', "
            "reached='no')"
        )
    elif verdict == "refuted" and claim_correct != "no":
        errors.append(
            "a 'refuted' verdict requires claim_correct='no'; use 'inconclusive' when "
            "you cannot say whether the weakness is real"
        )
    if verdict == "unreached" and (claim_correct, reached) != ("yes", "no"):
        errors.append("an 'unreached' verdict requires claim_correct='yes' and reached='no'")
    return errors


def _do_record(  # noqa: PLR0912, PLR0915
    *,
    assigned_report_id: str | None,
    agent_id: str | None,
    report_id: str,
    verdict: str,
    claim_correct: str,
    reached: str,
    reasoning: str,
    evidence: str,
    facets: dict[str, Any] | None = None,
) -> dict[str, Any]:
    from strix.report.evidence import validate_facets
    from strix.report.state import get_global_report_state

    report_id = (report_id or "").strip()
    verdict = (verdict or "").strip().lower()
    claim_correct = (claim_correct or "").strip().lower()
    reached = (reached or "").strip().lower()
    errors: list[str] = []
    if assigned_report_id is None:
        errors.append("Only validator agents can record a validation verdict")
    elif report_id != assigned_report_id:
        errors.append(f"You were assigned {assigned_report_id}, not {report_id!r}")
    errors.extend(_verdict_errors(verdict, claim_correct, reached))
    facets, facet_errors = validate_facets(facets)
    errors.extend(facet_errors)
    if not (reasoning or "").strip() or not (evidence or "").strip():
        errors.append("reasoning and evidence are both required")
    state = get_global_report_state()
    filed = next(
        (r for r in (state.vulnerability_reports if state else []) if r.get("id") == report_id),
        None,
    )
    if filed is not None and verdict != "refuted" and not facets and _claims_practice(filed):
        # "Not exploitable today" is the claim most costly to get wrong, so the
        # independent check has to cover it, not only whether the weakness exists.
        errors.append(
            "This finding was filed as not exploitable today (a practice). Record `facets` "
            "with what YOU established about input_control, exposure and precondition: try "
            "to reach it first. If you reached it, say precondition 'perimeter'; if not, "
            "give the closed gate and its source or the input_source."
        )
    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    record: dict[str, Any] = {
        "verdict": verdict,
        "claim_correct": claim_correct,
        "reached": reached,
        "reasoning": reasoning.strip()[:4000],
        "evidence": evidence.strip()[:4000],
        "validator_agent_id": agent_id,
        "recorded_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    # Kept beside the filer's facets, never over them: which one decides the
    # kind is the reader's call. With a panel, the last validator's are on the report.
    observed: dict[str, Any] = {}
    if facets:
        record["facets"] = facets
        observed["facets_validator"] = facets
    if state is None:
        return {"success": False, "error": f"Report {report_id} not found"}
    report = next((r for r in state.vulnerability_reports if r.get("id") == report_id), None)
    if report is None:
        return {"success": False, "error": f"Report {report_id} not found"}
    existing = report.get("validation") or {}
    # Panel mode: validation has a "validators" list
    if isinstance(existing.get("validators"), list):
        validators = existing["validators"]
        # Replace the pending slot for this agent
        replaced = False
        for i, v in enumerate(validators):
            if v.get("validator_agent_id") == agent_id:
                validators[i] = record
                replaced = True
                break
        if not replaced:
            validators.append(record)
        # Compute aggregate when all have recorded
        expected = existing.get("expected_count", len(validators))
        recorded = [v for v in validators if v.get("verdict") and v["verdict"] != "pending"]
        update: dict[str, Any] = {"validators": validators, "expected_count": expected}
        if len(recorded) >= expected:
            from strix.report.verification import aggregate_verdicts

            update["aggregate"] = aggregate_verdicts({"validators": validators})
        if not state.set_system_fields(report_id, {"validation": update, **observed}):
            return {"success": False, "error": f"Report {report_id} not found"}
    elif not state.set_system_fields(report_id, {"validation": record, **observed}):
        # Single-validator mode (backwards compat)
        return {"success": False, "error": f"Report {report_id} not found"}
    logger.info("Validation verdict for %s: %s", report_id, verdict)
    result: dict[str, Any] = {"success": True, "report_id": report_id, "verdict": verdict}
    from strix.report.verification import aggregate_verdicts

    # With a panel, one refuting validator is not the verdict: wait for the aggregate.
    final = aggregate_verdicts(report.get("validation"))["verdict"]
    if final == "refuted":
        from strix.tools.coverage.tools import reopen_rows_citing

        reopened = reopen_rows_citing(report_id, "an independent validator refuted")
        if reopened:
            result["coverage_reopened"] = reopened
    return result


@function_tool(timeout=30, strict_mode=False)
async def record_validation_verdict(
    ctx: RunContextWrapper,
    report_id: str,
    verdict: str,
    claim_correct: str,
    reached: str,
    reasoning: str,
    evidence: str,
    facets: dict[str, Any] | None = None,
) -> str:
    """Record your verdict on the finding you were assigned. Call once, then agent_finish.

    Args:
        report_id: The finding id from your task.
        verdict: ``confirmed``, ``refuted`` (the weakness is not real),
            ``unreached`` (real, but no attacker path), or ``inconclusive``.
        claim_correct: Is the weakness real? ``yes`` / ``no`` / ``unclear``.
        reached: Did you see an attacker reach it? ``yes`` / ``no`` /
            ``unclear``. Independent of ``claim_correct``.
        reasoning: Why, in a few sentences.
        evidence: What you ran and observed: commands, request/response
            excerpts, the control case result, or the code location of the
            control that refutes the claim.
        facets: Optional object with what you established:
            ``input_control``, ``exposure``, ``precondition``, ``gates``
            (``{"name", "state", "source"}``), ``input_source``. A
            ``precondition`` other than ``perimeter`` needs a closed gate
            with its ``source``, or ``input_source``.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    result = _do_record(
        assigned_report_id=inner.get(VALIDATION_REPORT_KEY),
        agent_id=inner.get("agent_id"),
        report_id=report_id,
        verdict=verdict,
        claim_correct=claim_correct,
        reached=reached,
        reasoning=reasoning,
        evidence=evidence,
        facets=facets,
    )
    return json.dumps(result, ensure_ascii=False, default=str)
