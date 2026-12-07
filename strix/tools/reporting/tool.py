"""Reporting tools — file vuln findings (with dedup + CVSS) and read them back.

``create_vulnerability_report`` / ``create_dependency_report`` file findings;
``list_reports`` / ``get_report`` let any agent (notably the root orchestrator)
review what's been filed so far across the whole scan.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from strix.report.evidence import COMPONENT_TIERS, add_proof, proof_result, validate_facets
from strix.report.poc_verify import declared_markers, not_rerun_verdict
from strix.tools.nullish import clean_optional
from strix.tools.proxy.tools import existing_request_ids


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from strix.report.state import ReportState


logger = logging.getLogger(__name__)


_CVSS_VALID = {
    "attack_vector": ["N", "A", "L", "P"],
    "attack_complexity": ["L", "H"],
    "privileges_required": ["N", "L", "H"],
    "user_interaction": ["N", "R"],
    "scope": ["U", "C"],
    "confidentiality": ["N", "L", "H"],
    "integrity": ["N", "L", "H"],
    "availability": ["N", "L", "H"],
}


_CODE_LOCATION_FIELDS = (
    "file",
    "start_line",
    "end_line",
    "snippet",
    "label",
    "fix_before",
    "fix_after",
)


def _validate_file_path(path: str) -> str | None:
    if not path or not path.strip():
        return "file path cannot be empty"
    p = PurePosixPath(path)
    if p.is_absolute():
        return f"file path must be relative, got absolute: '{path}'"
    if ".." in p.parts:
        return f"file path must not contain '..': '{path}'"
    return None


def _normalize_code_locations(
    raw: list[dict[str, Any]] | None,
) -> list[dict[str, Any]] | None:
    if not raw:
        return None
    cleaned: list[dict[str, Any]] = []
    for loc in raw:
        normalized: dict[str, Any] = {}
        for field in _CODE_LOCATION_FIELDS:
            if field not in loc or loc[field] is None:
                continue
            value = loc[field]
            if field in ("start_line", "end_line"):
                try:
                    normalized[field] = int(value)
                except (TypeError, ValueError):
                    continue
            else:
                text = (
                    str(value).strip("\n")
                    if field in ("snippet", "fix_before", "fix_after")
                    else str(value).strip()
                )
                if text:
                    normalized[field] = text
        if normalized.get("file") and normalized.get("start_line") is not None:
            cleaned.append(normalized)
    return cleaned or None


def _validate_code_locations(locations: list[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    for i, loc in enumerate(locations):
        path_err = _validate_file_path(loc.get("file", ""))
        if path_err:
            errors.append(f"code_locations[{i}]: {path_err}")
        start = loc.get("start_line")
        if not isinstance(start, int) or start < 1:
            errors.append(f"code_locations[{i}]: start_line must be a positive integer")
        end = loc.get("end_line")
        if end is None:
            errors.append(f"code_locations[{i}]: end_line is required")
        elif not isinstance(end, int) or end < 1:
            errors.append(f"code_locations[{i}]: end_line must be a positive integer")
        elif isinstance(start, int) and end < start:
            errors.append(f"code_locations[{i}]: end_line ({end}) must be >= start_line ({start})")
    return errors


# An advisory with no CVE id yet (npm and GitHub advisories often lack one) is
# identified by its GHSA id, which is just as verifiable.
_ADVISORY_ID = r"(?:CVE-\d{4}-\d{4,}|GHSA(?:-[2-9cfghjmpqrvwx]{4}){3})"


def _extract_cve(cve: str) -> str:
    match = re.search(_ADVISORY_ID, cve, re.IGNORECASE)
    if match is None:
        return cve.strip()
    found = match.group(0)
    return found.upper() if found.upper().startswith("CVE") else "GHSA" + found[4:].lower()


def _validate_cve(cve: str) -> str | None:
    if not re.fullmatch(_ADVISORY_ID, cve):
        return (
            f"invalid advisory id: '{cve}' (expected 'CVE-YYYY-NNNNN', or "
            "'GHSA-xxxx-xxxx-xxxx' when the advisory has no CVE)"
        )
    return None


def _extract_cwe(cwe: str) -> str:
    match = re.search(r"CWE-\d+", cwe)
    return match.group(0) if match else cwe.strip()


def _validate_cwe(cwe: str) -> str | None:
    if not re.match(r"^CWE-\d+$", cwe):
        return f"invalid CWE format: '{cwe}' (expected 'CWE-NNN')"
    return None


def _calculate_cvss(breakdown: dict[str, str]) -> tuple[float, str, str]:
    from cvss import CVSS3

    vector = (
        f"CVSS:3.1/AV:{breakdown['attack_vector']}/AC:{breakdown['attack_complexity']}/"
        f"PR:{breakdown['privileges_required']}/UI:{breakdown['user_interaction']}/"
        f"S:{breakdown['scope']}/C:{breakdown['confidentiality']}/"
        f"I:{breakdown['integrity']}/A:{breakdown['availability']}"
    )

    try:
        cvss = CVSS3(vector)
        score = cvss.scores()[0]
        base_severity = cvss.severities()[0].lower()
    except Exception as exc:
        msg = f"Failed to calculate CVSS for validated vector: {vector}"
        raise ValueError(msg) from exc

    severity = "info" if base_severity == "none" else base_severity
    return score, severity, vector


_REQUIRED_FIELDS = {
    "title": "Title cannot be empty",
    "description": "Description cannot be empty",
    "impact": "Impact cannot be empty",
    "target": "Target cannot be empty",
    "technical_analysis": "Technical analysis cannot be empty",
    "poc_description": "PoC description cannot be empty",
    "poc_script_code": "PoC script/code is REQUIRED - provide the actual exploit/payload",
    "remediation_steps": "Remediation steps cannot be empty",
    "evidence": "Evidence cannot be empty - provide concrete proof of the finding",
    "assumptions": "Assumptions cannot be empty - state exploitability prerequisites",
}

_VALID_FIX_EFFORT = frozenset({"trivial", "low", "medium", "high"})
_VALID_CONFIDENCE = frozenset({"high", "medium", "low"})
_MAX_HTTP_EXCHANGE_IDS = 10
_MAX_HTTP_EXCHANGE_ID_CHARS = 128


def _validate_required_text(fields: dict[str, str]) -> list[str]:
    """Report every ``_REQUIRED_FIELDS`` entry that arrived blank."""
    return [
        msg for name, msg in _REQUIRED_FIELDS.items() if not str(fields.get(name) or "").strip()
    ]


def _normalize_http_exchange_ids(raw: Any) -> tuple[list[str] | None, list[str]]:
    """Return distinct proxy exchange ids in their original order."""
    if raw is None:
        return None, []
    if not isinstance(raw, list):
        return None, ["http_exchange_ids must be a list of proxy request ids"]

    normalized: list[str] = []
    errors: list[str] = []
    seen: set[str] = set()
    for index, value in enumerate(raw):
        if not isinstance(value, str):
            errors.append(f"http_exchange_ids[{index}] must be a string")
            continue
        request_id = value.strip()
        if not request_id:
            errors.append(f"http_exchange_ids[{index}] cannot be empty")
            continue
        if len(request_id) > _MAX_HTTP_EXCHANGE_ID_CHARS:
            errors.append(
                f"http_exchange_ids[{index}] must be {_MAX_HTTP_EXCHANGE_ID_CHARS} "
                "characters or fewer"
            )
            continue
        if any(ord(char) < 0x21 or ord(char) > 0x7E for char in request_id):
            errors.append(f"http_exchange_ids[{index}] must contain only visible ASCII characters")
            continue
        if not request_id.isdigit():
            errors.append(f"http_exchange_ids[{index}] must be a numeric proxy request id")
            continue
        if request_id not in seen:
            seen.add(request_id)
            normalized.append(request_id)
            if len(normalized) > _MAX_HTTP_EXCHANGE_IDS:
                errors.append(
                    f"http_exchange_ids can contain at most "
                    f"{_MAX_HTTP_EXCHANGE_IDS} distinct request ids"
                )
                break
    return normalized, errors


_HTTP_EXCHANGE_UNVERIFIED_WARNING = (
    "http_exchange_ids were stored without verification because the proxy project did "
    "not respond in time. Ids that do not exist in the project will not render as evidence."
)


async def _verify_http_exchange_ids(
    ctx: RunContextWrapper,
    raw: Any,
) -> tuple[list[str] | None, list[str], str | None]:
    """Verify proxy exchange IDs against the current Caido project.

    IDs the project does not know are rejected. When the proxy itself cannot be
    queried the IDs are kept and a warning is returned instead: a slow or
    unreachable proxy must never strip evidence from a finding, and consumers
    resolve each id against the recorded traffic before rendering it.
    """
    request_ids, errors = _normalize_http_exchange_ids(raw)
    if request_ids is None or errors or not request_ids:
        return request_ids, errors, None

    try:
        existing_ids = await existing_request_ids(ctx, request_ids)
    except Exception:
        logger.warning(
            "Could not verify HTTP exchange IDs against the current Caido project",
            exc_info=True,
        )
        return request_ids, [], _HTTP_EXCHANGE_UNVERIFIED_WARNING

    missing_ids = [request_id for request_id in request_ids if request_id not in existing_ids]
    if missing_ids:
        return (
            None,
            [
                "http_exchange_ids do not exist in the current proxy project: "
                + ", ".join(missing_ids)
            ],
            None,
        )
    return request_ids, [], None


def _with_warning(result: dict[str, Any], warning: str | None) -> dict[str, Any]:
    if warning and result.get("success"):
        result["warning"] = warning
    return result


def _validate_cvss_breakdown(breakdown: Any) -> list[str]:
    """Check the 8 CVSS metrics are all present with legal values."""
    if not isinstance(breakdown, dict) or not breakdown:
        return ["cvss_breakdown: must be an object with the 8 CVSS metrics"]
    return [
        f"Invalid {name}: {breakdown.get(name)}. Must be one of: {valid}"
        for name, valid in _CVSS_VALID.items()
        if breakdown.get(name) not in valid
    ]


def _validate_identifiers(
    cve: str | None, cwe: str | None
) -> tuple[str | None, str | None, list[str]]:
    """Normalize and validate the optional CVE / CWE identifiers."""
    errors: list[str] = []
    if cve:
        cve = _extract_cve(cve)
        cve_err = _validate_cve(cve)
        if cve_err:
            errors.append(cve_err)
    if cwe:
        cwe = _extract_cwe(cwe)
        cwe_err = _validate_cwe(cwe)
        if cwe_err:
            errors.append(cwe_err)
    return cve, cwe, errors


def _validate_analysis_fields(
    *,
    counterevidence: str,
    confidence: str,
    confidence_rationale: str | None,
    severity_change_conditions: str,
) -> list[str]:
    """Validate the counterevidence / confidence closure metadata."""
    errors: list[str] = []
    if not str(counterevidence or "").strip():
        errors.append(
            "Counterevidence cannot be empty - state the strongest evidence against "
            "this finding, or what you checked and found none (e.g. 'no input "
            "validation, WAF, or authorization check found on this path')"
        )
    if not str(severity_change_conditions or "").strip():
        errors.append(
            "severity_change_conditions cannot be empty - state the one concrete piece "
            "of evidence that would raise or lower the severity"
        )
    if confidence not in _VALID_CONFIDENCE:
        errors.append(
            f"Invalid confidence: {confidence!r}. Must be one of: {sorted(_VALID_CONFIDENCE)}"
        )
    elif confidence != "high" and not str(confidence_rationale or "").strip():
        errors.append(
            "confidence_rationale is required when confidence is not 'high' - name the "
            "gap (e.g. static-only trace, unconfirmed reachability, no runtime access)"
        )
    return errors


def _validate_fix_verification(
    locations: list[dict[str, Any]] | None,
    fix_verification: str | None,
) -> list[str]:
    """Require a verification statement whenever an applyable fix is proposed."""
    if not locations or not any(loc.get("fix_after") for loc in locations):
        return []
    if str(fix_verification or "").strip():
        return []
    return [
        "fix_verification is REQUIRED when any code_location carries a 'fix_after' - "
        "a suggestion a reviewer can click to apply must be verified first. State, in "
        "order: (1) security closure - re-trace the source->sink path through the "
        "PATCHED code and say why it is now blocked; (2) bypass review - re-read the "
        "diff without your original rationale and name the equivalent sinks, sibling "
        "call sites, and alternate malicious input classes you checked; (3) preserved "
        "behavior - the legitimate inputs, APIs, and error semantics that still work; "
        "(4) how each was checked (executed vs. reasoned), naming any unrun check as "
        "an explicit gap. If you cannot make these statements, drop 'fix_after' and "
        "leave the location informational."
    ]


def _finding_class_of(report: dict[str, Any]) -> str:
    """Resolve the class of a stored finding.

    A finding filed before ``finding_class`` was persisted still carries the
    metadata of its class. A record with dependency metadata is a dependency
    finding even when the field is absent, so read the metadata before falling
    back to dynamic.
    """
    declared = str(report.get("finding_class") or "").lower()
    if declared:
        return declared
    if report.get("dependency_metadata"):
        return "dependency_cve"
    return "dynamic"


_UPDATE_TEXT_FIELDS = (
    "title",
    "description",
    "impact",
    "target",
    "technical_analysis",
    "poc_description",
    "poc_script_code",
    "remediation_steps",
    "evidence",
    "assumptions",
    "counterevidence",
    "confidence_rationale",
    "severity_change_conditions",
    "endpoint",
    "method",
    "fix_verification",
    "fix_pr_body",
    "contextual_cvss_reasoning",
)


def _collect_update_changes(  # noqa: PLR0912, PLR0915
    fields: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    """Validate the fields a revision replaces and return them with any errors."""
    errors: list[str] = []
    changes: dict[str, Any] = {}

    for name in _UPDATE_TEXT_FIELDS:
        value = clean_optional(fields.get(name))
        if value is not None:
            changes[name] = value

    confidence = clean_optional(fields.get("confidence"))
    if confidence is not None:
        confidence = confidence.lower()
        if confidence not in _VALID_CONFIDENCE:
            errors.append(
                f"Invalid confidence: {confidence!r}. Must be one of: {sorted(_VALID_CONFIDENCE)}"
            )
        else:
            changes["confidence"] = confidence

    fix_effort = clean_optional(fields.get("fix_effort"))
    if fix_effort is not None:
        fix_effort = fix_effort.lower()
        if fix_effort not in _VALID_FIX_EFFORT:
            errors.append(
                f"Invalid fix_effort: {fix_effort!r}. Must be one of: {sorted(_VALID_FIX_EFFORT)}"
            )
        else:
            changes["fix_effort"] = fix_effort

    breakdown = fields.get("cvss_breakdown")
    if breakdown is not None:
        breakdown_errors = _validate_cvss_breakdown(breakdown)
        errors.extend(breakdown_errors)
        if not breakdown_errors:
            try:
                cvss_score, severity, _vector = _calculate_cvss(breakdown)
            except ValueError as exc:
                errors.append(str(exc))
            else:
                # The rating belongs to the vector, so a revised vector carries
                # its own score and severity rather than leaving the old ones.
                changes["cvss_breakdown"] = breakdown
                changes["cvss"] = cvss_score
                changes["severity"] = severity

    raw_locations = fields.get("code_locations")
    locations = _normalize_code_locations(raw_locations)
    if locations:
        errors.extend(_validate_code_locations(locations))
        errors.extend(_validate_fix_verification(locations, changes.get("fix_verification")))
        changes["code_locations"] = locations
    elif raw_locations:
        errors.append(
            "code_locations were dropped as unusable - every location needs a relative "
            "'file' and an integer 'start_line'"
        )

    cve, cwe, identifier_errors = _validate_identifiers(
        clean_optional(fields.get("cve")), clean_optional(fields.get("cwe"))
    )
    errors.extend(identifier_errors)
    if cve:
        changes["cve"] = cve
    if cwe:
        changes["cwe"] = cwe

    raw_http_exchange_ids = fields.get("http_exchange_ids")
    http_exchange_ids, http_exchange_errors = _normalize_http_exchange_ids(raw_http_exchange_ids)
    errors.extend(http_exchange_errors)
    if raw_http_exchange_ids is not None and not http_exchange_errors:
        changes["http_exchange_ids"] = http_exchange_ids or []

    if isinstance(fields.get("poc_verification"), dict):  # set by the system, never the agent
        changes["poc_verification"] = fields["poc_verification"]

    raw_reach = clean_optional(fields.get("reachability"))
    raw_gap = clean_optional(fields.get("reachability_gap"))
    facets, facet_errors = validate_facets(fields.get("facets"))
    errors.extend(facet_errors)
    if facets and not facet_errors:
        changes["facets"] = facets
        if raw_reach is None:
            raw_reach, derived_gap = _reach_from_facets(facets)
            raw_gap = raw_gap or derived_gap
    if raw_reach is not None or raw_gap is not None:
        reach, gap, reach_errors = _validate_reachability(raw_reach, raw_gap)
        if raw_reach is None:
            # A gap alone only makes sense on a report already marked not_demonstrated.
            changes["reachability_gap"] = gap
        else:
            errors.extend(reach_errors)
            changes["reachability"] = reach
            if gap:
                changes["reachability_gap"] = gap

    return changes, errors


# Evidence that only a dynamic finding carries. A dependency finding describes a
# package, not a request against an endpoint.
_DYNAMIC_ONLY_UPDATE_FIELDS = (
    "facets",
    "endpoint",
    "method",
    "poc_description",
    "poc_script_code",
    "http_exchange_ids",
)

# A dependency finding is rated in the context of the codebase that pins it, and
# that rating is only shown with the reasoning behind it.
_DEPENDENCY_ONLY_UPDATE_FIELDS = ("contextual_cvss_reasoning",)


def _reject_cross_class_revision(
    report_id: str,
    matched_class: str,
    offending: list[str],
) -> dict[str, Any]:
    logger.info(
        "Revision of %s carries fields (%s) a %s finding does not hold; rejecting",
        report_id,
        ", ".join(offending),
        matched_class,
    )
    return {
        "success": False,
        "error": (
            f"Report '{report_id}' is a {matched_class} finding, so it cannot carry "
            f"{', '.join(offending)}. File your proof as its own vulnerability report "
            "instead of writing it onto this one."
        ),
        "report_id": report_id,
        "finding_class": matched_class,
        "rejected_fields": offending,
    }


def _rate_dependency_revision(
    report_id: str,
    matched: dict[str, Any],
    changes: dict[str, Any],
) -> dict[str, Any] | None:
    """Turn a replacement ``cvss_breakdown`` into the contextual rating of a dependency.

    A dependency record keeps its rating as ``cvss``/``severity`` plus the
    contextual breakdown, vector and reasoning inside ``dependency_metadata``.
    The package identity in that metadata is copied over untouched. A new
    breakdown needs its own reasoning. The reasoning alone can be corrected
    when the record already carries the breakdown it explains.
    """
    breakdown = changes.pop("cvss_breakdown", None)
    reasoning = changes.pop("contextual_cvss_reasoning", None)
    if breakdown is None and reasoning is None:
        return None

    metadata = dict(matched.get("dependency_metadata") or {})
    if breakdown is None and not metadata.get("contextual_cvss_breakdown"):
        return {
            "success": False,
            "error": "Validation failed",
            "errors": [
                "cvss_breakdown is required: this dependency finding carries no "
                "contextual rating yet, so contextual_cvss_reasoning has nothing to explain"
            ],
            "report_id": report_id,
        }
    if reasoning is None:
        return {
            "success": False,
            "error": "Validation failed",
            "errors": [
                "contextual_cvss_reasoning is required: a dependency finding is re-rated "
                "with the cvss_breakdown observed in this codebase together with the "
                "reasoning a reader can check"
            ],
            "report_id": report_id,
        }

    if breakdown is not None:
        score, _severity, vector = _calculate_cvss(breakdown)
        metadata["contextual_cvss_breakdown"] = breakdown
        metadata["contextual_cvss_score"] = score
        metadata["contextual_cvss_vector"] = vector
    metadata["contextual_cvss_reasoning"] = reasoning[:_MAX_CONTEXTUAL_REASONING_CHARS]
    changes["dependency_metadata"] = metadata
    return None


def _fit_revision_to_class(
    report_state: ReportState,
    report_id: str,
    changes: dict[str, Any],
) -> dict[str, Any] | None:
    """Keep a revision inside the class of the finding it names.

    A finding keeps its class and the metadata that belongs to it. Writing an
    exploit onto a dependency record would leave it carrying a package pin next
    to a request against an endpoint, so the proof belongs in its own dynamic
    finding instead. A dependency finding is still re-rated, through the
    contextual CVSS it was filed with.
    """
    matched = next(
        (r for r in report_state.get_existing_vulnerabilities() if r.get("id") == report_id),
        None,
    )
    if matched is None:
        return None

    matched_class = _finding_class_of(matched)
    foreign = (
        _DEPENDENCY_ONLY_UPDATE_FIELDS
        if matched_class == "dynamic"
        else _DYNAMIC_ONLY_UPDATE_FIELDS
    )
    offending = [name for name in foreign if name in changes]
    if offending:
        return _reject_cross_class_revision(report_id, matched_class, offending)
    if matched_class == "dynamic":
        return None
    return _rate_dependency_revision(report_id, matched, changes)


def _read_revision(
    report_id: str, update_reason: str, fields: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Return the changes a revision asks for, or the reason it cannot be acted on."""
    if not report_id or not str(update_reason or "").strip():
        missing = "report_id" if not report_id else "update_reason"
        return {}, {
            "success": False,
            "error": (
                f"{missing} cannot be empty - name the report you are revising and state "
                "what you learned that it does not yet carry"
            ),
        }

    changes, errors = _collect_update_changes(fields)
    if errors:
        return {}, {"success": False, "error": "Validation failed", "errors": errors}
    if not changes:
        return {}, {
            "success": False,
            "error": "No fields to update - pass at least one field you want to replace",
        }
    return changes, None


def _do_update(
    *,
    report_id: str,
    update_reason: str,
    fields: dict[str, Any],
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]:
    """Apply an agent's own revision to a report it can name.

    Editing a finding is its own operation and the only way a filed finding
    changes. Deduplication never reaches this path: it only decides whether a
    new candidate is a finding already on file.
    """
    report_id = (report_id or "").strip()
    changes, rejection = _read_revision(report_id, update_reason, fields)
    if rejection is not None:
        return rejection

    from strix.report.state import get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return {
            "success": False,
            "error": "Report state unavailable - no reports have been filed yet",
        }

    class_error = _fit_revision_to_class(report_state, report_id, changes)
    if class_error is not None:
        return class_error

    content_changed = bool(changes.keys() & {"title", "description", "technical_analysis"})
    try:
        updated = report_state.update_vulnerability_report(
            report_id,
            changes,
            update_reason=update_reason,
            updated_by_agent_id=agent_id,
            updated_by_agent_name=agent_name,
        )
    except Exception as e:
        logger.exception("update_vulnerability_report persistence failed")
        return {
            "success": False,
            "error": (
                f"Failed to revise report '{report_id}': {e!s}. "
                "The report still carries its previous content; retry the update."
            ),
            "report_id": report_id,
        }
    if updated is None:
        known = [r.get("id") for r in report_state.get_existing_vulnerabilities()]
        if report_id not in known:
            error = f"Report with id '{report_id}' not found"
        else:
            error = f"Report '{report_id}' already says this - nothing in your update changes it"
        return {"success": False, "error": error, "report_id": report_id}

    if content_changed and updated.pop("premise_disputed", None):
        report_state.save_run_data()  # the corrected mechanism is on record
    logger.info(
        "Vulnerability report %s revised by its author: severity=%s cvss=%s fields=%s",
        report_id,
        updated.get("severity"),
        updated.get("cvss"),
        ", ".join(sorted(changes)),
    )
    result: dict[str, Any] = {
        "success": True,
        "action": "updated",
        "message": f"Report '{report_id}' now carries your revision. Do not file it again.",
        "report_id": report_id,
        "updated_fields": sorted(changes),
        "severity": updated.get("severity"),
        "cvss_score": updated.get("cvss"),
    }
    if changes.keys() & {"title", "description", "technical_analysis", "impact"}:
        from strix.tools.coverage.tools import rows_citing

        # A corrected mechanism can pull the floor out from under rows cleared
        # "because of" the old one (DVGA: depth rows cleared as "middleware never runs").
        citing = rows_citing(report_id)
        if citing:
            result["rows_to_recheck"] = citing
            result["message"] += (
                f" Cleared coverage rows {', '.join(citing)} cite this finding. If your revision "
                "changes a fact their clearance rests on, move them to needs_follow_up with "
                "update_coverage and re-test."
            )
    return result


def _do_delete(
    *,
    report_id: str,
    delete_reason: str,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]:
    """Withdraw a report an agent filed and has since disproved.

    Deletion is for a finding that is not a vulnerability at all. A finding
    that is real but weaker than filed is revised, not deleted.
    """
    report_id = (report_id or "").strip()
    delete_reason = (delete_reason or "").strip()
    if not report_id or not delete_reason:
        missing = "report_id" if not report_id else "delete_reason"
        return {
            "success": False,
            "error": (
                f"{missing} cannot be empty - name the report you are withdrawing and state "
                "what disproved it"
            ),
        }

    from strix.report.state import ReportRollbackError, get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return {
            "success": False,
            "error": "Report state unavailable - no reports have been filed yet",
        }

    try:
        deleted = report_state.delete_vulnerability_report(
            report_id,
            delete_reason=delete_reason,
            deleted_by_agent_id=agent_id,
            deleted_by_agent_name=agent_name,
        )
    except Exception as e:
        logger.exception("delete_vulnerability_report persistence failed")
        if isinstance(e, ReportRollbackError):
            outcome = (
                f"{e.cause!s}. The report is still on file, but its on-disk indexes could "
                "not be rewritten and may be stale until the next report is saved"
            )
        else:
            outcome = f"{e!s}. The report is still on file"
        return {
            "success": False,
            "error": f"Failed to delete report '{report_id}': {outcome}; retry the deletion.",
            "report_id": report_id,
        }
    if deleted is None:
        return {
            "success": False,
            "error": f"Report with id '{report_id}' not found",
            "report_id": report_id,
        }

    logger.info(
        "Vulnerability report %s deleted by %s: %s",
        report_id,
        agent_name or agent_id or "an agent",
        delete_reason[:200],
    )
    from strix.tools.coverage.tools import reopen_rows_citing

    reopened = reopen_rows_citing(report_id, "was withdrawn as not a vulnerability")
    return {
        "success": True,
        "action": "deleted",
        **({"coverage_reopened": reopened} if reopened else {}),
        "message": (
            f"Report '{report_id}' ({deleted.get('title')}) is withdrawn and no longer "
            "counts as a finding of this scan. Do not file it again unless new evidence "
            "proves it."
        ),
        "report_id": report_id,
        "title": deleted.get("title"),
        "severity": deleted.get("severity"),
    }


async def _do_create(  # noqa: PLR0911, PLR0912, PLR0915
    *,
    title: str,
    description: str,
    impact: str,
    target: str,
    technical_analysis: str,
    poc_description: str,
    poc_script_code: str,
    remediation_steps: str,
    evidence: str,
    assumptions: str,
    counterevidence: str,
    confidence: str,
    severity_change_conditions: str,
    fix_effort: str,
    cvss_breakdown: dict[str, str],
    endpoint: str | None,
    method: str | None,
    cve: str | None,
    cwe: str | None,
    code_locations: list[dict[str, Any]] | None,
    http_exchange_ids: list[str] | None = None,
    confidence_rationale: str | None = None,
    fix_verification: str | None = None,
    fix_pr_body: str | None = None,
    agent_id: str | None = None,
    agent_name: str | None = None,
    reachability: str | None = None,
    reachability_gap: str | None = None,
    facets: dict[str, Any] | None = None,
    poc_runner: Callable[[str], Awaitable[dict[str, Any]]] | None = None,
    poc_mode: str = "off",
    scope_error: str | None = None,
    poc_rerunnable: bool = True,
    poc_rerun_reason: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = _validate_required_text(
        {
            "title": title,
            "description": description,
            "impact": impact,
            "target": target,
            "technical_analysis": technical_analysis,
            "poc_description": poc_description,
            "poc_script_code": poc_script_code,
            "remediation_steps": remediation_steps,
            "evidence": evidence,
            "assumptions": assumptions,
        }
    )

    confidence = (confidence or "").strip().lower()
    errors.extend(
        _validate_analysis_fields(
            counterevidence=counterevidence,
            confidence=confidence,
            confidence_rationale=confidence_rationale,
            severity_change_conditions=severity_change_conditions,
        )
    )

    fix_effort = (fix_effort or "").strip().lower()
    if fix_effort not in _VALID_FIX_EFFORT:
        errors.append(
            f"Invalid fix_effort: {fix_effort!r}. Must be one of: {sorted(_VALID_FIX_EFFORT)}"
        )

    errors.extend(_validate_cvss_breakdown(cvss_breakdown))

    parsed_locations = _normalize_code_locations(code_locations)
    if parsed_locations:
        errors.extend(_validate_code_locations(parsed_locations))
    errors.extend(_validate_fix_verification(parsed_locations, fix_verification))
    cve, cwe, identifier_errors = _validate_identifiers(cve, cwe)
    errors.extend(identifier_errors)
    normalized_http_exchange_ids, http_exchange_errors = _normalize_http_exchange_ids(
        http_exchange_ids
    )
    errors.extend(http_exchange_errors)
    facets, facet_errors = validate_facets(facets)
    errors.extend(facet_errors)
    if facets and not (reachability or "").strip():
        # Readers that predate facets still key on ``reachability``.
        reachability, derived_gap = _reach_from_facets(facets)
        reachability_gap = reachability_gap or derived_gap
    reachability, reachability_gap, reach_errors = _validate_reachability(
        reachability, reachability_gap
    )
    errors.extend(reach_errors)
    if scope_error:
        errors.append(scope_error)
    if not poc_rerunnable and not (poc_rerun_reason or "").strip():
        errors.append("poc_rerun_reason is required when poc_rerunnable is false")
    from strix.llm.audit_log import audit_failed

    if audit_failed():
        errors.append(
            "The LLM audit log (STRIX_AUDIT_LOG) can no longer be written, so new findings "
            "cannot be traced to the exchanges that produced them. Fix the disk/permissions "
            "and resume the scan."
        )

    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    try:
        cvss_score, severity, _vector = _calculate_cvss(cvss_breakdown)
    except ValueError as exc:
        return {"success": False, "error": "Validation failed", "errors": [str(exc)]}

    poc_verification: dict[str, Any] | None = None
    if poc_runner is not None and poc_mode != "off":
        from strix.report.poc_verify import enforcement_error

        blocked = poc_rerun_block(target, endpoint, poc_script_code)
        if not poc_rerunnable:
            poc_verification = not_rerun_verdict(poc_rerun_reason or "")
        elif blocked:
            poc_verification = restricted_verdict(blocked)
        else:
            poc_verification = await poc_runner(poc_script_code)
        refusal = enforcement_error(
            poc_verification,
            confidence=confidence,
            mode=poc_mode,
            captured_evidence=bool(normalized_http_exchange_ids),
        )
        if refusal:
            return {
                "success": False,
                "error": "PoC verification failed",
                "errors": [refusal],
                "poc_verification": poc_verification,
            }

    try:
        from strix.report.state import get_global_report_state

        report_state = get_global_report_state()
        if report_state is None:
            logger.warning("No global report state; vulnerability report not persisted")
            return {
                "success": True,
                "message": f"Vulnerability report '{title}' created (not persisted)",
                "warning": "Report could not be persisted - report state unavailable",
            }

        from strix.report.dedupe import check_duplicate

        existing = report_state.get_existing_vulnerabilities()
        candidate = {
            "title": title,
            "description": description,
            "impact": impact,
            "target": target,
            "technical_analysis": technical_analysis,
            "poc_description": poc_description,
            "poc_script_code": poc_script_code,
            "endpoint": endpoint,
            "method": method,
        }
        report_fields: dict[str, Any] = {
            "title": title,
            "description": description,
            "severity": severity,
            "impact": impact,
            "target": target,
            "technical_analysis": technical_analysis,
            "poc_description": poc_description,
            "poc_script_code": poc_script_code,
            "remediation_steps": remediation_steps,
            "evidence": evidence,
            "assumptions": assumptions,
            "counterevidence": counterevidence,
            "confidence": confidence,
            "confidence_rationale": confidence_rationale,
            "severity_change_conditions": severity_change_conditions,
            "fix_effort": fix_effort,
            "cvss": cvss_score,
            "cvss_breakdown": cvss_breakdown,
            "endpoint": endpoint,
            "method": method,
            "cve": cve,
            "cwe": cwe,
            "code_locations": parsed_locations,
            "fix_verification": fix_verification,
            "fix_pr_body": fix_pr_body,
            "http_exchange_ids": normalized_http_exchange_ids,
            "reachability": reachability,
            "reachability_gap": reachability_gap,
            "facets": facets,
            "poc_verification": poc_verification,
        }

        dedupe = await check_duplicate(candidate, existing)
        if dedupe.get("is_duplicate"):
            duplicate_id = str(dedupe.get("duplicate_id") or "")
            duplicate_title = next(
                (r.get("title", "Unknown") for r in existing if r.get("id") == duplicate_id),
                "",
            )
            return {
                "success": False,
                "error": (
                    f"Potential duplicate of '{duplicate_title}' "
                    f"(id={duplicate_id[:8]}...) — do not re-report the same vulnerability"
                ),
                "duplicate_of": duplicate_id,
                "duplicate_title": duplicate_title,
                "confidence": dedupe.get("confidence", 0.0),
                "reason": dedupe.get("reason", ""),
            }

        report_id = report_state.add_vulnerability_report(
            **report_fields,
            agent_id=agent_id if isinstance(agent_id, str) else None,
            agent_name=agent_name if isinstance(agent_name, str) else None,
        )
        _attach_proof(report_state, report_id)
    except Exception as e:
        logger.exception("create_vulnerability_report persistence failed")
        return {
            "success": False,
            "error": (
                f"Failed to create vulnerability report: {e!s}. "
                "The finding was not stored; file it again."
            ),
        }
    else:
        logger.info(
            "Vulnerability report created: id=%s severity=%s cvss=%.1f title=%s",
            report_id,
            severity,
            cvss_score,
            title,
        )
        result: dict[str, Any] = {
            "success": True,
            "message": f"Vulnerability report '{title}' created successfully",
            "report_id": report_id,
            "severity": severity,
            "cvss_score": cvss_score,
        }
        if poc_verification:
            result["poc_verification"] = _verdict_summary(poc_verification)
            try:
                from strix.report.proof import proof_fidelity

                report_obj_for_fidelity = next(
                    (r for r in report_state.vulnerability_reports if r.get("id") == report_id),
                    None,
                )
                if report_obj_for_fidelity:
                    result["proof_fidelity"] = proof_fidelity(report_obj_for_fidelity)
            except Exception:
                pass  # ponytail: best-effort
        try:
            from strix.report.history import history_context_for_report

            report_obj = next(
                (r for r in report_state.vulnerability_reports if r.get("id") == report_id),
                None,
            )
            if report_obj:
                note = history_context_for_report(report_obj)
                if note:
                    result["history"] = note
        except Exception:
            pass  # ponytail: best-effort
        return result


def _verdict_summary(verdict: dict[str, Any]) -> dict[str, Any]:
    """The verdict without the output tail, for the tool result."""
    return {k: v for k, v in verdict.items() if k != "output_tail"}


_VALID_REACHABILITY_STATES = frozenset({"demonstrated", "not_demonstrated"})


def _validate_reachability(
    reachability: str | None, reachability_gap: str | None
) -> tuple[str, str | None, list[str]]:
    """Whether an attacker path to the weakness was shown, kept apart from
    whether the weakness is real. ``not_demonstrated`` needs the gap named."""
    state = (reachability or "demonstrated").strip().lower()
    gap = (reachability_gap or "").strip() or None
    if state not in _VALID_REACHABILITY_STATES:
        return (
            state,
            gap,
            [
                f"Invalid reachability: {state!r}. Must be one of: "
                f"{sorted(_VALID_REACHABILITY_STATES)}"
            ],
        )
    if state == "not_demonstrated" and not gap:
        return (
            state,
            gap,
            [
                "reachability_gap is required when reachability is 'not_demonstrated': name "
                "the step of the attacker path you could not show"
            ],
        )
    return state, gap, []


def _reach_from_facets(facets: dict[str, Any]) -> tuple[str | None, str | None]:
    """The legacy ``reachability`` pair that says the same thing as the facets."""
    precondition = facets.get("precondition")
    if not precondition:
        return None, None
    if precondition == "perimeter":
        return "demonstrated", None
    parts = [
        f"gate {gate['name']} is closed ({gate.get('source')})"
        for gate in facets.get("gates") or []
        if gate.get("state") == "closed"
    ]
    if facets.get("input_source"):
        parts.append(f"input comes from {facets['input_source']}")
    return "not_demonstrated", f"precondition {precondition}: " + "; ".join(parts)


_PRIVILEGED_ROLES = frozenset({"admin", "administrator", "owner", "superuser", "root"})


def _live_target(target: Any, endpoint: Any = None) -> str | None:
    """The http(s) URL a finding was tested against, or None for a code-only finding."""
    for value in (target, endpoint):
        words = str(value or "").split()
        if words and words[0].lower().startswith(("http://", "https://")):
            return words[0]
    return None


def _restricted_target_named(poc_script_code: str) -> str | None:
    """A restricted live target of this run that a PoC's source names, or None.

    A finding filed against source code has no live target of its own, yet its
    PoC can still send requests to one the run is scanning.
    """
    from strix.core.scope_guard import host_of
    from strix.report.state import get_global_report_state

    state = get_global_report_state()
    text = (poc_script_code or "").lower()
    for env in (state.run_record.get("environments") if state else None) or []:
        target = str(env.get("target") or "")
        host = host_of(target)
        if env.get("restricted") and host and host in text:
            return target
    return None


def poc_rerun_block(target: Any, endpoint: Any, poc_script_code: str) -> str | None:
    """Why the system must not re-run this PoC against its target, or None.

    Decided from the environment's ``safety.poc_rerun`` and the safety class the
    PoC declares in its source, before anything is sent. Staging and production
    are restricted unless the run config declares otherwise.
    """
    live = _live_target(target, endpoint) or _restricted_target_named(poc_script_code)
    if live is None:
        return None
    from strix.config import run_config

    environment = run_config.environment_for(live)
    mode = (environment.get("safety") or {}).get("poc_rerun", "all")
    safety = declared_markers(poc_script_code or "")["safety"]
    if mode == "all" or (mode == "read_only" and safety == "read_only"):
        return None
    allowed = "no PoC" if mode == "none" else "only STRIX_POC_SAFETY: read_only PoCs"
    return (
        f"{run_config.tier_label(environment)} target: {allowed} may be re-run by the system, "
        f"and this PoC is {safety} (no STRIX_POC_SAFETY line means mutating)"
    )


def restricted_verdict(reason: str) -> dict[str, Any]:
    """``not_rerun`` because the environment forbids it, not because the reporter said so."""
    return {**not_rerun_verdict(reason), "reason": reason}


def _privileged(position: str) -> bool:
    """A PoC that only works as an admin proves the weakness, not attacker control."""
    kind, _, name = position.partition(":")
    if kind.strip().lower() != "identity" or not name.strip():
        return False
    from strix.tools.resources import registry

    # Declared markers are lower-cased, so match the identity name without case.
    role = next(
        (
            entry.get("role")
            for entry in registry.roster()["identities"]
            if str(entry.get("name") or "").lower() == name.strip().lower()
        ),
        None,
    )
    return str(role or "").strip().lower() in _PRIVILEGED_ROLES


def build_proof(report: dict[str, Any], source_refs: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The signed ``proofs[]`` entry for a report's current PoC verdict."""
    verdict = report.get("poc_verification")
    if not isinstance(verdict, dict) or not verdict.get("status"):
        return None
    from strix.config import run_config
    from strix.report.knowledge import commit_for

    declared = declared_markers(str(report.get("poc_script_code") or ""))
    position = str(verdict.get("position") or declared["position"])
    source_commit = commit_for(report, source_refs)
    live = _live_target(report.get("target"), report.get("endpoint"))
    if live:
        environment = run_config.environment_for(live)
        tier, tier_source = environment["tier"], environment["source"]
        # Only a local deployment is known to run the scanned source; elsewhere
        # the commit is what the run config declares, or unknown.
        commit = environment.get("deployed_ref") or (source_commit if tier == "local" else None)
    else:
        tier, tier_source, commit = "code", None, source_commit
    return {
        "environment": tier,
        "environment_source": tier_source,
        "target": live or report.get("target"),
        "result": proof_result(str(verdict["status"])),
        "status": verdict["status"],
        "at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commit": commit,
        "position": position,
        "safety": verdict.get("safety") or declared["safety"],
        "privileged": _privileged(position),
    }


def _attach_proof(report_state: ReportState, report_id: str) -> None:
    """Record the report's PoC verdict as a proof for its environment and commit."""
    report = next((r for r in report_state.vulnerability_reports if r.get("id") == report_id), None)
    if report is None:
        return
    try:
        proof = build_proof(report, report_state.run_record.get("source_refs") or [])
        if proof is None:
            return
        proofs: dict[str, Any] = {"proofs": list(report.get("proofs") or [])}
        add_proof(proofs, proof)
        report_state.set_system_fields(report_id, proofs)
    except Exception:
        logger.warning("could not record the proof for %s", report_id, exc_info=True)


def _poc_check(ctx: RunContextWrapper) -> tuple[Any, str]:
    """Return ``(runner, mode)`` for re-running PoCs in this agent's sandbox."""
    from strix.config import load_settings
    from strix.report.poc_verify import run_poc

    verification = load_settings().verification
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    session = inner.get("sandbox_session")

    async def _run(code: str) -> dict[str, Any]:
        return await run_poc(session, code, timeout_seconds=verification.poc_timeout_seconds)

    return _run, verification.poc_verify


async def _request_validation(ctx: RunContextWrapper, report_id: str) -> str | None:
    """Ask the runner for an independent validator; return a note for the tool result."""
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    spawn = inner.get("spawn_validator")
    if not callable(spawn):
        return None
    try:
        note = await spawn(report_id)
    except Exception:
        logger.warning("could not start validator for %s", report_id, exc_info=True)
        return None
    return note if isinstance(note, str) else None


def _caller_identity(ctx: RunContextWrapper) -> tuple[str | None, str | None]:
    """Return the (agent_id, agent_name) of the agent invoking this tool."""
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    raw_agent_id = inner.get("agent_id")
    agent_id = raw_agent_id if isinstance(raw_agent_id, str) else None
    agent_name: str | None = None
    coordinator = inner.get("coordinator")
    if agent_id is not None and coordinator is not None:
        names = getattr(coordinator, "names", {})
        if isinstance(names, dict):
            raw_agent_name = names.get(agent_id)
            agent_name = raw_agent_name if isinstance(raw_agent_name, str) else None
    return agent_id, agent_name


# Room for one PoC run at the longest STRIX_POC_TIMEOUT plus the dedupe call.
@function_tool(timeout=2100, strict_mode=False)
async def create_vulnerability_report(
    ctx: RunContextWrapper,
    title: str,
    description: str,
    impact: str,
    target: str,
    technical_analysis: str,
    poc_description: str,
    poc_script_code: str,
    remediation_steps: str,
    evidence: str,
    assumptions: str,
    counterevidence: str,
    confidence: str,
    severity_change_conditions: str,
    fix_effort: str,
    cvss_breakdown: dict[str, str],
    endpoint: str | None = None,
    method: str | None = None,
    cve: str | None = None,
    cwe: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    http_exchange_ids: list[str] | None = None,
    confidence_rationale: str | None = None,
    fix_verification: str | None = None,
    fix_pr_body: str | None = None,
    reachability: str | None = None,
    reachability_gap: str | None = None,
    poc_rerunnable: bool = True,
    poc_rerun_reason: str | None = None,
    facets: dict[str, Any] | None = None,
) -> str:
    """File a vulnerability report — one report per proven finding.

    **File** a concrete vulnerability you have proven: a working PoC, or a
    complete source→sink trace you could not execute (at reduced
    ``confidence``). **Don't file** general observations, unconfirmed
    suspicions, several issues in one report, something already filed
    (revise it with ``update_vulnerability_report``), or a known-CVE
    dependency version matched from a lockfile/manifest (use
    ``create_dependency_report``).

    A reachable endpoint, unusual response, weak configuration or recon
    artifact is not by itself a vulnerability: the PoC must demonstrate an
    unauthorized security consequence. Score only the final impact the PoC
    supports, and make the impact narrative, PoC and every non-None CVSS
    impact metric describe that same consequence. When evidence is
    incomplete, lower the metric or keep validating — never pick the
    higher value "to be safe."

    Automatic **deduplication** rejects a report with the same root cause
    on the same asset as an existing one. On a ``duplicate_of`` response
    do not retry; revise that finding instead if you learned more.

    **Counterevidence pass (required)**: build the strongest case that
    the finding is not exploitable or less severe, then fill
    ``counterevidence``, an honest ``confidence``, and
    ``severity_change_conditions``. All three are validated.

    **The system re-runs your PoC.** ``poc_script_code`` is executed in
    the sandbox (python, bash, or node; fence it with the language) and
    the verdict comes from its output, not from your description:

    - print ``STRIX_POC_START`` first;
    - run a control case (the request without the exploit, or as the
      legitimate user) and print ``STRIX_POC_CONTROL: ok`` when the
      effect is absent there, ``STRIX_POC_CONTROL: failed`` when not;
    - print ``STRIX_POC_EVIDENCE: <one line>`` when the effect is seen;
    - exit ``0`` demonstrated, ``3`` not demonstrated, ``4``
      precondition unmet. Never exit ``1`` on purpose: it means crashed;
    - print ``STRIX_POC_POSITION: unauthenticated`` or ``identity:<name>``
      (who it ran as) and ``STRIX_POC_SAFETY: read_only | mutating |
      destructive``. No safety line means mutating, and on staging or
      production only ``read_only`` PoCs are re-run.

    The PoC is run again after you, so write it to be repeatable: create
    the state it needs, and clean up after itself. When a second run is
    impossible or unsafe (it consumes a one-time token, wins a race,
    deletes or locks something), pass ``poc_rerunnable=false`` with
    ``poc_rerun_reason``. It is then filed without a re-run, and can carry
    ``confidence: high`` only when ``http_exchange_ids`` captured the run.

    A runnable PoC that does not demonstrate the finding is refused, with
    its output attached. A PoC that cannot run (raw HTTP, prose) or that
    reports an unmet precondition is filed unverified and cannot carry
    ``confidence: high``. The result carries ``poc_verification``. After
    filing, an independent validator agent re-checks the finding without
    your reasoning; its verdict is recorded on the report.

    **Vulnerability or practice**: a flaw you proved (the function
    mis-validates, the query is injectable) that no attacker reaches today
    is still filed, never dropped: give ``facets`` with the
    ``precondition`` that keeps it closed (or
    ``reachability="not_demonstrated"`` with ``reachability_gap``). Do
    not inflate CVSS for it: score what you proved. It is reported in its
    own section. Calibration:

    - operator-supplied values (config, env, flags, base URLs,
      credentials) are ``input_control: operator``, not attacker input;
    - any external caller triggers it and only an operator credential
      bounds the damage: still ``perimeter``, the limit goes in impact;
    - a gated path is a practice: does untrusted input reach it on a
      default deployment?
    - reached only by an error, cleanup or timeout the attacker cannot
      trigger: ``failure``;
    - ``existence`` needs a real embedded value gained by reading the
      artifact; being visible in source is not that;
    - missing authorization needs ``expectation``: where the operation
      is stated to be restricted (threat model, identity roles).

    **Report output rules** (this content may be rendered into generated
    reports):

    - No internal/system details: never mention paths like
      ``/workspace``, internal tools, agents, sandboxes, models, system
      prompts, internal errors / stack traces, or tester environment.
      Never leak internal identifiers (proxy request IDs, internal
      report IDs) into any field.
    - Tone: formal, objective, third-person, vendor-neutral, concise.
      Avoid internal-guidance headings like "QUICK", "Approach", or
      "Techniques" that read like an engineering runbook rather than a
      client deliverable.
    - **Use markdown in every text field**: ``**bold**`` for emphasis,
      ``inline code`` for identifiers/values/parameters, and
      language-tagged fenced code blocks for any code/payload/HTTP
      excerpt. Never leave code bare/unformatted. When referencing a
      file, annotate the opening fence with
      ``title=app.py startLineNumber=42 endLineNumber=50`` after the language.
    - Field discipline: ``poc_description`` is steps only — NO code (all
      code goes in ``poc_script_code``); ``remediation_steps`` is prose
      only — NO code/diffs (code fixes go in ``code_locations``).
    - Numbered steps allowed only in PoC and Remediation sections.
    - Avoid hedging language; be precise and non-vague.
    - Follow a standard pentest report structure across the fields:
      (1) overview (``description``), (2) severity & CVSS vector
      (``cvss_breakdown``), (3) affected asset(s) (``target`` /
      ``endpoint``), (4) technical details (``technical_analysis``),
      (5) proof of concept (``poc_description`` + ``poc_script_code``),
      (6) impact (``impact``), (7) evidence (``evidence``), and
      (8) remediation (``remediation_steps``).

    **White-box**: when source is available, populate ``code_locations``
    (rules under that argument).

    **CVSS breakdown** is an object with all 8 metrics, each one uppercase
    letter: ``attack_vector`` N/A/L/P, ``attack_complexity`` L/H,
    ``privileges_required`` N/L/H, ``user_interaction`` N/R, ``scope`` U/C,
    ``confidentiality`` / ``integrity`` / ``availability`` N/L/H. Example:
    ``{"attack_vector": "N", "attack_complexity": "L", "privileges_required":
    "N", "user_interaction": "N", "scope": "U", "confidentiality": "H",
    "integrity": "H", "availability": "H"}``.

    Derive it from the demonstrated attack, not the category or a scanner
    severity:

    - ``C:L`` needs actual access to restricted information; recon value,
      public metadata, versions, internal-looking names and source maps
      without secrets are ``C:N``. ``C:H`` needs broad disclosure or a
      directly serious one (a usable admin credential, a private key) — one
      user's data or an enumeration oracle is ``C:L``.
    - ``I:L`` / ``I:H`` and ``A:L`` / ``A:H`` likewise need demonstrated
      modification or degradation, limited or broad; otherwise ``N``.
      Reachability and missing authentication affect exploitability, not
      C/I/A.
    - ``S:C`` only when exploitation demonstrably crosses into a component
      under a different security authority.
    - Don't presuppose a separate compromise: if the attack needs a victim
      secret (stolen session, leaked one-time link, intercepted traffic),
      don't score it ``PR:N``/``AC:L`` or High unless this finding shows
      how to get that secret.
    - Model required position and victim interaction in
      ``attack_complexity`` / ``user_interaction``.

    **CVE / CWE rules**: pass the bare ID only (``CVE-2024-1234``,
    ``CWE-89``) — no name, no parenthetical. Be 100% certain; if
    unsure, use ``web_search`` to verify the ID before passing, or omit
    the field entirely. Always prefer the most specific child CWE over
    a broad parent (CWE-89 not CWE-74; CWE-78 not CWE-77). Do NOT use
    broad/parent CWEs like CWE-74, CWE-20, CWE-200, CWE-284, or
    CWE-693.

    Common IDs: CWE-79 XSS, CWE-89 SQLi, CWE-78 OS command, CWE-94 code
    injection, CWE-287 authentication, CWE-862/863 missing/incorrect
    authorization, CWE-306 missing auth for critical function, CWE-639
    user-controlled key, CWE-352 CSRF, CWE-918 SSRF, CWE-601 open
    redirect, CWE-434 upload, CWE-502 deserialization, CWE-22 path
    traversal, CWE-611 XXE, CWE-798 hard-coded credentials, CWE-327 broken
    crypto, CWE-916 weak password hashing.

    Example (abbreviated — mirror this structure)::

        title: "Reflected XSS in /search q parameter"
        description:
            The **`q`** parameter of `/search` reflects user input into
            the HTML response without encoding, allowing script
            injection.
        technical_analysis:
            The handler interpolates `q` directly into the page body:

            ```python title=views.py startLineNumber=42 endLineNumber=44
            html = f"<h2>Results for {q}</h2>"
            return HttpResponse(html)
            ```

            No output encoding is applied, so `<script>` executes.
        poc_description:
            1. Navigate to `/search?q=<payload>`.
            2. Observe the payload executes in the victim's browser.
        poc_script_code:
            ```python
            import sys, requests
            print("STRIX_POC_START")
            base = "https://app.example.com/search"
            marker = "<script>alert(document.domain)</script>"
            try:
                control = requests.get(base, params={"q": "plain"}, timeout=15)
                probe = requests.get(base, params={"q": marker}, timeout=15)
            except requests.RequestException:
                sys.exit(4)  # target unreachable: precondition unmet
            print("STRIX_POC_CONTROL:", "ok" if marker not in control.text else "failed")
            if marker in probe.text:
                print("STRIX_POC_EVIDENCE: payload reflected unencoded in the response body")
                sys.exit(0)
            sys.exit(3)
            ```
        evidence:
            Response echoes the payload verbatim:

            ```html
            <h2>Results for <script>alert(document.domain)</script></h2>
            ```
        assumptions:
            Assumes a victim can be induced to open a crafted link.
        remediation_steps:
            Context-encode all user input rendered into HTML; prefer the
            template engine's auto-escaping over string interpolation.
        counterevidence:
            No output encoding, CSP, or WAF observed on this response;
            payload executed in a current browser. The parameter is
            reflected on an unauthenticated route, so no privileged
            position is required.
        confidence: "high"
        severity_change_conditions:
            A restrictive CSP that blocks inline script execution would
            reduce impact and lower the severity.
        fix_effort: "low"

    Nice to have: for code findings, if the checkout has git history, a quick
    ``git blame`` (quote the paths) on the vulnerable line is worth weaving into
    ``technical_analysis`` — who last touched it, when, and in which commit, as
    part of the prose, not a separate section. Skip it if the line is
    uncommitted or the command fails.

    Args:
        title: Specific finding title (e.g.
            ``"SQL Injection in /api/users login parameter"``). Don't
            include the CVE number in the title.
        description: Concise, non-technical TL;DR of the vulnerability
            (1-3 sentences) — it appears first in the report. Deep
            technical detail and root-cause analysis belong in
            ``technical_analysis``, not here.
        impact: The unauthorized result demonstrated by the PoC, the
            affected data or operation, and its scope. Keep plausible
            but unverified follow-on risks separate; do not use them to
            set CVSS metrics.
        target: Affected URL / domain / repository.
        technical_analysis: The mechanism and root cause.
        poc_description: Step-by-step reproduction (steps only, no code).
        poc_script_code: Working PoC (Python preferred).
        remediation_steps: Specific, actionable fix (prose, no code).
        evidence: Concrete proof the issue is real and exploitable —
            request/response excerpts, observed behavior, tool output.
            Use fenced code blocks; no internal identifiers/paths.
        assumptions: Short note on the assumptions/prerequisites that
            make this finding impactful or exploitable (e.g. "assumes an
            authenticated low-privilege user").
        counterevidence: REQUIRED. The strongest case *against* this
            finding, after actively looking for it — the guard you might
            have missed, the deployment constraint, the precondition. If
            you genuinely found nothing, say what you checked (e.g. "no
            input validation, WAF, or authorization check found on this
            path; tested authenticated and unauthenticated"), not just
            "none". A generic trust claim ("the framework escapes this")
            is not counterevidence unless you confirmed that specific
            call in this context.
        confidence: REQUIRED. Your calibrated confidence that this is a
            real, exploitable issue: ``high`` (a PoC the system re-ran
            and verified, or a one-shot PoC with its run captured in
            ``http_exchange_ids``), ``medium`` (strong evidence the
            system could not verify, including a complete source→sink
            trace you could not execute), or ``low`` (plausible with a material unresolved
            gap). Do not inflate — an accurate ``medium`` is more useful
            than a ``high`` that fails triage.
        confidence_rationale: Required when ``confidence`` is not
            ``high``. Name the specific gap (e.g. "static-only trace,
            could not stand up the service to reproduce"; "reachability
            of this route from unauthenticated traffic unconfirmed").
        severity_change_conditions: REQUIRED. One concrete sentence on
            what single piece of additional evidence would raise or
            lower the severity (e.g. "confirmation this route is exposed
            to unauthenticated internet traffic would raise this to
            critical").
        fix_effort: One of ``trivial`` / ``low`` / ``medium`` / ``high``.
        cvss_breakdown: 8-metric object per the format above.
        endpoint: API path / Git path (e.g. ``/api/login``).
        method: HTTP method when relevant.
        cve: ``CVE-YYYY-NNNNN`` if certain, else omit.
        cwe: ``CWE-NNN`` (most specific child) if certain, else omit.
        code_locations: White-box findings — list of location objects.
            Per location: ``file`` (REQUIRED; relative to the repo
            root — no leading ``/``, ``./``, ``..`` or ``/workspace/``),
            ``start_line`` / ``end_line`` (REQUIRED; 1-based, read from the
            file, never guessed, covering the whole block), and optional
            ``snippet`` (verbatim source) and ``label`` (its role). A
            location without ``fix_before`` / ``fix_after`` is
            informational context (the taint source, the sink).

            ``fix_before`` / ``fix_after`` turn a location into a one-click
            PR suggestion that replaces exactly ``start_line``-``end_line``
            with ``fix_after``: ``fix_before`` must match those lines
            character for character, and each non-contiguous part of a fix
            (an import, a config change) is its own location. File the
            finding without them; a patch is a separate task that follows
            the fix_verification skill and attaches an approved diff with
            ``update_vulnerability_report``.
        http_exchange_ids: Proxy request IDs that prove this finding.
            Copy these IDs from ``list_requests`` or ``view_request``.
            For a finding validated over HTTP, capture and inspect the
            supporting exchanges and include their IDs here before filing.
            Include relevant baseline/control requests as well as the exploit.
            Omit only when the finding has no captured HTTP evidence (for
            example a static-only code finding). Never invent IDs or drop
            them to bypass a verification error; retry the capture instead.
            If the result carries a ``warning`` that the IDs were not
            stored, the finding is filed without them: attach them with
            ``update_vulnerability_report`` once the proxy responds.
            Keep IDs out of ``evidence`` and all other report text.

        fix_verification: REQUIRED whenever any ``code_locations`` entry
            carries a ``fix_after``: what you ran and found for each gate
            of the fix_verification skill (security closure, bypass
            review, preserved behaviour, repository checks), with every
            gate you could only reason about marked as a gap.
        fix_pr_body: Optional. When source is available and you have a
            concrete fix, a markdown PR-description body proposing the
            fix (summary + rationale). Prose/markdown only — the code
            change itself belongs in ``code_locations``. Omit for
            black-box findings.
        reachability: ``demonstrated`` (default) when the PoC shows an
            attacker reaching the weakness; ``not_demonstrated`` when the
            weakness is proven but the path to it is not.
        reachability_gap: Required with ``not_demonstrated``: the step of
            the attacker path you could not show.
        poc_rerunnable: ``false`` when the PoC cannot or must not run a
            second time. Default ``true``.
        poc_rerun_reason: Required with ``poc_rerunnable=false``: why.
        facets: Optional object: who controls the data and whether the
            surface is exposed. ``input_control``: attacker |
            attacker_indirect | external_service | operator | internal |
            unknown. ``exposure``: unauthenticated | authenticated (with
            ``exposure_role``) | internal_network | not_exposed | unknown.
            ``precondition``: perimeter (untrusted input reaches it on a
            default deployment) | config | deploy | inproc | ext | host |
            build | failure | none. Anything but perimeter needs evidence:
            ``gates`` holding ``{"name", "state": "closed", "source":
            "file:line"}`` (optional ``kind``, ``environment``), or
            ``input_source`` (where the data comes from). Also
            ``existence: true`` (embedded secret), ``expectation``,
            ``grants``, ``requires``, ``environments: {tier: {...}}``.
            When ``reachability`` is omitted it follows ``precondition``.
    """
    from strix.core.scope_guard import scope_error

    inner = ctx.context if isinstance(ctx.context, dict) else {}
    out_of_scope = scope_error(inner, target, endpoint, action="report a finding against")
    (
        http_exchange_ids,
        http_exchange_errors,
        http_exchange_warning,
    ) = await _verify_http_exchange_ids(ctx, http_exchange_ids)
    if http_exchange_errors:
        return json.dumps(
            {
                "success": False,
                "error": "Validation failed",
                "errors": http_exchange_errors,
            },
            ensure_ascii=False,
            default=str,
        )

    agent_id, agent_name = _caller_identity(ctx)
    poc_runner, poc_mode = _poc_check(ctx)

    result = await _do_create(
        title=title,
        description=description,
        impact=impact,
        target=target,
        technical_analysis=technical_analysis,
        poc_description=poc_description,
        poc_script_code=poc_script_code,
        remediation_steps=remediation_steps,
        evidence=evidence,
        assumptions=assumptions,
        counterevidence=counterevidence,
        confidence=confidence,
        confidence_rationale=confidence_rationale,
        severity_change_conditions=severity_change_conditions,
        fix_effort=fix_effort,
        cvss_breakdown=cvss_breakdown,
        endpoint=endpoint,
        method=method,
        cve=cve,
        cwe=cwe,
        code_locations=code_locations,
        http_exchange_ids=http_exchange_ids,
        fix_verification=fix_verification,
        fix_pr_body=fix_pr_body,
        agent_id=agent_id,
        agent_name=agent_name,
        reachability=reachability,
        reachability_gap=reachability_gap,
        facets=facets,
        poc_runner=poc_runner,
        poc_mode=poc_mode,
        scope_error=out_of_scope,
        poc_rerunnable=poc_rerunnable,
        poc_rerun_reason=poc_rerun_reason,
    )
    if result.get("success") and result.get("report_id"):
        note = await _request_validation(ctx, str(result["report_id"]))
        if note:
            result["validation"] = note
        if inner.get("coverage_tools", True):
            sweep = _open_variant_sweep(
                str(result["report_id"]),
                title,
                code_locations,
                agent_id,
                agent_name,
                text=f"{title} {description} {technical_analysis or ''} {endpoint or ''}",
            )
            if sweep:
                result["variant_sweep"] = sweep
    return json.dumps(_with_warning(result, http_exchange_warning), ensure_ascii=False, default=str)


def _open_variant_sweep(
    report_id: str,
    title: str,
    code_locations: list[dict[str, Any]] | None,
    agent_id: str | None,
    agent_name: str | None,
    *,
    text: str = "",
) -> str | None:
    """Open a coverage row asking for the finding's siblings, and say so to the filer.

    The row also lists cleared rows that discuss what this finding discusses:
    a clearance resting on a premise the finding disproves is reopened there.

    A confirmed bug is evidence of a pattern: the same missing check usually
    recurs in the parallel path (bulk next to single, preview next to create,
    the other storage backend). Left to memory, the sweep does not happen.
    """
    from strix.tools.coverage.tools import _record_impl, premise_candidates

    files = sorted(
        {
            str(loc.get("file"))
            for loc in code_locations or []
            if isinstance(loc, dict) and loc.get("file")
        }
    )
    where = f" Root-cause code: {', '.join(files[:5])}." if files else ""
    suspects = premise_candidates(text, exclude_id=report_id) if text else []
    premise = (
        " Also re-read these cleared rows, which discuss what this finding discusses: "
        + "; ".join(f"{c['entry_id']} ({c['surface']} / {c['risk_area']})" for c in suspects)
        + ". If a clearance rests on a fact this finding disproves (e.g. 'the server never "
        "sets that cookie' beside a finding showing it set), move it to needs_follow_up "
        "with update_coverage and re-test it. Name the ones you checked when you close this row."
        if suspects
        else ""
    )
    try:
        recorded = _record_impl(
            surface=f"Variant sweep for {report_id}: {title}"[:300],
            risk_area="Same root cause in sibling operations",
            outcome="needs_follow_up",
            evidence=(
                "Opened automatically when the finding was filed. Search the codebase for every "
                "other call site of the unscoped lookup or missing check, and the parallel paths "
                f"(bulk vs single, preview vs create, other transports and backends).{where}"
                f"{premise}"
            ),
            agent_id=agent_id,
            agent_name=agent_name,
        )
    except Exception:
        logger.warning("could not open variant sweep for %s", report_id, exc_info=True)
        return None
    if not recorded.get("success"):
        return None
    return (
        f"Coverage entry {recorded['entry_id']} asks for this finding's siblings. Sweep for the "
        "same root cause elsewhere (or ask the root agent to assign it), file each new instance, "
        "then close the entry with update_coverage listing the operations checked."
        + (
            f" It also lists {len(suspects)} cleared row(s) whose premise this finding may "
            "contradict: re-read them before closing it."
            if suspects
            else ""
        )
    )


@function_tool(timeout=60, strict_mode=False)
async def update_vulnerability_report(
    ctx: RunContextWrapper,
    report_id: str,
    update_reason: str,
    title: str | None = None,
    description: str | None = None,
    impact: str | None = None,
    target: str | None = None,
    technical_analysis: str | None = None,
    poc_description: str | None = None,
    poc_script_code: str | None = None,
    remediation_steps: str | None = None,
    evidence: str | None = None,
    assumptions: str | None = None,
    counterevidence: str | None = None,
    confidence: str | None = None,
    confidence_rationale: str | None = None,
    severity_change_conditions: str | None = None,
    fix_effort: str | None = None,
    cvss_breakdown: dict[str, str] | None = None,
    endpoint: str | None = None,
    method: str | None = None,
    cve: str | None = None,
    cwe: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    http_exchange_ids: list[str] | None = None,
    fix_verification: str | None = None,
    fix_pr_body: str | None = None,
    contextual_cvss_reasoning: str | None = None,
    reachability: str | None = None,
    reachability_gap: str | None = None,
    poc_rerun_reason: str | None = None,
    contextual_cvss_breakdown: dict[str, str] | None = None,
    facets: dict[str, Any] | None = None,
) -> str:
    """Revise a vulnerability report that is already filed, keeping its id.

    Use this when you learn something a filed finding does not yet carry:

    - You built the working exploit after filing the finding on static
      evidence, so the PoC and the confidence change.
    - You chained the finding with another one and the real impact is
      higher, so the impact narrative and the CVSS vector change.
    - Further testing narrowed or weakened the finding, so the severity
      must come down.
    - Counterevidence, remediation, or a code location was wrong or
      incomplete.

    This is not deduplication. You do not need a duplicate verdict to
    revise your own finding, and you must not file a second report for a
    finding you can revise. Call ``list_reports`` or ``get_report`` first
    to find the id and read what the report already says.

    Pass only the fields you want to replace. Every other field stays as
    it is. Reporting rules of ``create_vulnerability_report`` apply to
    every field you pass, including the markdown and tone rules.

    Notes on specific fields:

    - ``cvss_breakdown`` replaces the whole vector. The score and the
      severity are recalculated from it, so pass all 8 metrics. On a
      dependency finding it replaces the contextual rating and needs
      ``contextual_cvss_reasoning`` with it. Pass the reasoning alone to
      correct only the explanation of the rating already on file.
    - A dependency finding never carries ``endpoint``, ``method`` or a PoC.
      File a proven exploit of the package as its own report.
    - A field that only explains another field is dropped when the field
      it explains changes and you pass no replacement. Pass
      ``confidence_rationale`` with a new ``confidence``, and
      ``severity_change_conditions`` with a new ``cvss_breakdown``.
    - ``code_locations`` replaces the whole list. A location carrying
      ``fix_after`` needs ``fix_verification``.

    The report keeps its id, its original author, and its filing time. The
    revision is recorded in the report as update history, so state the
    reason plainly.

    Args:
        report_id: Id of the report to revise (format ``vuln-NNNN``).
        update_reason: What you learned that the report does not yet
            carry, in one or two sentences.
        title: Replacement title.
        description: Replacement overview.
        impact: Replacement impact narrative.
        target: Replacement affected asset.
        technical_analysis: Replacement technical details.
        poc_description: Replacement PoC steps (no code).
        poc_script_code: Replacement exploit script or payload.
        remediation_steps: Replacement remediation prose (no code).
        evidence: Replacement evidence.
        assumptions: Replacement exploitability prerequisites.
        counterevidence: Replacement case against the finding.
        confidence: ``high`` / ``medium`` / ``low``.
        confidence_rationale: The gap behind a confidence below ``high``.
        severity_change_conditions: What would move the severity now.
        fix_effort: ``trivial`` / ``low`` / ``medium`` / ``high``.
        cvss_breakdown: All 8 CVSS metrics. Replaces the score and the
            severity too.
        endpoint: Replacement endpoint.
        method: Replacement HTTP method.
        cve: Replacement CVE id.
        cwe: Replacement CWE id.
        code_locations: Replacement code locations.
        http_exchange_ids: Replacement proxy request ids. Pass an empty
            list to remove all linked exchanges.
        fix_verification: Verification statement for an applyable fix.
        fix_pr_body: Replacement fix PR body.
        contextual_cvss_reasoning: Dependency findings only. What you
            observed in this codebase that justifies the contextual
            ``cvss_breakdown``.
        contextual_cvss_breakdown: Dependency findings only. The name
            ``create_dependency_report`` uses for ``cvss_breakdown``; either
            name re-rates the finding.
        reachability: ``demonstrated`` or ``not_demonstrated``; set
            ``demonstrated`` once you show the attacker path.
        reachability_gap: The step of the path still not shown.
        poc_rerun_reason: Pass with a new ``poc_script_code`` that cannot
            or must not run a second time; it is then not re-run.
        facets: Replacement facets, same object as at filing (send it
            whole).

    A new ``poc_script_code`` is re-run under the same contract as at
    filing, and the report is re-validated.
    """
    # The create tool calls it contextual_cvss_breakdown; accepting only one name
    # dropped the other silently while the update still reported success.
    cvss_breakdown = cvss_breakdown or contextual_cvss_breakdown
    (
        http_exchange_ids,
        http_exchange_errors,
        http_exchange_warning,
    ) = await _verify_http_exchange_ids(ctx, http_exchange_ids)
    if http_exchange_errors:
        return json.dumps(
            {
                "success": False,
                "error": "Validation failed",
                "errors": http_exchange_errors,
            },
            ensure_ascii=False,
            default=str,
        )

    fields = {
        "title": title,
        "description": description,
        "impact": impact,
        "target": target,
        "technical_analysis": technical_analysis,
        "poc_description": poc_description,
        "poc_script_code": poc_script_code,
        "remediation_steps": remediation_steps,
        "evidence": evidence,
        "assumptions": assumptions,
        "counterevidence": counterevidence,
        "confidence": confidence,
        "confidence_rationale": confidence_rationale,
        "severity_change_conditions": severity_change_conditions,
        "fix_effort": fix_effort,
        "cvss_breakdown": cvss_breakdown,
        "endpoint": endpoint,
        "method": method,
        "cve": cve,
        "cwe": cwe,
        "code_locations": code_locations,
        "http_exchange_ids": http_exchange_ids,
        "fix_verification": fix_verification,
        "fix_pr_body": fix_pr_body,
        "contextual_cvss_reasoning": contextual_cvss_reasoning,
        "reachability": reachability,
        "reachability_gap": reachability_gap,
        "facets": facets or None,
        "poc_rerun_reason": poc_rerun_reason,
    }
    if http_exchange_warning and all(value is None for value in fields.values()):
        return json.dumps(
            {"success": False, "error": http_exchange_warning, "report_id": report_id},
            ensure_ascii=False,
            default=str,
        )

    refusal = await _verify_revised_poc(ctx, report_id, fields)
    if refusal is not None:
        return json.dumps(refusal, ensure_ascii=False, default=str)
    agent_id, agent_name = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _do_update,
        report_id=report_id,
        update_reason=update_reason,
        fields=fields,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    if result.get("success") and "poc_verification" in fields:
        from strix.report.state import get_global_report_state

        state = get_global_report_state()
        if state is not None:
            _attach_proof(state, (report_id or "").strip())
    if result.get("success") and clean_optional(poc_script_code) is not None:
        note = await _request_validation(ctx, (report_id or "").strip())
        if note:
            result["validation"] = note
    return json.dumps(_with_warning(result, http_exchange_warning), ensure_ascii=False, default=str)


async def _verify_revised_poc(
    ctx: RunContextWrapper, report_id: str, fields: dict[str, Any]
) -> dict[str, Any] | None:
    """Re-run a replaced PoC and apply the filing rules to the revised report.

    Sets ``fields["poc_verification"]`` to the new verdict. Returns a refusal
    when ``enforce`` mode rejects the revision, else ``None``.
    """
    from strix.report.poc_verify import enforcement_error
    from strix.report.state import get_global_report_state

    new_poc = clean_optional(fields.get("poc_script_code"))
    new_confidence = (clean_optional(fields.get("confidence")) or "").lower() or None
    if new_poc is None and new_confidence != "high":
        return None
    runner, mode = _poc_check(ctx)
    if mode == "off":
        return None
    state = get_global_report_state()
    report = next(
        (
            r
            for r in (state.vulnerability_reports if state else [])
            if r.get("id") == (report_id or "").strip()
        ),
        None,
    )
    if report is None or report.get("finding_class") == "dependency_cve":
        return None  # _do_update reports the unknown id; dependency findings carry no PoC
    rerun_reason = clean_optional(fields.pop("poc_rerun_reason", None))
    if new_poc is not None and rerun_reason:
        verdict = not_rerun_verdict(rerun_reason)
        fields["poc_verification"] = verdict
    elif new_poc is not None:
        blocked = poc_rerun_block(
            clean_optional(fields.get("target")) or report.get("target"),
            clean_optional(fields.get("endpoint")) or report.get("endpoint"),
            new_poc,
        )
        verdict = restricted_verdict(blocked) if blocked else await runner(new_poc)
        fields["poc_verification"] = verdict
    else:
        verdict = report.get("poc_verification") or {}
        if not verdict:
            return None  # filed before verification existed; nothing to compare
    confidence = new_confidence or str(report.get("confidence") or "")
    refusal = enforcement_error(
        verdict,
        confidence=confidence,
        mode=mode,
        captured_evidence=bool(fields.get("http_exchange_ids") or report.get("http_exchange_ids")),
    )
    if refusal is None:
        return None
    return {
        "success": False,
        "error": "PoC verification failed",
        "errors": [refusal],
        "report_id": report_id,
        "poc_verification": verdict,
    }


@function_tool(timeout=60)
async def delete_vulnerability_report(
    ctx: RunContextWrapper,
    report_id: str,
    delete_reason: str,
) -> str:
    """Withdraw a vulnerability report that later testing disproved.

    Use this when a finding you filed turns out not to be a vulnerability
    at all: the exploit only worked because of a mistake in your own test
    setup (a mixed-up session, a self-inflicted state change, a misread
    response), the behaviour is documented and intended, or the control
    you believed was missing is in fact enforced. The report is removed
    from the scan; it does not stay behind as a zero-severity entry.

    Do NOT use this for a finding that is real but weaker than filed —
    revise it with ``update_vulnerability_report`` so the severity, the
    impact and the counterevidence come down together. Do NOT rewrite a
    report into a "retracted" or "false positive" note either: delete it.

    Only withdraw a report you have re-tested yourself, whoever filed it.
    Call ``get_report`` first to read what it claims, then state in
    ``delete_reason`` exactly what disproved it, so the scan history shows
    who withdrew the finding and why. A withdrawn report cannot be restored; if new
    evidence later proves the issue, file it again.

    Args:
        report_id: Id of the report to withdraw (format ``vuln-NNNN``).
        delete_reason: What disproved the finding, in one or two
            sentences.
    """
    agent_id, agent_name = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _do_delete,
        report_id=report_id,
        delete_reason=delete_reason,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    return json.dumps(result, ensure_ascii=False, default=str)


_DEP_SEVERITY_FROM_CVSS = {
    (9.0, 10.0): "critical",
    (7.0, 9.0): "high",
    (4.0, 7.0): "medium",
    (0.0, 4.0): "low",
}


def _dependency_severity(advisory_cvss: float | None) -> tuple[float, str]:
    if advisory_cvss is None:
        return 0.0, "info"
    score = max(0.0, min(10.0, advisory_cvss))
    for (lo, hi), label in _DEP_SEVERITY_FROM_CVSS.items():
        if lo <= score < hi or (hi == 10.0 and score == 10.0):
            return score, label
    return score, "none"


_VALID_REACHABILITY = frozenset({"reachable", "not_reachable", "not_applicable"})


def _validate_manifest_path(manifest_path: str | None) -> str | None:
    """Return an error message when manifest_path is missing or unsafe."""
    path = (manifest_path or "").strip()
    if not path:
        return (
            "manifest_path is required: pass the repo-relative path of the "
            "lockfile/manifest where the vulnerable version was observed "
            "(trivy's Target, e.g. 'package-lock.json' or "
            "'services/api/pom.xml'). It binds the finding to its exact file "
            "so remediation can target the right repository."
        )
    if path.startswith("/") or "\\" in path or path.split("/")[0].endswith(":"):
        return f"manifest_path must be a relative path within the repository, got {path!r}"
    segments = path.split("/")
    if any(segment in ("", ".", "..") for segment in segments):
        return f"manifest_path must not contain empty, '.', or '..' segments, got {path!r}"
    return None


_MAX_CONTEXTUAL_REASONING_CHARS = 2000


def _validate_contextual_cvss(
    breakdown: dict[str, str] | None,
    reasoning: str | None,
) -> list[str]:
    errors: list[str] = []
    if not breakdown:
        errors.append(
            "contextual_cvss_breakdown is required: rate the CVE in this codebase with "
            "all 8 CVSS v3.1 metrics (attack_vector, attack_complexity, "
            "privileges_required, user_interaction, scope, confidentiality, integrity, "
            "availability). When your trace does not change the published rating, repeat "
            "the advisory's own metrics and adjust only what the usage level proves - a "
            "package the code never imports is normally N on all three impact metrics."
        )
    else:
        for name, valid in _CVSS_VALID.items():
            value = breakdown.get(name)
            if value not in valid:
                errors.append(
                    f"Invalid contextual_cvss_breakdown {name}: {value}. Must be one of: {valid}"
                )
    if not (reasoning or "").strip():
        errors.append(
            "contextual_cvss_reasoning is required: state what you observed in this "
            "codebase that justifies the contextual rating. A contextual score with "
            "no reasoning is not shown."
        )
    return errors


def _validate_advisory_cvss(advisory_cvss: float | None) -> str | None:
    if advisory_cvss is None:
        return (
            "advisory_cvss is required: read the published advisory base score "
            "(0.0-10.0) off the advisory (trivy CVSS / NVD / GHSA). It is the "
            "published reference the finding is rated against — do not omit it "
            "or the finding cannot be rated."
        )
    if not 0.0 <= advisory_cvss <= 10.0:
        return f"advisory_cvss must be between 0.0 and 10.0, got {advisory_cvss}"
    return None


def _resolve_dependency_rating(
    advisory_cvss: float | None,
    contextual_cvss_breakdown: dict[str, str] | None,
) -> tuple[float | None, str, float | None, str | None]:
    """Rate the finding.

    A contextual breakdown works exactly like a normal finding's
    ``cvss_breakdown``: the agent supplies the 8 metrics as observed in this
    codebase and the score/vector are computed from them. When provided it
    rates the finding; the advisory score stays as the published reference.
    """
    if contextual_cvss_breakdown:
        score, severity, vector = _calculate_cvss(contextual_cvss_breakdown)
        return score, severity, score, vector
    score, severity = _dependency_severity(advisory_cvss)
    return score, severity, None, None


def _build_dependency_metadata(
    *,
    package_name: str,
    installed_version: str,
    package_ecosystem: str | None,
    fixed_version: str | None,
    introduced_by: str | None,
    dependency_path: str | None,
    manifest_path: str | None = None,
    reachability: str | None = None,
    reachability_evidence: str | None = None,
    component_reach: str | None = None,
    advisory_cvss: float | None = None,
    contextual_cvss_breakdown: dict[str, str] | None = None,
    contextual_cvss_score: float | None = None,
    contextual_cvss_vector: str | None = None,
    contextual_cvss_reasoning: str | None = None,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "package_name": package_name.strip(),
        "installed_version": installed_version.strip(),
    }
    if advisory_cvss is not None:
        metadata["advisory_cvss"] = advisory_cvss
    if package_ecosystem and package_ecosystem.strip():
        metadata["package_ecosystem"] = package_ecosystem.strip()
    if manifest_path and manifest_path.strip():
        metadata["manifest_path"] = manifest_path.strip()
    if fixed_version and fixed_version.strip():
        metadata["fixed_version"] = fixed_version.strip()
    if introduced_by and introduced_by.strip():
        metadata["introduced_by"] = introduced_by.strip()
    if dependency_path and dependency_path.strip():
        metadata["dependency_path"] = dependency_path.strip()
    if reachability and reachability.strip():
        metadata["reachability"] = reachability.strip()
        if reachability_evidence and reachability_evidence.strip():
            metadata["reachability_evidence"] = reachability_evidence.strip()
    if component_reach:
        metadata["component_reach"] = component_reach
    # Contextual CVSS is only meaningful as the full breakdown, its computed
    # score/vector, and the reasoning a reader can check — an incomplete set
    # is dropped.
    reasoning = str(contextual_cvss_reasoning or "").strip()
    if (
        contextual_cvss_breakdown
        and contextual_cvss_score is not None
        and contextual_cvss_vector
        and reasoning
    ):
        metadata["contextual_cvss_breakdown"] = contextual_cvss_breakdown
        metadata["contextual_cvss_score"] = contextual_cvss_score
        metadata["contextual_cvss_vector"] = contextual_cvss_vector
        metadata["contextual_cvss_reasoning"] = reasoning[:_MAX_CONTEXTUAL_REASONING_CHARS]
    return metadata


_REACHABILITY_EVIDENCE_LABELS = {
    "reachable": "the advisory's vulnerable code runs in this codebase",
    "not_reachable": (
        "the package is loaded, but this advisory's vulnerable code does not run here"
    ),
    "not_applicable": (
        "the advisory does not apply here: the vulnerable package is not loaded, "
        "or the installed copy is not affected"
    ),
}


def _build_dependency_evidence(
    *,
    cve: str,
    package_name: str,
    installed_version: str,
    fixed_version: str | None,
    introduced_by: str | None,
    dependency_path: str | None,
    reachability: str | None = None,
    reachability_evidence: str | None = None,
) -> str:
    evidence = (
        f"**Advisory evidence:** `{cve}` applies to `{package_name}` "
        f"at installed version `{installed_version}`."
    )
    if fixed_version and fixed_version.strip():
        evidence += f" The advisory is fixed in `{fixed_version.strip()}`."
    if introduced_by and introduced_by.strip():
        evidence += (
            f"\n\n**Transitive dependency:** introduced by the direct "
            f"dependency `{introduced_by.strip()}`."
        )
    if dependency_path and dependency_path.strip():
        evidence += f"\n\n**Dependency chain:** `{dependency_path.strip()}`"
    label = _REACHABILITY_EVIDENCE_LABELS.get((reachability or "").strip().lower())
    if label:
        evidence += f"\n\n**Usage analysis:** {label}."
        if reachability_evidence and reachability_evidence.strip():
            evidence += f" {reachability_evidence.strip()}"
    return evidence


async def _do_create_dependency(  # noqa: PLR0912, PLR0915
    *,
    title: str,
    description: str,
    target: str,
    cve: str,
    package_name: str,
    installed_version: str,
    impact: str,
    remediation_steps: str,
    assumptions: str,
    package_ecosystem: str | None,
    fixed_version: str | None,
    cwe: str | None,
    advisory_cvss: float | None,
    technical_analysis: str | None,
    fix_effort: str,
    introduced_by: str | None = None,
    dependency_path: str | None = None,
    manifest_path: str | None = None,
    reachability: str | None = None,
    reachability_evidence: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    fix_verification: str | None = None,
    contextual_cvss_breakdown: dict[str, str] | None = None,
    contextual_cvss_reasoning: str | None = None,
    agent_id: str | None = None,
    agent_name: str | None = None,
    component_reach: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    required = {
        "title": title,
        "description": description,
        "target": target,
        "package_name": package_name,
        "installed_version": installed_version,
        "package_ecosystem": package_ecosystem,
        "impact": impact,
        "remediation_steps": remediation_steps,
        "assumptions": assumptions,
    }
    for name, value in required.items():
        if not str(value or "").strip():
            errors.append(f"{name} cannot be empty")

    parsed_cve = _extract_cve(cve or "")
    cve_err = _validate_cve(parsed_cve)
    if cve_err:
        errors.append(cve_err)

    if cwe:
        cwe = _extract_cwe(cwe)
        cwe_err = _validate_cwe(cwe)
        if cwe_err:
            errors.append(cwe_err)

    fix_effort = (fix_effort or "").strip().lower()
    if fix_effort not in _VALID_FIX_EFFORT:
        errors.append(
            f"Invalid fix_effort: {fix_effort!r}. Must be one of: {sorted(_VALID_FIX_EFFORT)}"
        )

    manifest_err = _validate_manifest_path(manifest_path)
    if manifest_err:
        errors.append(manifest_err)

    parsed_locations = _normalize_code_locations(code_locations)
    if parsed_locations:
        errors.extend(_validate_code_locations(parsed_locations))
    elif code_locations:
        errors.append(
            "code_locations were dropped as unusable - every location needs a relative "
            "'file' and an integer 'start_line'"
        )
    errors.extend(_validate_fix_verification(parsed_locations, fix_verification))

    reachability = (reachability or "").strip().lower()
    if not reachability:
        errors.append(
            "reachability is required: 'reachable', 'not_reachable' or 'not_applicable'. "
            "There is no 'unknown': finish the usage analysis for this CVE before filing it."
        )
    elif reachability not in _VALID_REACHABILITY:
        errors.append(
            f"Invalid reachability: {reachability!r}. Must be one of: {sorted(_VALID_REACHABILITY)}"
        )
    elif not (reachability_evidence or "").strip():
        errors.append(
            "reachability_evidence is required: cite the concrete proof (the call site "
            "and its source-to-sink trace for 'reachable'; the complete search or the "
            "condition that keeps the vulnerable path from running for 'not_reachable'; "
            "the search scope for 'not_applicable'). Never claim a verdict without evidence."
        )

    component_reach = (component_reach or "").strip().lower() or None
    if component_reach and component_reach not in COMPONENT_TIERS:
        errors.append(
            f"Invalid component_reach: {component_reach!r}. Must be one of: {list(COMPONENT_TIERS)}"
        )

    errors.extend(_validate_contextual_cvss(contextual_cvss_breakdown, contextual_cvss_reasoning))

    advisory_err = _validate_advisory_cvss(advisory_cvss)
    if advisory_err:
        errors.append(advisory_err)

    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    try:
        cvss_score, severity, contextual_score, contextual_vector = _resolve_dependency_rating(
            advisory_cvss, contextual_cvss_breakdown
        )
    except ValueError as exc:
        return {"success": False, "error": "Validation failed", "errors": [str(exc)]}
    dependency_metadata = _build_dependency_metadata(
        package_name=package_name,
        installed_version=installed_version,
        package_ecosystem=package_ecosystem,
        fixed_version=fixed_version,
        introduced_by=introduced_by,
        dependency_path=dependency_path,
        manifest_path=manifest_path,
        reachability=reachability,
        reachability_evidence=reachability_evidence,
        component_reach=component_reach,
        advisory_cvss=advisory_cvss,
        contextual_cvss_breakdown=contextual_cvss_breakdown,
        contextual_cvss_score=contextual_score,
        contextual_cvss_vector=contextual_vector,
        contextual_cvss_reasoning=contextual_cvss_reasoning,
    )
    evidence = _build_dependency_evidence(
        cve=parsed_cve,
        package_name=package_name.strip(),
        installed_version=installed_version.strip(),
        fixed_version=fixed_version,
        introduced_by=introduced_by,
        dependency_path=dependency_path,
        reachability=reachability,
        reachability_evidence=reachability_evidence,
    )

    try:
        from strix.report.state import get_global_report_state

        report_state = get_global_report_state()
        if report_state is None:
            logger.warning("No global report state; dependency report not persisted")
            return {
                "success": True,
                "message": f"Dependency finding '{title}' created (not persisted)",
                "warning": "Report could not be persisted - report state unavailable",
            }

        from strix.report.dedupe import check_duplicate

        existing = report_state.get_existing_vulnerabilities()
        candidate = {
            "title": title,
            "description": description,
            "target": target,
            "cve": parsed_cve,
            "dependency_metadata": dependency_metadata,
            "technical_analysis": technical_analysis,
        }
        dedupe = await check_duplicate(candidate, existing)
        if dedupe.get("is_duplicate"):
            duplicate_id = dedupe.get("duplicate_id", "")
            return {
                "success": False,
                "error": (
                    f"Potential duplicate (id={duplicate_id[:8]}...) — "
                    "do not re-report the same dependency finding"
                ),
                "duplicate_of": duplicate_id,
                "confidence": dedupe.get("confidence", 0.0),
                "reason": dedupe.get("reason", ""),
            }

        report_id = report_state.add_vulnerability_report(
            title=title,
            description=description,
            severity=severity,
            impact=impact,
            target=target,
            technical_analysis=technical_analysis,
            remediation_steps=remediation_steps,
            evidence=evidence,
            assumptions=assumptions,
            fix_effort=fix_effort,
            cvss=cvss_score if advisory_cvss is not None else None,
            cve=parsed_cve,
            cwe=cwe,
            code_locations=parsed_locations,
            fix_verification=fix_verification,
            finding_class="dependency_cve",
            dependency_metadata=dependency_metadata,
            agent_id=agent_id if isinstance(agent_id, str) else None,
            agent_name=agent_name if isinstance(agent_name, str) else None,
        )
    except Exception as e:
        logger.exception("create_dependency_report persistence failed")
        return {
            "success": False,
            "error": (
                f"Failed to create dependency report: {e!s}. "
                "The finding was not stored; file it again."
            ),
        }
    else:
        logger.info(
            "Dependency report created: id=%s cve=%s package=%s severity=%s",
            report_id,
            parsed_cve,
            package_name,
            severity,
        )
        return {
            "success": True,
            "message": f"Dependency finding '{title}' created successfully",
            "report_id": report_id,
            "severity": severity,
            "cve": parsed_cve,
        }


@function_tool(timeout=180, strict_mode=False)
async def create_dependency_report(
    ctx: RunContextWrapper,
    title: str,
    description: str,
    target: str,
    cve: str,
    package_name: str,
    installed_version: str,
    advisory_cvss: float,
    impact: str,
    remediation_steps: str,
    assumptions: str,
    package_ecosystem: str,
    manifest_path: str | None = None,
    fixed_version: str | None = None,
    cwe: str | None = None,
    technical_analysis: str | None = None,
    fix_effort: str = "low",
    introduced_by: str | None = None,
    dependency_path: str | None = None,
    reachability: str | None = None,
    reachability_evidence: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    fix_verification: str | None = None,
    contextual_cvss_breakdown: dict[str, str] | None = None,
    contextual_cvss_reasoning: str | None = None,
    component_reach: str | None = None,
) -> str:
    """File a known-CVE dependency (SCA) finding — one report per CVE x package.

    Use this instead of ``create_vulnerability_report`` when the finding
    is a **known-CVE supply-chain issue**: a vulnerable third-party
    package/version identified from a lockfile, manifest, or SBOM. Unlike
    a dynamic finding, you do NOT need to trigger the vulnerability with a
    live PoC — a verified advisory + the affected installed version is the
    evidence.

    **When to file**:

    - A dependency is pinned to a version covered by a published CVE.
    - You have verified the CVE ID and the installed version falls in the
      affected range (use ``web_search`` if unsure).

    **When NOT to file**:

    - Dynamically-proven vulnerabilities → use
      ``create_vulnerability_report`` (``finding_class`` dynamic).
    - Outdated-but-not-vulnerable dependencies with no CVE.
    - Re-reporting the same CVE/package already filed.

    **Reachability**: do NOT silently downgrade or suppress a finding
    because the vulnerable code path is not reached — report it, and record
    the verdict of the usage analysis in the structured ``reachability`` +
    ``reachability_evidence`` fields (see the dependency-cve-scanning skill
    for the procedure). The verdict answers one question for this advisory
    in this codebase, "does the vulnerable code run here?", and the tool
    rejects a report without it or without evidence:

    - ``reachable`` — the advisory's vulnerable code executes here:
      application code, or a package it calls on the application's behalf,
      calls the affected function, mode or feature.
    - ``not_reachable`` — the package is loaded, but this advisory's
      vulnerable path does not execute here (no caller of the affected API
      after a complete search, a call behind a condition that is false here,
      a parent package that never references the affected API, a mode this
      code never uses, a triggering argument that is a constant here).
    - ``not_applicable`` — the advisory does not apply to this codebase:
      nothing the shipped code loads imports the package, it is build or
      test tooling the artifact never runs, the installed copy is a patched
      or unaffected build, or the flaw is specific to a platform this code
      does not run on.

    Severity comes from ``contextual_cvss_breakdown`` when you provide one
    (computed exactly like a normal finding's ``cvss_breakdown``), otherwise
    from ``advisory_cvss``. The reachability level alone never changes the
    rating, only prioritization.

    **Formatting**: use markdown in text fields (``**bold**``, ``inline
    code`` for package/version identifiers, fenced code blocks for
    manifest excerpts). No internal paths/tooling/agent references.

    Args:
        title: e.g. ``"CVE-2024-1234 in lodash 4.17.20 (prototype pollution)"``.
        description: What the CVE is and why the pinned version is affected.
        target: Affected repository / project / manifest.
        cve: ``CVE-YYYY-NNNNN`` — required and must be verified. When the
            advisory has no CVE id yet, its ``GHSA-xxxx-xxxx-xxxx`` id.
        package_name: Affected package name (e.g. ``lodash``).
        installed_version: The version currently pinned/installed.
        impact: What the CVE enables; business risk in this context.
        remediation_steps: How to fix (usually upgrade to a fixed version).
        assumptions: Exploitability/reachability assumptions & confidence.
        package_ecosystem: e.g. ``npm`` / ``pypi`` / ``maven`` / ``go``.
        fixed_version: First non-vulnerable version, if known.
        cwe: ``CWE-NNN`` (most specific) if certain, else omit.
        advisory_cvss: **Required.** Published advisory base score
            (0.0-10.0) — read it off the advisory (trivy CVSS / NVD / GHSA).
            It is the published reference the finding is rated against and
            rates the finding whenever you give no contextual breakdown, so
            it must be the real published value; do not guess or omit it.
        technical_analysis: Optional deeper mechanism/root-cause detail.
        fix_effort: One of ``trivial`` / ``low`` / ``medium`` / ``high``
            (dependency upgrades are usually ``trivial``/``low``).
        introduced_by: For a **transitive** dependency, the direct
            dependency (from the project's own manifest) that pulls the
            vulnerable package in, as ``name@version`` (e.g.
            ``express@4.18.1``). Omit when the vulnerable package is
            itself a direct dependency.
        dependency_path: The resolution chain from the direct dependency
            to the vulnerable package, joined with `` > `` (e.g.
            ``express@4.18.1 > body-parser@1.20.0 > qs@6.10.2``). Omit
            for direct dependencies.
        manifest_path: **Required.** The repo-relative path of the
            lockfile/manifest where the vulnerable version was observed —
            trivy's ``Target`` (e.g. ``package-lock.json``,
            ``services/api/pom.xml``). Strip any scan-workspace or repo
            checkout directory prefix so the path is relative to the
            repository root. This binds the finding to its exact file so
            remediation can target the right repository.
        reachability: **Required.** The verdict of the usage analysis for
            this CVE — ``reachable`` / ``not_reachable`` / ``not_applicable``.
            Claim only what the evidence proves; there is no ``unknown``,
            finish the analysis before filing.
        reachability_evidence: **Required.** The concrete proof for the
            verdict: repo-relative ``file:line`` of the import and of the
            call that reaches the affected symbol, the search scope and
            negative result behind ``not_applicable``, or the condition that
            keeps the vulnerable path from running behind ``not_reachable``.
            Whenever the affected symbol is called, also give the
            **source-to-sink trace** here: start at the vulnerable package
            call site and walk backwards hop by hop to the entry point
            that carries the input (HTTP route, CLI argument, queue
            message, webhook, config file), going one step deeper whenever
            a hop is a wrapper. Write it as ``entry point -> intermediate
            call -> package call`` with a ``file:line`` per hop, name what
            each hop enforces (auth, role check, validation, a flag that
            is off in production), and say who controls the input.
        code_locations: Where application code imports or calls the package —
            the evidence behind your ``reachability`` claim. List of dicts,
            same shape as ``create_vulnerability_report``::

                {"file": "src/api/client.ts", "start_line": 14, "end_line": 14,
                 "snippet": "const x = require('pkg')", "label": "imports it"}

            Cite the repo-relative ``file`` and the exact 1-based
            ``start_line`` where ``snippet`` actually sits — verify against
            the real file, never guess. A location may also propose
            the fix itself: ``fix_before`` (verbatim current code, e.g. the
            manifest pin line) + ``fix_after`` (same lines with the fixed
            version) — that combination requires ``fix_verification``.
        fix_verification: Required whenever any ``code_locations`` entry
            carries ``fix_after``. Same bar as a normal finding: security
            closure, bypass review, preserved behavior, and how each was
            checked.
        contextual_cvss_breakdown: **Required.** Full CVSS v3.1 rating of this
            CVE **in this codebase** — the same 8-metric object as
            ``create_vulnerability_report``'s ``cvss_breakdown``:
            ``attack_vector`` (N/A/L/P), ``attack_complexity`` (L/H),
            ``privileges_required`` (N/L/H), ``user_interaction`` (N/R),
            ``scope`` (U/C), ``confidentiality`` / ``integrity`` /
            ``availability`` (N/L/H). All 8 metrics are required when the
            field is set, and the contextual score/vector are computed
            from them — you never supply a score. Start from the
            advisory's published metrics and change only what the
            **source-to-sink trace** you recorded in
            ``reachability_evidence`` proves is different here: derive
            ``attack_vector`` / ``privileges_required`` /
            ``user_interaction`` from what the entry point actually
            requires, ``attack_complexity`` from the preconditions the
            hops enforce, and the impact metrics from the data and
            privileges reachable at the sink. When provided, this rating
            determines the finding's severity; ``advisory_cvss`` stays as
            the published reference. Send it on every report: when the
            trace does not change the published rating, or when you could
            not complete the trace, repeat the advisory's own metrics and
            adjust only what the usage level itself proves (a package the
            code never imports is normally ``N`` on all three impact
            metrics), then say so in the reasoning.
        contextual_cvss_reasoning: **Required.** Two to four detailed
            sentences that a reviewer can verify without opening the repo:
            how the application uses the package, which call sites or
            configuration you inspected (repo-relative ``file:line``),
            which input reaches the vulnerable code and whether an
            attacker controls it, and what the adjustment therefore
            changes. State the source-to-sink chain explicitly, hop by
            hop, as ``entry point -> intermediate call -> package call``
            with a ``file:line`` for each hop. Cite concrete evidence,
            never a generic statement such as "low risk". The user reads
            this text next to the adjusted score, so an adjustment
            without it is discarded.
        component_reach: Optional. How far you showed the CVE matters,
            the highest that holds: ``present`` (in a manifest) |
            ``shipped`` (not dev/test-only) | ``imported`` |
            ``symbol_called`` (the vulnerable function is called) |
            ``attacker_reachable`` (called with attacker-controlled input
            on an exposed path) | ``proven``.
    """
    agent_id, agent_name = _caller_identity(ctx)

    result = await _do_create_dependency(
        title=title,
        description=description,
        target=target,
        cve=cve,
        package_name=package_name,
        installed_version=installed_version,
        impact=impact,
        remediation_steps=remediation_steps,
        assumptions=assumptions,
        package_ecosystem=package_ecosystem,
        fixed_version=fixed_version,
        cwe=cwe,
        advisory_cvss=advisory_cvss,
        technical_analysis=technical_analysis,
        fix_effort=fix_effort,
        introduced_by=introduced_by,
        dependency_path=dependency_path,
        manifest_path=manifest_path,
        reachability=reachability,
        reachability_evidence=reachability_evidence,
        code_locations=code_locations,
        fix_verification=fix_verification,
        contextual_cvss_breakdown=contextual_cvss_breakdown,
        contextual_cvss_reasoning=contextual_cvss_reasoning,
        agent_id=agent_id,
        agent_name=agent_name,
        component_reach=component_reach,
    )
    return json.dumps(result, ensure_ascii=False, default=str)


_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "none": 5,
}
_VALID_SEVERITIES = frozenset(_SEVERITY_ORDER)
_VALID_FINDING_CLASSES = frozenset({"dynamic", "dependency_cve"})
_REPORT_DESCRIPTION_PREVIEW_CHARS = 280

# Compact, listing-safe fields — no full bodies / PoC code / evidence.
_REPORT_SUMMARY_FIELDS = (
    "id",
    "title",
    "severity",
    "cvss",
    "confidence",
    "finding_class",
    "cve",
    "cwe",
    "target",
    "endpoint",
    "method",
    "fix_effort",
    "agent_name",
    "timestamp",
)


def _report_severity_rank(report: dict[str, Any]) -> int:
    return _SEVERITY_ORDER.get(str(report.get("severity", "")).lower(), 99)


def _report_matches_filters(
    report: dict[str, Any],
    *,
    severity: str | None,
    finding_class: str | None,
    target: str | None,
    search: str | None,
) -> bool:
    if severity and str(report.get("severity", "")).lower() != severity:
        return False
    if finding_class and str(report.get("finding_class", "dynamic")).lower() != finding_class:
        return False
    if target:
        target_lower = target.lower()
        haystack = f"{report.get('target', '')} {report.get('endpoint', '')}".lower()
        if target_lower not in haystack:
            return False
    if search:
        search_lower = search.lower()
        title_match = search_lower in str(report.get("title", "")).lower()
        desc_match = search_lower in str(report.get("description", "")).lower()
        if not (title_match or desc_match):
            return False
    return True


def _mark_authorship(
    entry: dict[str, Any], report: dict[str, Any], caller_agent_id: str | None
) -> dict[str, Any]:
    """Flag whether ``report`` was filed by the agent making this call."""
    if caller_agent_id is not None and report.get("agent_id") == caller_agent_id:
        entry["by_you"] = True
    return entry


def _to_report_summary_entry(
    report: dict[str, Any], caller_agent_id: str | None = None
) -> dict[str, Any]:
    entry = {
        field: report[field] for field in _REPORT_SUMMARY_FIELDS if report.get(field) is not None
    }
    description = str(report.get("description", "")).strip()
    if description:
        if len(description) > _REPORT_DESCRIPTION_PREVIEW_CHARS:
            entry["description_preview"] = (
                f"{description[:_REPORT_DESCRIPTION_PREVIEW_CHARS].rstrip()}..."
            )
        else:
            entry["description_preview"] = description
    return _mark_authorship(entry, report, caller_agent_id)


def _severity_counts(reports: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for report in reports:
        sev = str(report.get("severity", "")).lower() or "none"
        counts[sev] = counts.get(sev, 0) + 1
    return {sev: counts[sev] for sev in _SEVERITY_ORDER if sev in counts}


async def _run_report_reader(fn: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except (ImportError, AttributeError) as e:
        logger.exception("report reader failed")
        return {"success": False, "error": f"Failed to read reports: {e!s}"}


def _do_list_reports(
    *,
    severity: str | None,
    finding_class: str | None,
    target: str | None,
    search: str | None,
    include_details: bool,
    caller_agent_id: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    severity = (clean_optional(severity) or "").lower() or None
    if severity and severity not in _VALID_SEVERITIES:
        errors.append(
            f"Invalid severity: {severity!r}. Must be one of: {sorted(_VALID_SEVERITIES)}"
        )
    finding_class = (clean_optional(finding_class) or "").lower() or None
    if finding_class and finding_class not in _VALID_FINDING_CLASSES:
        errors.append(
            f"Invalid finding_class: {finding_class!r}. "
            f"Must be one of: {sorted(_VALID_FINDING_CLASSES)}"
        )
    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    from strix.report.state import get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return {
            "success": True,
            "reports": [],
            "filtered_count": 0,
            "total_count": 0,
            "severity_counts": {},
            "warning": "Report state unavailable - no reports have been filed yet",
        }

    all_reports = report_state.get_existing_vulnerabilities()
    matched = [
        r
        for r in all_reports
        if _report_matches_filters(
            r,
            severity=severity,
            finding_class=finding_class,
            target=clean_optional(target),
            search=clean_optional(search),
        )
    ]
    matched.sort(key=lambda r: (_report_severity_rank(r), str(r.get("id", ""))))

    reports = [
        _mark_authorship(dict(r), r, caller_agent_id)
        if include_details
        else _to_report_summary_entry(r, caller_agent_id)
        for r in matched
    ]
    return {
        "success": True,
        "reports": reports,
        "filtered_count": len(reports),
        "total_count": len(all_reports),
        "severity_counts": _severity_counts(all_reports),
    }


def _do_get_report(report_id: str, caller_agent_id: str | None = None) -> dict[str, Any]:
    report_id = (report_id or "").strip()
    if not report_id:
        return {"success": False, "error": "report_id cannot be empty", "report": None}

    from strix.report.state import get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return {
            "success": False,
            "error": "Report state unavailable - no reports have been filed yet",
            "report": None,
        }

    for report in report_state.get_existing_vulnerabilities():
        if report.get("id") == report_id:
            return {
                "success": True,
                "report": _mark_authorship(dict(report), report, caller_agent_id),
            }
    return {
        "success": False,
        "error": f"Report with id '{report_id}' not found",
        "report": None,
    }


def _compact_report(entry: dict[str, Any]) -> str:
    """One summary row as text, with its description preview on the next line.

    Drops the timestamp, and the target when the endpoint already places the
    finding; everything else is kept, without the JSON keys.
    """
    severity = str(entry.get("severity") or "none").upper()
    head = f"{entry.get('id')} [{severity}"
    if entry.get("cvss") is not None:
        head += f" {entry['cvss']}"
    parts = [f"{head}] {entry.get('title', '')}"]
    where = " ".join(str(entry[k]) for k in ("method", "endpoint") if entry.get(k))
    parts.append(where or str(entry.get("target") or ""))
    parts.extend(str(entry[k]) for k in ("cve", "cwe", "finding_class") if entry.get(k))
    parts.extend(f"{k}: {entry[k]}" for k in ("confidence", "fix_effort") if entry.get(k))
    if entry.get("agent_name") or entry.get("by_you"):
        who = entry.get("agent_name") or "you"
        parts.append(f"by {who}" + (" (you)" if entry.get("by_you") and who != "you" else ""))
    line = " | ".join(p for p in parts if p)
    preview = entry.get("description_preview")
    return f"{line}\n  {preview}" if preview else line


@function_tool(timeout=30)
async def list_reports(
    ctx: RunContextWrapper,
    severity: str | None = None,
    finding_class: str | None = None,
    target: str | None = None,
    search: str | None = None,
    include_details: bool = False,
) -> str:
    """List vulnerability reports filed so far in this scan — metadata-first.

    **For the orchestrator / root agent.** This is an orchestration tool
    for tracking scan-wide coverage and assembling the final report — leaf
    / specialist agents do their own testing and file findings; they should
    NOT call this. If you are a subagent, ignore it and focus on your task.

    Reports are shared across **every** agent in the scan, so this returns
    findings filed by any agent (root or child), not just your own. As the
    root agent, use it to track progress, avoid dispatching work on
    already-covered ground, reason about attack-chaining across confirmed
    findings, and build the ``finish_scan`` executive summary.

    By default each entry is one text row, ``id [SEVERITY cvss] title |
    method endpoint | cve | cwe | finding_class | confidence | fix_effort |
    by agent``, with a 280-char description preview on the next line.
    Entries you filed yourself are marked ``(you)``. The response also carries
    ``total_count`` and ``severity_counts`` (counts per severity across all
    reports, ignoring filters). Set ``include_details=True`` for full report
    bodies (PoC, evidence, remediation, code_locations) — token-expensive;
    prefer ``get_report`` to drill into a single finding.

    Filters compose (all must match): ``severity`` and ``finding_class``
    match exactly, ``target`` is a substring match against target/endpoint,
    and ``search`` is a substring match against title/description. Results
    are ordered by severity (critical -> info), then report id.

    This is read-only — it never files or dedupes anything.

    Args:
        severity: Filter to one of ``critical`` / ``high`` / ``medium`` /
            ``low`` / ``info`` / ``none``.
        finding_class: Filter to ``dynamic`` (PoC-backed) or
            ``dependency_cve`` (known-CVE supply-chain).
        target: Substring match against a report's target / endpoint.
        search: Substring match against title and description.
        include_details: When False (default) entries are compact; when
            True full report bodies are returned.
    """
    caller_agent_id, _ = _caller_identity(ctx)
    result = await _run_report_reader(
        _do_list_reports,
        severity=severity,
        finding_class=finding_class,
        target=target,
        search=search,
        include_details=include_details,
        caller_agent_id=caller_agent_id,
    )
    if not include_details and result.get("success"):
        result["reports"] = [_compact_report(entry) for entry in result["reports"]]
    return json.dumps(result, ensure_ascii=False, default=str)


@function_tool(timeout=30)
async def get_report(ctx: RunContextWrapper, report_id: str) -> str:
    """Fetch one vulnerability report by its id (e.g. ``vuln-0001``).

    Returns the full report body — description, impact, technical analysis,
    PoC, evidence, remediation, CVSS breakdown, and any ``code_locations``.
    Use ``list_reports`` first to find ids; this is the cheap way to read a
    single finding in full without pulling every body.

    Read-only.

    Args:
        report_id: Report id from ``list_reports`` or a
            ``create_vulnerability_report`` / ``create_dependency_report``
            response (format ``vuln-NNNN``).
    """
    caller_agent_id, _ = _caller_identity(ctx)
    return json.dumps(
        await _run_report_reader(_do_get_report, report_id, caller_agent_id),
        ensure_ascii=False,
        default=str,
    )
