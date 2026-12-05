"""``strix --plan``: what a run would send to each live environment, without sending it.

Reads the run config, the targets and the branch's consolidated findings.
Nothing here opens a connection, starts a sandbox or calls a model, and the
knowledge store is only read.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from strix.config import load_settings, run_config
from strix.core.action_approvals import settings_for_environments
from strix.core.inputs import build_scope_context
from strix.interface import git_state
from strix.report import knowledge
from strix.report.poc_verify import declared_markers
from strix.runtime import egress


if TYPE_CHECKING:
    import argparse


def prior_findings(refs: list[dict[str, Any]], project: str | None) -> list[dict[str, Any]]:
    """The branch's open findings a scan would re-test. Read-only, unlike the scan's own load."""
    if not refs:
        return []
    own = knowledge.findings_dir(refs, project)
    candidates = [own, *knowledge._fallback_dirs(own, refs, "vulnerabilities.json")]
    index = next(
        (d / "vulnerabilities.json" for d in candidates if (d / "vulnerabilities.json").is_file()),
        None,
    )
    if index is None:
        return []
    return [
        finding
        for finding in knowledge._load(index, [])
        if isinstance(finding, dict) and not finding.get("remediated")
    ]


def retest_entry(finding: dict[str, Any], poc_rerun: str) -> dict[str, Any]:
    """One prior finding as the plan shows it: its PoC's declared safety, and whether it re-runs."""
    code = str(finding.get("poc_script_code") or "")
    entry: dict[str, Any] = {
        "fingerprint": finding.get("finding_fingerprint"),
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "endpoint": finding.get("endpoint"),
    }
    if not code.strip():
        return {**entry, "poc_safety": None, "poc_rerun": False, "reason": "no stored PoC"}
    markers = declared_markers(code)
    allowed = poc_rerun == "all" or (poc_rerun == "read_only" and markers["safety"] == "read_only")
    reason = (
        f"poc_rerun is {poc_rerun}"
        if allowed
        else f"poc_rerun is {poc_rerun} and the PoC is {markers['safety']}: not_rerun"
    )
    return {
        **entry,
        "poc_safety": markers["safety"],
        "poc_position": markers["position"],
        "poc_rerun": allowed,
        "reason": reason,
    }


def restrictions(
    record: dict[str, Any], *, approvals: Any, egress_hosts: list[str] | None
) -> list[str]:
    """The limits in force for one environment, as plain sentences."""
    safety = record.get("safety") or {}
    lines = [f"PoC re-run by the system: {safety.get('poc_rerun')}"]
    if approvals.enabled:
        lines.append(f"action approvals: on (mode {approvals.mode})")
    else:
        lines.append("action approvals: off")
    if egress_hosts is None:
        lines.append("egress allowlist: off")
    else:
        lines.append("egress allowlist: " + ", ".join(egress_hosts))
    if rate := safety.get("max_requests_per_second"):
        lines.append(f"rate limit: {rate} request(s) per second")
    if record.get("restricted") and record.get("tier") == "production":
        lines.append(
            "finish is refused while an object the scan created is neither removed nor "
            "acknowledged as left"
        )
    return lines


def build_plan(args: argparse.Namespace) -> dict[str, Any]:
    records = run_config.environment_records(args.targets_info)
    config = run_config.current()
    project = getattr(args, "project", None)
    refs = git_state.source_refs(args.targets_info)
    findings = prior_findings(refs, project)
    approvals = settings_for_environments(
        load_settings().action_approvals, records, interactive=not args.non_interactive
    )
    egress_hosts = (
        egress.allowed_destinations(
            build_scope_context({"targets": args.targets_info})["authorized_targets"],
            load_settings().verification.extra_hosts(),
        )
        if egress.enabled(records)
        else None
    )
    environments = [
        {
            **{
                key: record.get(key)
                for key in ("target", "asset", "tier", "source", "label", "restricted")
            },
            **{
                key: record[key]
                for key in ("deployed_ref", "authorization", "warning")
                if record.get(key)
            },
            "restrictions": restrictions(record, approvals=approvals, egress_hosts=egress_hosts),
            "retest": [
                retest_entry(finding, str((record.get("safety") or {}).get("poc_rerun")))
                for finding in findings
            ],
        }
        for record in records
    ]
    return {
        "sends": "nothing",
        "project": project,
        "targets": [str(target.get("original")) for target in args.targets_info],
        "code_refs": [
            {key: ref.get(key) for key in ("origin", "ref", "sha", "dirty")} for ref in refs
        ],
        "environments": environments,
        "prior_findings": len(findings),
        "identities": [
            {
                "name": identity.get("name"),
                "role": identity.get("role"),
                "tenant": identity.get("tenant"),
                "auth_method": (identity.get("auth") or {}).get("method"),
            }
            for identity in config.get("identities") or []
        ],
        "resources": [
            {
                "name": resource.get("name"),
                "kind": resource.get("kind"),
                "identity": resource.get("identity"),
                "via": next(iter(resource.get("via") or {}), None),
            }
            for resource in config.get("resources") or []
        ],
        "context": config.get("context") or [],
    }


def render(plan: dict[str, Any]) -> str:
    lines = ["Plan (dry run: nothing is sent, no sandbox, no model)", ""]
    lines.append("Targets: " + ", ".join(plan["targets"]))
    if plan["project"]:
        lines.append(f"Project: {plan['project']}")
    for ref in plan["code_refs"]:
        dirty = " (uncommitted changes)" if ref.get("dirty") else ""
        lines.append(f"Code: {ref['origin']} at {ref['ref']} @ {str(ref['sha'])[:12]}{dirty}")
    if not plan["environments"]:
        lines.extend(["", "No live target: nothing would be sent to a deployment."])
    for env in plan["environments"]:
        asset = f" [{env['asset']}]" if env.get("asset") else ""
        lines.extend(["", f"{env['target']}{asset}: {env['label']}"])
        if env.get("warning"):
            lines.append(f"  WARNING: {env['warning']}")
        if env.get("authorization"):
            lines.append(f"  Authorization: {env['authorization']}")
        if env.get("deployed_ref"):
            lines.append(f"  Deployed ref: {env['deployed_ref']}")
        lines.append("  Restrictions:")
        lines.extend(f"    - {text}" for text in env["restrictions"])
        lines.append(f"  Prior findings to re-test ({len(env['retest'])}):")
        for item in env["retest"]:
            verdict = "re-run" if item["poc_rerun"] else "not re-run"
            lines.append(
                f"    - [{item['severity']}] {item['title']}: PoC "
                f"{item['poc_safety'] or 'none'}, {verdict} ({item['reason']})"
            )
    for label, key in (("Identities", "identities"), ("Resources", "resources")):
        lines.extend(["", f"{label} declared ({len(plan[key])}):"])
        lines.extend(
            "  - " + ", ".join(f"{k}={v}" for k, v in entry.items() if v) for entry in plan[key]
        )
    if plan["context"]:
        lines.extend(["", "Context sources (read-only, not targets):"])
        lines.extend(
            f"  - {entry.get('source')} ({entry.get('role')})" for entry in plan["context"]
        )
    return "\n".join(lines)


def run_plan(args: argparse.Namespace) -> int:
    plan = build_plan(args)
    if getattr(args, "json_output", False):
        print(json.dumps(plan, indent=2, default=str))  # noqa: T201 - the command's output
    else:
        print(render(plan))  # noqa: T201 - the command's output
    return 0
