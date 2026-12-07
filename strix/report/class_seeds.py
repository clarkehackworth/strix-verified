"""Per-instance coverage seeds for the two classes a single row would hide.

Making ``vulnerable_components`` and ``cryptographic_weakness`` core forces one
disposition each — but one row clears the whole class, so an agent that checks
one dependency or one hash can close it with every other manifest and sink
untested. These seeds open one ``needs_follow_up`` coverage row per dependency
manifest and per weak-crypto sink found in source, so the class is accounted
for per artifact. A dedicated gate holds testing open until each is resolved.

This is the file-review analogue of ``inventory_graphql_operations`` (one row
per resolver). The rows carry a recognizable surface prefix so the gate and the
report can find them without a schema change to the coverage entry.
"""

from __future__ import annotations

from typing import Any


#: Surface prefixes that mark a seeded class row, and the class each belongs to.
MANIFEST_PREFIX = "dependency manifest:"
CRYPTO_PREFIX = "crypto sink:"
WORKFLOW_PREFIX = "ci workflow:"
TECHNIQUE_PREFIX = "technique sink:"
MODE_PREFIX = "security mode:"
#: Appended to a manifest surface with no lockfile beside it.
NO_LOCKFILE_MARK = "(no lockfile)"
CI_RISK = "CI/CD pipeline security"
_COMPONENTS_RISK = "vulnerable components (known CVEs and supply-chain hygiene)"
_CRYPTO_RISK = "cryptographic weakness"

_MAX_SINKS_PER_KIND = 12

#: The one row a run with identity pairs to test gets for standing changes.
STATE_CHANGE_SURFACE = "identity state change: access after revocation or role downgrade"
# Worded to match no risk class's phrasings: closing this row not_applicable must
# not disposition "access control" for the whole scan.
_STATE_CHANGE_RISK = "stale standing after revocation or role downgrade"


def state_change_row(identities: list[str]) -> dict[str, str]:
    """The system-opened row for "does access outlive the standing it came from". Pure."""
    return {
        "surface": STATE_CHANGE_SURFACE,
        "risk_area": _STATE_CHANGE_RISK,
        "outcome": "needs_follow_up",
        "evidence": (
            f"Opened by the system: this run declares {', '.join(identities)}. Test whether "
            "access persists after a member is removed, a role is downgraded, or a session's "
            "grant is revoked (old tokens, open sessions, cached permissions). The test "
            "changes an identity's own standing, so lease every identity involved in one "
            "acquire_resources call and register the restore step (re-invite, role back) "
            "before you make the change, then run it once the test is done. Move this row "
            "with update_coverage: the result, not_applicable with the reason (no "
            "membership or role can be changed), or blocked saying what stops it."
        ),
    }


def open_state_change(entries: list[dict[str, Any]]) -> list[str]:
    """The state-change row while nobody has given it a disposition."""
    return [
        f"{entry.get('surface')} [{entry.get('entry_id')}]"
        for entry in entries
        if entry.get("outcome") == "needs_follow_up"
        and entry.get("surface") == STATE_CHANGE_SURFACE
    ]


_NO_LOCKFILE_NOTE = (
    " No lockfile sits beside this manifest, so `trivy fs` resolved no versions for it and "
    "its silence proves nothing. Read the installed versions from node_modules (the "
    "system's trivy rootfs scan, /workspace/.source-aware/<repo>/trivy-rootfs.json, did "
    "this when it could run) or query an advisory database (OSV/GHSA) per package@version, "
    "and say which source you used in the evidence."
)


def manifest_rows(manifests: list[str], unlocked: list[str] | None = None) -> list[dict[str, str]]:
    """One coverage row per dependency manifest. Pure."""
    unlocked_set = set(unlocked or [])
    return [
        {
            "surface": f"{MANIFEST_PREFIX} {path}"
            + (f" {NO_LOCKFILE_MARK}" if path in unlocked_set else ""),
            "risk_area": _COMPONENTS_RISK,
            "outcome": "needs_follow_up",
            "evidence": (
                f"Seeded from source: review {path} for dependencies with known advisories "
                "(cross-check the static/trivy candidates, which can miss a lockfile they do "
                "not parse) and for supply-chain risks — typosquatted or confusable names, an "
                "unexpected registry or scope, lockfile-integrity mismatches, install-time "
                "scripts. A dependency candidate's component_reach says how far the pre-pass "
                "got (present, shipped, imported), and deepen says whether this scan mode "
                "expects you to trace the vulnerable symbol past that or close it there. Move "
                "this row with update_coverage once reviewed."
                + (_NO_LOCKFILE_NOTE if path in unlocked_set else "")
            ),
        }
        for path in manifests
    ]


def workflow_rows(workflows: list[str]) -> list[dict[str, str]]:
    """One coverage row per CI workflow file. Pure.

    One CI/CD row closed not_applicable hid four workflow findings (two command
    injections) in a run that reviewed none of the sixteen files.
    """
    return [
        {
            "surface": f"{WORKFLOW_PREFIX} {path}",
            "risk_area": CI_RISK,
            "outcome": "needs_follow_up",
            "evidence": (
                f"Seeded from source: review {path}. Check every `${{{{ }}}}` expression "
                "interpolated into a `run:` shell line (event fields, ref and tag names, PR "
                "titles), triggers that run untrusted code with secrets (pull_request_target, "
                "issue_comment, workflow_run) and whether the actor is checked, the "
                "permissions block, action pinning, and what the job publishes. Move this "
                "row with update_coverage once reviewed."
            ),
        }
        for path in workflows
    ]


def technique_rows(sinks: list[dict[str, Any]]) -> list[dict[str, str]]:
    """One coverage row per technique sink, capped per kind. Pure.

    These are classes a run cleared by testing something else: DOM XSS on SPA
    views, template option injection, parser differentials, auto-REST query
    options and socket.io handlers.
    """
    rows: list[dict[str, str]] = []
    per_kind: dict[str, int] = {}
    for sink in sinks:
        kind = str(sink.get("kind") or "technique")
        per_kind[kind] = per_kind.get(kind, 0) + 1
        if per_kind[kind] > _MAX_SINKS_PER_KIND:
            continue
        location = f"{sink.get('file', '?')}:{sink.get('line', '?')}"
        risk = str(sink.get("risk_area") or kind)
        rows.append(
            {
                "surface": f"{TECHNIQUE_PREFIX} {location} ({kind})",
                "risk_area": risk,
                "outcome": "needs_follow_up",
                "evidence": (
                    f"Seeded from source: {kind} at {location}. Trace attacker input to it and "
                    f"test for {risk} against the live target. Move this row with "
                    "update_coverage: reported with the finding id, or ruled_out naming the "
                    "control that stops it."
                ),
            }
        )
    return rows


def crypto_rows(sinks: list[dict[str, Any]]) -> list[dict[str, str]]:
    """One coverage row per weak-crypto sink, capped per kind so one pattern can't flood. Pure."""
    rows: list[dict[str, str]] = []
    per_kind: dict[str, int] = {}
    for sink in sinks:
        kind = str(sink.get("kind") or "weak crypto")
        per_kind[kind] = per_kind.get(kind, 0) + 1
        if per_kind[kind] > _MAX_SINKS_PER_KIND:
            continue
        location = f"{sink.get('file', '?')}:{sink.get('line', '?')}"
        rows.append(
            {
                "surface": f"{CRYPTO_PREFIX} {location} ({kind})",
                "risk_area": _CRYPTO_RISK,
                "outcome": "needs_follow_up",
                "evidence": (
                    f"Seeded from source: {kind} at {location}. Establish what it protects and "
                    "whether the weakness is reachable — a forgeable token or signature, a "
                    "recoverable secret, a predicted value — then move this row with "
                    "update_coverage (reported if exploitable, ruled_out with the reason if not)."
                ),
            }
        )
    return rows


def mode_rows(modes: list[str]) -> list[dict[str, str]]:
    """One row per runtime security mode, when the target has more than one. Pure.

    A DVGA run tested only the easy mode and missed every bypass of the guards
    the hard mode switches on (denylists, depth limits, introspection blocks).
    """
    names = list(dict.fromkeys(m.strip() for m in modes if m and m.strip()))
    if len(names) < 2:
        return []
    return [
        {
            "surface": f"{MODE_PREFIX} {name}",
            "risk_area": "bypass of the security controls active in this mode",
            "outcome": "needs_follow_up",
            "evidence": (
                f"Opened when the threat model named the target's security modes "
                f"({', '.join(names)}). Switch the target to '{name}' (on a non-RESTRICTED "
                "target, or a local replica), list every guard that mode turns on, and try to "
                "bypass each one (aliases, comments, batching, alternate spellings, unnamed "
                "operations, whitespace). File each bypass; close this row naming every guard "
                "tried. Switch the target back when done."
            ),
        }
        for name in names
    ]


def seed_rows(
    manifests: list[str],
    crypto_sinks: list[dict[str, Any]],
    *,
    unlocked: list[str] | None = None,
    workflows: list[str] | None = None,
    technique_sinks: list[dict[str, Any]] | None = None,
) -> list[dict[str, str]]:
    return [
        *manifest_rows(manifests, unlocked),
        *crypto_rows(crypto_sinks),
        *workflow_rows(workflows or []),
        *technique_rows(technique_sinks or []),
    ]


def is_seed_surface(surface: str) -> bool:
    return surface.startswith(
        (MANIFEST_PREFIX, CRYPTO_PREFIX, WORKFLOW_PREFIX, TECHNIQUE_PREFIX, MODE_PREFIX)
    )


def unresolved_seeds(entries: list[dict[str, Any]]) -> list[str]:
    """Surfaces of seeded class rows still sitting at ``needs_follow_up``."""
    return [
        str(entry.get("surface") or "")
        for entry in entries
        if entry.get("outcome") == "needs_follow_up"
        and is_seed_surface(str(entry.get("surface") or ""))
    ]
