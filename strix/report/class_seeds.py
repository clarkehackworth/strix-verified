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


def manifest_rows(manifests: list[str]) -> list[dict[str, str]]:
    """One coverage row per dependency manifest. Pure."""
    return [
        {
            "surface": f"{MANIFEST_PREFIX} {path}",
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
            ),
        }
        for path in manifests
    ]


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


def seed_rows(manifests: list[str], crypto_sinks: list[dict[str, Any]]) -> list[dict[str, str]]:
    return [*manifest_rows(manifests), *crypto_rows(crypto_sinks)]


def is_seed_surface(surface: str) -> bool:
    return surface.startswith((MANIFEST_PREFIX, CRYPTO_PREFIX))


def unresolved_seeds(entries: list[dict[str, Any]]) -> list[str]:
    """Surfaces of seeded class rows still sitting at ``needs_follow_up``."""
    return [
        str(entry.get("surface") or "")
        for entry in entries
        if entry.get("outcome") == "needs_follow_up"
        and is_seed_surface(str(entry.get("surface") or ""))
    ]
