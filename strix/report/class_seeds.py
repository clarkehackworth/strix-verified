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
                "scripts. Move this row with update_coverage once reviewed."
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
