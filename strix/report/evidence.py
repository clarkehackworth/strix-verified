"""The evidence model: facets recorded on a finding, and what is derived from them.

Three independent axes describe how far a finding is validated:

- **kind**: exploitable now (``vulnerability``), already in the hands of anyone
  holding the artifact (``exposed``), real but not currently exploitable
  (``practice``), or not established either way (``unclassified``).
- **fidelity**: how well it is proven (:mod:`strix.report.proof`), with a ceiling.
- **environment**: where it was proven and against which build (``proofs``).

Everything here is a pure function over recorded fields. Facts are stored;
the cut (report section, ``--fail-on``) is decided when rendering, so changing
a threshold never needs a re-scan.

See ``docs/advanced/evidence-model.mdx`` and ``docs/advanced/environments.mdx``.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from strix.report.verification import aggregate_verdicts, is_unreached


INPUT_CONTROL = (
    "attacker",
    "attacker_indirect",
    "external_service",
    "operator",
    "internal",
    "unknown",
)
EXPOSURE = ("unauthenticated", "authenticated", "internal_network", "not_exposed", "unknown")
PRECONDITIONS = (
    "perimeter",
    "config",
    "deploy",
    "inproc",
    "ext",
    "host",
    "build",
    "failure",
    "none",
)
GATE_KINDS = (
    "feature_flag",
    "env",
    "middleware",
    "route_mount",
    "network",
    "build_profile",
    "role",
    "other",
)
GATE_STATES = ("open", "closed", "unknown")
BASES = ("static_trace", "deployment_model", "cloud", "runtime", "inspection")

KINDS = ("vulnerability", "exposed", "practice", "unclassified")
#: Worst first, for a finding's overall kind across environments. Unknown is not practice.
_KIND_SEVERITY = ("vulnerability", "exposed", "unclassified", "practice")
KIND_TITLES: dict[str, str] = {
    "vulnerability": "Vulnerabilities",
    "exposed": "Exposed secrets and data",
    "unclassified": "Unclassified (treated as vulnerabilities until shown otherwise)",
    "practice": "Practices (real, not currently exploitable)",
}
#: What to do about a practice, by the reason it is not exploitable.
PRACTICE_ACTIONS: dict[str, str] = {
    "config": "harden",
    "deploy": "harden",
    "inproc": "harden",
    "ext": "harden",
    "host": "limit blast radius",
    "build": "build integrity",
    "failure": "dormant",
    "none": "dormant",
}
KIND_ACTIONS: dict[str, str] = {
    "vulnerability": "fix now",
    "exposed": "rotate, revoke, remove",
    "unclassified": "treat as a vulnerability",
}

#: Evidence rank of an environment, weakest first. ``code`` is a proof with no deployment.
TIERS = ("code", "local", "dev", "staging", "production")
LIVE_TIERS = ("local", "dev", "staging", "production")

# CWEs whose finding is a value an attacker gains by reading the artifact.
_EXISTENCE_CWES = frozenset({"CWE-798", "CWE-259", "CWE-321", "CWE-312", "CWE-532", "CWE-540"})
_MAX_GATES = 12
_MAX_TEXT = 300


def _text(value: Any) -> str:
    return str(value or "").strip()[:_MAX_TEXT]


# --- facets -------------------------------------------------------------------


def _validate_gates(raw: Any, errors: list[str]) -> list[dict[str, str]]:
    if raw in (None, ""):
        return []
    if not isinstance(raw, list):
        errors.append("facets.gates must be a list of objects")
        return []
    gates: list[dict[str, str]] = []
    for item in raw[:_MAX_GATES]:
        if not isinstance(item, dict) or not _text(item.get("name")):
            errors.append("each gate needs a 'name' (the flag, route, middleware or boundary)")
            continue
        state = _text(item.get("state")).lower() or "unknown"
        gate_kind = _text(item.get("kind")).lower() or "other"
        basis = _text(item.get("verified_by")).lower() or "static_trace"
        if state not in GATE_STATES:
            errors.append(f"gate {item['name']!r}: state must be one of {list(GATE_STATES)}")
            continue
        if gate_kind not in GATE_KINDS:
            gate_kind = "other"
        if basis not in BASES:
            errors.append(f"gate {item['name']!r}: verified_by must be one of {list(BASES)}")
            continue
        gate = {
            "kind": gate_kind,
            "name": _text(item["name"]),
            "state": state,
            "verified_by": basis,
        }
        for key in ("source", "environment"):
            if _text(item.get(key)):
                gate[key] = _text(item[key])
        if state == "closed" and "source" not in gate:
            errors.append(
                f"gate {gate['name']!r} is closed: give 'source' (file:line, or the deployment "
                "model entry) showing where it is closed"
            )
            continue
        gates.append(gate)
    return gates


def validate_facets(  # noqa: PLR0912
    raw: Any,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Normalize the ``facets`` an agent or validator supplies.

    Returns ``(facets, errors)``. ``None`` facets with no errors means none were given.
    A non-perimeter precondition is a claim that the weakness is *not* exploitable,
    the costly direction to be wrong in, so it needs positive evidence: a closed
    gate with its source, or the named place the data comes from.
    """
    if raw in (None, "", {}):
        return None, []
    if not isinstance(raw, dict):
        return None, ["facets must be an object"]
    errors: list[str] = []
    facets: dict[str, Any] = {}
    for key, allowed in (
        ("input_control", INPUT_CONTROL),
        ("exposure", EXPOSURE),
        ("precondition", PRECONDITIONS),
        ("basis", BASES),
    ):
        value = _text(raw.get(key)).lower()
        if not value:
            continue
        if value not in allowed:
            errors.append(f"facets.{key} must be one of {list(allowed)}, not {value!r}")
        else:
            facets[key] = value
    for key in ("exposure_role", "input_source", "expectation"):
        if _text(raw.get(key)):
            facets[key] = _text(raw[key])
    if raw.get("existence") is True:
        facets["existence"] = True
    per_environment = raw.get("environments")
    if isinstance(per_environment, dict):
        # A flag can be off in production and on in staging: facets may differ per environment.
        overrides: dict[str, dict[str, str]] = {}
        for name, values in list(per_environment.items())[:8]:
            if not isinstance(values, dict):
                continue
            entry = {}
            for key, allowed in (
                ("input_control", INPUT_CONTROL),
                ("exposure", EXPOSURE),
                ("precondition", PRECONDITIONS),
            ):
                value = _text(values.get(key)).lower()
                if value and value not in allowed:
                    errors.append(
                        f"facets.environments.{name}.{key} must be one of {list(allowed)}"
                    )
                elif value:
                    entry[key] = value
            if entry:
                overrides[_text(name).lower()] = entry
        if overrides:
            facets["environments"] = overrides
    gates = _validate_gates(raw.get("gates"), errors)
    if gates:
        facets["gates"] = gates
    for key in ("grants", "requires"):
        values = raw.get(key)
        if isinstance(values, list) and values:
            facets[key] = [_text(v) for v in values[:10] if _text(v)]

    precondition = facets.get("precondition")
    if precondition and precondition != "perimeter":
        closed = any(g["state"] == "closed" for g in gates)
        if not closed and not facets.get("input_source"):
            errors.append(
                f"facets.precondition={precondition!r} says this is not exploitable today. "
                "That needs evidence: a gate with state 'closed' and its 'source', or "
                "'input_source' naming where the data comes from (file:line of the config "
                "read, the internal caller, the external service)."
            )
    if (
        precondition == "perimeter"
        and facets.get("input_control") in {"operator", "internal"}
        and not errors
    ):
        errors.append(
            "facets.precondition='perimeter' contradicts "
            f"input_control={facets['input_control']!r}: operator-supplied or in-process values "
            "are not attacker input. Use 'config' or 'inproc', or name the untrusted path."
        )
    return (facets or None), errors


def facets_of(report: dict[str, Any]) -> dict[str, Any]:
    """The finding's facets, mapping a report filed before facets existed.

    Stored data is never rewritten; the mapping runs when reading.
    """
    # An independent check outranks the filer's claim.
    recorded = report.get("facets_validator")
    if isinstance(recorded, dict) and recorded:
        return recorded
    stored = report.get("facets")
    # The validator found the weakness real and the attacker path not reached. With no
    # facets of its own, that still outranks a filer's unproven "perimeter".
    unreached = is_unreached(aggregate_verdicts(report.get("validation")))
    if isinstance(stored, dict) and stored:
        if unreached and stored.get("precondition") in (None, "perimeter"):
            return {**stored, "precondition": "none"}
        return stored
    reach = report.get("reachability")
    poc = (report.get("poc_verification") or {}).get("status")
    if reach == "not_demonstrated" or unreached:
        # The old "dormant": weakness shown, the named step of the path was not.
        return {
            "precondition": "none",
            "input_control": "unknown",
            "exposure": "unknown",
            "input_source": _text(report.get("reachability_gap")) or "attacker path not shown",
            "basis": "static_trace",
            "legacy": True,
        }
    if reach == "demonstrated" and poc == "verified":
        return {"precondition": "perimeter", "basis": "runtime", "legacy": True}
    return {}


def is_existence(report: dict[str, Any]) -> bool:
    """A value anyone holding the artifact already has: nothing to trigger."""
    facets = report.get("facets")
    if isinstance(facets, dict) and facets.get("existence") is True:
        return True
    return str(report.get("cwe") or "").strip().upper() in _EXISTENCE_CWES


# --- proofs -------------------------------------------------------------------


def proofs_of(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Per-environment proof entries; a pre-``proofs`` report yields its one PoC run."""
    stored = report.get("proofs")
    if isinstance(stored, list) and stored:
        return [p for p in stored if isinstance(p, dict)]
    poc = report.get("poc_verification")
    if isinstance(poc, dict) and poc.get("status"):
        return [
            {
                "environment": poc.get("environment") or "code",
                "result": proof_result(str(poc["status"])),
                "status": poc["status"],
                "commit": poc.get("commit"),
                "position": poc.get("position"),
                "safety": poc.get("safety"),
            }
        ]
    return []


def proof_result(status: str) -> str:
    """Signed result of a PoC status. Only a clean run that did not fire is a negative."""
    if status == "verified":
        return "positive"
    if status == "not_reproduced":
        return "negative"
    return "not_attempted"  # errors, timeouts, unmet preconditions, not re-run


def positive_environments(report: dict[str, Any]) -> list[str]:
    """Environments with a positive proof from an attacker's position, strongest first."""
    found = {
        str(p.get("environment") or "code")
        for p in proofs_of(report)
        # A stale proof was made against code that has since changed: not proof of today's.
        if p.get("result") == "positive" and not p.get("privileged") and not p.get("stale")
    }
    return sorted(found, key=tier_rank, reverse=True)


def weakness_proven(report: dict[str, Any]) -> bool:
    """A PoC fired against current code, from any position.

    A privileged run proves the weakness but not attacker control, so it counts
    here and not in :func:`positive_environments`. A stale one counts nowhere.
    """
    return any(p.get("result") == "positive" and not p.get("stale") for p in proofs_of(report))


def tier_rank(tier: str) -> int:
    try:
        return TIERS.index(tier)
    except ValueError:
        return 1  # an unnamed live environment ranks as local


def add_proof(report: dict[str, Any], proof: dict[str, Any]) -> None:
    """Append a proof, replacing an earlier one for the same environment and commit.

    A negative never removes a positive from another environment or commit.
    """
    proofs = [p for p in (report.get("proofs") or []) if isinstance(p, dict)]
    key = (proof.get("environment"), proof.get("commit"))
    proofs = [p for p in proofs if (p.get("environment"), p.get("commit")) != key]
    proofs.append(proof)
    report["proofs"] = proofs
    report["proven_in"] = positive_environments(report)


# --- kind ---------------------------------------------------------------------


def _disputed(report: dict[str, Any]) -> bool:
    verdicts = aggregate_verdicts(report.get("validation"))
    return verdicts["verdict"] == "refuted" and verdicts["claim_correct"] != "yes"


def _facets_for(report: dict[str, Any], environment: str | None) -> dict[str, Any]:
    facets = facets_of(report)
    override = (facets.get("environments") or {}).get(environment) if environment else None
    return {**facets, **override} if isinstance(override, dict) else facets


def kind(report: dict[str, Any], environment: str | None = None) -> str | None:  # noqa: PLR0911
    """The finding's kind, overall or in one environment. ``None`` when the weakness is disputed.

    Overall is the worst across the environments the finding names. A positive
    proof from an attacker's position makes it a vulnerability there whatever a
    static judgement said.
    """
    if _disputed(report):
        return None
    if environment is None:
        environments = finding_environments(report)
        if len(environments) > 1:
            kinds = [kind(report, env) for env in environments]
            return next((k for k in _KIND_SEVERITY if k in kinds), "unclassified")
        environment = environments[0] if environments else None
    if report.get("finding_class") == "dependency_cve":
        return _component_kind(report, environment)
    proven = positive_environments(report)
    if environment in proven or (environment in (None, "code") and proven):
        return "vulnerability"
    facets = _facets_for(report, environment)
    precondition = facets.get("precondition")
    if precondition == "perimeter":
        return "vulnerability"
    if is_existence(report):
        return "exposed"
    if precondition in PRACTICE_ACTIONS:
        return "practice"
    return "unclassified"


def finding_environments(report: dict[str, Any]) -> list[str]:
    """Environments this finding has facts about, weakest first; ``["code"]`` when none."""
    facets = facets_of(report)
    named = set((facets.get("environments") or {}).keys())
    named.update(g["environment"] for g in facets.get("gates") or [] if g.get("environment"))
    named.update(str(p.get("environment")) for p in proofs_of(report) if p.get("environment"))
    return sorted(named, key=tier_rank) or ["code"]


def kind_matrix(report: dict[str, Any]) -> dict[str, str | None]:
    return {env: kind(report, env) for env in finding_environments(report)}


def action(report: dict[str, Any]) -> str:
    """What to do about it: one short phrase."""
    found = kind(report)
    if found == "practice":
        return PRACTICE_ACTIONS.get(str(facets_of(report).get("precondition")), "harden")
    return KIND_ACTIONS.get(found or "", "review")


def counts_toward_fail_on(report: dict[str, Any]) -> bool:
    """Practices and disputed findings do not fail a build by default; unknown does."""
    return kind(report) in {"vulnerability", "exposed", "unclassified"}


# --- dependency components (level 5) -----------------------------------------

COMPONENT_TIERS = (
    "present",
    "shipped",
    "imported",
    "symbol_called",
    "attacker_reachable",
    "proven",
)


def component_tier(report: dict[str, Any]) -> str:
    """How far a known-CVE dependency is shown to matter, from recorded facts."""
    meta = report.get("dependency_metadata") or {}
    stored = str(meta.get("component_reach") or "").strip().lower()
    if positive_environments(report):
        return "proven"
    if stored == "proven":
        stored = "attacker_reachable"  # a proof that is stale or privileged no longer stands
    if stored in COMPONENT_TIERS:
        return stored
    reach = str(meta.get("reachability") or "").strip().lower()
    if reach == "reachable":
        return "symbol_called"
    if str(meta.get("imported") or "").lower() in {"true", "yes"}:
        return "imported"
    return "present"


def _closed_gate(report: dict[str, Any], environment: str | None) -> bool:
    """A gate recorded closed for this environment, or closed everywhere (no environment)."""
    return any(
        gate.get("state") == "closed" and gate.get("environment") in (None, environment)
        for gate in facets_of(report).get("gates") or []
    )


def _component_kind(report: dict[str, Any], environment: str | None = None) -> str:
    tier = component_tier(report)
    # A proof from an attacker's position outranks any static judgement, where it was made.
    proven = positive_environments(report)
    if proven and (environment in (None, "code") or environment in proven):
        return "vulnerability"
    if COMPONENT_TIERS.index(tier) >= COMPONENT_TIERS.index("attacker_reachable"):
        # A closed configuration gate (level 4) caps the reach the component tier claims.
        return "practice" if _closed_gate(report, environment) else "vulnerability"
    meta = report.get("dependency_metadata") or {}
    reach = str(meta.get("reachability") or "").strip().lower()
    # "Not reachable" is a negative claim and was filed with evidence; without it, unknown.
    if reach in {"not_reachable", "not_applicable"} or tier in {"imported", "symbol_called"}:
        return "practice"
    return "unclassified"


# --- proof ceiling ------------------------------------------------------------

#: Proof levels, weakest first. The first three need no deployment.
PROOF_LEVELS = (
    "none",
    "inspection",
    "build_integrity",
    "isolation",
    "local",
    "dev",
    "staging",
    "production",
)


def proof_ceiling(report: dict[str, Any], reachable_tiers: list[str] | None = None) -> str:
    """The highest level this finding can meaningfully be proven at.

    From its shape, not from the tooling at hand. ``reachable_tiers`` are the
    environments the run can reach, which bounds an internal-only finding.
    """
    facets = facets_of(report)
    if is_existence(report) and facets.get("precondition") != "perimeter":
        return "inspection"
    if facets.get("precondition") == "build":
        return "build_integrity"
    found = kind(report)
    if found == "practice":
        return "isolation"
    if facets.get("exposure") == "internal_network":
        tiers = [t for t in (reachable_tiers or []) if t in LIVE_TIERS]
        return max(tiers, key=tier_rank) if tiers else "isolation"
    return "production"


def proof_achieved(report: dict[str, Any]) -> str:
    proven = positive_environments(report)
    if proven:
        return "isolation" if proven[0] == "code" else proven[0]
    if is_existence(report):
        return "inspection"
    return "none"


def proof_progress(
    report: dict[str, Any], reachable_tiers: list[str] | None = None
) -> dict[str, Any]:
    ceiling = proof_ceiling(report, reachable_tiers)
    achieved = proof_achieved(report)
    return {
        "achieved": achieved,
        "ceiling": ceiling,
        "at_ceiling": PROOF_LEVELS.index(achieved) >= PROOF_LEVELS.index(ceiling),
    }


# --- environment tiers --------------------------------------------------------

_LOCAL_HOSTS = frozenset({"localhost", "host.docker.internal"})
_LOCAL_TLDS = (".local", ".localhost", ".test", ".internal", ".lan")
_STAGING_RE = re.compile(r"(?:^|[^a-z0-9])(?:stage|staging|stg|preprod|pre-prod|uat)(?:$|[^a-z])")
_DEV_RE = re.compile(r"(?:^|[^a-z0-9])(?:dev|qa|test|sandbox|preview|pr-\d+|demo)(?:$|[^a-z])")


def infer_tier(target: str) -> str:
    """Guess a live target's tier from its address. First match wins.

    Guessing ``production`` too often only makes a run more careful, so that is
    the fallback. Reports print the tier as inferred, and restrictions are
    lifted only by a declaration.
    """
    raw = target.strip().lower()
    parts = urlsplit(raw if "://" in raw else f"//{raw}")
    host = parts.hostname or ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and (address.is_private or address.is_loopback):
        return "local"
    if host in _LOCAL_HOSTS or host.endswith(_LOCAL_TLDS) or "." not in host:
        return "local"
    labels = f"{host}{parts.path}"
    if _STAGING_RE.search(labels):
        return "staging"
    if _DEV_RE.search(labels):
        return "dev"
    return "production"


def summary(reports: list[dict[str, Any]]) -> dict[str, int]:
    """Findings per kind (``disputed`` for the ones a validator refuted outright)."""
    counts: dict[str, int] = {}
    for report in reports:
        found = kind(report) or "disputed"
        counts[found] = counts.get(found, 0) + 1
    return counts
