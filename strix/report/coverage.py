"""``coverage.json`` — the negative space of a scan, with provenance.

A findings list answers "what is wrong". It cannot answer "what did you
check", and in a compliance context that second question is the one that
decides whether a clean result means anything: an auditor reading zero SQL
injection findings cannot tell "tested fourteen endpoints, all parameterized"
apart from "never looked".

This module assembles the artifact that answers it. Two kinds of statement go
in, and they are kept apart on purpose:

- ``agent_reported`` — the coverage ledger (:mod:`strix.tools.coverage.tools`).
  Rich and specific, but it is an agent's account of its own work.
- ``machine_observed`` — facts the runtime recorded regardless of what any
  agent claimed: which agents ran and how they terminated, which skills they
  carried, how many findings were filed, whether the run finished or was cut
  short.

A coverage claim is an attestation, so conflating the two would be the worst
possible failure: a hallucinated "tested and clean" is strictly less honest
than no coverage record at all. Every entry therefore carries its ``source``,
and machine-observed facts contradict rather than confirm — an agent that
carried the ``sql_injection`` skill and recorded nothing about SQL injection
shows up under ``gaps``, and a run that hit its budget ceiling is stamped
``complete: false`` no matter how tidy the ledger looks.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.report.writer import atomic_write_text
from strix.skills import get_available_skills


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

COVERAGE_FILENAME = "coverage.json"
COVERAGE_SCHEMA_VERSION = 1

#: Ledger outcomes rendered for a reader who has never seen our enum.
OUTCOME_LABELS: dict[str, str] = {
    "reported": "Finding reported",
    "no_issue_found": "No issue identified",
    "ruled_out": "Ruled out",
    "not_applicable": "Not applicable",
    "needs_follow_up": "Requires further review",
    "blocked": "Could not be tested here",
}

#: Statuses that mean the agent stopped early rather than finishing its task.
_INCOMPLETE_AGENT_STATUSES = frozenset({"crashed", "stopped", "running", "waiting"})

#: Run statuses that mean the scan itself did not run to completion.
_INCOMPLETE_RUN_STATUSES = frozenset({"failed", "interrupted", "stopped", "running"})

#: Only this skill category names a vulnerability class. ``tooling`` and
#: ``reconnaissance`` skills describe how an agent works, not what it hunts,
#: so holding one implies no coverage obligation.
_RISK_SKILL_CATEGORY = "vulnerabilities"


#: Single source of truth for the vulnerability classes the coverage layer
#: knows about. One row per class; ``CORE_WEB_CLASSES`` and ``_SKILL_PHRASINGS``
#: below are derived from it, so adding or regrading a class is a one-line edit.
#:
#: To add a vulnerability class:
#:   1. add a row here, and
#:   2. create ``skills/vulnerabilities/<name>.md`` (auto-discovered by glob).
#: Set ``core=True`` to make the testing-phase gate force a positive
#: disposition for it on standard/deep scans — a dispatched hunter, or a
#: ``record_coverage(not_applicable, reason)`` row. Core classes are also
#: enumerated for the planner in ``skills/coordination/root_agent.md``; keep
#: that prose list in step when you add one. ``phrasings`` is how the class
#: legitimately appears in a ledger row: matching is textual (a skill's
#: filename is not how a pentester writes the class down — one carrying
#: ``path_traversal_lfi_rfi`` records "Path Traversal"), and a row matches when
#: it contains every word of *any one* phrasing. A class with no row here falls
#: back to its own name, matched strictly — never crashed on — but give it one,
#: because a false gap asserts something untrue in a report.
_VULN_CLASSES: dict[str, tuple[bool, tuple[str, ...]]] = {
    "agentic_system_security": (
        True,
        ("agentic", "agent tool", "mcp", "confused deputy", "tool invocation"),
    ),
    "argument_injection": (False, ("argument injection", "option injection", "argv")),
    "authentication_jwt": (True, ("authentication", "jwt", "session")),
    "broken_function_level_authorization": (
        True,
        ("function level authorization", "authorization", "access control", "privilege escalation"),
    ),
    "browser_security": (
        False,
        ("browser", "postmessage", "xs leak", "service worker", "cross origin state"),
    ),
    "business_logic": (True, ("business logic", "logic flaw")),
    "clickjacking": (True, ("clickjacking", "ui redress", "frame busting", "x frame options")),
    "client_side_controls": (
        True,
        (
            "client side control",
            "client side validation",
            "client side authorization",
            "dom based access",
            "hidden route",
            "spa route",
            "cookie tampering",
        ),
    ),
    "client_bundle_review": (
        True,
        (
            "client bundle",
            "source map",
            "exposed credential",
            "leaked api key",
            "hardcoded secret",
            "secret in bundle",
            "hidden asset",
        ),
    ),
    "ci_cd_pipeline_security": (
        False,
        (
            "ci cd",
            "github actions",
            "pipeline security",
            "workflow injection",
            "oidc trust",
            "deploy pipeline",
            "build provenance",
        ),
    ),
    "cors": (
        True,
        ("cors", "cross origin resource sharing", "access control allow origin"),
    ),
    "csrf": (True, ("csrf", "cross site request forgery")),
    "delegated_access": (
        True,
        (
            "impersonation",
            "impersonator",
            "delegated access",
            "support access",
            "access grant",
            "insider",
            "staff authorization",
            "admin authorization",
        ),
    ),
    "denial_of_service": (
        True,
        (
            "denial of service",
            "dos",
            "resource exhaustion",
            "uncontrolled resource",
            "complexity attack",
            "query cost",
            "query depth",
            "alias amplification",
            "batch amplification",
            "amplification",
            "unbounded",
            "redos",
            "decompression bomb",
        ),
    ),
    "graphql_authorization": (
        True,
        (
            "graphql",
            "graphql authorization",
            "graphql introspection",
            "graphql schema exposure",
            "graphql idor",
            "graphql mass assignment",
        ),
    ),
    "header_injection": (True, ("header injection", "host header", "crlf")),
    "http_request_smuggling": (True, ("request smuggling", "desync")),
    "idor": (True, ("idor", "object level authorization", "bola", "direct object reference")),
    "information_disclosure": (
        True,
        ("information disclosure", "information leak", "sensitive data", "data exposure"),
    ),
    "input_validation": (
        True,
        (
            "input validation",
            "constraint",
            "boundary value",
            "negative quantity",
            "missing field validation",
        ),
    ),
    "insecure_deserialization": (True, ("deserialization",)),
    "insecure_file_uploads": (True, ("file upload",)),
    "llm_prompt_injection": (True, ("prompt injection",)),
    "mobile_application_security": (
        False,
        ("mobile", "android", "ios", "deep link", "exported component", "intent"),
    ),
    "mass_assignment": (True, ("mass assignment", "parameter binding")),
    "nosql_injection": (True, ("nosql",)),
    "open_redirect": (True, ("redirect",)),
    "path_traversal_lfi_rfi": (
        True,
        ("path traversal", "directory traversal", "file inclusion", "lfi", "rfi"),
    ),
    "prototype_pollution": (True, ("prototype pollution",)),
    "query_language_injection": (
        True,
        (
            "query language injection",
            "expression injection",
            "filter injection",
            "selector injection",
            "jsonpath",
            "jmespath",
            "odata",
            "lucene",
            "ldap injection",
            "cypher injection",
            "xpath",
        ),
    ),
    "race_conditions": (True, ("race condition", "toctou")),
    "rce": (True, ("rce", "remote code execution", "code execution", "command injection")),
    "semantic_confusion": (
        False,
        ("semantic confusion", "parser differential", "normalization", "validator sink mismatch"),
    ),
    "sql_injection": (True, ("sql injection", "sqli")),
    "ssrf": (True, ("ssrf", "server side request forgery")),
    "ssti": (True, ("ssti", "template injection")),
    "subdomain_takeover": (False, ("subdomain takeover",)),
    "weak_password_detection": (True, ("password", "credential", "brute force")),
    "web3_smart_contracts": (
        False,
        ("web3", "smart contract", "nft", "blockchain", "wallet", "ethereum"),
    ),
    "cryptographic_weakness": (
        True,
        (
            "cryptograph",
            "weak hash",
            "md5",
            "sha1",
            "insecure random",
            "predictable token",
            "ecb mode",
            "weak cipher",
            "static iv",
            "hardcoded iv",
            "broken crypto",
        ),
    ),
    "vulnerable_components": (
        False,
        (
            "vulnerable component",
            "vulnerable dependency",
            "vulnerable library",
            "known cve",
            "outdated library",
            "outdated dependency",
            "supply chain",
            "typosquat",
            "dependency confusion",
            "malicious package",
        ),
    ),
    "web_cache_deception": (
        True,
        ("web cache deception", "cache deception", "path confusion"),
    ),
    "web_cache_poisoning": (
        True,
        ("web cache poisoning", "cache poisoning", "unkeyed header", "unkeyed input"),
    ),
    "xss": (True, ("xss", "cross site scripting", "script injection")),
    "xxe": (True, ("xxe", "xml external entity", "xml entity")),
}

#: Web classes a standard/deep assessment must positively disposition — the
#: denominator ``skill_coverage_gaps`` lacks (it only sees a class an agent
#: actually carried, so a class that never got an agent is invisible to it).
#: Derived from the registry: near-universal web classes plus the high-impact
#: file-processing ones (xxe, deserialization, uploads/zip-slip) and the
#: client-side/SPA surface. The gate forces *a disposition*, never a
#: destructive PoC — safe-oracle methodology (OAST / sleep / canary before any
#: destructive payload) lives in the skills.
CORE_WEB_CLASSES: frozenset[str] = frozenset(
    name for name, (core, _phrasings) in _VULN_CLASSES.items() if core
)

#: Classes that live only in source: a white-box scan must disposition them
#: too (``not_applicable`` when the repository has no such code), a black-box
#: scan cannot see them at all.
WHITEBOX_CORE_CLASSES: frozenset[str] = frozenset(
    {"ci_cd_pipeline_security", "mobile_application_security", "vulnerable_components"}
)


def core_classes_for(run_record: dict[str, Any] | None) -> frozenset[str]:
    """The classes the dispatch gate enforces for this run's targets."""
    # Imported here: strix.core.inputs pulls in the agent stack, which
    # strix.report must not load at import time.
    from strix.core.inputs import WHITEBOX_TARGET_TYPES  # noqa: PLC0415

    infos = (run_record or {}).get("targets_info") or []
    if any(isinstance(t, dict) and t.get("type") in WHITEBOX_TARGET_TYPES for t in infos):
        return CORE_WEB_CLASSES | WHITEBOX_CORE_CLASSES
    return CORE_WEB_CLASSES


#: How each vulnerability skill can legitimately appear in a ledger row,
#: derived from the registry above.
_SKILL_PHRASINGS: dict[str, tuple[str, ...]] = {
    name: phrasings for name, (_core, phrasings) in _VULN_CLASSES.items()
}

#: GraphQL-specific abuse techniques the class gate cannot see individually.
#: ``denial_of_service`` and ``graphql_authorization`` are both core, so the
#: dispatch gate forces *one* disposition for each class — but a scan that
#: filed a batching DoS and stopped has satisfied the DoS class without ever
#: trying the fragment-cycle or alias-amplification variants, and each of those
#: is a distinct control to probe (graphql-core's ``NoFragmentCyclesRule``,
#: field merging, directive limits). On a target that exposes a GraphQL surface
#: these are held to one disposition apiece, so a variant that does not apply
#: here (e.g. duplicates merged by the engine version in use) is recorded
#: ``ruled_out`` with its reason rather than skipped silently. Matching is
#: textual against ``risk_area``, exactly like ``_VULN_CLASSES``: a row covers a
#: technique when its risk area contains every word of any one phrasing.
GRAPHQL_ABUSE_TECHNIQUES: dict[str, tuple[str, ...]] = {
    "alias amplification": ("alias amplification", "alias abuse", "alias overload"),
    "field duplication": ("field duplication", "duplicate field", "duplicated field"),
    "fragment cycle": (
        "fragment cycle",
        "circular fragment",
        "recursive fragment",
        "fragment bomb",
    ),
    "query depth": ("query depth", "deep nesting", "nested query"),
    "batching": ("query batching", "batched query", "batch amplification"),
    "directive overload": ("directive overload", "duplicate directive", "repeated directive"),
    "field suggestion": ("field suggestion", "did you mean", "schema suggestion"),
    "operation name spoofing": (
        "operation name spoofing",
        "operation name deny",
        "spoofed operation name",
        "operationname spoofing",
    ),
    "audit log spoofing": ("log spoofing", "audit log forgery", "log injection"),
}


def read_agent_graph(state_dir: Path) -> dict[str, Any]:
    """Load the coordinator's snapshot, or ``{}`` when it isn't readable.

    The snapshot is the runtime's own record of the agent tree, written on
    every graph mutation. Reading it here (rather than holding a coordinator
    reference) keeps artifact assembly usable from a finished or resumed run,
    where the live coordinator is gone but the file is still on disk.
    """
    path = state_dir / "agents.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        logger.warning("agent graph snapshot at %s is unreadable", path, exc_info=True)
        return {}
    return data if isinstance(data, dict) else {}


def _normalized(text: str) -> str:
    """Lowercase *text* with punctuation flattened to spaces, for matching."""
    return "".join(char if char.isalnum() else " " for char in text.lower())


def _skill_leaf(skill: str) -> str:
    return skill.rsplit("/", maxsplit=1)[-1].strip().lower()


def _risk_skill_names() -> frozenset[str]:
    """Bare names of every skill that denotes a vulnerability class."""
    try:
        entries = get_available_skills().get(_RISK_SKILL_CATEGORY, [])
        return frozenset(entry["name"] for entry in entries if entry.get("name"))
    except OSError:
        logger.warning("could not enumerate skills for coverage gaps", exc_info=True)
        return frozenset()


#: Vulnerability-class skills one agent may be given, by scan mode. A hunter
#: handed more samples each class and closes the rest by analogy.
RISK_SKILL_LIMITS: dict[str, int] = {"deep": 2, "standard": 3}


def risk_skill_limit_error(skills: list[str], scan_mode: str) -> str | None:
    """Why ``skills`` is too wide for one agent in this scan mode, or ``None``."""
    limit = RISK_SKILL_LIMITS.get(scan_mode.lower())
    risk_skills = _risk_skill_names()
    held = [skill for skill in skills if _skill_leaf(skill) in risk_skills]
    if limit is None or len(held) <= limit:
        return None
    return (
        f"A {scan_mode.lower()} scan gives each agent at most {limit} vulnerability-class "
        f"skills; this one was given {len(held)} ({', '.join(held)}). An agent holding that "
        "many samples each class instead of hunting it. Split them across agents, pairing "
        "only classes that share a surface. Tooling, framework and technology skills do not "
        "count toward the limit."
    )


def agents_from_graph(graph: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten the coordinator snapshot into one record per agent."""
    statuses = graph.get("statuses")
    if not isinstance(statuses, dict):
        return []
    raw_names = graph.get("names")
    names: dict[str, Any] = raw_names if isinstance(raw_names, dict) else {}
    raw_metadata = graph.get("metadata")
    metadata: dict[str, Any] = raw_metadata if isinstance(raw_metadata, dict) else {}
    raw_parents = graph.get("parent_of")
    parents: dict[str, Any] = raw_parents if isinstance(raw_parents, dict) else {}
    # Only an unambiguous root earns the exemption below. A snapshot with no
    # parent links at all makes every agent look parentless, and excusing all
    # of them would silently delete the silent-agent check.
    parentless = [agent_id for agent_id in statuses if not parents.get(agent_id)]
    root_id = parentless[0] if len(parentless) == 1 else None

    agents: list[dict[str, Any]] = []
    for agent_id, status in statuses.items():
        raw_meta = metadata.get(agent_id)
        meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
        # Skills assigned at creation, then any the agent loaded for itself.
        skills: list[Any] = []
        for key in ("skills", "loaded_skills"):
            raw_skills = meta.get(key)
            skills.extend(s for s in (raw_skills if isinstance(raw_skills, list) else []))
        skills = list(dict.fromkeys(skills))
        agents.append(
            {
                "agent_id": agent_id,
                "agent_name": names.get(agent_id) or agent_id,
                "status": str(status),
                "skills": [str(skill) for skill in skills],
                "task": str(meta.get("task") or ""),
                "is_root": agent_id == root_id,
            }
        )
    agents.sort(key=lambda agent: str(agent["agent_name"]))
    return agents


def _skill_phrasings(skill: str) -> list[list[str]]:
    """Word lists that would each count as a ledger row naming *skill*."""
    phrasings = _SKILL_PHRASINGS.get(skill) or (skill,)
    return [terms for phrase in phrasings if (terms := _normalized(phrase).split())]


def _entry_is_about(entry: dict[str, Any], phrasings: list[list[str]]) -> bool:
    """True when a ledger row's risk area names any phrasing of a risk class.

    Only ``risk_area`` is read. A surface that happens to contain the word (a
    finding titled "... JWT auth bypass", a variant sweep quoting it) says the
    class came up, not that anyone tested for it.
    """
    haystack = _normalized(str(entry.get("risk_area", "")))
    return any(all(term in haystack for term in terms) for terms in phrasings)


def _carriers(agents: list[dict[str, Any]]) -> dict[str, set[str]]:
    """Agent ids per risk skill they were equipped with."""
    carriers: dict[str, set[str]] = {}
    for agent in agents:
        for skill in agent["skills"]:
            carriers.setdefault(_skill_leaf(skill), set()).add(str(agent.get("agent_id")))
    return carriers


def _dispositioned(skill: str, entries: list[dict[str, Any]], carrier_ids: set[str]) -> bool:
    """Whether the ledger accounts for a risk class.

    One of three rows does it: a ``not_applicable`` naming the class, with
    the reason it cannot apply; a row naming it recorded by an agent equipped
    with the class's skill; or one carried, unchanged, from an earlier run.
    A row from an agent that was never given the methodology does not: that
    is how a class gets marked clean by whoever happened to mention it.
    """
    phrasings = _skill_phrasings(skill)
    for entry in entries:
        if not _entry_is_about(entry, phrasings):
            continue
        carried = entry.get("carried_from")
        if (
            entry.get("outcome") == "not_applicable"
            or str(entry.get("agent_id")) in carrier_ids
            or (isinstance(carried, dict) and not carried.get("stale"))
        ):
            return True
    return False


def skill_coverage_gaps(
    entries: list[dict[str, Any]], agents: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Vulnerability classes an agent was equipped for but never recorded.

    A skill assigned to an agent is a declaration of intent that the runtime
    observed independently of anything the agent later said. When no ledger
    row mentions that class, the class is unaccounted for — which is a very
    different report line from "tested, nothing found".
    """
    risk_skills = _risk_skill_names()
    if not risk_skills:
        return []

    names = {str(agent.get("agent_id")): str(agent["agent_name"]) for agent in agents}
    gaps: list[dict[str, Any]] = []
    for skill, agent_ids in sorted(_carriers(agents).items()):
        if skill not in risk_skills or _dispositioned(skill, entries, agent_ids):
            continue
        gaps.append(
            {
                "kind": "unrecorded_risk_class",
                "risk_area": skill.replace("_", " "),
                "detail": (
                    f"Agent(s) {', '.join(sorted(names[i] for i in agent_ids))} were equipped "
                    f"with the '{skill}' skill, but none of them recorded a coverage entry "
                    "naming this class in its risk area. Treat it as unexamined, not as clean."
                ),
            }
        )
    return gaps


def dispatch_coverage_gaps(
    entries: list[dict[str, Any]],
    agents: list[dict[str, Any]],
    applicable: frozenset[str] = CORE_WEB_CLASSES,
) -> list[dict[str, Any]]:
    """Core risk classes that never got an agent *and* never got a ledger row.

    :func:`skill_coverage_gaps` catches a class an agent *carried* but never
    recorded. It cannot catch the more common and more damaging failure — a
    class that never got an agent at all — because nothing in the graph
    mentions it, so there is no carrier to notice the silence. This denominator
    does: for each class a competent web assessment must disposition, a gap is
    raised unless some ledger row is about it, or some agent carried its skill
    (that agent's silence is the other check's job, not this one's).

    The result is the dispatch-accountability signal the finish/phase gates
    use to refuse a scan that simply never looked at whole OWASP categories.
    """
    risk_skills = _risk_skill_names()
    carriers = _carriers(agents)
    gaps: list[dict[str, Any]] = []
    for skill in sorted(applicable):
        # Intersect with real skills so a renamed/removed skill never conjures
        # a phantom gap the agent has no way to close.
        if risk_skills and skill not in risk_skills:
            continue
        if skill in carriers or _dispositioned(skill, entries, set()):
            continue
        gaps.append(
            {
                "kind": "unattempted_risk_class",
                "risk_area": skill.replace("_", " "),
                "detail": (
                    f"'{skill.replace('_', ' ')}' is a core risk class, but no agent was "
                    "equipped for it and no coverage entry records it — it was never attempted. "
                    "Dispatch a hunter with the skill, or if it truly cannot apply here record "
                    "it not_applicable with a reason."
                ),
            }
        )
    return gaps


def _graphql_in_scope(
    entries: list[dict[str, Any]], endpoints: list[dict[str, Any]] | None
) -> bool:
    """Whether this run has a GraphQL surface worth the per-technique gate.

    True when an endpoint path/handler or any ledger row's surface or risk area
    names GraphQL. Entries alone suffice for the live gate (an agent that
    recorded a GraphQL row proves the surface exists); the written artifact
    also has the endpoint inventory to catch a surface nobody recorded yet.
    """
    for endpoint in endpoints or []:
        hay = _normalized(f"{endpoint.get('path', '')} {endpoint.get('handler', '')}")
        if "graphql" in hay:
            return True
    for entry in entries:
        hay = _normalized(f"{entry.get('surface', '')} {entry.get('risk_area', '')}")
        if "graphql" in hay:
            return True
    return False


def graphql_technique_gaps(
    entries: list[dict[str, Any]], endpoints: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    """GraphQL abuse techniques with no disposition, when a GraphQL surface exists.

    The class gate forces one disposition for ``denial_of_service`` and for
    ``graphql_authorization``; a single batching-DoS finding satisfies it while
    the fragment-cycle, alias- and field-duplication variants were never tried.
    Here each :data:`GRAPHQL_ABUSE_TECHNIQUES` entry is held to its own row, so
    a variant that cannot apply on this engine is recorded ``ruled_out`` rather
    than left as an invisible gap in the DoS class.
    """
    if not _graphql_in_scope(entries, endpoints):
        return []
    gaps: list[dict[str, Any]] = []
    for technique, phrasings in GRAPHQL_ABUSE_TECHNIQUES.items():
        matchers = [terms for phrase in phrasings if (terms := _normalized(phrase).split())]
        if any(_entry_is_about(entry, matchers) and entry.get("outcome") for entry in entries):
            continue
        gaps.append(
            {
                "kind": "unrecorded_graphql_technique",
                "risk_area": f"graphql {technique}",
                "detail": (
                    f"A GraphQL surface is in scope but no coverage entry dispositions the "
                    f"'{technique}' abuse technique. The denial-of-service/graphql class gate is "
                    "satisfied by one row and does not prove each variant was tried. Test it and "
                    f"record the result naming '{technique}' in risk_area, or if this engine "
                    "neutralizes it (e.g. duplicate fields merged, fragment cycles rejected by "
                    "validation) record it ruled_out with that reason."
                ),
            }
        )
    return gaps


def _silent_agent_gaps(
    entries: list[dict[str, Any]], agents: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Agents that ran and recorded nothing at all.

    The root agent is exempt while it has children: it delegates and
    reconciles rather than testing, so flagging it on every clean scan would
    put a permanent false line in the report and teach readers to skip the
    section. A root that ran alone tested alone, and is held to the rule.
    """
    recorded_ids = {str(entry.get("agent_id")) for entry in entries if entry.get("agent_id")}
    delegated = len(agents) > 1
    gaps: list[dict[str, Any]] = []
    for agent in agents:
        if agent["agent_id"] in recorded_ids or (agent["is_root"] and delegated):
            continue
        gaps.append(
            {
                "kind": "agent_recorded_no_coverage",
                "agent_name": agent["agent_name"],
                "detail": (
                    f"{agent['agent_name']} ran (status: {agent['status']}) without "
                    "recording any coverage. Whatever it examined is absent from this "
                    "record."
                ),
            }
        )
    return gaps


def _unresolved_gaps(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Ledger rows the agents left open, or closed as untestable here."""
    return [
        {
            "kind": entry["outcome"],
            "surface": entry.get("surface", ""),
            "risk_area": entry.get("risk_area", ""),
            "detail": str(entry.get("evidence") or "Left open without a stated reason."),
        }
        for entry in entries
        if entry.get("outcome") in {"needs_follow_up", "blocked"}
    ]


def _validator_rechecked_reach(report: dict[str, Any]) -> bool:
    """Whether a validator independently found the weakness real and not reached.

    A bare ``confirmed`` does not count: it agrees the weakness exists and says
    nothing about the claim that no attacker reaches it, which is the claim a
    practice rests on. (A validator that recorded facets has already taken the
    finding out of the sample.)
    """
    validation = report.get("validation") or {}
    verdicts = validation.get("validators")
    verdicts = verdicts if isinstance(verdicts, list) else [validation]
    return any(
        v.get("verdict") == "unreached"
        or (v.get("verdict") == "refuted" and v.get("claim_correct") == "yes")  # older records
        for v in verdicts
        if isinstance(v, dict)
    )


def _rechecked_by_another(report: dict[str, Any], entries: list[dict[str, Any]]) -> bool:
    """Whether a coverage row by an agent other than the filer names this finding's id."""
    finding_id = str(report.get("id") or "").lower()
    filer = str(report.get("agent_id") or report.get("agent_name") or "")
    if not finding_id:
        return False
    for entry in entries:
        author = str(entry.get("agent_id") or entry.get("agent_name") or "")
        text = " ".join(
            str(part)
            for part in (
                entry.get("surface"),
                entry.get("evidence"),
                *(entry.get("operations") or []),
            )
        ).lower()
        # Split on anything that cannot be part of an id, so vuln-0001 is not vuln-00010.
        tokens = "".join(c if c.isalnum() or c in "-_" else " " for c in text).split()
        if author and author != filer and finding_id in tokens:
            return True
    return False


def practice_recheck_gaps(
    reports: list[dict[str, Any]],
    entries: list[dict[str, Any]],
    *,
    scan_mode: str,
    sample: int = 3,
) -> list[dict[str, Any]]:
    """Findings classed as a practice that no second agent has re-checked. Pure.

    A practice is a negative claim about reach, the endpoint-negative of the
    findings list (:func:`strix.report.endpoints.negative_recheck_gaps`): a
    standard scan re-checks the first ``sample`` by id, a deep scan all of them,
    a quick scan none. Findings whose facets a validator confirmed are not
    candidates; one is re-checked once a validator found it real and unreached,
    or a coverage row by a different agent names its id. A validator's bare
    ``confirmed`` is not a re-check of reach.
    """
    from strix.report import evidence  # noqa: PLC0415

    mode = scan_mode.lower()
    if sample <= 0 or mode not in {"standard", "deep"}:
        return []
    practices = sorted(
        (r for r in reports if not r.get("facets_validator") and evidence.kind(r) == "practice"),
        key=lambda r: str(r.get("id") or ""),
    )
    chosen = practices if mode == "deep" else practices[:sample]
    return [
        {
            "kind": "practice_unrechecked",
            "finding_id": report.get("id"),
            "surface": f"{report.get('id')}: {report.get('title') or ''}".strip(": "),
            "risk_area": "practice classification (reach)",
            "detail": (
                f"Finding {report.get('id')} is classed as a practice (no attacker reaches "
                "it) on its filer's word alone. Have a different agent try to reach it and "
                "record a coverage entry naming the finding id."
            ),
        }
        for report in chosen
        if not _validator_rechecked_reach(report) and not _rechecked_by_another(report, entries)
    ]


def _practice_sample() -> int:
    from strix.config import load_settings  # noqa: PLC0415

    return int(load_settings().verification.practice_recheck_sample)


def _completeness(
    run_record: dict[str, Any],
    agents: list[dict[str, Any]],
    exit_reason: str | None,
) -> dict[str, Any]:
    """Whether this record can be read as a complete account of the scan.

    Any of these makes it partial, and the caveats say which: the run did not
    reach ``completed``, an agent was still live or died when the scan ended,
    or the run stopped for a reason other than the root agent deciding it was
    done (budget ceilings are the common case).
    """
    status = str(run_record.get("status") or "unknown")
    caveats: list[str] = []

    if status in _INCOMPLETE_RUN_STATUSES:
        caveats.append(
            f"The scan ended with status '{status}' rather than completing, so coverage "
            "reflects only the work finished before it stopped."
        )
    # The root is still running while finish_scan writes this record; that is the
    # scan finishing, not an agent that did not.
    finishing = exit_reason == "finished_by_tool"
    unfinished = [
        agent
        for agent in agents
        if agent["status"] in _INCOMPLETE_AGENT_STATUSES
        and not (finishing and agent.get("is_root") and agent["status"] in {"running", "waiting"})
    ]
    if unfinished:
        names = ", ".join(sorted(str(agent["agent_name"]) for agent in unfinished))
        caveats.append(
            f"{len(unfinished)} agent(s) did not finish cleanly ({names}); any surface they "
            "held is under-covered."
        )
    if exit_reason and exit_reason not in {"finished_by_tool", "completed"}:
        caveats.append(
            f"The run terminated via '{exit_reason}' rather than the root agent finishing, "
            "so remaining scope was not reached."
        )

    return {
        "complete": not caveats,
        "scan_status": status,
        "exit_reason": exit_reason,
        "caveats": caveats,
    }


def _outcome_counts(entries: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for entry in entries:
        outcome = str(entry.get("outcome", ""))
        counts[outcome] = counts.get(outcome, 0) + 1
    return {label: counts[label] for label in OUTCOME_LABELS if label in counts}


def build_coverage_document(
    *,
    run_record: dict[str, Any],
    entries: list[dict[str, Any]],
    agent_graph: dict[str, Any],
    vulnerability_reports: list[dict[str, Any]],
    exit_reason: str | None = None,
    endpoints: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble the ``coverage.json`` document."""
    from strix.report import endpoints as inventory  # noqa: PLC0415

    endpoints = endpoints or []
    agents = agents_from_graph(agent_graph)
    skills_exercised = sorted(
        {_skill_leaf(skill) for agent in agents for skill in agent["skills"] if skill}
    )

    ledger = [
        {
            "surface": entry.get("surface", ""),
            "risk_area": entry.get("risk_area", ""),
            "outcome": entry.get("outcome", ""),
            "outcome_label": OUTCOME_LABELS.get(str(entry.get("outcome", "")), ""),
            "evidence": entry.get("evidence", ""),
            **({"operations": entry["operations"]} if entry.get("operations") else {}),
            **({"identities": entry["identities"]} if entry.get("identities") else {}),
            "recorded_by": entry.get("agent_name", ""),
            "recorded_at": entry.get("created_at", ""),
            "updated_at": entry.get("updated_at", ""),
            "previous_outcomes": [
                str(previous.get("outcome", ""))
                for previous in entry.get("history", [])
                if isinstance(previous, dict)
            ],
            "source": "agent_reported",
        }
        for entry in entries
    ]

    gaps = [
        *_unresolved_gaps(entries),
        *dispatch_coverage_gaps(entries, agents, core_classes_for(run_record)),
        *graphql_technique_gaps(entries, endpoints),
        *skill_coverage_gaps(entries, agents),
        *_silent_agent_gaps(entries, agents),
        *inventory.endpoint_gaps(endpoints, entries),
        *practice_recheck_gaps(
            vulnerability_reports,
            entries,
            scan_mode=str(run_record.get("scan_mode") or ""),
            sample=_practice_sample(),
        ),
    ]

    return {
        "schema_version": COVERAGE_SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "run_id": run_record.get("run_id"),
        "run_name": run_record.get("run_name"),
        "scope": {
            "targets": run_record.get("targets_info") or [],
            "scan_mode": run_record.get("scan_mode"),
            "scope_mode": run_record.get("scope_mode"),
            "diff_scope": run_record.get("diff_scope"),
            "instruction": run_record.get("instruction") or "",
        },
        "summary": {
            "surfaces_reviewed": len(ledger),
            "outcomes": _outcome_counts(entries),
            "findings_filed": len(vulnerability_reports),
            "gaps": len(gaps),
            **({"endpoints": inventory.summary(endpoints, entries)} if endpoints else {}),
        },
        "machine_observed": {
            "agents": agents,
            "skills_exercised": skills_exercised,
            "findings_filed": len(vulnerability_reports),
            "source": "runtime",
        },
        "completeness": _completeness(run_record, agents, exit_reason),
        "entries": ledger,
        "gaps": gaps,
    }


def write_coverage(run_dir: Path, document: dict[str, Any]) -> Path:
    """Write ``coverage.json`` into the run directory and return its path."""
    path = run_dir / COVERAGE_FILENAME
    atomic_write_text(path, json.dumps(document, ensure_ascii=False, indent=2, default=str))
    logger.info(
        "Saved coverage record to: %s (%d surface(s), %d gap(s))",
        path,
        len(document.get("entries", [])),
        len(document.get("gaps", [])),
    )
    return path
