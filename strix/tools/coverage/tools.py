"""Per-run coverage ledger — mirrored to {state_dir}/coverage.json.

Findings answer "what did we find". Coverage answers "what did we look at,
and how did each one close" — the negative space a client report needs in
order to be trustworthy. Every agent records the surfaces it reviewed; the
root agent reconciles them at the end of the scan.

Entries here are **agent-reported**: an agent's own account of what it
assessed. ``strix.report.coverage`` pairs them with machine-observed facts
(which agents ran, which skills they carried, how the run terminated) and
labels the provenance of each, so a reader can tell a self-report from an
observation. The runtime mirror under ``{state_dir}`` exists for resume; the
client-facing artifact is ``{run_dir}/coverage.json``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import tempfile
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.report.secrets import scrub


logger = logging.getLogger(__name__)


_coverage_storage: dict[str, dict[str, Any]] = {}
_coverage_lock = threading.RLock()
_coverage_path: Path | None = None
_ENTRY_ID_GENERATION_ATTEMPTS = 1024
_EVIDENCE_PREVIEW_CHARS = 240

VALID_OUTCOMES: tuple[str, ...] = (
    "reported",
    "no_issue_found",
    "ruled_out",
    "not_applicable",
    "needs_follow_up",
    "blocked",
)

_OUTCOMES_REQUIRING_EVIDENCE = frozenset(
    {"ruled_out", "not_applicable", "needs_follow_up", "blocked"}
)
#: ``blocked`` closes a row without a result, so it must say what stops the test.
_MIN_BLOCKED_EVIDENCE_CHARS = 40

#: Outcomes that claim a surface is clean. On a surface naming several
#: operations they must say which operations were actually exercised.
_CLEARING_OUTCOMES = frozenset({"ruled_out", "no_issue_found"})

#: Words that make a surface a group of operations rather than one.
_GROUP_WORDS = re.compile(
    r"\b(resolvers|mutations|queries|endpoints|routes|handlers|views|operations|"
    r"tools|webhooks|workflows|all)\b|\*",
    re.IGNORECASE,
)
_ITEM_SEPARATORS = re.compile(r"\s*(?:,|;|\+|&|\band\b)\s*", re.IGNORECASE)


def is_grouped_surface(surface: str) -> bool:
    """True when ``surface`` names several operations, or a class of them.

    One example tested cannot clear its siblings: a resolver group marked
    ``ruled_out`` after one probe hides every unprobed resolver in it.
    """
    if _GROUP_WORDS.search(surface):
        return True
    items = [i for i in _ITEM_SEPARATORS.split(surface) if i.strip()]
    return len(items) >= 2


def _parse_operations(operations: str | list[str] | None) -> list[str]:
    if not operations:
        return []
    raw = operations if isinstance(operations, list) else re.split(r"[\n,]", operations)
    seen: list[str] = []
    for item in raw:
        name = str(item).strip()
        if name and name not in seen:
            seen.append(name)
    return seen


def _identity_errors(identities: list[str], agent_id: str | None) -> list[str]:
    """Why ``identities`` cannot go on a row: undeclared, or never leased by the caller."""
    from strix.tools.resources import registry  # noqa: PLC0415

    if not identities:
        return []
    unknown = [n for n in identities if registry.identity(n) is None]
    if unknown:
        return [
            f"identities: {', '.join(unknown)} not declared for this run (list_resources "
            "shows the identities). Name only the accounts the test was run as."
        ]
    unheld = [n for n in identities if agent_id and not registry.has_used(agent_id, n)]
    if unheld:
        return [
            f"identities: you have not held a lease on {', '.join(unheld)} in this run, so "
            "this entry cannot say the test was run as it. Lease every identity the test "
            "needs in one acquire_resources call, run it, then record."
        ]
    return []


def _parse_identities(identities: list[str] | None) -> list[str]:
    return list(dict.fromkeys(str(n).strip() for n in identities or [] if str(n).strip()))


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


def _generate_entry_id() -> str | None:
    """Allocate an unused entry id. Callers must already hold ``_coverage_lock``."""
    for _ in range(_ENTRY_ID_GENERATION_ATTEMPTS):
        entry_id = uuid.uuid4().hex[:6]
        if entry_id not in _coverage_storage:
            return entry_id
    return None


def hydrate_coverage_from_disk(state_dir: Path) -> None:
    global _coverage_path  # noqa: PLW0603
    _coverage_path = state_dir / "coverage.json"
    with _coverage_lock:
        _coverage_storage.clear()
        if not _coverage_path.exists():
            return
        try:
            data = json.loads(_coverage_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception(
                "coverage.json at %s is unreadable; starting with empty coverage",
                _coverage_path,
            )
            return
        if not isinstance(data, dict):
            return
        _coverage_storage.update(
            {
                eid: entry
                for eid, entry in data.items()
                if isinstance(eid, str) and isinstance(entry, dict)
            }
        )
        logger.info(
            "coverage hydrated from %s (%d entr(ies))",
            _coverage_path,
            len(_coverage_storage),
        )


def _persist_locked() -> None:
    """Mirror the ledger to disk. Callers must already hold ``_coverage_lock``.

    Serialization and the rename happen in one critical section. Releasing
    the lock in between would let a writer holding an older serialization win
    the rename and silently roll back a concurrent agent's entry, so the
    ledger would hydrate short on resume.
    """
    path = _coverage_path
    if path is None:
        return
    try:
        payload = scrub(json.dumps(_coverage_storage, ensure_ascii=False, default=str))
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp.write(payload)
            tmp_path = Path(tmp.name)
        tmp_path.replace(path)
    except Exception:
        logger.exception("coverage persist to %s failed", path)


def get_coverage_entries() -> list[dict[str, Any]]:
    """Return every coverage entry, newest last. Used by ``finish_scan``."""
    with _coverage_lock:
        entries = [{**entry, "entry_id": eid} for eid, entry in _coverage_storage.items()]
    entries.sort(key=lambda e: str(e.get("created_at", "")))
    return entries


def outcome_counts() -> dict[str, int]:
    """Count coverage entries per outcome, in the canonical outcome order."""
    counts: dict[str, int] = {}
    for entry in get_coverage_entries():
        outcome = str(entry.get("outcome", "")).lower()
        counts[outcome] = counts.get(outcome, 0) + 1
    return {o: counts[o] for o in VALID_OUTCOMES if o in counts}


def _validate(
    *, surface: str, risk_area: str, outcome: str, evidence: str, operations: list[str]
) -> tuple[str, list[str]]:
    errors: list[str] = []
    if not surface.strip():
        errors.append("surface cannot be empty - name the endpoint, route, file, or component")
    if not risk_area.strip():
        errors.append("risk_area cannot be empty - name what you were testing for")
    normalized = outcome.strip().lower().replace("-", "_").replace(" ", "_")
    if normalized not in VALID_OUTCOMES:
        errors.append(f"Invalid outcome: {outcome!r}. Must be one of: {list(VALID_OUTCOMES)}")
    elif normalized in _OUTCOMES_REQUIRING_EVIDENCE and not evidence.strip():
        errors.append(
            f"evidence is required for outcome '{normalized}' - name the specific control, "
            "the reason it does not apply, or what is still missing"
        )
    elif normalized == "blocked" and len(evidence.strip()) < _MIN_BLOCKED_EVIDENCE_CHARS:
        errors.append(
            "blocked needs evidence a reviewer can check: what you tried and what stops the "
            "test here (service unreachable, feature disabled in this deployment, out of "
            "scope, credentials unavailable). Work you did not get to is needs_follow_up"
        )
    if normalized in _CLEARING_OUTCOMES and not operations and is_grouped_surface(surface):
        errors.append(
            f"'{surface.strip()}' names several operations, so '{normalized}' must list in "
            "`operations` each one you actually exercised. Record the ones you did not test "
            "as their own needs_follow_up entries; a sample does not clear its siblings."
        )
    return normalized, errors


SALVAGE_RISK_AREA = "unfiled evidence from a stopped agent"
_SALVAGE_EVIDENCE_CHARS = 2000
_WORD = re.compile(r"[a-z0-9]{3,}")
# Words too generic to tie a closure to a stopped agent's task.
_GENERIC_WORDS = frozenset(
    {"the", "and", "for", "with", "check", "test", "testing", "bypass", "review", "agent",
     "api", "endpoint", "endpoints", "issue", "issues", "vuln", "vulnerability", "security"}
)  # fmt: skip


def record_salvage(agent_id: str, agent_name: str, text: str) -> str | None:
    """Open a ``needs_follow_up`` row holding a stopped or stalled agent's last prose.

    It stays open until someone resolves it with ``update_coverage``, and while it
    is open, related surfaces cannot be cleared (see ``_salvage_block_locked``)."""
    result = _record_impl(
        surface=f"{agent_name} (agent {agent_id})",
        risk_area=SALVAGE_RISK_AREA,
        outcome="needs_follow_up",
        evidence=text[-_SALVAGE_EVIDENCE_CHARS:],
        agent_id=agent_id,
        agent_name=agent_name,
    )
    entry_id = result.get("entry_id") or result.get("existing_entry_id")
    if result.get("success") and entry_id:
        with _coverage_lock:
            _coverage_storage[entry_id]["salvage_of"] = agent_name
            _persist_locked()
    return entry_id


def _salvage_block_locked(
    normalized: str, text: str, *, own_id: str | None = None
) -> dict[str, Any] | None:
    """Refuse to clear a surface while a related stopped agent's evidence is unresolved.

    Related means the stopped agent's name shares a non-generic word with the
    surface, risk area or the caller's name."""
    # ponytail: word overlap on names; misses a replacement named with no shared
    # word. Link replacements to predecessors in the agent graph if that bites.
    if normalized not in _CLEARING_OUTCOMES:
        return None
    # Resolving a salvage row IS the action the gate wants; never gate one
    # salvage row on another. Two stopped agents sharing a word (Authz-Hunter /
    # Authz Sweep) would otherwise each block the other's ruled_out forever.
    if own_id is not None and _coverage_storage.get(own_id, {}).get("salvage_of"):
        return None
    words = set(_WORD.findall(text.lower())) - _GENERIC_WORDS
    for entry_id, entry in _coverage_storage.items():
        name = entry.get("salvage_of")
        if not name or entry_id == own_id or entry.get("outcome") != "needs_follow_up":
            continue
        if not words & set(_WORD.findall(str(name).lower())):
            continue
        preview = str(entry.get("evidence", ""))[-_EVIDENCE_PREVIEW_CHARS:]
        return {
            "success": False,
            "error": (
                f"Coverage entry {entry_id} holds unfiled evidence from stopped agent "
                f"'{name}', on what looks like this surface: ...{preview}\n"
                f"You cannot mark this '{normalized}' while that is unresolved. Read it with "
                "list_coverage, re-run the exact tests it describes, then resolve "
                f"{entry_id} with update_coverage: 'reported' once you file the finding, "
                "or 'ruled_out' naming why its evidence does not hold."
            ),
            "blocking_entry_id": entry_id,
        }
    return None


def _not_applicable_contradiction(outcome: str, risk_area: str) -> str | None:
    """Refuse a not_applicable the endpoint inventory contradicts (item 5b)."""
    if outcome != "not_applicable":
        return None
    from strix.report import endpoints as inventory  # noqa: PLC0415
    from strix.tools.endpoints.tools import get_endpoints  # noqa: PLC0415

    return inventory.not_applicable_contradiction(risk_area, get_endpoints())


_VULN_ID = re.compile(r"\bvuln-\d{3,}\b", re.IGNORECASE)
#: Evidence that the code is present but switched off or unreachable *here*.
_DEPLOYMENT_GATE = re.compile(
    r"challenge (?:is )?(?:disabled|not enabled)|isChallengeEnabled|disabledEnv|safetyMode"
    r"|(?:disabled|not enabled|switched off) (?:in|on|for) (?:this|the|docker|heroku)"
    r"|feature[- ]flag|behind a (?:feature |config(?:uration)? )?(?:flag|toggle)"
    r"|(?:backend|service|llm|model|ollama|dependency) (?:is |was )?(?:unreachable|down|not "
    r"(?:reachable|running|listening|configured)|offline)|ECONNREFUSED"
    r"|unless (?:the )?\S+(?: \S+){0,3} (?:is |are )?enabled",
    re.IGNORECASE,
)
_HARDCODED_KEY = re.compile(
    r"hard-?coded (?:\w+ )?(?:key|secret|salt|password)|(?:key|secret) (?:is )?hard-?coded"
    r"|(?:literal|static|constant) (?:hmac |signing |encryption )?key",
    re.IGNORECASE,
)
#: Where an empty trivy result can be trusted only with another version source.
_INDEPENDENT_VERSION_SOURCE = re.compile(
    r"trivy[- ]rootfs|rootfs|\bosv\b|ghsa|advisory database|npm audit (?:ran|reports|found)"
    r"|snyk|retire\.?js|node_modules/[\w@.-]+/package\.json",
    re.IGNORECASE,
)
#: A client-side (SPA) route named in a surface, e.g. ``SPA #/administration``.
_SPA_ROUTE = re.compile(r"#/[\w\-/:{}]*")
_SPA_BULK = 3
_WEAK_HASH_SURFACE = re.compile(r"md5|sha-?1", re.IGNORECASE)
#: Evidence that a weak hash protects passwords: a weakness whatever else it is used for.
_PASSWORD_HASHING = re.compile(
    r"password (?:hash|storage|stor)|(?:hash(?:es|ing)?|stores?|digests?) (?:the |user |of )*"
    r"passwords?|used for (?:user )?password|passwords? (?:are |is )?(?:hashed|stored)",
    re.IGNORECASE,
)
#: Evidence that a finding's stated mechanism is wrong.
_CORRECTION = re.compile(
    r"\bcorrected (?:mechanism|root cause|claim|premise)"
    r"|\b(?:claim|premise|mechanism|root cause|description)\b[^.]{0,80}?\b(?:is|was) "
    r"(?:wrong|incorrect|false|inaccurate|mistaken|refuted|overstated)|not dead code"
    r"|(?:actually|does in fact) (?:runs?|executes?|applies|fires)",
    re.IGNORECASE,
)
_CORRECTION_WINDOW = 400
_CI_RISK_WORDS = re.compile(r"ci ?/ ?cd|\bci\b|pipeline|github actions|workflow", re.IGNORECASE)


def _graphql_technique_pattern() -> re.Pattern[str]:
    from strix.report.coverage import GRAPHQL_ABUSE_TECHNIQUES  # noqa: PLC0415

    phrases = [p for ps in GRAPHQL_ABUSE_TECHNIQUES.values() for p in ps]
    return re.compile("|".join(re.escape(p) for p in phrases), re.IGNORECASE)


_GRAPHQL_TECHNIQUE = _graphql_technique_pattern()


def disputed_findings(evidence: str) -> list[str]:
    """Filed finding ids the evidence says are wrong (a correction word near the id)."""
    filed = _filed_report_ids() or set()
    found: list[str] = []
    for match in _VULN_ID.finditer(evidence):
        vid = match.group(0).lower()
        window = evidence[
            max(0, match.start() - _CORRECTION_WINDOW) : match.end() + _CORRECTION_WINDOW
        ]
        if vid in filed and vid not in found and _CORRECTION.search(window):
            found.append(vid)
    return found


def _flag_disputed(entry_id: str, evidence: str) -> list[str]:
    """Mark findings a coverage row corrects; the scan cannot finish until each is revised."""
    from strix.report.state import get_global_report_state  # noqa: PLC0415

    state = get_global_report_state()
    if state is None:
        return []
    ids = disputed_findings(evidence)
    for vid in ids:
        report_id = next(
            str(r["id"]) for r in state.vulnerability_reports if str(r.get("id")).lower() == vid
        )
        state.set_system_fields(
            report_id, {"premise_disputed": {"entry_id": entry_id, "evidence": evidence[:400]}}
        )
    return ids


def _dispute_note(ids: list[str]) -> dict[str, Any]:
    if not ids:
        return {}
    return {
        "findings_to_correct": ids,
        "correction_required": (
            f"This evidence says {', '.join(ids)} states the wrong mechanism. Revise each with "
            "update_vulnerability_report (or withdraw it) so the report does not carry the "
            "wrong claim; the scan cannot finish until you do."
        ),
    }


def _is_whitebox() -> bool:
    from strix.core.inputs import WHITEBOX_TARGET_TYPES  # noqa: PLC0415
    from strix.report.state import get_global_report_state  # noqa: PLC0415

    state = get_global_report_state()
    targets = (state.run_record.get("targets_info") if state else None) or []
    return any(isinstance(t, dict) and t.get("type") in WHITEBOX_TARGET_TYPES for t in targets)


def _filed_report_ids() -> set[str] | None:
    """Ids of filed findings, or None when no report state exists (tests, tools)."""
    from strix.report.state import get_global_report_state  # noqa: PLC0415

    state = get_global_report_state()
    if state is None:
        return None
    return {str(r.get("id")).lower() for r in state.vulnerability_reports if r.get("id")}


def _closure_refusal(  # noqa: PLR0911, PLR0912
    normalized: str, surface: str, risk_area: str, evidence: str
) -> str | None:
    """Why this closure is refused, or ``None``. Each rule is a miss seen in a real run."""
    from strix.report import class_seeds  # noqa: PLC0415

    if normalized == "reported":
        filed = _filed_report_ids()
        cited = {m.lower() for m in _VULN_ID.findall(evidence)}
        if filed is not None and not cited & filed:
            return (
                "'reported' must name the finding that reports it: put its id (vuln-XXXX) in "
                "the evidence. "
                + (
                    f"{', '.join(sorted(cited))} is not a filed finding. "
                    if cited
                    else "No finding id was given. "
                )
                + "If you have not filed it yet, file it with create_vulnerability_report "
                "first, then record this row with the id it returns."
            )
        return None
    if normalized not in _CLEARING_OUTCOMES and normalized != "not_applicable":
        return None

    if normalized == "not_applicable" and _CI_RISK_WORDS.search(risk_area):
        workflows = [
            str(e.get("surface"))
            for e in _coverage_storage.values()
            if str(e.get("surface", "")).startswith(class_seeds.WORKFLOW_PREFIX)
        ]
        if workflows:
            return (
                f"The repository has {len(workflows)} CI workflow file(s) (e.g. "
                f"{workflows[0][len(class_seeds.WORKFLOW_PREFIX) :].strip()}), so CI/CD "
                "pipeline security cannot be not_applicable: what the runner is does not "
                "decide it. Resolve each 'ci workflow:' row with what you checked in that file."
            )
    spa_routes = _SPA_ROUTE.findall(surface)
    if spa_routes and normalized == "not_applicable":
        return (
            "A client-side route ships in the bundle, so it is not not_applicable. Open each "
            "view: what API calls it makes, what config, keys or credentials its component "
            "holds, what hidden feature it exposes. Record each route reported or ruled_out."
        )
    if normalized not in _CLEARING_OUTCOMES:
        return None
    if len(spa_routes) >= _SPA_BULK:
        return (
            f"This row clears {len(spa_routes)} client-side routes at once ({spa_routes[0]} ...). "
            "Each view holds its own component code and API calls (a hidden sandbox, a "
            "language file, a test login): record one row per route with what you saw there."
        )

    if (
        surface.startswith(class_seeds.MANIFEST_PREFIX)
        and class_seeds.NO_LOCKFILE_MARK in surface
        and not _INDEPENDENT_VERSION_SOURCE.search(evidence)
    ):
        return (
            "This manifest has no lockfile, so trivy fs resolved no versions for it: an empty "
            "trivy result is not evidence here. Check the installed versions (trivy-rootfs.json "
            "in /workspace/.source-aware/, or node_modules/<pkg>/package.json) against an "
            "advisory database (OSV/GHSA) and name that source in the evidence."
        )
    if surface.startswith(class_seeds.CRYPTO_PREFIX) and _HARDCODED_KEY.search(evidence):
        return (
            "The evidence says the key or secret is hard-coded. That is the cryptographic "
            "weakness, whatever the algorithm: anyone with the source can compute the value. "
            "File it (precondition: the attacker holds the source or a build) and record "
            "this row 'reported' with the finding id."
        )
    if (
        surface.startswith(class_seeds.CRYPTO_PREFIX)
        and _WEAK_HASH_SURFACE.search(surface)
        and _PASSWORD_HASHING.search(evidence)
    ):
        return (
            "The evidence says this MD5/SHA-1 sink hashes passwords. A fast unsalted hash over "
            "passwords is a cryptographic weakness by itself: a leaked hash (from any other "
            "finding) cracks in seconds. File it and record this row 'reported' with the id."
        )
    if (
        "graphql" in f"{surface} {risk_area}".lower()
        and _GRAPHQL_TECHNIQUE.search(risk_area)
        and _VULN_ID.search(evidence)
    ):
        return (
            "A GraphQL abuse technique must stand on its own test, not on another finding's "
            "claim: if the finding covers this technique, record 'reported' with its id; "
            "otherwise send the attack (deep nesting, duplicated fields, suggestions, spoofed "
            "operation names) and clear it on what the server did."
        )
    if _DEPLOYMENT_GATE.search(evidence) and _is_whitebox():
        return (
            "The evidence clears this because the code is switched off or its backend is "
            "unreachable in this deployment, not because the code is safe. In a white-box "
            "scan that is still a finding: file it as a practice (facets: precondition and "
            "the closed gate with its source, e.g. the flag's file:line) and record this row "
            "'reported'. If a control in the code itself makes it safe, clear it naming that "
            "control and not the deployment gate. If the test cannot be run here at all, "
            "record it 'blocked'."
        )
    return None


_PREMISE_WORD = re.compile(r"[a-z][a-z0-9_.\-]{2,}")
_PREMISE_GENERIC = frozenset(
    [
        "the",
        "and",
        "for",
        "with",
        "this",
        "that",
        "from",
        "not",
        "are",
        "was",
        "were",
        "has",
        "have",
        "but",
        "any",
        "all",
        "its",
        "into",
        "only",
        "also",
        "which",
        "when",
        "then",
        "than",
        "other",
        "same",
        "does",
        "each",
        "been",
        "there",
        "their",
        "what",
        "where",
        "would",
        "could",
        "should",
        "will",
        "can",
        "via",
        "one",
        "two",
        "get",
        "post",
        "put",
        "http",
        "https",
        "api",
        "rest",
        "json",
        "true",
        "false",
        "null",
        "user",
        "users",
        "request",
        "requests",
        "response",
        "returns",
        "returned",
        "endpoint",
        "live",
        "source",
        "code",
    ]
)
#: A shared word counts when at most this share of ledger rows use it (and at most 2 rows
#: on a small ledger), and a row is worth re-reading when it shares this many such words.
_PREMISE_RARE_SHARE = 0.05
_PREMISE_MIN_SHARED = 3
_PREMISE_LIMIT = 8


def _premise_words(text: str) -> set[str]:
    return {w.strip(".-") for w in _PREMISE_WORD.findall(text.lower())} - _PREMISE_GENERIC


def premise_candidates(text: str, *, exclude_id: str | None = None) -> list[dict[str, Any]]:
    """Cleared rows whose evidence talks about what a new finding talks about.

    A clearance can rest on a fact a later finding disproves: CSRF rows ruled out
    because "the server never issues a token cookie" sat beside a filed finding
    proving ``Set-Cookie: token`` live. Ranking by shared rare words is crude but
    found those rows in the top eight on real data.
    """
    # ponytail: IDF word overlap; an LLM premise check would be precise but costs a call.
    import math  # noqa: PLC0415

    finding = _premise_words(text)
    with _coverage_lock:
        entries = list(_coverage_storage.items())
    if not finding or not entries:
        return []
    bags = {
        eid: _premise_words(f"{e.get('surface', '')} {e.get('evidence', '')}") for eid, e in entries
    }
    df: dict[str, int] = {}
    for bag in bags.values():
        for word in bag:
            df[word] = df.get(word, 0) + 1
    total = len(entries)
    rare_limit = max(2, int(total * _PREMISE_RARE_SHARE))
    ranked: list[tuple[float, str, dict[str, Any]]] = []
    for eid, entry in entries:
        if entry.get("outcome") not in _CLEARING_OUTCOMES:
            continue
        surface = str(entry.get("surface", ""))
        if surface.startswith("Variant sweep for") or (
            exclude_id and exclude_id.lower() in f"{surface} {entry.get('evidence', '')}".lower()
        ):
            continue
        rare = [w for w in finding & bags[eid] if df.get(w, 0) <= rare_limit]
        if len(rare) >= _PREMISE_MIN_SHARED:
            ranked.append((sum(math.log(1 + total / df[w]) for w in rare), eid, entry))
    ranked.sort(key=lambda r: -r[0])
    return [
        {"entry_id": eid, "surface": e.get("surface"), "risk_area": e.get("risk_area")}
        for _score, eid, e in ranked[:_PREMISE_LIMIT]
    ]


def rows_citing(report_id: str) -> list[str]:
    """Ids of cleared rows whose evidence names ``report_id``."""
    needle = re.compile(rf"\b{re.escape(report_id)}\b", re.IGNORECASE)
    with _coverage_lock:
        return [
            eid
            for eid, e in _coverage_storage.items()
            if e.get("outcome") in _CLEARING_OUTCOMES and needle.search(str(e.get("evidence", "")))
        ]


def reopen_rows_citing(report_id: str, reason: str) -> list[str]:
    """Move every cleared row that leaned on ``report_id`` back to needs_follow_up.

    Called when the finding is refuted: whatever was cleared as "already covered
    by" or "because of" it no longer has a basis.
    """
    reopened: list[str] = []
    for eid in rows_citing(report_id):
        result = _update_impl(
            entry_id=eid,
            outcome="needs_follow_up",
            evidence=(
                f"Reopened by the system: this row's clearance cites {report_id}, which {reason}. "
                "Re-test the surface on its own evidence and close it again."
            ),
            agent_id=None,
            agent_name="system (premise recheck)",
        )
        if result.get("success"):
            reopened.append(eid)
    return reopened


def _endpoint_feedback(entry: dict[str, Any]) -> dict[str, Any]:
    """Which inventoried endpoints a row counts for, told to the agent as it records.

    The testing phase closes on the join between the ledger and the endpoint
    inventory, so a row that silently joins nothing is found out only at the
    gate, long after the agent has forgotten what it exercised.
    """
    # Imported here: the endpoint tools import this module.
    from strix.report import endpoints as inventory  # noqa: PLC0415
    from strix.tools.endpoints.tools import get_endpoints  # noqa: PLC0415

    found = get_endpoints()
    if not found:
        return {}
    linked = inventory.links(found, [entry])
    covered = [inventory.label(e) for e in inventory.live(found) if linked[str(e["id"])]]
    feedback: dict[str, Any] = {}
    if covered:
        feedback["endpoints_covered"] = covered[:50]
    hints = inventory.unlinked_hints(found, entry)
    named = [
        path
        for text in (str(entry.get("surface") or ""), *(entry.get("operations") or []))
        for _method, path in inventory.references(str(text))
    ]
    if named and not covered and not hints:
        hints.append(
            "This entry names no endpoint in the inventory. If it is an endpoint of the "
            "target, add it with record_endpoints (method, path, auth, inputs, outputs) so it "
            "is tested for the other risks too, and write the method with the path."
        )
    if hints:
        feedback["endpoint_hints"] = hints
    return feedback


def _duplicate_of_locked(surface: str, risk_area: str) -> tuple[str, dict[str, Any]] | None:
    """Find an existing row for this exact surface and risk area.

    Callers must already hold ``_coverage_lock``. The uniqueness check and the
    insertion that depends on it have to be one critical section: otherwise
    two agents recording the same surface concurrently both see "no
    duplicate", and the ledger ends up with exactly the parallel rows this
    rejection exists to prevent.
    """
    key = (surface.strip().lower(), risk_area.strip().lower())
    for entry_id, entry in _coverage_storage.items():
        existing = (
            str(entry.get("surface", "")).strip().lower(),
            str(entry.get("risk_area", "")).strip().lower(),
        )
        if existing == key:
            return entry_id, dict(entry)
    return None


def _record_impl(
    *,
    surface: str,
    risk_area: str,
    outcome: str,
    evidence: str,
    agent_id: str | None,
    agent_name: str | None,
    operations: list[str] | None = None,
    identities: list[str] | None = None,
) -> dict[str, Any]:
    ops = operations or []
    names = _parse_identities(identities)
    normalized, errors = _validate(
        surface=surface, risk_area=risk_area, outcome=outcome, evidence=evidence, operations=ops
    )
    errors.extend(_identity_errors(names, agent_id))
    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}
    contradiction = _not_applicable_contradiction(normalized, risk_area) or _closure_refusal(
        normalized, surface.strip(), risk_area, evidence
    )
    if contradiction is not None:
        return {"success": False, "error": contradiction}

    entry: dict[str, Any] = {
        "surface": surface.strip(),
        "risk_area": risk_area.strip(),
        "outcome": normalized,
        "created_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    if evidence.strip():
        entry["evidence"] = evidence.strip()
    if ops:
        entry["operations"] = ops
    if names:
        entry["identities"] = names
    if agent_id:
        entry["agent_id"] = agent_id
    if agent_name:
        entry["agent_name"] = agent_name

    with _coverage_lock:
        blocked = _salvage_block_locked(normalized, f"{surface} {risk_area} {agent_name or ''}")
        if blocked is not None:
            return blocked
        duplicate = _duplicate_of_locked(surface, risk_area)
        if duplicate is not None:
            existing_id, existing = duplicate
            owner = existing.get("agent_name") or "another agent"
            return {
                "success": False,
                "error": (
                    f"'{surface.strip()}' ({risk_area.strip()}) already has coverage entry "
                    f"{existing_id}, recorded by {owner} as "
                    f"'{existing.get('outcome', '')}'. Two rows for one surface leave the "
                    "report showing a stale conclusion beside its replacement. If your "
                    "review reached a different conclusion, move that entry with "
                    f"update_coverage(entry_id='{existing_id}', ...) and say in evidence "
                    "what changed. If you reviewed something genuinely different, name the "
                    "surface or risk area more precisely and record it again."
                ),
                "existing_entry_id": existing_id,
                "existing_outcome": existing.get("outcome", ""),
            }

        entry_id = _generate_entry_id()
        if entry_id is None:
            return {"success": False, "error": "Could not allocate a coverage entry id"}
        _coverage_storage[entry_id] = entry
        _persist_locked()
    logger.info(
        "Coverage recorded: id=%s outcome=%s surface=%s",
        entry_id,
        normalized,
        entry["surface"],
    )
    return {
        "success": True,
        "entry_id": entry_id,
        "outcome": normalized,
        "message": f"Coverage recorded for '{entry['surface']}' ({normalized})",
        **_endpoint_feedback(entry),
        **_dispute_note(_flag_disputed(entry_id, entry.get("evidence", ""))),
    }


def _update_impl(  # noqa: PLR0912
    *,
    entry_id: str,
    outcome: str,
    evidence: str,
    agent_id: str | None,
    agent_name: str | None,
    operations: list[str] | None = None,
    identities: list[str] | None = None,
) -> dict[str, Any]:
    key = (entry_id or "").strip()
    names = _parse_identities(identities)
    with _coverage_lock:
        existing = _coverage_storage.get(key)
        if existing is None:
            return {
                "success": False,
                "error": (
                    f"No coverage entry {entry_id!r}. Call list_coverage to find the "
                    "entry you mean - filter by surface if you only know the name."
                ),
            }
        surface = str(existing.get("surface", ""))
        risk_area = str(existing.get("risk_area", ""))
        # Operations named earlier still count: they were exercised either way.
        ops = operations or list(existing.get("operations") or [])
        normalized, errors = _validate(
            surface=surface, risk_area=risk_area, outcome=outcome, evidence=evidence, operations=ops
        )
        errors.extend(_identity_errors(names, agent_id))
        if errors:
            return {"success": False, "error": "Validation failed", "errors": errors}
        contradiction = _not_applicable_contradiction(normalized, risk_area) or (
            _closure_refusal(
                normalized, surface, risk_area, evidence or str(existing.get("evidence", ""))
            )
        )
        if contradiction is not None:
            return {"success": False, "error": contradiction}
        blocked = _salvage_block_locked(
            normalized, f"{surface} {risk_area} {agent_name or ''}", own_id=key
        )
        if blocked is not None:
            return blocked

        previous_outcome = str(existing.get("outcome", ""))
        superseded: dict[str, Any] = {
            "outcome": previous_outcome,
            "recorded_at": existing.get("created_at", ""),
        }
        if existing.get("evidence"):
            superseded["evidence"] = existing["evidence"]
        if existing.get("agent_name"):
            superseded["agent_name"] = existing["agent_name"]
        history = existing.get("history")
        existing["history"] = [*history, superseded] if isinstance(history, list) else [superseded]

        if existing.get("operations"):
            superseded["operations"] = existing["operations"]
        if existing.get("identities"):
            # Kept per revision: a pair counts only when one test used both identities.
            superseded["identities"] = existing["identities"]
        existing["outcome"] = normalized
        existing["updated_at"] = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        if evidence.strip():
            existing["evidence"] = evidence.strip()
        if ops:
            existing["operations"] = ops
        if names:
            existing["identities"] = names
        else:
            existing.pop("identities", None)
        if agent_id:
            existing["agent_id"] = agent_id
        if agent_name:
            existing["agent_name"] = agent_name
        _persist_locked()
    logger.info(
        "Coverage updated: id=%s %s -> %s surface=%s",
        key,
        previous_outcome,
        normalized,
        surface,
    )
    return {
        "success": True,
        "entry_id": key,
        "previous_outcome": previous_outcome,
        "outcome": normalized,
        "message": (
            f"'{surface}' ({risk_area}) moved from {previous_outcome} to {normalized}. "
            "The previous state is kept as history."
        ),
        **_endpoint_feedback({"surface": surface, "operations": ops}),
        **_dispute_note(_flag_disputed(key, evidence.strip())),
    }


def _list_impl(
    *, outcome: str | None, surface: str | None, caller_agent_id: str | None
) -> dict[str, Any]:
    normalized_outcome: str | None = None
    if outcome and outcome.strip():
        normalized_outcome = outcome.strip().lower().replace("-", "_").replace(" ", "_")
        if normalized_outcome not in VALID_OUTCOMES:
            return {
                "success": False,
                "error": f"Invalid outcome: {outcome!r}. Must be one of: {list(VALID_OUTCOMES)}",
            }

    entries: list[dict[str, Any]] = []
    for entry in get_coverage_entries():
        if normalized_outcome and entry.get("outcome") != normalized_outcome:
            continue
        if surface and surface.strip().lower() not in str(entry.get("surface", "")).lower():
            continue
        listing = {
            "entry_id": entry.get("entry_id"),
            "surface": entry.get("surface", ""),
            "risk_area": entry.get("risk_area", ""),
            "outcome": entry.get("outcome", ""),
            "created_at": entry.get("created_at", ""),
        }
        evidence = str(entry.get("evidence", ""))
        if evidence:
            listing["evidence"] = (
                f"{evidence[:_EVIDENCE_PREVIEW_CHARS].rstrip()}..."
                if len(evidence) > _EVIDENCE_PREVIEW_CHARS
                else evidence
            )
        if entry.get("operations"):
            listing["operations"] = entry["operations"]
        if entry.get("identities"):
            listing["identities"] = entry["identities"]
        agent_name = entry.get("agent_name")
        if agent_name:
            listing["agent_name"] = agent_name
        history = entry.get("history")
        if isinstance(history, list) and history:
            listing["previous_outcomes"] = [str(h.get("outcome", "")) for h in history]
        if caller_agent_id is not None and entry.get("agent_id") == caller_agent_id:
            listing["by_you"] = True
        entries.append(listing)

    return {
        "success": True,
        "entries": entries,
        "filtered_count": len(entries),
        "total_count": len(_coverage_storage),
        "outcome_counts": outcome_counts(),
    }


@function_tool(timeout=30)
async def record_coverage(
    ctx: RunContextWrapper,
    surface: str,
    risk_area: str,
    outcome: str,
    evidence: str = "",
    operations: str = "",
    identities: list[str] | None = None,
) -> str:
    """Record that you reviewed a surface, and how that review closed.

    A scan that only reports findings cannot answer the question every
    client asks: *what did you actually check?* This tool captures that
    negative space. Record an entry whenever you finish assessing a
    surface for a risk — including (especially including) when you found
    nothing.

    Record coverage as you go, not in a batch at the end. Entries are
    shared across every agent in the scan, and the root agent reconciles
    them into the final report.

    Coverage is not append-only bookkeeping: if this surface and risk
    already have an entry — yours or another agent's — this call is
    rejected and returns that entry's id, because two rows for one
    surface leave the report showing a stale conclusion next to its
    replacement. Call ``update_coverage`` on the id it hands you
    instead. Resolving somebody else's ``needs_follow_up`` is exactly
    that case.

    **Outcomes** (pick exactly one):

    - ``reported`` — you confirmed an issue and filed a report for it.
    - ``no_issue_found`` — you tested this properly and found nothing.
    - ``ruled_out`` — you had a specific candidate and disproved it. The
      ``evidence`` must name the control that makes it safe, at a
      location, and confirm it runs on every attacker-reachable path.
      "It looked fine" is not ``ruled_out``.
    - ``not_applicable`` — this risk cannot apply here (e.g. no XML
      parsing on a surface, so no XXE). Say why in ``evidence``.
    - ``needs_follow_up`` — plausible but unresolved: you could not
      confirm it and could not name a control that rules it out. This is
      a legitimate outcome. Use it rather than quietly dropping a
      candidate, and name the gap in ``evidence`` (missing credentials,
      service you could not start, unconfirmed reachability). It is open
      work: a deep scan cannot finish while one is open.
    - ``blocked`` — it cannot be tested in this environment: the service
      it needs is unreachable, the feature is disabled in this
      deployment, it is out of scope, or the credentials it needs do not
      exist. ``evidence`` says what you tried and what stops it. A
      reviewer reads every blocked row, so "not probed" or "covered by
      siblings" is not blocked; that is work still to do.

    Never use ``no_issue_found`` or ``ruled_out`` to close something you
    were simply unsure about — that is ``needs_follow_up``. Missing
    information is not proof of safety.

    Args:
        surface: What you reviewed — an endpoint, route, parameter,
            file, component, or host (e.g. ``"POST /api/orders/{id}"``,
            ``"src/auth/session.py"``, ``"admin dashboard"``). For an
            endpoint, write the method with the path: the entry is joined
            to the endpoint inventory on both, and ``/api/orders/{id}``
            alone does not say whether the ``PUT`` or the ``DELETE`` was
            tried. The response lists the endpoints the entry counts for.
        risk_area: What you were testing it for (e.g. ``"IDOR /
            object-level authorization"``, ``"SQL injection"``,
            ``"SSRF"``).
        outcome: One of ``reported`` / ``no_issue_found`` /
            ``ruled_out`` / ``not_applicable`` / ``needs_follow_up`` /
            ``blocked``.
        evidence: How you know. Required for ``ruled_out``,
            ``not_applicable``, ``needs_follow_up`` and ``blocked``; recommended
            otherwise. Keep it to a sentence or two — name the control,
            the test performed, or the missing piece.
        operations: Comma- or newline-separated operations you actually
            exercised (``updateTransactionSplit, bulkUpdateTransactions``,
            or ``PUT /api/Products/:id, DELETE /api/Products/:id``).
            Required to mark a surface that names several operations (a
            resolver group, "all webhooks", ``a + b``) ``ruled_out`` or
            ``no_issue_found``: one sample does not clear its siblings.
            Record the ones you did not test separately as
            ``needs_follow_up``.
        identities: For an access-control test in a run that declares test
            identities: the names of the identities the test was run as,
            e.g. ``["alice", "bob"]`` for alice's object requested as bob.
            You must have leased each. With several identities declared, an
            endpoint that requires sign-in has its access control checked
            only once an entry names both identities of a pair.
    """
    agent_id, agent_name = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _record_impl,
        surface=surface,
        risk_area=risk_area,
        outcome=outcome,
        evidence=evidence,
        agent_id=agent_id,
        agent_name=agent_name,
        operations=_parse_operations(operations),
        identities=identities,
    )
    if result.get("success"):
        # The caller just sent the surface and outcome; echoing them back only
        # fills its context. The id and the endpoint feedback are the news.
        result = {k: v for k, v in result.items() if k not in {"outcome", "message"}}
    return json.dumps(result, ensure_ascii=False, default=str)


@function_tool(timeout=30)
async def update_coverage(
    ctx: RunContextWrapper,
    entry_id: str,
    outcome: str,
    evidence: str = "",
    operations: str = "",
    identities: list[str] | None = None,
) -> str:
    """Change how an already-recorded surface closed.

    Coverage is shared across the whole agent tree, and a surface's
    state is not final when it is first written. Use this whenever
    later work changes the answer:

    - You picked up someone's ``needs_follow_up`` and resolved it —
      move it to ``reported``, ``ruled_out``, or ``no_issue_found``.
    - You had the credentials or running service the original agent
      lacked, and could finally test it properly.
    - You found the control that rules a candidate out, at a location,
      on every attacker-reachable path.
    - You went the other way: something recorded ``no_issue_found`` or
      ``ruled_out`` turns out to be exploitable, or the control you see
      does not cover the path you found. Move it back.

    The surface and risk area stay fixed — this is the same review,
    reaching a different conclusion. Do not record a fresh entry for a
    surface that already has one; that leaves a stale open item next to
    its own resolution. Find the id with ``list_coverage`` (filter by
    ``surface``), then update it.

    The previous outcome, evidence, and author are kept as history, so
    the ledger still shows that the surface was once open and who
    closed it.

    Args:
        entry_id: The id of the entry to update, from ``list_coverage``.
        outcome: The new outcome — ``reported`` / ``no_issue_found`` /
            ``ruled_out`` / ``not_applicable`` / ``needs_follow_up`` /
            ``blocked``.
        evidence: How you know, now. Required for ``ruled_out``,
            ``not_applicable``, ``needs_follow_up`` and ``blocked``. Say what
            changed, not just what you concluded — the reader needs to
            know why this closed differently the second time.
        operations: The operations you exercised, as for
            ``record_coverage``. Ones recorded earlier are kept.
        identities: The identities this test was run as, as for
            ``record_coverage``. Earlier revisions keep theirs in history,
            and a pair tested then still counts.
    """
    agent_id, agent_name = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _update_impl,
        entry_id=entry_id,
        outcome=outcome,
        evidence=evidence,
        agent_id=agent_id,
        agent_name=agent_name,
        operations=_parse_operations(operations),
        identities=identities,
    )
    return json.dumps(result, ensure_ascii=False, default=str)


def _compact_entry(entry: dict[str, Any]) -> str:
    """One listing row as text: every field but ``created_at``, without the JSON keys."""
    parts = [
        f"{entry['entry_id']} {entry['outcome']}",
        entry["surface"],
        entry["risk_area"],
    ]
    if entry.get("operations"):
        parts.append("ops: " + ", ".join(map(str, entry["operations"])))
    if entry.get("identities"):
        parts.append("as: " + "+".join(map(str, entry["identities"])))
    if entry.get("agent_name") or entry.get("by_you"):
        who = entry.get("agent_name") or "you"
        parts.append(f"by {who}" + (" (you)" if entry.get("by_you") and who != "you" else ""))
    if entry.get("previous_outcomes"):
        parts.append("was: " + ", ".join(entry["previous_outcomes"]))
    line = " | ".join(parts)
    return f"{line}\n  {entry['evidence']}" if entry.get("evidence") else line


@function_tool(timeout=30)
async def list_coverage(
    ctx: RunContextWrapper,
    outcome: str | None = None,
    surface: str | None = None,
) -> str:
    """List coverage entries recorded so far in this scan.

    **For the orchestrator / root agent.** Use it to see which surfaces
    have been assessed, spot gaps before finishing, and pull the
    unresolved ``needs_follow_up`` rows into the final report. Leaf
    agents should record their own coverage and get on with testing.

    Returns each entry as one text row, ``entry_id outcome | surface |
    risk_area | ops | by agent | was: earlier outcomes``, with its evidence
    preview on the next line, plus ``outcome_counts`` across the whole scan.

    Args:
        outcome: Optional filter — one of ``reported`` /
            ``no_issue_found`` / ``ruled_out`` / ``not_applicable`` /
            ``needs_follow_up`` / ``blocked``. Filter on ``needs_follow_up`` before
            finishing the scan to see what is still open.
        surface: Optional case-insensitive substring filter on the
            surface name.
    """
    caller_agent_id, _ = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _list_impl, outcome=outcome, surface=surface, caller_agent_id=caller_agent_id
    )
    if result.get("success"):
        result["entries"] = [_compact_entry(entry) for entry in result["entries"]]
    return json.dumps(result, ensure_ascii=False, default=str)
