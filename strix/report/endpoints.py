"""The endpoint inventory: what the target exposes, and which of it was tested.

Coverage rows say what an agent looked at; nothing in them says what it never
looked at. The inventory is that denominator: one record per entry point
(method and path, with its auth requirement, inputs, outputs and handler),
built during recon, then joined to the coverage ledger so every endpoint shows
which risks it was tested for. An endpoint no coverage row names is a gap the
testing phase will not close over.

This module is the pure half: parsing, matching ledger rows to endpoints, the
gaps, and the ``endpoints.md`` knowledge document. The store and the agent
tools are in :mod:`strix.tools.endpoints.tools`.
"""

from __future__ import annotations

import functools
import json
import re
from typing import Any


HTTP_METHODS: tuple[str, ...] = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
#: Entry points that are not one HTTP method on one path. ``ANY`` is a route
#: answering every method; the rest name non-HTTP interfaces, with the
#: operation, command or topic name in ``path``.
OTHER_KINDS: tuple[str, ...] = ("ANY", "WS", "GRAPHQL", "RPC", "CLI", "EVENT", "SPA")
METHODS: frozenset[str] = frozenset(HTTP_METHODS) | frozenset(OTHER_KINDS)

ENDPOINTS_JSON = "endpoints.json"
ENDPOINTS_DOC = "endpoints.md"

#: Coverage outcome a scan records when the target has no interface to list.
INVENTORY_WAIVER_SURFACE = "endpoint inventory"

_FIELDS = ("auth", "inputs", "outputs", "handler", "notes")
_FIELD_CHARS = 600
_PARAM_SEGMENT = re.compile(r"^(?::.+|\{.*\}|<.*>|\[.*\]|\$\{.*\}|\*+)$")
_METHOD_ALT = "|".join((*HTTP_METHODS, "ANY", "WS"))
_PATH_CHARS = r"[\w:{}<>\[\]*.~%$@+=-]"
#: ``GET /a``, ``GET/POST /a``, ``PUT https://host/a``.
_METHOD_REF = re.compile(
    rf"\b((?:{_METHOD_ALT})(?:\s*[/,|&]\s*(?:{_METHOD_ALT}))*)\s+"
    rf"((?:https?://[^\s/]+)?#?/(?:{_PATH_CHARS}+/?)*)"
)
#: A bare path. The lookbehind keeps ``routes/login.ts`` from reading as ``/login.ts``.
_BARE_REF = re.compile(rf"(?<![\w./:-])((?:https?://[^\s/]+)?#?/(?:{_PATH_CHARS}+/?)*)")
#: How an access-control check appears in a row's risk area. A plain "auth"
#: is deliberately absent: "SQL injection / authentication bypass" is a test
#: of the injection, not of the endpoint's access control.
_ACCESS_CONTROL_TERMS: tuple[str, ...] = (
    "authorization",
    "authz",
    "authentication",
    "access control",
    "idor",
    "bola",
    "bfla",
    "object level",
    "function level",
    "privilege",
    "ownership",
    "permission",
    "tenant",
    "horizontal access",
    "vertical access",
    "unauthenticated access",
    "unauthorized access",
    "impersonat",
    "broken access",
    "rbac",
)
#: Attack classes whose presence means a row is about that attack, not about
#: the endpoint's access control — even when it also says "authentication
#: bypass" or "unauthorized". Keeps an injection row from passing as an authz
#: check (:func:`is_access_control_row`), and marks a write endpoint as having
#: had its input exercised (:func:`endpoint_gaps`, the mutation check).
_PAYLOAD_ATTACK_TERMS: tuple[str, ...] = (
    "sql injection",
    "sqli",
    "nosql",
    "injection",
    "cross site scripting",
    "xss",
    "ssrf",
    "server side request",
    "command injection",
    "rce",
    "remote code",
    "ssti",
    "template injection",
    "path traversal",
    "lfi",
    "xxe",
    "xml external",
    "deserialization",
    "open redirect",
    "prototype pollution",
    "mass assignment",
    "input validation",
    "business logic",
    "parameter",
    "payload",
    "fuzz",
    "boundary",
    "negative",
    "overflow",
    "malformed",
)
#: Methods that change state. A write endpoint needs its input exercised, not
#: only an access-control check.
_WRITE_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE", "ANY"})
#: Outcomes that assert a surface is clean, so a spot re-test of a sample is
#: worth the cost (:func:`negative_recheck_gaps`).
_CLEARED_OUTCOMES: frozenset[str] = frozenset({"no_issue_found", "ruled_out"})
#: A path segment that is an identifier value rather than a route word — so
#: observed traffic to ``/api/Products/42`` collapses onto one endpoint.
#: A long token needs a digit: ``authentication-details`` is a route word.
_ID_SEGMENT = re.compile(
    r"^(-?\d+(?:[.eE][+-]?\d+)?|[0-9a-f]{8,}|[0-9a-fA-F-]{16,}|(?=[A-Za-z_-]*\d)[A-Za-z0-9_-]{20,})$"
)
#: A segment carrying a test payload (an encoded byte, a quote, a traversal):
#: ``/rest/track-order/1%27%20%7c%7c...`` is the order route, not an endpoint.
#: A traversal or encoded-separator probe: not a route with a payload in it but an
#: attack on the file server, so it must not become an endpoint to test.
_PROBE_PATH = re.compile(r"\.\.|%2e|%2f|%5c|%00|/etc/(?:passwd|shadow|hosts)\b", re.IGNORECASE)
_PAYLOAD_SEGMENT = re.compile(r"%[0-9a-fA-F]{2}|\.\.|['\"<>;`\s]")


def _flat(text: str) -> str:
    return "".join(char if char.isalnum() else " " for char in text.lower())


def normalize_path(path: str) -> str:
    """``path`` without scheme, host, query string or trailing slash."""
    path = re.sub(r"^https?://[^/\s]+", "", path.strip())
    path = re.split(r"[?\s]", path, maxsplit=1)[0]
    if not path.startswith("#"):
        path = path.split("#", 1)[0]
    path = path.rstrip(".,;:)'\"`")
    if len(path) > 1:
        path = path.rstrip("/")
    return path


@functools.lru_cache(maxsize=16384)
def _segments(path: str) -> tuple[str, ...]:
    # Cached: links() asks for the same few thousand paths once per endpoint x row.
    return tuple(seg for seg in normalize_path(path).split("/") if seg)


def is_route(path: str) -> bool:
    """True for a URL path, false for an operation, command or topic name."""
    return path.strip().startswith(("/", "#/", "http://", "https://"))


def is_probe_path(path: str) -> bool:
    """True for an observed path that is a traversal probe, not a route."""
    return _PROBE_PATH.search(path.split("?", 1)[0]) is not None


def normalize_observed_path(path: str) -> str:
    """A route template for an observed concrete path.

    Observed traffic names a value (``/api/Products/42``); the inventory names
    a template (``/api/Products/:id``). Each segment that is plainly an id
    value — all digits, a UUID, a long hex or token — or carries a test
    payload becomes ``:id`` so they collapse onto one endpoint instead of
    flooding it with a row per id or per payload tried.
    """
    if not is_route(path):
        return path
    normal = normalize_path(path)
    prefix = "#" if normal.startswith("#") else ""
    segments = [seg for seg in normal.lstrip("#").split("/") if seg]
    rebuilt = "/".join(
        ":id" if _ID_SEGMENT.match(seg) or _PAYLOAD_SEGMENT.search(seg) else seg for seg in segments
    )
    return f"{prefix}/{rebuilt}"


def endpoint_key(method: str, path: str) -> str:
    """Identity of an endpoint: ``/users/:id`` and ``/users/{userId}`` are one."""
    if not is_route(path):
        return f"{method.upper()} {' '.join(_flat(path).split())}"
    canon = "/".join("{}" if _PARAM_SEGMENT.match(s) else s.lower() for s in _segments(path))
    return f"{method.upper()} /{canon}"


def _path_matches(template: str, concrete: str) -> bool:
    """Whether ``concrete`` (``/users/42`` or ``/users/{id}``) is the route ``template``."""
    want, got = _segments(template), _segments(concrete)
    if want and re.fullmatch(r"\*+", want[-1]) and len(got) >= len(want):
        got = got[: len(want)]
    if len(want) != len(got):
        return False
    return all(
        _PARAM_SEGMENT.match(w) is not None or w.lower() == g.lower()
        for w, g in zip(want, got, strict=True)
    )


AUTH_PARSED_UNKNOWN = "unknown"
_AUTH_NONE = re.compile(
    r"\b(none|public|anonymous|unauthenticated|unprotected|open|optional|"
    r"no[t ]+(?:auth\w*|login|required|protected)|without auth\w*)\b"
)
_AUTH_ROLE = re.compile(r"\broles?\s*[:=]?\s+([a-z][\w.-]*)|\b([a-z][\w.-]*)[- ]only\b")
_AUTH_ADMIN = re.compile(r"\b(admin\w*|superuser|super[- ]admin|root|staff)\b")
_AUTH_USER = re.compile(
    r"\b(user|users|bearer|session|login|logged|jwt|token|cookie|api[- _]?key|basic|oauth\w*|"
    r"authenticated|authentication|auth|required|sso|saml|mtls|signed)\b"
)
_AUTH_ROLE_NOISE = frozenset({"user", "users", "authenticated", "login", "logged", "read", "write"})
_AUTH_PARSED = re.compile(r"^(none|user|unknown|role:[\w.-]+)$")


def parse_auth(text: Any) -> str:
    """Parse the free-text ``auth`` field: ``none``, ``user``, ``role:<name>`` or ``unknown``.

    Agents write "bearer token", "admin only" or "public"; the join from a
    static candidate to an endpoint's exposure needs one of four values. An
    explicit "no auth" wins over a role named in passing ("none (should be
    admin)"), because the field records what the server requires today.
    """
    flat = " ".join(str(text or "").lower().split()).strip(" .-?")
    if not flat or flat in {"unknown", "n/a", "tbd"}:
        return AUTH_PARSED_UNKNOWN
    if _AUTH_NONE.search(flat):
        return "none"
    role = _AUTH_ROLE.search(flat)
    name = (role.group(1) or role.group(2)) if role else ""
    if name and name not in _AUTH_ROLE_NOISE:
        return f"role:{'admin' if name.startswith('admin') else name}"
    if _AUTH_ADMIN.search(flat):
        return "role:admin"
    if _AUTH_USER.search(flat):
        return "user"
    # The field may hold a bare role name ("accounting"); anything longer is prose.
    return f"role:{flat}" if re.fullmatch(r"[a-z][\w.-]*", flat) else AUTH_PARSED_UNKNOWN


def auth_parsed_of(endpoint: dict[str, Any]) -> str:
    """The endpoint's parsed auth; inventories written before the field existed are parsed here."""
    stored = str(endpoint.get("auth_parsed") or "")
    if _AUTH_PARSED.match(stored) and stored != AUTH_PARSED_UNKNOWN:
        return stored
    return parse_auth(endpoint.get("auth"))


def parse_endpoint_line(line: str) -> tuple[list[dict[str, Any]], str | None]:
    """Parse ``METHOD /path | auth | inputs | outputs | handler | notes``.

    Returns the endpoints the line names (``GET,POST /x`` is two) and an error
    when it names none.
    """
    text = line.strip().lstrip("-*").strip()
    if not text:
        return [], None
    head, *rest = (part.strip() for part in text.split("|", len(_FIELDS)))
    parts = head.split(None, 1)
    if len(parts) != 2:
        return [], f"{text[:80]!r}: expected 'METHOD /path | auth | inputs | outputs | ...'"
    methods = [m for m in re.split(r"[/,|&\s]+", parts[0].upper()) if m]
    unknown = [m for m in methods if m not in METHODS]
    if unknown or not methods:
        return [], (
            f"{text[:80]!r}: unknown method {', '.join(unknown) or parts[0]!r}. "
            f"Use one of {', '.join((*HTTP_METHODS, *OTHER_KINDS))}"
        )
    path = normalize_path(parts[1]) if is_route(parts[1]) else parts[1].strip()
    if not path:
        return [], f"{text[:80]!r}: the path is empty"
    fields = {
        name: value[:_FIELD_CHARS]
        for name, value in zip(_FIELDS, rest, strict=False)
        if value and value != "-"
    }
    return [{"method": method, "path": path, **fields} for method in methods], None


def references(text: str) -> list[tuple[str | None, str]]:
    """Every ``(method, path)`` a coverage surface or operation names.

    ``method`` is ``None`` for a path written without one.
    """
    refs: list[tuple[str | None, str]] = []
    spans: list[tuple[int, int]] = []
    for match in _METHOD_REF.finditer(text):
        spans.append(match.span(2))
        path = normalize_path(match.group(2))
        refs.extend((m, path) for m in re.split(r"[/,|&\s]+", match.group(1).upper()) if m)
    for match in _BARE_REF.finditer(text):
        if any(start <= match.start() < end for start, end in spans):
            continue
        path = normalize_path(match.group(1))
        if path and path != "/":
            refs.append((None, path))
    return refs


def live(endpoints: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Endpoints still in the inventory (not removed as mistaken)."""
    return [e for e in endpoints if not e.get("removed")]


def _row_texts(entry: dict[str, Any]) -> list[str]:
    operations = entry.get("operations")
    return [
        str(entry.get("surface") or ""),
        *(str(op) for op in (operations if isinstance(operations, list) else [])),
    ]


def links(
    endpoints: list[dict[str, Any]], entries: list[dict[str, Any]]
) -> dict[str, list[dict[str, Any]]]:
    """Coverage rows per endpoint id.

    A row covers an endpoint when its surface or one of its operations names
    the endpoint's method and path. A path written without a method covers an
    endpoint only when the inventory has no other method on that path: "looked
    at ``/api/Products/:id``" does not say the ``PUT`` was tried.
    """
    # Memoised on content: this is endpoints x rows (seconds on a 700-endpoint
    # scan) and every save of the run record asks again with the same inputs.
    key = hash(json.dumps([endpoints, entries], sort_keys=True, default=str))
    indexes = _links_memo.get(key)
    if indexes is None:
        indexes = _link_indexes(endpoints, entries)
        if len(_links_memo) >= _LINKS_MEMO_SIZE:
            _links_memo.pop(next(iter(_links_memo)))
        _links_memo[key] = indexes
    return {eid: [entries[i] for i in rows] for eid, rows in indexes.items()}


_LINKS_MEMO_SIZE = 8
_links_memo: dict[int, dict[str, list[int]]] = {}


def _link_indexes(
    endpoints: list[dict[str, Any]], entries: list[dict[str, Any]]
) -> dict[str, list[int]]:
    """:func:`links`, as positions in ``entries``."""
    inventory = live(endpoints)
    methods_on: dict[str, set[str]] = {}
    for endpoint in inventory:
        if is_route(endpoint["path"]):
            path_key = endpoint_key("", endpoint["path"])
            methods_on.setdefault(path_key, set()).add(endpoint["method"])

    routes = [e for e in inventory if is_route(e["path"])]
    linked: dict[str, list[int]] = {str(e["id"]): [] for e in inventory}
    for index, entry in enumerate(entries):
        texts = _row_texts(entry)
        flat = f" {' '.join(_flat(t) for t in texts)} "
        hits = {
            str(e["id"])
            for e in inventory
            if not is_route(e["path"]) and f" {' '.join(_flat(e['path']).split())} " in flat
        }
        for m, p in (ref for text in texts for ref in references(text)):
            matched = [
                e
                for e in routes
                if (
                    "ANY" in (m, e["method"])
                    or m == e["method"]
                    or (m is None and len(methods_on[endpoint_key("", e["path"])]) == 1)
                )
                and _path_matches(e["path"], p)
            ]
            # ``GET /metrics`` is the /metrics route, not also the ``/:id`` catch-all.
            fewest = min((_param_count(e["path"]) for e in matched), default=0)
            hits.update(str(e["id"]) for e in matched if _param_count(e["path"]) == fewest)
        for endpoint_id in hits:
            linked[endpoint_id].append(index)
    return linked


def _param_count(path: str) -> int:
    return sum(1 for seg in _segments(path) if _PARAM_SEGMENT.match(seg))


def _risk(entry: dict[str, Any]) -> str:
    return f" {' '.join(_flat(str(entry.get('risk_area') or '')).split())} "


def _names_any(risk: str, terms: tuple[str, ...]) -> bool:
    return any(f" {term}" in risk for term in terms)


def is_access_control_row(entry: dict[str, Any]) -> bool:
    """Whether a row's risk area is an authentication or authorization check.

    A row that also names a payload attack (injection, XSS, SSRF, …) is about
    that attack, not the endpoint's access control, even when it is phrased as
    an "authentication bypass". Those endpoints still need a real authz test.
    """
    risk = _risk(entry)
    return _names_any(risk, _ACCESS_CONTROL_TERMS) and not _names_any(risk, _PAYLOAD_ATTACK_TERMS)


def is_payload_row(entry: dict[str, Any]) -> bool:
    """Whether a row exercised the endpoint's input (a write's body/params)."""
    return _names_any(_risk(entry), _PAYLOAD_ATTACK_TERMS)


def label(endpoint: dict[str, Any]) -> str:
    return f"{endpoint['method']} {endpoint['path']}"


def unlinked_hints(endpoints: list[dict[str, Any]], entry: dict[str, Any]) -> list[str]:
    """Paths a row names without a method where the inventory has several.

    Returned to the agent at record time, so it can name what it exercised
    while it still remembers.
    """
    inventory = live(endpoints)
    hints: list[str] = []
    for method, path in (ref for text in _row_texts(entry) for ref in references(text)):
        if method is not None:
            continue
        found = sorted({e["method"] for e in inventory if _path_matches(e["path"], path)})
        if len(found) > 1:
            hints.append(
                f"{path} has {len(found)} methods in the endpoint inventory "
                f"({', '.join(found)}): this entry counts for none of them until "
                "`operations` names each one you exercised (e.g. 'PUT "
                f"{path}')."
            )
    return list(dict.fromkeys(hints))


#: What each gap kind means, for the endpoint it names.
_GAP_DETAIL: dict[str, str] = {
    "endpoint_untested": (
        "is in the endpoint inventory, but no coverage entry with a result names it: it was "
        "never tested (a needs_follow_up entry is work still to do, not a result)."
    ),
    "endpoint_access_control_unchecked": (
        "was tested, but no coverage entry records an authentication or authorization check on "
        "it (anonymous, as another user, as another user's object owner)."
    ),
    "endpoint_input_unchecked": (
        "changes state, but no coverage entry records its input being exercised — injection, "
        "malformed and boundary values, mass assignment, business-logic abuse. An access-"
        "control check alone does not clear a write endpoint."
    ),
}


def required_pairs() -> list[dict[str, Any]]:
    """The identity pairs this run must test access control across; ``[]`` for most runs.

    From the lease registry and the run's scan mode, so every caller of
    :func:`endpoint_gaps` agrees without passing them.
    """
    from strix.report.state import get_global_report_state  # noqa: PLC0415
    from strix.tools.resources import registry  # noqa: PLC0415

    record = getattr(get_global_report_state(), "run_record", None) or {}
    return registry.required_pairs(str(record.get("scan_mode") or ""))


def _identity_sets(row: dict[str, Any]) -> list[set[str]]:
    """The identities each revision of a row says it was tested as."""
    revisions = [row, *(h for h in row.get("history") or [] if isinstance(h, dict))]
    return [{str(n) for n in r.get("identities") or []} for r in revisions]


def missing_pairs(
    endpoint: dict[str, Any], rows: list[dict[str, Any]], pairs: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Required identity pairs no access-control row on this endpoint names. Pure.

    A public endpoint has nothing to tell two accounts apart. A ``blocked``
    access-control row closes the endpoint: it says why the pair cannot be used.
    """
    if not pairs or endpoint["method"] == "SPA" or auth_parsed_of(endpoint) == "none":
        return []
    checks = [r for r in rows if r.get("outcome") != "needs_follow_up" and is_access_control_row(r)]
    if any(r.get("outcome") == "blocked" for r in checks):
        return []
    tested = [names for row in checks for names in _identity_sets(row)]
    return [p for p in pairs if not any(set(p["identities"]) <= names for names in tested)]


def pair_label(pair: dict[str, Any]) -> str:
    return f"{'+'.join(pair['identities'])} ({pair['kind']})"


def marker_identities() -> set[str]:
    """Identities whose requests the proxy can attribute (a resource declares ``proxy_marker``)."""
    from strix.tools.resources import registry  # noqa: PLC0415

    return registry.marker_identities()


def one_sided_pairs(
    endpoint: dict[str, Any],
    rows: list[dict[str, Any]],
    pairs: list[dict[str, Any]],
    markers: set[str],
) -> list[dict[str, Any]]:
    """Pairs a row claims tested here, of which only one identity was seen sending. Pure.

    Only when both identities' resources declare a proxy marker, so traffic
    from either would have been attributed. A consistency note, not a gate: the
    other identity may have been tested with a handed-off session outside its
    browser, which carries no marker.
    """
    seen = {str(n) for n in endpoint.get("identities_seen") or []}
    if not seen or not markers:
        return []
    checks = [r for r in rows if r.get("outcome") != "needs_follow_up" and is_access_control_row(r)]
    tested = [names for row in checks for names in _identity_sets(row)]
    return [
        p
        for p in pairs
        if set(p["identities"]) <= markers
        and len(seen & set(p["identities"])) == 1
        and any(set(p["identities"]) <= names for names in tested)
    ]


def one_sided_note(endpoint: dict[str, Any], pairs: list[dict[str, Any]]) -> str:
    """The sentence for :func:`one_sided_pairs` results; ``""`` for none."""
    seen = {str(n) for n in endpoint.get("identities_seen") or []}
    parts = [
        f"{pair_label(p)}: only {next(n for n in p['identities'] if n in seen)} was seen, "
        f"not {next(n for n in p['identities'] if n not in seen)}"
        for p in pairs
    ]
    if not parts:
        return ""
    return (
        "A coverage entry names both identities of a pair, but the requests attributed to "
        "identities on this endpoint (proxy marker, `touched`) come from one of them "
        f"({'; '.join(parts)}). "
        "Both declare a proxy marker, so this is evidence only one actually sent a request."
    )


def _endpoint_gap_kinds(
    endpoint: dict[str, Any],
    rows: list[dict[str, Any]],
    pairs: list[dict[str, Any]] | None = None,
) -> list[str]:
    """The gap kinds open on one endpoint, in report order. Pure.

    A ``needs_follow_up`` row is not a result: "not probed, siblings cover it"
    must not pass for a test of the endpoint. A ``blocked`` row is one, the
    reason it cannot be tested here.
    """
    rows = [row for row in rows if row.get("outcome") != "needs_follow_up"]
    if not rows:
        return ["endpoint_untested"]
    # A client-side SPA route is a view, not a server surface: "was it looked
    # at" is the signal; its access control is tested through client_side_controls.
    if endpoint["method"] == "SPA":
        return []
    kinds: list[str] = []
    if not any(is_access_control_row(row) for row in rows) or missing_pairs(
        endpoint, rows, pairs or []
    ):
        kinds.append("endpoint_access_control_unchecked")
    if endpoint["method"] in _WRITE_METHODS and not any(is_payload_row(row) for row in rows):
        kinds.append("endpoint_input_unchecked")
    return kinds


def endpoint_gaps(
    endpoints: list[dict[str, Any]],
    entries: list[dict[str, Any]],
    pairs: list[dict[str, Any]] | None = None,
    markers: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Inventoried endpoints the ledger does not account for.

    ``endpoint_untested``: no coverage row names it at all.
    ``endpoint_access_control_unchecked``: rows name it, but none is an
    authentication or authorization check — the bug class that lives on one
    endpoint and that testing its siblings never finds.
    ``endpoint_input_unchecked``: a state-changing endpoint whose access
    control was checked but whose input never was (injection, validation,
    mass assignment, business logic).

    With identity ``pairs`` to test (default: :func:`required_pairs`), the
    access-control gap on an endpoint that requires sign-in also stays open
    until its access-control rows name both identities of every pair.

    Every gap on an endpoint also carries ``identity_evidence`` (and says so in
    its detail) when a row names a pair that only one identity was seen using
    (:func:`one_sided_pairs`). That opens no gap of its own.
    """
    pairs = required_pairs() if pairs is None else pairs
    markers = (marker_identities() if pairs else set()) if markers is None else markers
    linked = links(endpoints, entries)
    gaps: list[dict[str, Any]] = []
    for endpoint in live(endpoints):
        rows = linked[str(endpoint["id"])]
        for kind in _endpoint_gap_kinds(endpoint, rows, pairs):
            gap = {
                "kind": kind,
                "endpoint_id": endpoint["id"],
                "surface": label(endpoint),
                "detail": f"{label(endpoint)} {_GAP_DETAIL[kind]}",
            }
            missing = missing_pairs(endpoint, rows, pairs)
            if kind == "endpoint_access_control_unchecked" and missing:
                gap["missing_pairs"] = [pair_label(p) for p in missing]
                gap["detail"] += (
                    " This run declares several identities, so the check is per identity pair "
                    "and the entry names both (`identities`). Not yet tested as: "
                    f"{', '.join(gap['missing_pairs'])}."
                )
            if note := one_sided_note(endpoint, one_sided_pairs(endpoint, rows, pairs, markers)):
                gap["identity_evidence"] = note
                gap["detail"] += f" {note}"
            gaps.append(gap)
    return gaps


def _agents_on(entry: dict[str, Any]) -> set[str]:
    """Every agent that recorded or revised a row — its current and past authors."""
    agents = {str(entry.get("agent_id") or entry.get("agent_name") or "")}
    for past in entry.get("history") or []:
        if isinstance(past, dict):
            agents.add(str(past.get("agent_id") or past.get("agent_name") or ""))
    return {a for a in agents if a}


def is_independently_rechecked(entry: dict[str, Any]) -> bool:
    """Whether a second, different agent has re-tested this cleared row.

    A row carries its revision history, each revision attributed. A clean
    verdict confirmed by a different agent than first recorded it is the
    second opinion a filed finding gets automatically; one agent clearing its
    own surface is not.
    """
    return bool(entry.get("rechecked")) or len(_agents_on(entry)) >= 2


def negative_recheck_gaps(
    endpoints: list[dict[str, Any]],
    entries: list[dict[str, Any]],
    *,
    sample: int = 5,
    fraction: float = 0.2,
    cap: int = 25,
) -> list[dict[str, Any]]:
    """A deterministic sample of cleared endpoint rows needing a second look.

    A ``no_issue_found`` is the quietest way a real bug hides: a validator
    re-checks every filed finding, but nothing re-checks a negative, so a wrong
    clean verdict is final. This selects a stable sample across every endpoint
    — write **and** read — and returns those not yet confirmed by a second
    agent. The sample is the larger of ``sample`` and ``fraction`` of all
    cleared endpoint rows, capped at ``cap`` because each re-test costs a model.
    Write endpoints are ordered first: a wrong clean verdict on a state change
    is the costliest to miss.
    """
    on_endpoint = {e["id"] for e in live(endpoints)}
    writes = {e["id"] for e in live(endpoints) if e["method"] in _WRITE_METHODS}
    cleared = [e for e in entries if e.get("outcome") in _CLEARED_OUTCOMES]
    linked = links(endpoints, cleared)
    covered = {id(entry) for eid in on_endpoint for entry in linked.get(eid, [])}
    is_write = {id(entry) for eid in writes for entry in linked.get(eid, [])}
    candidates = sorted(
        (entry for entry in cleared if id(entry) in covered),
        key=lambda e: (
            id(e) not in is_write,  # writes first
            str(e.get("surface") or ""),
            str(e.get("risk_area") or ""),
        ),
    )
    fractional = int(len(candidates) * fraction + 0.9999)  # ceil
    take = min(cap, max(sample, fractional))
    chosen = candidates[: max(0, take)]
    return [
        {
            "kind": "negative_unverified",
            "entry_id": entry.get("entry_id") or entry.get("id"),
            "surface": str(entry.get("surface") or ""),
            "risk_area": str(entry.get("risk_area") or ""),
            "detail": (
                f"{entry.get('surface')} was cleared ({entry.get('outcome')}) for "
                f"{entry.get('risk_area')} without an independent re-test. Have a different "
                "agent re-test it; if it holds, that agent updates the row (update_coverage), "
                "and if it does not, it files the finding."
            ),
        }
        for entry in chosen
        if not is_independently_rechecked(entry)
    ]


#: A risk class whose ``not_applicable`` is a contradiction when the inventory
#: holds a matching endpoint. Each row: the class phrasing that identifies the
#: ``not_applicable`` row, the endpoint path/notes signal that refutes it, and
#: what the signal is called. Deliberately narrow — only classes a single
#: inventoried endpoint proves reachable belong here.
_NA_CONTRADICTIONS: tuple[tuple[tuple[str, ...], tuple[str, ...], str], ...] = (
    (
        ("prompt injection", "llm", "language model", "chatbot"),
        ("chat", "chatbot", "/llm", "llm/", "prompt", "completion", "assistant", "copilot", "/ai/"),
        "an LLM/chat endpoint",
    ),
)


def not_applicable_contradiction(risk_area: str, endpoints: list[dict[str, Any]]) -> str | None:
    """Why ``not_applicable`` for this class is refused by the inventory, or ``None``.

    "This cannot apply here" is a real disposition, but not when the inventory
    shows the surface it needs. Prompt injection is not N/A when a chat
    endpoint is on record.
    """
    risk = f" {' '.join(_flat(risk_area).split())} "
    for class_terms, signals, what in _NA_CONTRADICTIONS:
        if not _names_any(risk, class_terms):
            continue
        for endpoint in live(endpoints):
            haystack = _flat(f"{endpoint.get('path', '')} {endpoint.get('notes', '')}")
            if any(signal.strip("/") in haystack for signal in signals):
                return (
                    f"{what} ({label(endpoint)}) is in the endpoint inventory, so this class "
                    "cannot be recorded not_applicable. Test that endpoint and record the "
                    "result; if the feature is disabled in this deployment, say so in the "
                    "evidence of a no_issue_found or blocked row, not not_applicable."
                )
    return None


def inventory_waived(entries: list[dict[str, Any]]) -> bool:
    """True when a ``not_applicable`` row says the target has no interface to list."""
    return any(
        entry.get("outcome") == "not_applicable"
        and INVENTORY_WAIVER_SURFACE in " ".join(_flat(str(entry.get("surface") or "")).split())
        for entry in entries
    )


def summary(endpoints: list[dict[str, Any]], entries: list[dict[str, Any]]) -> dict[str, int]:
    inventory = live(endpoints)
    gaps = endpoint_gaps(endpoints, entries)
    return {
        "total": len(inventory),
        "unverified": sum(1 for e in inventory if not e.get("verified")),
        "untested": sum(1 for g in gaps if g["kind"] == "endpoint_untested"),
        "access_control_unchecked": sum(
            1 for g in gaps if g["kind"] == "endpoint_access_control_unchecked"
        ),
        "input_unchecked": sum(1 for g in gaps if g["kind"] == "endpoint_input_unchecked"),
        "removed": len(endpoints) - len(inventory),
    }


def _cell(value: Any) -> str:
    return " ".join(str(value or "").split()).replace("|", "\\|") or "-"


def _tested_for(rows: list[dict[str, Any]]) -> str:
    """One ``risk: outcome[/outcome]`` per risk area, in the order first tested."""
    outcomes: dict[str, dict[str, None]] = {}
    names: dict[str, str] = {}
    for row in rows:
        risk = " ".join(str(row.get("risk_area") or "").split())
        key = risk.lower()
        names.setdefault(key, risk)
        outcomes.setdefault(key, {})[str(row.get("outcome"))] = None
    return "; ".join(f"{names[key]}: {'/'.join(found)}" for key, found in outcomes.items())


def render_markdown(
    endpoints: list[dict[str, Any]], entries: list[dict[str, Any]], source: str = ""
) -> str:
    """The ``endpoints.md`` knowledge document: every endpoint and what it was tested for."""
    inventory = sorted(live(endpoints), key=lambda e: (e["path"].lower(), e["method"]))
    linked = links(endpoints, entries)
    counts = summary(endpoints, entries)
    open_only = sum(
        1
        for rows in linked.values()
        if rows and all(row.get("outcome") == "needs_follow_up" for row in rows)
    )
    pairs = required_pairs()
    markers = marker_identities() if pairs else set()
    lines = [
        "# Endpoints",
        "",
        "Every entry point found for this target, with its inputs and outputs and what "
        "each was tested for. Generated from the scan's endpoint inventory"
        + (f" ({source})" if source else "")
        + "; edit it through `record_endpoints`, not by hand.",
        "",
        f"{counts['total']} endpoint(s): {counts['untested']} never tested, "
        f"{open_only} tested only as needs_follow_up, "
        f"{counts['access_control_unchecked']} with no access-control check, "
        f"{counts['unverified']} not yet verified by an agent.",
        "",
        "| Endpoint | Auth | Inputs | Outputs | Handler | Tested for | Notes |",
        "|---|---|---|---|---|---|---|",
    ]
    for endpoint in inventory:
        tested = _tested_for(linked[str(endpoint["id"])])
        notes = _cell(endpoint.get("notes"))
        if not endpoint.get("verified"):
            origin = "static analysis" if endpoint.get("source") == "static" else "an earlier run"
            notes = f"(unverified, from {origin}) {'' if notes == '-' else notes}".strip()
        auth = _cell(endpoint.get("auth") or "unknown")
        parsed = auth_parsed_of(endpoint)
        if parsed not in (AUTH_PARSED_UNKNOWN, auth.lower()):
            auth = (
                f"{auth} (`{parsed}`)" if endpoint.get("auth") else f"`{parsed}` (from the route)"
            )
        if seen := endpoint.get("identities_seen"):
            # Only shown when a request was attributed, so other runs' documents are unchanged.
            rows = linked[str(endpoint["id"])]
            note = one_sided_note(endpoint, one_sided_pairs(endpoint, rows, pairs, markers))
            seen_text = _cell(f"Seen used by: {', '.join(str(n) for n in seen)}. {note}")
            notes = seen_text if notes == "-" else f"{notes} {seen_text}"
        lines.append(
            f"| `{_cell(label(endpoint))}` | {auth} "
            f"| {_cell(endpoint.get('inputs'))} | {_cell(endpoint.get('outputs'))} "
            f"| {_cell(endpoint.get('handler'))} | {_cell(tested) if tested else '**not tested**'} "
            f"| {notes} |"
        )
    removed = [e for e in endpoints if e.get("removed")]
    if removed:
        lines.extend(["", "## Removed", ""])
        lines.extend(f"- `{label(e)}`: {_cell(e.get('removed'))}" for e in removed)
    return "\n".join(lines) + "\n"
