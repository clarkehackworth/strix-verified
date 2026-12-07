"""Match findings across runs on endpoint, CWE and the code location of the sink.

Two runs describe one defect in different words: titles are reworded, CWEs
picked from neighbouring entries (CWE-321 vs CWE-798), paths written with or
without the repository prefix, endpoints with or without the method, or only in
the title. A single yes/no rule both misses reworded findings and pairs
unrelated ones on a busy endpoint (every DVGA finding is on ``POST /graphql``).
This scores every pair on the anchors it has, accepts only pairs an anchor and
a second signal agree on, and assigns one-to-one, best score first.

AI-free and pure. Fork code.
"""

from __future__ import annotations

import html
import math
import re
from typing import Any


#: Sink line ranges this close in the same file are the same sink. Small on
#: purpose: resolvers sit a few lines apart in one dense file.
LINE_GAP = 3
#: An endpoint this many findings share in one run tells findings apart no better than a host.
BUSY_ENDPOINT = 5

# CWEs filers use interchangeably for one weakness. Same family: no conflict.
_CWE_FAMILIES: tuple[frozenset[str], ...] = (
    frozenset({"CWE-321", "CWE-798", "CWE-259", "CWE-522", "CWE-547"}),
    frozenset({"CWE-287", "CWE-347", "CWE-345", "CWE-290", "CWE-306", "CWE-288", "CWE-620"}),
    frozenset({"CWE-639", "CWE-862", "CWE-863", "CWE-284", "CWE-285", "CWE-602", "CWE-915"}),
    frozenset({"CWE-20", "CWE-1284", "CWE-1287", "CWE-841", "CWE-840"}),
    frozenset({"CWE-200", "CWE-359", "CWE-538", "CWE-532", "CWE-209", "CWE-497"}),
    frozenset({"CWE-400", "CWE-770", "CWE-1333", "CWE-407", "CWE-1129", "CWE-248"}),
    frozenset({"CWE-362", "CWE-367"}),
    frozenset({"CWE-89", "CWE-943"}),
    frozenset({"CWE-94", "CWE-95", "CWE-1336"}),
    frozenset({"CWE-829", "CWE-1357", "CWE-494", "CWE-1104"}),
)

_METHOD = re.compile(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+", re.IGNORECASE)
_ORIGIN = re.compile(r"^[a-z][a-z0-9+.-]*://[^/]+", re.IGNORECASE)
_PATH_IN_TEXT = re.compile(r"(?<![\w.])(/(?:[\w.:{}<>-]+/?)+)")
_PARAM = re.compile(r"/(?::\w+|\{[^}]*\}|<[^>]*>|\d+)(?=/|$)")
_WORD = re.compile(r"[a-z0-9]+")
# Words every finding title uses: they make unrelated titles look alike.
_STOP = frozenset(
    [
        "the",
        "and",
        "for",
        "via",
        "with",
        "any",
        "all",
        "its",
        "into",
        "from",
        "that",
        "this",
        "when",
        "not",
        "are",
        "can",
        "has",
        "have",
        "does",
        "allows",
        "allow",
        "allowing",
        "enables",
        "enabling",
        "lets",
        "leads",
        "leaking",
        "leaks",
        "user",
        "users",
        "unauthenticated",
        "anonymous",
        "authenticated",
        "other",
        "others",
        "cross",
        "api",
        "rest",
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "http",
        "endpoint",
        "parameter",
        "request",
        "requests",
        "response",
        "missing",
        "lack",
        "lacks",
        "without",
    ]
)


def _title_words(title: str) -> set[str]:
    words = {
        w for w in _WORD.findall(html.unescape(title).lower()) if len(w) > 2 and w not in _STOP
    }
    # ponytail: plural strip only (jwts/jwt, pastes/paste); a real stemmer if needed.
    return {w[:-1] if len(w) > 4 and w.endswith("s") and not w.endswith("ss") else w for w in words}


def title_similarity(a: str, b: str, idf: dict[str, float] | None = None) -> float:
    """How much meaning the two titles share (weighted Dice, 0..1).

    With ``idf`` each word weighs by how rare it is across both runs, so a
    shared ``systemupdate`` counts for more than a shared ``denial``.
    """
    ta, tb = _title_words(a), _title_words(b)
    if not ta or not tb:
        return 0.0
    weights = idf or {}
    shared = sum(weights.get(w, 1.0) for w in ta & tb)
    total = sum(weights.get(w, 1.0) for w in ta) + sum(weights.get(w, 1.0) for w in tb)
    return 2 * shared / total


def _norm_path(raw: str) -> str:
    raw = _ORIGIN.sub("", _METHOD.sub("", raw.strip())).split("?", 1)[0].split(" ", 1)[0]
    if not raw.startswith("/"):
        return ""
    return _PARAM.sub("/{}", raw.rstrip("/").lower())


def endpoints_of(finding: dict[str, Any]) -> set[str]:
    """The finding's endpoint and every path its title names, normalized.

    Older runs often left ``endpoint`` empty and named the route in the title.
    """
    found = {_norm_path(str(finding.get("endpoint") or ""))}
    title = html.unescape(str(finding.get("title") or ""))
    found |= {_norm_path(m) for m in _PATH_IN_TEXT.findall(title)}
    return {e for e in found if e and e != "/"}


def _file(path: str) -> str:
    return re.sub(r"^(?:/workspace/|\./)", "", path.strip())


def _same_file(a: str, b: str) -> bool:
    a, b = _file(a), _file(b)
    return bool(a and b) and (a == b or a.endswith("/" + b) or b.endswith("/" + a))


def _sinks(finding: dict[str, Any]) -> list[tuple[str, int, int]]:
    out = []
    for loc in finding.get("code_locations") or []:
        if isinstance(loc, dict) and loc.get("file"):
            start = int(loc.get("start_line") or 0)
            out.append((str(loc["file"]), start, int(loc.get("end_line") or start)))
    return out


def _cwe_relation(a: Any, b: Any) -> int:
    """2 same CWE, 1 same family, 0 when either is missing, -1 unrelated."""
    if not a or not b:
        return 0
    a, b = str(a).upper(), str(b).upper()
    if a == b:
        return 2
    return 1 if any(a in fam and b in fam for fam in _CWE_FAMILIES) else -1


def _busy(findings: list[dict[str, Any]]) -> set[str]:
    counts: dict[str, int] = {}
    for finding in findings:
        for endpoint in endpoints_of(finding):
            counts[endpoint] = counts.get(endpoint, 0) + 1
    return {e for e, n in counts.items() if n >= BUSY_ENDPOINT}


def score(
    a: dict[str, Any],
    b: dict[str, Any],
    busy: set[str] | None = None,
    idf: dict[str, float] | None = None,
) -> float:
    """How sure we are ``a`` and ``b`` are one defect; 0 when they are not.

    Each accepted pair needs an anchor (the sink, the endpoint) and a second
    signal (the CWE, the title); without an anchor the title alone must agree.
    """
    sinks_a, sinks_b = _sinks(a), _sinks(b)
    same_file = [
        (sa, ea, sb, eb) for fa, sa, ea in sinks_a for fb, sb, eb in sinks_b if _same_file(fa, fb)
    ]
    near = any(
        sa and sb and sa <= eb + LINE_GAP and sb <= ea + LINE_GAP for sa, ea, sb, eb in same_file
    )
    distinct_ep = bool((endpoints_of(a) & endpoints_of(b)) - (busy or set()))
    cwe = _cwe_relation(a.get("cwe"), b.get("cwe"))
    title = title_similarity(str(a.get("title") or ""), str(b.get("title") or ""), idf)
    signal = cwe + 4 * title

    if near and (cwe == 2 or title >= 0.3):
        return 6 + signal
    # A shared endpoint few findings use: the titles need only touch. CWEs are
    # not checked here, filers pick neighbouring ones (CWE-200 vs CWE-306).
    if distinct_ep and title >= 0.2:
        return 4 + signal
    if same_file and cwe >= 1 and title >= 0.3:
        return 3 + signal
    # Both name their sink and no file is shared: different code, whatever the words.
    if sinks_a and sinks_b and not same_file:
        return 0.0
    # A busy endpoint or no anchor at all: the words have to carry it.
    if (
        (cwe == 2 and title >= 0.28)
        or (cwe == 1 and title >= 0.35)
        or (cwe >= 0 and title >= 0.5)
        or title >= 0.6
    ):
        return 1 + signal
    return 0.0


def match(prior: list[dict[str, Any]], current: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    """Index in ``prior`` -> the ``current`` finding that reports it again.

    Many-to-one on purpose: a later run often files one finding for what an
    earlier one split (editPaste, deletePaste and readAndBurn IDOR as one).
    """
    busy = _busy(prior) | _busy(current)
    titles = [_title_words(str(f.get("title") or "")) for f in (*prior, *current)]
    df: dict[str, int] = {}
    for words in titles:
        for word in words:
            df[word] = df.get(word, 0) + 1
    # Smoothed so a word two titles share still weighs something in a tiny corpus.
    idf = {w: math.log(1 + len(titles) / n) for w, n in df.items()}
    out: dict[int, dict[str, Any]] = {}
    for i, a in enumerate(prior):
        scored = [(score(a, b, busy, idf), j) for j, b in enumerate(current)]
        best, j = max(scored, default=(0.0, -1))
        if best > 0:
            out[i] = current[j]
    return out
