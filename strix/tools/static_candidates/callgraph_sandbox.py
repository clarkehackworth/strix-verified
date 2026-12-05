# mypy: ignore-errors
# Runs on whatever python3 the sandbox has: plain stdlib script, not package code.
"""Call graph builder and query tool. Runs INSIDE the sandbox; standard library only.

    python3 callgraph_sandbox.py build <source-root> <graph.json>
    python3 callgraph_sandbox.py query <graph.json> callers|callees <name>
    python3 callgraph_sandbox.py reach <graph.json>      # [[file, line], ...] on stdin

Python is parsed with ``ast``. JavaScript, TypeScript, Go and Java go through
``ast-grep`` (``sg``), matching function and call node kinds. Calls are linked
to definitions by name, so this is a lead generator, not a proof: a name with
many definitions is treated as ambiguous, dynamic dispatch is invisible, and
"no path found" never means "unreachable".
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys


SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}
MAX_PY_FILES = 20000
AMBIGUOUS_AT = 4  # a name defined this many times is linked only within its own file
MAX_DEPTH = 12

# Entry points by class, most specific first. The class decides who controls
# the input by default (a route's caller is an attacker, a CLI's is the
# operator), so one mixed pattern would lose exactly what the label is for.
ENTRY_DECORATORS = (
    (
        "route",
        re.compile(
            r"(route|\.get|\.post|\.put|\.delete|\.patch|api_view|websocket|mapping|rpc)\b",
            re.IGNORECASE,
        ),
    ),
    ("task", re.compile(r"(task|periodic|scheduled?|cron|job)\b", re.IGNORECASE)),
    ("consumer", re.compile(r"(listener|subscribe|consumer|receiver|tool)\b", re.IGNORECASE)),
    ("cli", re.compile(r"(command|click|typer)\b", re.IGNORECASE)),
)
ENTRY_NAMES = (
    ("cli", re.compile(r"^main$", re.IGNORECASE)),
    ("task", re.compile(r"(_task|_job|Task|Job)$|^cron|^scheduled")),
    ("consumer", re.compile(r"(?i:listener|consumer|subscriber)|^on[A-Z_]")),
    (
        "route",
        re.compile(
            r"(handler|controller|route|endpoint|webhook|servlet|resolver|"
            r"^serve|^handle|^do(get|post|put|delete)$)",
            re.IGNORECASE,
        ),
    ),
)
# Tests and mocks call everything; a path that starts in one says nothing
# about what a deployed entry point can reach.
TEST_DIRS = {
    "test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "fixtures", "__mocks__",
    "mocks", "testdata",
}  # fmt: skip
TEST_FILE = re.compile(r"^(test_|mock|conftest\.)|(_test|\.test|\.spec)\.[A-Za-z]+$", re.IGNORECASE)

# A route registered by naming its handler: `router.get('/x', auth, listUsers)`,
# `r.GET("/x", h.List)`, `app.post('/login', login())`.
ROUTE_CALL = re.compile(
    r"\.(get|post|put|patch|delete|head|options|all|any|handle|handlefunc)\(\s*[\"'`]/",
    re.IGNORECASE,
)
ROUTE_EXT = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go")
IDENT = re.compile(r"[A-Za-z_$][\w$]*")
STRING = re.compile(r"\"[^\"\n]*\"|'[^'\n]*'|`[^`\n]*`")
# Middleware named on a route line guards the handler; it is not the handler.
GUARD_NAME = re.compile(
    r"^(is|ensure|require|verify|check)[A-Z_]"
    r"|(?i:authenticate|authorize|auth(middleware|guard|required)?$|jwt|login_?required)"
)
MAX_ROUTES_PER_FN = 5


def is_test_path(rel):
    parts = rel.replace(os.sep, "/").split("/")
    return any(p.lower() in TEST_DIRS for p in parts[:-1]) or bool(TEST_FILE.search(parts[-1]))


def entry_kind(name, decorators=""):
    """``route``, ``cli``, ``consumer``, ``task``, or ``None`` when it is no entry point."""
    decorators = STRING.sub("", decorators)  # a path such as "/tasks" is not a decorator name
    for kind, pattern in ENTRY_DECORATORS:
        if decorators and pattern.search(decorators):
            return kind
    for kind, pattern in ENTRY_NAMES:
        if pattern.search(name):
            return kind
    return None


def _function(name, rel, start, end, decorators="", decl=None):
    kind = None if is_test_path(rel) else entry_kind(name, decorators)
    fn = {"name": name, "file": rel, "start": start, "end": end, "entry": bool(kind)}
    if kind:
        fn["kind"] = kind
    if decl is not None and decl < start:
        fn["decl"] = decl  # first decorator line: where a route declaration points
    return fn


SG_RULES = """
id: def
language: {lang}
rule:
  any:
{def_kinds}
---
id: call
language: {lang}
rule:
  any:
{call_kinds}
"""
SG_LANGS = {
    "JavaScript": (["function_declaration", "method_definition"], ["call_expression"]),
    "TypeScript": (["function_declaration", "method_definition"], ["call_expression"]),
    "Tsx": (["function_declaration", "method_definition"], ["call_expression"]),
    "Go": (["function_declaration", "method_declaration"], ["call_expression"]),
    "Java": (["method_declaration", "constructor_declaration"], ["method_invocation"]),
}
GO_DEF = re.compile(r"func\s*(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*[(\[]")
ANY_DEF = re.compile(r"([A-Za-z_$][\w$]*)\s*(?:<[^>(]*>)?\s*\(")
CALLEE = re.compile(r"([A-Za-z_$][\w$]*)\s*$")
KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return", "func", "new"}


def _python(root, functions, calls):
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if not name.endswith(".py"):
                continue
            count += 1
            if count > MAX_PY_FILES:
                return
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    tree = ast.parse(handle.read())
            except (SyntaxError, ValueError, OSError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    decorators = " ".join(ast.unparse(d) for d in node.decorator_list)
                    functions.append(
                        _function(
                            node.name,
                            rel,
                            node.lineno,
                            node.end_lineno or node.lineno,
                            decorators,
                            min((d.lineno for d in node.decorator_list), default=None),
                        )
                    )
                elif isinstance(node, ast.Call):
                    func = node.func
                    callee = getattr(func, "attr", None) or getattr(func, "id", None)
                    if callee:
                        calls.append({"callee": callee, "file": rel, "line": node.lineno})


def _sg(root, functions, calls):
    for lang, (def_kinds, call_kinds) in SG_LANGS.items():
        rules = SG_RULES.format(
            lang=lang,
            def_kinds="\n".join("    - kind: " + k for k in def_kinds),
            call_kinds="\n".join("    - kind: " + k for k in call_kinds),
        )
        try:
            proc = subprocess.run(  # noqa: S603 - fixed argv, runs in the sandbox
                ["sg", "scan", "--inline-rules", rules, "--json=stream", root],  # noqa: S607
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        for line in proc.stdout.splitlines():
            try:
                match = json.loads(line)
            except ValueError:
                continue
            rel = os.path.relpath(match.get("file", ""), root)
            if any(part in SKIP_DIRS for part in rel.split(os.sep)):
                continue
            text = match.get("text", "")
            start = match["range"]["start"]["line"] + 1
            end = match["range"]["end"]["line"] + 1
            if match.get("ruleId") == "def":
                head = text.split("{", 1)[0]
                found = (GO_DEF if lang == "Go" else ANY_DEF).search(head)
                if found and found.group(1) not in KEYWORDS:
                    # Java annotations and TS decorators sit in the node's head.
                    annotations = " ".join(re.findall(r"@[\w.]+", head))
                    functions.append(_function(found.group(1), rel, start, end, annotations))
            else:
                found = CALLEE.search(text.split("(", 1)[0])
                if found and found.group(1) not in KEYWORDS:
                    calls.append({"callee": found.group(1), "file": rel, "line": start})


def _route_handlers(root, functions):  # noqa: PLR0912
    """Mark functions named on a route registration line as ``route`` entries.

    The name patterns miss `listUsers`; the registration line does not. Each
    marked function records the line (``routes``), which is the ``handler`` the
    endpoint inventory holds for the same declaration.
    """
    by_name = {}
    for fn in functions:
        by_name.setdefault(fn["name"], []).append(fn)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            rel = os.path.relpath(os.path.join(dirpath, name), root)
            if not name.endswith(ROUTE_EXT) or is_test_path(rel):
                continue
            try:
                with open(os.path.join(dirpath, name), encoding="utf-8", errors="replace") as fh:
                    lines = fh.read().splitlines()
            except OSError:
                continue
            for index, line in enumerate(lines):
                match = ROUTE_CALL.search(line)
                if not match:
                    continue
                statement = line[match.start() :]
                for extra in lines[index + 1 : index + 4]:
                    if statement.count("(") <= statement.count(")"):
                        break
                    statement += " " + extra
                for ident in set(IDENT.findall(STRING.sub("", statement))):
                    defs = by_name.get(ident, [])
                    if len(defs) >= AMBIGUOUS_AT:
                        defs = [d for d in defs if d["file"] == rel]
                    for fn in defs:
                        if is_test_path(fn["file"]) or GUARD_NAME.search(ident):
                            continue
                        fn["entry"], fn["kind"] = True, "route"
                        routes = fn.setdefault("routes", [])
                        where = "%s:%d" % (rel, index + 1)
                        if where not in routes and len(routes) < MAX_ROUTES_PER_FN:
                            routes.append(where)


def build(root, out):
    functions, calls = [], []
    _python(root, functions, calls)
    _sg(root, functions, calls)
    _route_handlers(root, functions)
    by_file = {}
    for index, fn in enumerate(functions):
        fn["id"] = index
        by_file.setdefault(fn["file"], []).append(fn)
    edges = []
    for call in calls:
        # The innermost function whose range holds the call is the caller.
        holders = [
            f for f in by_file.get(call["file"], []) if f["start"] <= call["line"] <= f["end"]
        ]
        if holders:
            caller = min(holders, key=lambda f: f["end"] - f["start"])
            edges.append([caller["id"], call["callee"], call["line"]])
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as handle:
        json.dump({"functions": functions, "edges": edges}, handle)
    print(json.dumps({"functions": len(functions), "edges": len(edges)}))


class Graph:
    def __init__(self, path):
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        self.functions = data["functions"]
        self.by_name = {}
        for fn in self.functions:
            self.by_name.setdefault(fn["name"], []).append(fn)
        self.calls_from = {}
        self.callers_of = {}
        self._coverage = {}
        for caller, callee, line in data["edges"]:
            self.calls_from.setdefault(caller, []).append((callee, line))
            self.callers_of.setdefault(callee, []).append((caller, line))

    def label(self, fn):
        return "%s (%s:%d)" % (fn["name"], fn["file"], fn["start"])

    def targets(self, name, from_file):
        """Definitions a call to ``name`` may reach; ambiguous names stay in-file."""
        defs = self.by_name.get(name, [])
        if len(defs) >= AMBIGUOUS_AT:
            defs = [d for d in defs if d["file"] == from_file]
        return defs

    def callers(self, fn):
        out = []
        for caller_id, line in self.callers_of.get(fn["name"], []):
            caller = self.functions[caller_id]
            if fn in self.targets(fn["name"], caller["file"]):
                out.append((caller, line))
        return out

    def enclosing(self, file, line):
        holders = [
            f for f in self.functions if f["file"] == file and f["start"] <= line <= f["end"]
        ]
        return min(holders, key=lambda f: f["end"] - f["start"]) if holders else None

    def file_coverage(self, file):
        """Share of the file's functions the graph links to a caller or an entry.

        ``no_path_found`` only means something where the graph resolves most
        calls; in a file whose functions mostly have no known caller it is noise.
        """
        if file not in self._coverage:
            fns = [f for f in self.functions if f["file"] == file]
            linked = sum(
                1
                for f in fns
                # Callers in tests do not count: the path search cannot use them either.
                if f["entry"] or any(not is_test_path(c["file"]) for c, _ in self.callers(f))
            )
            self._coverage[file] = round(linked / len(fns), 2) if fns else 0.0
        return self._coverage[file]

    def entry_path(self, fn):
        """Shortest caller chain from ``fn`` up to an entry point, or None."""
        seen = {fn["id"]}
        frontier = [(fn, [fn])]
        for _ in range(MAX_DEPTH):
            following = []
            for current, path in frontier:
                if current["entry"]:
                    return path
                for caller, _line in self.callers(current):
                    # A chain through test code is rooted in the test, not the app.
                    if caller["id"] not in seen and not is_test_path(caller["file"]):
                        seen.add(caller["id"])
                        following.append((caller, [*path, caller]))
            frontier = following
            if not frontier:
                return None
        return None


def query(graph_path, mode, name):
    graph = Graph(graph_path)
    defs = graph.by_name.get(name, [])
    result = {
        "symbol": name,
        "definitions": [graph.label(d) for d in defs[:50]],
        "ambiguous": len(defs) >= AMBIGUOUS_AT,
        "note": "linked by name; an empty list is not proof that nothing calls it",
    }
    rows = []
    if mode == "callers":
        for fn in defs:
            for caller, line in graph.callers(fn):
                rows.append({"caller": graph.label(caller), "at_line": line, "of": graph.label(fn)})
    else:
        for fn in defs:
            for callee, line in graph.calls_from.get(fn["id"], []):
                targets = graph.targets(callee, fn["file"])
                rows.append(
                    {
                        "from": graph.label(fn),
                        "calls": callee,
                        "at_line": line,
                        "defined_at": [graph.label(t) for t in targets[:5]],
                    }
                )
    result[mode] = rows[:300]
    result["truncated"] = len(rows) > 300
    print(json.dumps(result))


def reach(graph_path):
    graph = Graph(graph_path)
    out = []
    for file, line in json.load(sys.stdin):
        fn = graph.enclosing(file, int(line)) if line else None
        if fn is None:
            out.append({"reach": "not_in_graph"})
            continue
        path = graph.entry_path(fn)
        label = {
            "function": graph.label(fn),
            "reach": "entry_path_found" if path else "no_path_found",
            "path": [graph.label(p) for p in path] if path else [],
        }
        if path:
            entry = path[-1]
            label["entry"] = "%s:%d" % (entry["file"], entry["start"])
            # Old graphs (built before entries were classed) carry no kind.
            label["entry_kind"] = entry.get("kind") or "route"
            label["entry_span"] = [entry.get("decl", entry["start"]), entry["end"]]
            if entry.get("routes"):
                label["entry_routes"] = entry["routes"]
        else:
            label["graph_coverage"] = graph.file_coverage(file)
        out.append(label)
    print(json.dumps(out))


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "build" and len(sys.argv) == 4:
        build(sys.argv[2], sys.argv[3])
    elif command == "query" and len(sys.argv) == 5 and sys.argv[3] in ("callers", "callees"):
        query(sys.argv[2], sys.argv[3], sys.argv[4])
    elif command == "reach" and len(sys.argv) == 3:
        reach(sys.argv[2])
    else:
        sys.exit(__doc__)
