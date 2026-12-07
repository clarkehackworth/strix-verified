# mypy: ignore-errors
# Runs on whatever python3 the sandbox has: plain stdlib script, not package code.
"""Static route extraction. Runs INSIDE the sandbox; standard library only.

    python3 routes_sandbox.py <source-root>      # JSON list on stdout

Finds route declarations by pattern in the common web frameworks, in OpenAPI
documents, and in file-based routers. It reads no framework's router, so it is
a lead generator, not the inventory: prefixes set where a router is mounted
are not applied, generated routes (REST resource helpers, CRUD generators) are
invisible, and a client-side call can look like a route. Every result is
seeded unverified for an agent to confirm, complete or remove.
"""

from __future__ import annotations

import json
import os
import re
import sys


SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__",
    "test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "fixtures", "mocks",
    "__mocks__", "examples", "coverage", ".next", "target", "bin", "obj",
}  # fmt: skip
SKIP_FILE = re.compile(r"(\.(test|spec|min|d)\.[a-z]+$|_test\.(go|py)$|^test_.*\.py$)")
CODE_EXT = {
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".go", ".java", ".kt", ".rb",
    ".php", ".cs",
}  # fmt: skip
SPEC_EXT = {".json", ".yml", ".yaml"}
MAX_FILE_BYTES = 2_000_000
MAX_ROUTES = 3000
HTTP = ("get", "post", "put", "patch", "delete", "head", "options")
VERBS = "|".join(HTTP)

# JavaScript / TypeScript: Express, Koa, Fastify, Hono. The receiver is
# restricted to names a server uses, so `axios.get('/x')` and
# `this.http.get('/x')` in a front end are not read as routes.
JS_RECEIVER = r"(?:app|server|api|fastify|hono|koa|express|routes?|r|v\d+|\w*[Rr]outer|\w*App)"
JS_ROUTE = re.compile(r"\b" + JS_RECEIVER + r"\.(" + VERBS + r"|all)\(\s*(['\"`])(/[^'\"`\n]*)\2")
JS_ROUTE_CHAIN = re.compile(
    r"\.route\(\s*(['\"`])(/[^'\"`\n]*)\1\s*\)((?:\s*\.\w+\([^;]*?\))+)", re.S
)
NEST_CONTROLLER = re.compile(r"@Controller\(\s*(?:['\"`]([^'\"`]*)['\"`])?")
NEST_ROUTE = re.compile(
    r"@(Get|Post|Put|Patch|Delete|Head|Options|All)\(\s*(?:['\"`]([^'\"`]*)['\"`])?\s*\)"
)
NEXT_APP_FN = re.compile(
    r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"
)

# A middleware mount: `app.use('/path', ...)`. Often a static file server,
# directory index, or sub-router — a distinct surface a verb scan never sees.
APP_USE = re.compile(r"\b(?:app|server|router|r|v\d+)\.use\(\s*(['\"`])(/[^'\"`\n]*)\1")
# Mount prefixes that are plain asset serving, not an app surface worth a row.
ASSET_MOUNT_PREFIXES = (
    "/assets", "/vendor", "/node_modules", "/static", "/public", "/dist", "/build",
)  # fmt: skip

# ORM REST generators (finale / epilogue / Sequelize-based) auto-expand a model
# into list/create/read/update/delete. A verb scan never sees the generated
# routes, only the model list and the endpoint templates.
FINALE = re.compile(r"\b(?:finale|epilogue)\.resource\(")
FINALE_ENDPOINTS = re.compile(r"endpoints\s*:\s*\[([^\]]*)\]")
ENDPOINT_ENTRY = re.compile(r"[`'\"]([^`'\"]+)[`'\"]")
MODEL_NAME = re.compile(r"\bname\s*:\s*['\"]([A-Z]\w+)['\"]")
TEMPLATE_VAR = re.compile(r"\$\{[^}]*\}")
HAS_ID = re.compile(r":\w+|\{[^}]*\}|\$\{[^}]*\}/")

# Angular / client-side SPA route tables: `{ path: 'administration', ... }`.
SPA_MODULE = re.compile(
    r"\bRoutes\b|RouterModule\.for(?:Root|Child)|createRouter|createBrowserRouter"
)
SPA_PATH = re.compile(r"\bpath\s*:\s*['\"]([^'\"]*)['\"]")

# Python: Flask, FastAPI, Starlette, aiohttp, Django.
PY_DECORATOR = re.compile(
    r"@\w[\w.]*\.(" + VERBS + r"|route|api_route|websocket)\(\s*[rf]?(['\"])([^'\"\n]*)\2([^\n]*)"
)
PY_METHODS = re.compile(r"methods\s*=\s*[\[(]([^\])]*)[\])]")
DJANGO_PATH = re.compile(r"\b(?:path|re_path|url)\(\s*r?(['\"])([^'\"\n]*)\1")

# Go: net/http, gin, echo, chi, fiber, gorilla.
GO_ROUTE = re.compile(
    r"\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Get|Post|Put|Patch|Delete|Head|Options|Any|"
    r"HandleFunc|Handle)\(\s*\"([^\"\n]*)\""
)

# Java / Kotlin: Spring, JAX-RS.
SPRING_ROUTE = re.compile(
    r"@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*\"([^\"]*)\""
)
SPRING_BARE = re.compile(r"@(Get|Post|Put|Patch|Delete)Mapping\s*(?:\(\s*\))?\s*$", re.M)
SPRING_CLASS = re.compile(
    r"@RequestMapping\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*\"([^\"]*)\"[^)]*\)"
    r"(?:\s*@\w+(?:\([^)]*\))?)*\s*(?:public\s+|abstract\s+|final\s+|open\s+)*class\b"
)
JAXRS_PATH = re.compile(r"@Path\(\s*\"([^\"]*)\"\s*\)")

# Ruby with Rails or Sinatra, PHP with Laravel or Symfony, and ASP.NET.
RUBY_ROUTE = re.compile(r"^\s*(" + VERBS + r"|match)\s+['\"]([^'\"\n]+)['\"]", re.M)
RAILS_RESOURCES = re.compile(r"^\s*resources?\s+:(\w+)", re.M)
LARAVEL_ROUTE = re.compile(
    r"Route::(" + VERBS + r"|any|match)\(\s*(?:\[[^\]]*\]\s*,\s*)?['\"]([^'\"\n]*)['\"]"
)
PHP_ATTRIBUTE = re.compile(r"#\[Route\(\s*['\"]([^'\"\n]*)['\"]([^\]]*)\]")
ASPNET_ATTRIBUTE = re.compile(
    r"\[Http(Get|Post|Put|Patch|Delete|Head|Options)(?:\(\s*\"([^\"]*)\")?"
)
ASPNET_CLASS = re.compile(r"\[Route\(\s*\"([^\"]*)\"\s*\)\]")
ASPNET_MAP = re.compile(r"\.Map(Get|Post|Put|Patch|Delete)\(\s*\"([^\"]*)\"")

OPENAPI_HEAD = re.compile(r"^\s*[\"']?(openapi|swagger)[\"']?\s*:", re.M)
YAML_PATH = re.compile(r"^(\s+)[\"']?(/[^\s\"':]*)[\"']?\s*:\s*$")
YAML_METHOD = re.compile(r"^(\s+)(" + VERBS + r")\s*:\s*$", re.I)


def _join(prefix, path):
    path = path.strip()
    joined = "/".join(part.strip("/") for part in (prefix or "", path) if part.strip("/"))
    return "/" + joined


def _line(text, offset):
    return text.count("\n", 0, offset) + 1


def _javascript(text, rel, add):
    for match in JS_ROUTE.finditer(text):
        verb = match.group(1)
        add("ANY" if verb == "all" else verb, match.group(3), rel, _line(text, match.start()))
    for match in JS_ROUTE_CHAIN.finditer(text):
        for verb in re.findall(r"\.(" + VERBS + r"|all)\(", match.group(3)):
            add("ANY" if verb == "all" else verb, match.group(2), rel, _line(text, match.start()))
    controller = NEST_CONTROLLER.search(text)
    if controller:
        for match in NEST_ROUTE.finditer(text):
            verb = "ANY" if match.group(1) == "All" else match.group(1)
            path = _join(controller.group(1), match.group(2) or "")
            add(verb, path, rel, _line(text, match.start()), "NestJS")
    parts = rel.replace(os.sep, "/").split("/")
    name = os.path.splitext(parts[-1])[0]
    if name == "route" and "app" in parts:
        route = "/" + "/".join(
            p for p in parts[parts.index("app") + 1 : -1] if not p.startswith(("(", "@"))
        )
        for match in NEXT_APP_FN.finditer(text):
            add(match.group(1), route, rel, _line(text, match.start()), "Next.js route handler")
    elif "pages" in parts and "api" in parts[parts.index("pages") :]:
        tail = parts[parts.index("pages") + 1 : -1] + ([] if name == "index" else [name])
        add("ANY", "/" + "/".join(tail), rel, 1, "Next.js API route")
    _app_use(text, rel, add)
    _finale(text, rel, add)
    _spa(text, rel, add)


def _app_use(text, rel, add):
    for match in APP_USE.finditer(text):
        path = match.group(2)
        if any(path == p or path.startswith(p + "/") for p in ASSET_MOUNT_PREFIXES):
            continue
        add("ANY", path, rel, _line(text, match.start()), "mount (app.use); sub-routes may exist")


def _finale(text, rel, add):
    if not FINALE.search(text):
        return
    names = MODEL_NAME.findall(text)
    if not names:
        return
    templates = []
    for block in FINALE_ENDPOINTS.findall(text):
        templates.extend(ENDPOINT_ENTRY.findall(block))
    # Fallback to Juice-Shop-style default when a resource gives no explicit list.
    if not templates:
        templates = ["/api/${name}s", "/api/${name}s/:id"]
    line = _line(text, FINALE.search(text).start())
    for name in dict.fromkeys(names):
        for template in templates:
            path = TEMPLATE_VAR.sub(name, template)
            note = "finale/epilogue auto-REST (generated)"
            if HAS_ID.search(path):  # item route (…/:id): read, update, delete
                for verb in ("GET", "PUT", "DELETE"):
                    add(verb, path, rel, line, note)
            else:  # collection route: list, create
                add("GET", path, rel, line, note)
                add("POST", path, rel, line, note)


def _spa(text, rel, add):
    if "routing" not in rel.lower() and "routes" not in rel.lower() and not SPA_MODULE.search(text):
        return
    for match in SPA_PATH.finditer(text):
        path = match.group(1).strip()
        if not path or path.startswith((":", "*", "**")) or "*" in path:
            continue
        add(
            "SPA", "#/" + path.lstrip("/"), rel, _line(text, match.start()), "client-side SPA route"
        )


def _python(text, rel, add):
    for match in PY_DECORATOR.finditer(text):
        verb, path, rest = match.group(1), match.group(3), match.group(4)
        line = _line(text, match.start())
        if verb == "websocket":
            add("WS", path, rel, line)
        elif verb in ("route", "api_route"):
            listed = PY_METHODS.search(rest)
            methods = re.findall(r"[A-Za-z]+", listed.group(1)) if listed else ["GET"]
            for method in methods:
                add(method, path, rel, line)
        else:
            add(verb, path, rel, line)
    if os.path.basename(rel) == "urls.py":
        for match in DJANGO_PATH.finditer(text):
            path = re.sub(r"^\^|\$$", "", match.group(2))
            add(
                "ANY",
                "/" + path,
                rel,
                _line(text, match.start()),
                "Django; include() prefix not applied",
            )


def _go(text, rel, add):
    for match in GO_ROUTE.finditer(text):
        verb, path = match.group(1), match.group(2)
        pattern = re.match(r"^([A-Z]+)\s+(\S+)$", path)  # Go 1.22: "GET /items/{id}"
        if pattern:
            verb, path = pattern.group(1), pattern.group(2)
        elif verb in ("HandleFunc", "Handle", "Any"):
            verb = "ANY"
        if path.startswith("/"):
            add(verb, path, rel, _line(text, match.start()))


def _jvm(text, rel, add):
    owner = SPRING_CLASS.search(text)
    prefix = owner.group(1) if owner else ""
    for match in SPRING_ROUTE.finditer(text):
        if owner and match.start() == owner.start():
            continue
        verb = "ANY" if match.group(1) == "Request" else match.group(1)
        add(verb, _join(prefix, match.group(2)), rel, _line(text, match.start()))
    for match in SPRING_BARE.finditer(text):
        add(match.group(1), _join(prefix, ""), rel, _line(text, match.start()))
    for match in JAXRS_PATH.finditer(text):
        add("ANY", _join("", match.group(1)), rel, _line(text, match.start()), "JAX-RS @Path")


def _ruby(text, rel, add):
    for match in RUBY_ROUTE.finditer(text):
        verb = "ANY" if match.group(1) == "match" else match.group(1)
        add(verb, _join("", match.group(2)), rel, _line(text, match.start()))
    if os.path.basename(rel) == "routes.rb":
        for match in RAILS_RESOURCES.finditer(text):
            name, line = match.group(1), _line(text, match.start())
            note = "Rails resources; nesting and only:/except: not applied"
            add("GET", "/" + name, rel, line, note)
            add("POST", "/" + name, rel, line, note)
            for verb in ("GET", "PATCH", "PUT", "DELETE"):
                add(verb, "/%s/:id" % name, rel, line, note)


def _php(text, rel, add):
    for match in LARAVEL_ROUTE.finditer(text):
        verb = "ANY" if match.group(1) in ("any", "match") else match.group(1)
        add(verb, _join("", match.group(2)), rel, _line(text, match.start()))
    for match in PHP_ATTRIBUTE.finditer(text):
        methods = re.findall(r"['\"]([A-Z]+)['\"]", match.group(2)) or ["ANY"]
        for method in methods:
            add(method, _join("", match.group(1)), rel, _line(text, match.start()))


def _dotnet(text, rel, add):
    owner = ASPNET_CLASS.search(text)
    prefix = owner.group(1) if owner else ""
    for match in ASPNET_ATTRIBUTE.finditer(text):
        add(match.group(1), _join(prefix, match.group(2) or ""), rel, _line(text, match.start()))
    for match in ASPNET_MAP.finditer(text):
        add(match.group(1), _join("", match.group(2)), rel, _line(text, match.start()))


def _openapi(text, rel, add):
    note = "from an API description; a server or base-path prefix may apply"
    if rel.endswith(".json"):
        try:
            paths = json.loads(text).get("paths") or {}
        except (ValueError, AttributeError):
            return
        for path, item in paths.items():
            for verb in item if isinstance(item, dict) else ():
                if verb.lower() in HTTP:
                    add(verb, path, rel, 1, note)
        return
    current, path_indent = None, None
    for number, line in enumerate(text.splitlines(), 1):
        found = YAML_PATH.match(line)
        if found:
            current, path_indent = found.group(2), len(found.group(1))
            continue
        method = YAML_METHOD.match(line)
        if method and current and len(method.group(1)) > path_indent:
            add(method.group(2), current, rel, number, note)


# --- auth named in the route declaration ---

# Middleware, guards and decorators that require a signed-in caller.
AUTH_GUARD = re.compile(
    r"\b(?:is_?Auth\w*|is_?LoggedIn|ensure_?Auth\w*|ensure_?LoggedIn|require_?Auth\w*|"
    r"require_?Login|require_?User|login_required|authenticate\w*|authorize\w*|auth_required|"
    r"authMiddleware|AuthGuard|UseGuards|verify_?Token|verify_?Jwt\w*|jwt_required|check_?Jwt|"
    r"expressjwt|IsAuthenticated|permission_required|permission_classes|PreAuthorize|Secured|"
    r"RolesAllowed|get_current_\w+|token_required|requires_auth)\b",
    re.IGNORECASE,
)
AUTH_ADMIN = re.compile(
    r"\b(?:is_?Admin\w*|require_?Admin\w*|ensure_?Admin\w*|admin_?(?:required|only)|"
    r"IsAdminUser|staff_member_required|superuser_required)\b",
    re.IGNORECASE,
)
AUTH_ROLE = re.compile(
    r"(?:\broles?\b|hasRole|hasAnyRole|hasAuthority|RolesAllowed|Secured|permission_required|"
    r"require_?Role\w*|has_?Role|checkRole|authorize|restrictTo)\W{0,12}?['\"](?:ROLE_)?([A-Za-z][\w.:-]*)['\"]",
    re.IGNORECASE,
)
LARAVEL_AUTH = re.compile(r"->middleware\(\s*\[?\s*['\"]auth")
QUOTED = re.compile(r"\"[^\"\n]*\"|'[^'\n]*'|`[^`\n]*`")
DECORATOR_LINE = re.compile(r"^\s*(@|\[\w|#\[)")


def _declaration(text, line, ext):
    """The source text of the route declared at ``line``, and whether it is a call chain.

    For a decorator or annotation it is the whole stack on the handler; for a
    registration call (`app.get('/x', auth, handler)`) it is the statement.
    """
    lines = text.splitlines()
    index = min(max(line - 1, 0), len(lines) - 1) if lines else 0
    if not lines:
        return "", False
    if DECORATOR_LINE.match(lines[index]):
        start = end = index
        while start > 0 and DECORATOR_LINE.match(lines[start - 1]):
            start -= 1
        while end + 1 < len(lines) and DECORATOR_LINE.match(lines[end + 1]):
            end += 1
        if ext == ".py":
            # FastAPI names the dependency in the signature, below the decorators.
            for _ in range(8):
                if end + 1 >= len(lines):
                    break
                end += 1
                if lines[end].rstrip().endswith(":"):
                    break
        return "\n".join(lines[start : end + 1]), False
    statement = lines[index]
    for extra in lines[index + 1 : index + 5]:
        if statement.count("(") <= statement.count(")"):
            break
        statement += "\n" + extra
    return statement, True


def route_auth(text, line, ext):
    """``user``, ``role:<name>`` or ``unknown`` for the route declared at ``line``.

    Never ``none``: a declaration that names no recognised guard may still be
    behind one applied at the mount, globally, or inside the handler.
    """
    declaration, is_call = _declaration(text, line, ext)
    role = AUTH_ROLE.search(declaration)
    if role:
        return "role:" + role.group(1).lower()
    bare = QUOTED.sub("''", declaration)  # '/authenticate' is a path, not a guard
    bare = re.sub(r"\bdef\s+\w+", "def", bare)  # nor is a handler named authenticate_user
    if AUTH_ADMIN.search(bare):
        return "role:admin"
    for guard in AUTH_GUARD.finditer(bare):
        if not is_call:
            return "user"
        # In a registration call the last argument is the handler itself:
        # `app.post('/login', authenticateUser)` guards nothing.
        rest, depth = bare[guard.end() :], 0
        for char in rest:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth < 0:
                    break
            elif char == "," and depth == 0:
                return "user"
            elif depth == 0 and not (
                char.isspace() or char in ".$" or char.isalnum() or char == "_"
            ):
                break
    # Laravel names the guard as a string: ->middleware('auth'), ->middleware(['auth:api']).
    return "user" if LARAVEL_AUTH.search(declaration) else "unknown"


EXTRACTORS = {
    ".js": _javascript, ".jsx": _javascript, ".mjs": _javascript, ".cjs": _javascript,
    ".ts": _javascript, ".tsx": _javascript, ".py": _python, ".go": _go, ".java": _jvm,
    ".kt": _jvm, ".rb": _ruby, ".php": _php, ".cs": _dotnet,
}  # fmt: skip


# --- dependency manifests and crypto sinks (for per-instance coverage seeds) ---

MANIFEST_FILES = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json",
    "requirements.txt", "pipfile", "pipfile.lock", "poetry.lock", "pyproject.toml",
    "go.mod", "go.sum", "pom.xml", "build.gradle", "build.gradle.kts", "gemfile", "gemfile.lock",
    "composer.json", "composer.lock", "cargo.toml", "cargo.lock",
}  # fmt: skip
MAX_MANIFESTS = 40
MAX_CRYPTO_SINKS = 40
# High-signal weak-crypto patterns. Precision over recall: a false seed costs a
# model a disposition, so custom-encoding schemes are left to the crypto hunter.
CRYPTO_SINKS = (
    (
        re.compile(r"""\b(?:createHash|createHmac)\s*\(\s*['"](?:md5|sha-?1)['"]""", re.IGNORECASE),
        "weak hash/HMAC (MD5/SHA1)",
    ),
    (re.compile(r"\bhashlib\.(?:md5|sha1)\s*\("), "weak hash (MD5/SHA1)"),
    (
        re.compile(
            r"""(?:getInstance|new\s+MessageDigest)\s*\(\s*['"](?:md5|sha-?1)['"]""", re.IGNORECASE
        ),
        "weak hash (MD5/SHA1)",
    ),
    (re.compile(r"""\bcreateCipheriv\s*\(\s*['"][^'"]*?ecb""", re.IGNORECASE), "ECB mode cipher"),
    (
        re.compile(
            r"""\b(?:createCipheriv|createDecipheriv)\s*\(\s*['"][^'"]*?(?:des|rc4|rc2|blowfish)""",
            re.IGNORECASE,
        ),
        "weak cipher (DES/RC4/Blowfish)",
    ),
    (re.compile(r"\bnew\s+Hashids\s*\("), "Hashids (reversible encoding, not a secret)"),
)


# Sinks of technique classes a single class row hides (fix for runs that never
# tried them): each hit becomes its own coverage row. (pattern, kind, risk area)
TECHNIQUE_SINKS = (
    (
        re.compile(
            r"\bbypassSecurityTrust(?:Html|Script|Url|ResourceUrl)\s*\(|dangerouslySetInnerHTML"
            r"|\bv-html\b|\.(?:inner|outer)HTML\s*=|\bdocument\.write\s*\("
        ),
        "DOM XSS sink",
        "DOM-based XSS (client-side source reaching an HTML sink)",
    ),
    (
        re.compile(r"\bres\.render\s*\([^;]{0,200}?\breq\.(?:body|query|params)\b"),
        "template render with request data",
        "template engine option injection (layout, settings, partials) and SSTI",
    ),
    (
        re.compile(r"\brawBody\b|\bJSON\.parse\s*\(\s*req\."),
        "request body parsed twice",
        "JSON parser differential (duplicate keys, check and use reading different parsers)",
    ),
    (
        FINALE,
        "auto-REST resource",
        "auto-REST query option injection (scope, include, attributes, where parameters)",
    ),
    (
        re.compile(r"""\bsocket\.on\s*\(\s*['"](?!disconnect['"]|error['"])"""),
        "socket.io event handler",
        "websocket event handler authentication, input type validation and crash safety",
    ),
    (
        re.compile(r"""\.ends[Ww]ith\s*\(\s*\(?\s*['"]\.\w{1,5}['"]"""),
        "file extension check",
        "file extension check bypass (poison null byte %2500, double extension, case, "
        "trailing dot or slash)",
    ),
)
# Credentials a developer left in client code ship to every browser in the bundle.
CLIENT_PATH = re.compile(
    r"(^|/)(frontend|client|web|webapp|public|static|www|ui|src/app)/|\.(tsx|jsx|vue)$", re.I
)
CLIENT_CREDENTIAL = re.compile(
    r"""\b\w*(?:password|passwd|pwd|secret|api_?key|token)\w*['"]?\s*[:=]\s*['"][^'"\s]{6,}['"]""",
    re.IGNORECASE,
)
# Seed data with literal passwords: the accounts every fresh install ships with.
SEED_PATH = re.compile(r"seed|setup|init|fixture|users?\.|accounts?\.|(^|/)data/", re.I)
SEED_PASSWORD = re.compile(
    r"""\bpass(?:word|wd)?['"]?\s*[:=]\s*['"][^'"\s]{3,}['"]""", re.IGNORECASE
)
# Build and startup tooling: its file checks never see a request.
BUILD_PATH = re.compile(r"(^|/)(scripts?|startup|tools?|build)/|\.mjs$", re.I)
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|specs?|e2e|cypress)/|[._-](spec|test)\.", re.I)
SOCKET_EVENT = re.compile(r"""\bsocket\.on\s*\(\s*['"]([\w:.-]+)['"]""")
MAX_TECHNIQUE_SINKS = 60
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}
WORKFLOW_DIR = re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$")
CI_FILES = {".gitlab-ci.yml", "azure-pipelines.yml", "jenkinsfile", "bitbucket-pipelines.yml"}


# Vendored libraries and sample/fixture code: their sinks are not the app's.
VENDORED = re.compile(
    r"jquery|bootstrap|polyfill|vendor|third[_-]?party|\.bundle\.|(^|/)(assets|codefixes|"
    r"examples?|samples?|docs?|demo)/",
    re.IGNORECASE,
)


def _scan_techniques(text, rel):
    if VENDORED.search(rel):
        return []
    sinks = []
    patterns = list(TECHNIQUE_SINKS)
    if CLIENT_PATH.search(rel) and not TEST_PATH.search(rel):
        patterns.append(
            (
                CLIENT_CREDENTIAL,
                "client-side credential",
                "hard-coded credentials shipped in the client bundle (try them on the login)",
            )
        )
    seen = set()
    for pattern, kind, risk in patterns:
        if kind == "file extension check" and BUILD_PATH.search(rel):
            continue
        for match in pattern.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            if (line, kind) not in seen:
                seen.add((line, kind))
                sinks.append({"file": rel, "line": line, "kind": kind, "risk_area": risk})
    return sinks


def _scan_seeded(text, rel):
    """The first literal password in a seed/setup file: one row per file, not per account."""
    if not SEED_PATH.search(rel) or TEST_PATH.search(rel) or VENDORED.search(rel):
        return []
    match = SEED_PASSWORD.search(text)
    if not match:
        return []
    return [
        {
            "file": rel,
            "line": text.count("\n", 0, match.start()) + 1,
            "kind": "seeded account credentials",
            "risk_area": "default and seeded account credentials accepted by the live login",
        }
    ]


def _socket_events(text, rel, add):
    for match in SOCKET_EVENT.finditer(text):
        if match.group(1) in ("disconnect", "error", "connection", "connect"):
            continue
        add("EVENT", "/socket.io/" + match.group(1), rel, _line(text, match.start()),
            "socket.io event handler")  # fmt: skip


def _scan_crypto(text, rel):
    sinks = []
    for pattern, kind in CRYPTO_SINKS:
        for match in pattern.finditer(text):
            sinks.append(
                {"file": rel, "line": text.count("\n", 0, match.start()) + 1, "kind": kind}
            )
    return sinks


def scan(root):  # noqa: PLR0915
    """Everything the recon seed needs from ``root``.

    ``{"routes": [...], "manifests": [...], "crypto_sinks": [...]}``: routes for
    the endpoint inventory, manifests and crypto sinks for the per-instance
    coverage seeds of the vulnerable-components and cryptographic-weakness
    classes. A lead generator, not the truth — every result is confirmed,
    completed or removed by an agent.
    """
    routes, seen = [], set()
    manifests, crypto_sinks, technique_sinks, workflows = [], [], [], []
    lock_dirs = set()

    def add(method, path, rel, line, note=""):
        method = method.upper()
        path = path.strip() or "/"
        spa = path.startswith("#")
        if not path.startswith("/") and not spa:
            path = "/" + path
        body = path[1:] if spa else path
        key = (
            method,
            ("#" if spa else "")
            + re.sub(r":\w+|\{[^}]*\}|<[^>]*>", "{}", body.rstrip("/").lower()),
        )
        if key in seen or len(routes) >= MAX_ROUTES:
            return
        seen.add(key)
        route = {"method": method, "path": path, "handler": "%s:%d" % (rel, line)}
        if note:
            route["notes"] = note
        routes.append(route)

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if name.lower() in MANIFEST_FILES and len(manifests) < MAX_MANIFESTS:
                manifests.append(rel)
            if name.lower() in LOCKFILES:
                lock_dirs.add(os.path.dirname(rel))
            if WORKFLOW_DIR.search(rel.replace(os.sep, "/")) or name.lower() in CI_FILES:
                workflows.append(rel)
            ext = os.path.splitext(name)[1].lower()
            if ext not in CODE_EXT and ext not in SPEC_EXT:
                continue
            if SKIP_FILE.search(name):
                continue
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    continue
                with open(full, encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError:
                continue
            if len(technique_sinks) < MAX_TECHNIQUE_SINKS:
                technique_sinks.extend(_scan_seeded(text, rel))
            if ext in SPEC_EXT:
                if OPENAPI_HEAD.search(text[:2000]) and "paths" in text:
                    _openapi(text, rel, add)
                continue
            before = len(routes)
            EXTRACTORS[ext](text, rel, add)
            for route in routes[before:]:
                auth = route_auth(text, int(route["handler"].rsplit(":", 1)[1]), ext)
                if auth != "unknown":
                    route["auth_parsed"] = auth
            if len(crypto_sinks) < MAX_CRYPTO_SINKS:
                crypto_sinks.extend(_scan_crypto(text, rel))
            if ext in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"):
                _socket_events(text, rel, add)
            if len(technique_sinks) < MAX_TECHNIQUE_SINKS:
                technique_sinks.extend(_scan_techniques(text, rel))
    # A package.json with no lockfile beside it: trivy fs resolves no version for it.
    unlocked = sorted(
        m for m in manifests
        if os.path.basename(m).lower() == "package.json" and os.path.dirname(m) not in lock_dirs
    )  # fmt: skip
    return {
        "routes": routes,
        "manifests": sorted(manifests),
        "unlocked_manifests": unlocked,
        "crypto_sinks": crypto_sinks[:MAX_CRYPTO_SINKS],
        "technique_sinks": technique_sinks[:MAX_TECHNIQUE_SINKS],
        "workflows": sorted(workflows),
    }


def extract(root):
    """Routes declared under ``root`` — the ``routes`` half of :func:`scan`."""
    return scan(root)["routes"]


if __name__ == "__main__":
    print(json.dumps(scan(sys.argv[1])))
