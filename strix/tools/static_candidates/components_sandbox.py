# mypy: ignore-errors
# ruff: noqa: PTH118, PTH119, PTH120, PTH122, PTH123, PTH202, T201, UP031
# Runs on whatever python3 the sandbox has: plain stdlib script, not package code.
"""Dependency scope and import search. Runs INSIDE the sandbox; standard library only.

    python3 components_sandbox.py <source-root>     # [{name, ecosystem, manifests}] on stdin

For each package: ``scope`` (``shipped`` / ``dev`` / ``unknown``, read from the
manifest beside the file trivy named) and ``imported`` (``true`` / ``false`` /
``"unknown"``, with up to three ``import_sites``) from one pass over the
first-party source. ``false`` is only given where the import statement names
the package (JavaScript, Go, Rust); elsewhere a miss is ``"unknown"``, and PHP
is not searched at all (a Composer name does not give the namespace). Both
are leads: a package can be loaded by a plugin system or a framework without
an import statement, and a transitive
dependency is never imported by first-party code yet may still run.
"""

from __future__ import annotations

import json
import os
import re
import sys


SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__",
    "site-packages", "bower_components", "third_party", "Pods", "target", ".next", "coverage",
    "test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "fixtures", "__mocks__",
    "mocks", "testdata",
}  # fmt: skip
TEST_FILE = re.compile(r"^(test_|mock|conftest\.)|(_test|\.test|\.spec)\.[A-Za-z]+$", re.IGNORECASE)
MAX_FILE_BYTES = 2_000_000
MAX_FILES = 40000
MAX_SITES = 3

# trivy result ``Type`` -> language family.
FAMILIES = {
    "npm": "node", "yarn": "node", "pnpm": "node", "bun": "node", "node-pkg": "node",
    "pip": "python", "pipenv": "python", "poetry": "python", "uv": "python",
    "python-pkg": "python",
    "gomod": "go", "pom": "java", "gradle": "java", "jar": "java", "sbt": "java",
    "bundler": "ruby", "gemspec": "ruby", "composer": "php", "cargo": "rust",
}  # fmt: skip
# Families whose import statement names the package, so "no import found" is an answer.
NAME_IS_IMPORT = {"node", "go", "rust"}
DEV_GROUPS = {
    "dev", "develop", "development", "test", "tests", "testing", "lint", "linting", "docs", "doc",
    "typing", "types", "ci", "bench", "benchmark", "tools",
}  # fmt: skip
# Distribution names whose import name differs (the common ones only).
PY_ALIASES = {
    "pyyaml": "yaml", "pillow": "PIL", "beautifulsoup4": "bs4", "python-dateutil": "dateutil",
    "scikit-learn": "sklearn", "pyjwt": "jwt", "opencv-python": "cv2", "python-jose": "jose",
    "protobuf": "google.protobuf", "attrs": "attr", "python-multipart": "multipart",
    "pycryptodome": "Crypto", "pycrypto": "Crypto", "python-dotenv": "dotenv",
    "msgpack-python": "msgpack", "pyopenssl": "OpenSSL", "setuptools": "pkg_resources",
}  # fmt: skip

SPEC_PATTERNS = {
    "node": re.compile(
        r"""(?:\brequire\(\s*|\bfrom\s+|\bimport\s+|\bimport\(\s*)['"]([^'"\n]+)['"]"""
    ),
    "python": re.compile(r"^\s*(?:from\s+([\w.]+)\s+import\b|import\s+([\w., ]+))", re.M),
    "go": re.compile(r"""^\s*(?:import\s+)?(?:[\w.]+\s+)?"([^"\n]+)"\s*$""", re.M),
    "java": re.compile(r"^\s*import\s+(?:static\s+)?([\w.]+)", re.M),
    "ruby": re.compile(r"""\brequire\s*\(?\s*['"]([^'"\n]+)['"]"""),
    "rust": re.compile(r"\b(?:use|extern\s+crate)\s+(?:::)?(\w+)|\b([a-z_][a-z0-9_]*)::"),
}
EXT_FAMILY = {
    ".js": "node", ".jsx": "node", ".mjs": "node", ".cjs": "node", ".ts": "node", ".tsx": "node",
    ".vue": "node", ".svelte": "node", ".py": "python", ".go": "go", ".java": "java",
    ".kt": "java", ".scala": "java", ".groovy": "java", ".rb": "ruby",
    ".rs": "rust",
}  # fmt: skip


def _prefixes(spec, sep):
    parts = spec.split(sep)
    return [sep.join(parts[: n + 1]) for n in range(len(parts))]


def _keys(family, match):  # noqa: PLR0911
    """Every package key an import statement may stand for."""
    groups = [g for g in match.groups() if g]
    if not groups:
        return []
    spec = groups[0]
    if family == "node":
        if spec.startswith((".", "/")):
            return []
        return ["/".join(spec.split("/")[: 2 if spec.startswith("@") else 1])]
    if family == "python":
        keys = []
        for part in spec.split(","):
            module = part.strip().split(" ")[0]
            if module and not module.startswith("."):
                keys.extend(_prefixes(module, "."))
        return keys
    if family in ("go", "ruby"):
        return _prefixes(spec, "/")
    if family == "java":
        return _prefixes(spec, ".")
    return [spec]


def index_imports(root):
    """``{family: {key: ["file:line", ...]}}`` for first-party, non-test source under ``root``."""
    index = {}
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            family = EXT_FAMILY.get(os.path.splitext(name)[1].lower())
            if family is None or TEST_FILE.search(name):
                continue
            seen += 1
            if seen > MAX_FILES:
                return index
            full = os.path.join(dirpath, name)
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    continue
                with open(full, encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError:
                continue
            rel = os.path.relpath(full, root)
            sites = index.setdefault(family, {})
            for match in SPEC_PATTERNS[family].finditer(text):
                for key in _keys(family, match):
                    found = sites.setdefault(key, [])
                    if len(found) < MAX_SITES:
                        where = "%s:%d" % (rel, text.count("\n", 0, match.start()) + 1)
                        if where not in found:
                            found.append(where)
    return index


def import_names(name, family):
    """The keys ``index_imports`` would hold if first-party code imports ``name``."""
    if family == "python":
        lower = re.sub(r"[-_.]+", "-", name.lower())
        names = [lower.replace("-", "_"), lower.replace("-", ".")]
        if lower in PY_ALIASES:
            names.append(PY_ALIASES[lower])
        if lower.startswith("python-"):
            names.append(lower[7:].replace("-", "_"))
        return names
    if family == "java":
        return [name.split(":")[0]]  # the group id is usually the package prefix
    if family == "ruby":
        return [name, name.replace("-", "/"), name.replace("-", "_")]
    if family == "rust":
        return [name.replace("-", "_")]
    return [name]


def find_import(index, name, family):
    """``(imported, sites)``; ``"unknown"`` where an absent import statement proves nothing."""
    if family not in SPEC_PATTERNS:
        return "unknown", []
    sites = index.get(family, {})
    for key in import_names(name, family):
        if sites.get(key):
            return True, sites[key][:MAX_SITES]
    return (False if family in NAME_IS_IMPORT else "unknown"), []


# --- dev or shipped, from the manifest ---


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def _json(path):
    try:
        data = json.loads(_read(path) or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _toml(path):
    try:
        import tomllib  # noqa: PLC0415 - absent before Python 3.11; the sandbox's may be older

        return tomllib.loads(_read(path))
    except Exception:  # noqa: BLE001 - an old python3 or a broken file: scope stays unknown
        return {}


def _pep503(name):
    return re.sub(r"[-_.]+", "-", str(name).lower())


def _requirement_names(items):
    names = set()
    for item in items if isinstance(items, (list, dict)) else []:
        found = re.match(r"\s*([A-Za-z0-9][\w.-]*)", str(item))
        if found:
            names.add(_pep503(found.group(1)))
    return names


def _node_scope(directory, name):
    package = _json(os.path.join(directory, "package.json"))
    for field in ("dependencies", "optionalDependencies", "peerDependencies"):
        if name in (package.get(field) or {}):
            return "shipped"
    return "dev" if name in (package.get("devDependencies") or {}) else "unknown"


REQUIREMENTS_DEV = re.compile(
    r"(^|[-_./])(dev|develop|development|tests?|testing|lint|docs?|ci)([-_./]|$)"
)


def _pyproject_scope(directory, name):
    data = _toml(os.path.join(directory, "pyproject.toml"))
    project = data.get("project") or {}
    tool = data.get("tool") or {}
    poetry = tool.get("poetry") or {}
    if name in _requirement_names(project.get("dependencies")) or name in _requirement_names(
        poetry.get("dependencies")
    ):
        return "shipped"
    dev, shipped = set(), set()
    for extra, items in (project.get("optional-dependencies") or {}).items():
        (dev if extra.lower() in DEV_GROUPS else shipped).update(_requirement_names(items))
    # PEP 735 groups and tool-specific dev lists never reach the published metadata.
    for items in (data.get("dependency-groups") or {}).values():
        dev.update(_requirement_names(items))
    for group in (poetry.get("group") or {}).values():
        dev.update(_requirement_names((group or {}).get("dependencies")))
    dev.update(_requirement_names(poetry.get("dev-dependencies")))
    dev.update(_requirement_names((tool.get("uv") or {}).get("dev-dependencies")))
    if name in shipped:
        return "shipped"
    return "dev" if name in dev else "unknown"


def _python_scope(path, rel, name):
    base = os.path.basename(path).lower()
    name = _pep503(name)
    if base.endswith(".txt"):
        # The file and its folder inside the repository: requirements/dev.txt.
        tail = "/".join(rel.replace(os.sep, "/").lower().split("/")[-2:])
        return "dev" if REQUIREMENTS_DEV.search(tail[: -len(".txt")]) else "shipped"
    if base == "pipfile.lock":
        lock = _json(path)
        if name in {_pep503(k) for k in (lock.get("default") or {})}:
            return "shipped"
        return "dev" if name in {_pep503(k) for k in (lock.get("develop") or {})} else "unknown"
    return _pyproject_scope(os.path.dirname(path), name)


GEM_GROUP = re.compile(r"^\s*group\s+(.+?)\s+do\b")
GEM_LINE = re.compile(r"""^\s*gem\s+['"]([^'"]+)['"](.*)$""")


def _bundler_scope(directory, name):
    groups = []  # one entry per open block: its group names, or None for a non-group block
    for line in _read(os.path.join(directory, "Gemfile")).splitlines():
        opened = GEM_GROUP.match(line)
        if opened:
            groups.append(set(re.findall(r":(\w+)", opened.group(1))))
        elif re.match(r"^\s*(source|platforms?|install_if|path|git|github)\b.*\bdo\b", line):
            groups.append(None)
        elif re.match(r"^\s*end\b", line) and groups:
            groups.pop()
        gem = GEM_LINE.match(line)
        if gem and gem.group(1) == name:
            inline = re.search(r"\bgroups?\b(.*)", gem.group(2))
            named = set(re.findall(r":(\w+)", inline.group(1))) if inline else set()
            for block in groups:
                named |= block or set()
            return "dev" if named and named <= DEV_GROUPS else "shipped"
    return "unknown"


def _pom_scope(path, name):
    group, _, artifact = name.partition(":")
    for block in re.findall(r"<dependency>(.*?)</dependency>", _read(path), re.S):
        if "<artifactId>%s</artifactId>" % artifact not in block:
            continue
        if group and "<groupId>" in block and "<groupId>%s</groupId>" % group not in block:
            continue
        scope = re.search(r"<scope>\s*(\w+)\s*</scope>", block)
        return "dev" if scope and scope.group(1) == "test" else "shipped"
    return "unknown"


def _composer_scope(path, name):
    directory = os.path.dirname(path)
    manifest = _json(os.path.join(directory, "composer.json"))
    if name in (manifest.get("require") or {}):
        return "shipped"
    if name in (manifest.get("require-dev") or {}):
        return "dev"
    lock = _json(os.path.join(directory, "composer.lock"))
    if any(p.get("name") == name for p in lock.get("packages") or []):
        return "shipped"
    return (
        "dev" if any(p.get("name") == name for p in lock.get("packages-dev") or []) else "unknown"
    )


def _cargo_scope(directory, name):
    manifest = _toml(os.path.join(directory, "Cargo.toml"))
    if name in (manifest.get("dependencies") or {}):
        return "shipped"
    for table in ("dev-dependencies", "build-dependencies"):
        if name in (manifest.get(table) or {}):
            return "dev"
    return "unknown"


def manifest_scope(root, name, ecosystem, manifests):
    """``shipped`` if any manifest ships the package, else ``dev`` if one says dev, else unknown.

    Only what a manifest states. A transitive dependency is in no manifest and
    stays ``unknown``, as does everything in ``go.mod``, which has no dev section.
    """
    family = FAMILIES.get(ecosystem)
    found = set()
    for manifest in manifests or []:
        path = os.path.join(root, manifest)
        directory = os.path.dirname(path)
        if family == "node":
            found.add(_node_scope(directory, name))
        elif family == "python":
            found.add(_python_scope(path, manifest, name))
        elif family == "ruby":
            found.add(_bundler_scope(directory, name))
        elif ecosystem == "pom":
            found.add(_pom_scope(path, name))
        elif family == "php":
            found.add(_composer_scope(path, name))
        elif family == "rust":
            found.add(_cargo_scope(directory, name))
    for scope in ("shipped", "dev"):
        if scope in found:
            return scope
    return "unknown"


def analyse(root, packages):
    index = index_imports(root)
    out = []
    for package in packages:
        name = str(package.get("name") or "")
        ecosystem = str(package.get("ecosystem") or "")
        imported, sites = find_import(index, name, FAMILIES.get(ecosystem))
        out.append(
            {
                "scope": manifest_scope(root, name, ecosystem, package.get("manifests")),
                "imported": imported,
                "import_sites": sites,
            }
        )
    return out


if __name__ == "__main__":
    print(json.dumps(analyse(sys.argv[1], json.load(sys.stdin))))
