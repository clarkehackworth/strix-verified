"""Run the white-box static baseline in code and turn its output into candidates.

The source-aware prompt used to ask each agent to remember to run opengrep,
gitleaks and trivy. Here the runner runs them once, before any agent starts,
and every grouped hit becomes a candidate that must be closed before the scan
can finish. Coverage stops depending on an agent's diligence.

Raw tool output also lands in ``/workspace/.source-aware/<subdir>/`` so agents
read it instead of re-running the tools.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from itertools import zip_longest
from typing import Any

from strix.report.writer import atomic_write_text
from strix.tools.static_candidates.components import (
    annotate_components,
    merge_scope,
    trivy_scope,
)


logger = logging.getLogger(__name__)

_ART_ROOT = "/workspace/.source-aware"
_PREPASS_TIMEOUT_S = 45 * 60

# One shell script per source root: the three tools in parallel, each writing
# JSON. Failures leave a missing or empty file, which parses to no candidates.
_PREPASS_SCRIPT = r"""
set -u
src="$1"; art="$2"
mkdir -p "$art"
cd "$src" || exit 2
opengrep scan --config /opt/opengrep-rules --taint-intrafile --quiet \
  --json --output "$art/opengrep.json" . >/dev/null 2>"$art/opengrep.log" &
gitleaks detect --no-git --source . --report-format json \
  --report-path "$art/gitleaks.json" --exit-code 0 >/dev/null 2>"$art/gitleaks.log" &
# Secrets removed from the tree stay valid in history: scan every ref too. The
# source is bind-mounted, so git's ownership check is relaxed for this call only.
if git rev-parse --git-dir >/dev/null 2>&1; then
  GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0='*' \
  gitleaks git --log-opts="--all" --report-format json \
    --report-path "$art/gitleaks-history.json" --exit-code 0 . \
    >/dev/null 2>"$art/gitleaks-history.log" &
fi
# Installed packages and vendored example apps duplicate the lockfiles and
# bury the hits that matter; the lockfiles at the project roots cover them.
# Dev dependencies are listed too, each marked `Dev` on its package entry, so
# dev-versus-shipped is read from the report instead of being dropped unseen.
trivy fs --scanners vuln --severity HIGH,CRITICAL --timeout 30m --offline-scan \
  --include-dev-deps --list-all-pkgs \
  --skip-dirs '**/node_modules' --skip-dirs '**/.venv' --skip-dirs '**/venv' \
  --skip-dirs '**/site-packages' --skip-dirs '**/Pods' --skip-dirs '**/vendor/bundle' \
  --format json --output "$art/trivy-fs.json" . >/dev/null 2>"$art/trivy.log" &
# trivy fs reads versions from lockfiles only. A Node project that ships none
# (`.npmrc package-lock=false`) yields zero results, which reads as "clean".
# Then the installed tree is the only record of what ships: rootfs mode parses
# node_modules/*/package.json, so scan that instead of skipping it.
if [ -n "$(find . -path '*/node_modules' -prune -o -name package.json -print 2>/dev/null \
       | head -n 1)" ] \
  && [ -z "$(find . -path '*/node_modules' -prune -o \( -name package-lock.json \
       -o -name npm-shrinkwrap.json -o -name yarn.lock -o -name pnpm-lock.yaml \) -print \
       2>/dev/null | head -n 1)" ]; then
  trivy rootfs --scanners vuln --severity HIGH,CRITICAL --timeout 30m --offline-scan \
    --list-all-pkgs --skip-dirs '**/.venv' --skip-dirs '**/venv' \
    --format json --output "$art/trivy-rootfs.json" . >/dev/null 2>"$art/trivy-rootfs.log" &
fi
# Misconfiguration checks (Dockerfile, Kubernetes, Terraform, ...), best effort:
# a separate run so its failure cannot take the vulnerability scan with it.
# --skip-check-update keeps it to the checks embedded in the binary, which need
# no network and no policy cache.
trivy config --skip-check-update --severity HIGH,CRITICAL --timeout 15m \
  --skip-dirs '**/node_modules' --skip-dirs '**/.venv' --skip-dirs '**/venv' \
  --skip-dirs '**/site-packages' --skip-dirs '**/Pods' --skip-dirs '**/vendor/bundle' \
  --format json --output "$art/trivy-config.json" . >/dev/null 2>"$art/trivy-config.log" &
wait
for f in opengrep gitleaks gitleaks-history trivy-fs trivy-rootfs trivy-config; do
  printf '===%s===\n' "$f"; cat "$art/$f.json" 2>/dev/null; printf '\n'
done
"""

_SEVERITY_RANK = {"critical": 0, "high": 1, "error": 1, "medium": 2, "warning": 2}


def _split_sections(stdout: str) -> dict[str, Any]:
    sections: dict[str, Any] = {}
    name: str | None = None
    buf: list[str] = []
    for line in stdout.splitlines():
        if line.startswith("===") and line.endswith("===") and len(line) > 6:
            if name:
                sections[name] = "\n".join(buf)
            name, buf = line.strip("="), []
        else:
            buf.append(line)
    if name:
        sections[name] = "\n".join(buf)
    parsed: dict[str, Any] = {}
    for key, text in sections.items():
        try:
            parsed[key] = json.loads(text) if text.strip() else None
        except json.JSONDecodeError:
            logger.warning("static pre-pass: %s output is not JSON", key)
            parsed[key] = None
    return parsed


def _cwe_of(metadata: dict[str, Any]) -> str | None:
    raw = metadata.get("cwe")
    first = raw[0] if isinstance(raw, list) and raw else raw
    if isinstance(first, str) and first.upper().startswith("CWE-"):
        return first.split(":")[0].strip().upper()
    return None


def _add_history_leaks(
    history: Any,
    in_tree: set[tuple[str, str, str]],
    add: Any,
    grouped: dict[tuple[str, str, str], dict[str, Any]],
) -> None:
    """Candidates for secrets found only in git history (``gitleaks git --log-opts=--all``)."""
    for r in history if isinstance(history, list) else []:
        rule, file = str(r.get("RuleID") or "secret"), str(r.get("File") or "")
        if (str(r.get("RuleID")), str(r.get("File")), str(r.get("Secret"))) in in_tree:
            continue  # still in the working tree: the gitleaks candidate covers it
        add(
            "gitleaks-history",
            rule,
            file,
            None,
            # Below live secrets and high code hits: it matters only if never rotated.
            severity="medium",
            message=(
                f"{r.get('Description') or 'possible hard-coded secret'} in git history "
                "(removed from the working tree, still recoverable from history until rotated)"
            )[:300],
            cwe="CWE-798",
        )
        commits = grouped[("gitleaks-history", rule, file)].setdefault("commits", [])
        commit = str(r.get("Commit") or "")[:12]
        if commit and commit not in commits and len(commits) < 10:
            commits.append(commit)


def _add_misconfigurations(report: Any, add: Any) -> None:
    """Candidates of class ``misconfiguration`` from ``trivy config``, one per (check, file).

    Anything that is not the expected report (scanner missing, crashed, no
    checks available) yields nothing: this scanner is best effort.
    """
    results = report.get("Results") if isinstance(report, dict) else None
    for result in results if isinstance(results, list) else []:
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target") or "")
        found = result.get("Misconfigurations")
        for m in found if isinstance(found, list) else []:
            if not isinstance(m, dict) or str(m.get("Status") or "FAIL").upper() != "FAIL":
                continue
            cause = m.get("CauseMetadata")
            line = cause.get("StartLine") if isinstance(cause, dict) else None
            title = str(m.get("Title") or "misconfiguration")
            detail = str(m.get("Message") or "")
            add(
                "trivy-config",
                str(m.get("ID") or m.get("AVDID") or "misconfiguration"),
                target,
                line if isinstance(line, int) and line > 0 else None,
                severity=str(m.get("Severity") or "medium").lower(),
                message=(f"{title}: {detail}" if detail else title)[:300],
                title=title[:200],
                config_type=str(result.get("Type") or ""),
                **{"class": "misconfiguration"},
            )


def _trivy_packages(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The result's package list by id, present when trivy ran with ``--list-all-pkgs``."""
    packages: dict[str, dict[str, Any]] = {}
    listed = result.get("Packages")
    for package in listed if isinstance(listed, list) else []:
        if isinstance(package, dict):
            name = f"{package.get('Name')}@{package.get('Version')}"
            packages[str(package.get("ID") or name)] = package
            packages.setdefault(name, package)
    return packages


def candidates_from_outputs(outputs: dict[str, Any], *, root: str) -> list[dict[str, Any]]:
    """Group raw tool output into candidates. Pure, so it is testable without a sandbox.

    opengrep hits group by (rule, file); gitleaks by (rule, file); trivy by
    package and version; trivy misconfigurations by (check, file). INFO-level
    opengrep hits are dropped as noise.
    """
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add(tool: str, rule: str, file: str, line: int | None, **fields: Any) -> None:
        key = (tool, rule, file)
        cand = grouped.get(key)
        if cand is None:
            cand = grouped[key] = {
                "tool": tool,
                "rule": rule,
                "file": file,
                "root": root,
                "lines": [],
                **fields,
            }
        if line is not None and line not in cand["lines"] and len(cand["lines"]) < 20:
            cand["lines"].append(line)

    for r in (outputs.get("opengrep") or {}).get("results") or []:
        extra = r.get("extra") or {}
        severity = str(extra.get("severity") or "").lower()
        if severity not in ("error", "warning"):
            continue
        add(
            "opengrep",
            str(r.get("check_id") or "unknown"),
            str(r.get("path") or ""),
            (r.get("start") or {}).get("line"),
            severity="high" if severity == "error" else "medium",
            message=str(extra.get("message") or "")[:300],
            cwe=_cwe_of(extra.get("metadata") or {}),
        )

    leaks = outputs.get("gitleaks")
    in_tree: set[tuple[str, str, str]] = set()
    for r in leaks if isinstance(leaks, list) else []:
        in_tree.add((str(r.get("RuleID")), str(r.get("File")), str(r.get("Secret"))))
        add(
            "gitleaks",
            str(r.get("RuleID") or "secret"),
            str(r.get("File") or ""),
            r.get("StartLine"),
            severity="high",
            message=str(r.get("Description") or "possible hard-coded secret")[:300],
            cwe="CWE-798",
        )

    _add_history_leaks(outputs.get("gitleaks-history"), in_tree, add, grouped)

    # One candidate per package version, however many manifests pin it: the
    # question (is the vulnerable code reachable?) is the same for each copy.
    # rootfs results exist only when the tree has no lockfile (see the script).
    trivy_results = [
        *((outputs.get("trivy-fs") or {}).get("Results") or []),
        *((outputs.get("trivy-rootfs") or {}).get("Results") or []),
    ]
    for result in trivy_results:
        target = str(result.get("Target") or "")
        result_type = str(result.get("Type") or "")
        packages = _trivy_packages(result)
        for v in result.get("Vulnerabilities") or []:
            pkg = f"{v.get('PkgName')}@{v.get('InstalledVersion')}"
            key = ("trivy", pkg, "")
            severity = str(v.get("Severity") or "high").lower()
            if key not in grouped:
                add(
                    "trivy",
                    pkg,
                    "",
                    None,
                    severity=severity,
                    manifests=[],
                    package=str(v.get("PkgName") or ""),
                    ecosystem=result_type,
                )
            cand = grouped[key]
            listed = packages.get(str(v.get("PkgID") or pkg)) or packages.get(pkg)
            cand["scope"] = merge_scope(cand.get("scope"), trivy_scope(result_type, listed))
            relationship = str((listed or {}).get("Relationship") or "")
            # Direct in any manifest is direct: that is the one first-party code can import.
            if relationship and cand.get("relationship") != "direct":
                cand["relationship"] = relationship
            if _SEVERITY_RANK.get(severity, 3) < _SEVERITY_RANK.get(cand["severity"], 3):
                cand["severity"] = severity
            if target and target not in cand["manifests"]:
                cand["manifests"].append(target)
                if not cand["file"]:
                    cand["file"] = target
            ids = cand.setdefault("advisories", [])
            vid = v.get("VulnerabilityID")
            if vid and vid not in ids:
                ids.append(vid)
            cand["message"] = f"{pkg} has known advisories: {', '.join(ids[:8])}"

    _add_misconfigurations(outputs.get("trivy-config"), add)

    return sorted(
        grouped.values(),
        key=lambda c: (_SEVERITY_RANK.get(c.get("severity", ""), 3), c["file"], c["rule"]),
    )


def cache_key(candidate: dict[str, Any], file_sha256: str | None, fingerprint: str) -> str | None:
    """Content-addressed identity of a candidate, or ``None`` when the file hash is unknown.

    The same rule on the same path of the same repository, with byte-identical
    file content and the same prompts and skills, is the same question; a
    closure for it can carry across runs. Repository and path are part of the
    key because "safe here" says nothing about a copy of the file elsewhere.
    """
    if not file_sha256:
        return None
    raw = "|".join(
        (
            candidate["tool"],
            candidate["rule"],
            str(candidate.get("repo") or candidate.get("root") or ""),
            candidate["file"],
            file_sha256,
            fingerprint,
        )
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


async def run_static_prepass(
    session: Any,
    sources: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Run the baseline over each ``{"workspace_path", "subdir"}`` source and collect candidates.

    Optional per-source keys: ``identity`` (what the closure cache treats as the
    repository), ``only_files`` (keep only hits in these files: diff scope), and
    ``graph_path`` (a built call graph used to label each hit's reachability).

    Each candidate gets ``file_sha256`` for the cross-run closure cache.
    Failures are logged and yield no candidates for that source: a broken
    pre-pass must not block a scan, and the agents still have the skill.
    """
    per_source: list[list[dict[str, Any]]] = []
    for source in sources:
        root = source["workspace_path"]
        art = f"{_ART_ROOT}/{source['subdir']}"
        try:
            result = await session.exec(
                "sh",
                "-c",
                _PREPASS_SCRIPT,
                "sh",
                root,
                art,
                timeout=_PREPASS_TIMEOUT_S,
                shell=False,
            )
        except Exception:
            logger.exception("static pre-pass failed for %s", root)
            continue
        outputs = _split_sections(result.stdout.decode("utf-8", "replace"))
        candidates = candidates_from_outputs(outputs, root=root)
        only_files = source.get("only_files")
        if only_files is not None:
            # Diff scope: pre-existing hits outside the change are not this scan's job.
            wanted = {str(f).lstrip("./") for f in only_files}
            candidates = [c for c in candidates if c["file"].lstrip("./") in wanted]
        for candidate in candidates:
            candidate["repo"] = source.get("identity") or root
        await _attach_hashes(session, root, candidates)
        await annotate_components(session, root, candidates)
        graph_path = source.get("graph_path")
        if graph_path:
            from strix.tools.static_candidates.callgraph import label_candidates

            await label_candidates(session, graph_path, candidates)
        per_source.append(candidates)
        logger.info("static pre-pass: %d candidate(s) in %s", len(candidates), root)
    return merge_by_severity(per_source)


#: Tools whose hits are about third-party packages rather than this code.
SCA_TOOLS = frozenset({"trivy"})
#: Share of the ledger cap dependency hits may take while code hits are waiting.
SCA_CAP_SHARE = 0.2


def order_for_cap(found: list[dict[str, Any]], cap: int) -> list[dict[str, Any]]:
    """Reorder ``found`` so the first ``cap`` entries are the ones worth tracking.

    Dependency hits are numerous and rank high on CVSS alone, so left in
    severity order they fill the cap before any finding in the code itself.
    They get at most ``SCA_CAP_SHARE`` of the cap while code hits are left
    over; a share neither side uses goes to the other. Order within each side
    is kept, and everything is returned, so the over-cap count stays true.
    """
    code = [c for c in found if c.get("tool") not in SCA_TOOLS | CONFIG_TOOLS]
    sca = [c for c in found if c.get("tool") in SCA_TOOLS]
    config = [c for c in found if c.get("tool") in CONFIG_TOOLS]
    # Within the dependency share, what ships goes before dev-only packages.
    sca.sort(key=lambda c: c.get("scope") == "dev")
    # Sample/fixture files and best-practice rules give way to real sinks of any
    # severity: a HIGH IaC check on a sample .tf must not push out a code sink.
    code.sort(key=is_low_signal)
    config.sort(key=is_low_signal)
    sca_take = min(len(sca), max(int(cap * SCA_CAP_SHARE), 1)) if sca else 0
    config_take = min(len(config), max(int(cap * CONFIG_CAP_SHARE), 1)) if config else 0
    code_take = min(len(code), cap - sca_take - config_take)
    # A share one side leaves unused goes to the others, dependencies first.
    spare = cap - code_take - sca_take - config_take
    extra = min(spare, len(sca) - sca_take)
    sca_take += extra
    config_take += min(spare - extra, len(config) - config_take)
    head = code[:code_take] + sca[:sca_take] + config[:config_take]
    head.sort(key=lambda c: (is_low_signal(c), _SEVERITY_RANK.get(c.get("severity", ""), 3)))
    return head + code[code_take:] + sca[sca_take:] + config[config_take:]


#: Configuration scanners: many near-duplicate hits per IaC file, rarely the bug.
CONFIG_TOOLS = frozenset({"trivy-config"})
#: Share of the ledger cap configuration hits may take while code hits are left over.
CONFIG_CAP_SHARE = 0.1
#: Paths holding samples, fixtures or docs rather than code that runs.
_LOW_SIGNAL_PATH = re.compile(
    r"(^|/)(codefixes|examples?|samples?|fixtures?|tests?|__tests__|specs?|docs?|demo)(/|$)",
    re.IGNORECASE,
)


def is_low_signal(candidate: dict[str, Any]) -> bool:
    """A best-practice rule, or a hit in sample/fixture/test/doc code."""
    rule = str(candidate.get("rule") or "")
    return ".best-practice." in rule or bool(
        _LOW_SIGNAL_PATH.search(str(candidate.get("file") or ""))
    )


def merge_by_severity(per_source: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """One list ordered by severity, taking turns between sources within each severity.

    The ledger tracks only the first ``static_max_candidates``. Concatenating the
    sources would let the first one fill the cap, leaving the others untracked
    whatever their severity.
    """
    by_rank: dict[int, list[list[dict[str, Any]]]] = {}
    for candidates in per_source:
        buckets: dict[int, list[dict[str, Any]]] = {}
        for candidate in candidates:
            rank = _SEVERITY_RANK.get(candidate.get("severity", ""), 3)
            buckets.setdefault(rank, []).append(candidate)
        for rank, bucket in buckets.items():
            by_rank.setdefault(rank, []).append(bucket)
    merged: list[dict[str, Any]] = []
    for rank in sorted(by_rank):
        for group in zip_longest(*by_rank[rank]):
            merged.extend(c for c in group if c is not None)
    return merged


async def _attach_hashes(session: Any, root: str, candidates: list[dict[str, Any]]) -> None:
    files = sorted({c["file"] for c in candidates if c["file"]})
    if not files:
        return
    try:
        result = await session.exec(
            "sh",
            "-c",
            'cd "$1" && shift && sha256sum -- "$@"',
            "sh",
            root,
            *files,
            timeout=300,
            shell=False,
        )
    except Exception:  # noqa: BLE001 - hashes only feed the cache; never block the scan
        logger.warning("could not hash candidate files in %s", root, exc_info=True)
        return
    hashes: dict[str, str] = {}
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        digest, _, name = line.partition("  ")
        if name:
            hashes[name] = digest
    for c in candidates:
        c["file_sha256"] = hashes.get(c["file"])


def load_closure_cache(path: Any) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def save_closure_cache(path: Any, cache: dict[str, Any]) -> None:
    try:
        atomic_write_text(path, json.dumps(cache, ensure_ascii=False, indent=1))
    except OSError:
        logger.warning("could not write the static closure cache at %s", path, exc_info=True)
