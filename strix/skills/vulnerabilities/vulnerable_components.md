---
name: vulnerable-components
description: Known-vulnerable and untrustworthy third-party components — dependencies with known CVEs, outdated libraries, and supply-chain risks (typosquatting, dependency confusion, unexpected registries, lockfile integrity, malicious packages)
---

# Vulnerable & Untrustworthy Components

Most applications are mostly other people's code. This class is two jobs: components with **known vulnerabilities**, and components you should not trust in the first place (**supply-chain hygiene**). A CVE-only pass misses the second half.

## Known-vulnerable dependencies

- The static pre-pass runs trivy; read its candidates (`list_static_candidates`) first, but do not stop there — trivy needs a lockfile it understands, and an app can pin a vulnerable version a scanner missed.
- For each dependency manifest (`package.json`/`package-lock.json`, `requirements.txt`/`poetry.lock`, `go.mod`, `pom.xml`, `Gemfile.lock`, `composer.lock`), identify versions with known advisories.
- Read the pinned versions yourself for security-critical libraries: token and session handling (JWT, cookies), HTML sanitizers, XML/YAML parsers, crypto and template engines. A major version years behind current (e.g. a `0.x` JWT middleware) usually carries advisories trivy's database files under a different package name or not at all.
- A single dependency pinned to a version with a publicly disclosed, exploitable advisory is a finding on its own when the app actually exercises the vulnerable path — name the component, the pinned version, and the GHSA/CVE, and show the call site or route that reaches it. File it even if the static pre-pass missed the manifest; "the scanner was quiet" is not reachability evidence either way.
- A known CVE is a lead, not a finding: establish reachability. Is the vulnerable code path called? Is the sink attacker-reachable in this deployment? File `create_dependency_report` for the CVE, and a full `create_vulnerability_report` when you can drive it end to end.

## Supply-chain hygiene (distinct from CVEs)

- **Typosquatting / confusable names**: a dependency one edit away from a popular package (`lodahs`, `crossenv`, `react-dom-router`).
- **Dependency confusion**: an internal/scoped package name that could resolve from a public registry, or a dependency pointing at an unexpected registry or scope.
- **Lockfile integrity**: a pinned version whose integrity hash or resolved source does not match the registry; a git/url/tarball dependency.
- **Install-time risk**: `postinstall`/lifecycle scripts, a package with known-malicious advisories, an abandoned or recently-hijacked package.
- **Frontend**: a `<script src>` to a third-party origin without SRI; a bundled library with a known CVE.

## How to record

Review this class once per repository and record coverage under it (``vulnerable components``). When the target is live-only with no manifest to read, record it `not_applicable` with that reason. The two custom skills `dependency_cve_scanning` and `npx_confusion` go deeper; load them when you work this class.

## Container Images and Runtime Infrastructure

Read Dockerfiles, compose files, Helm charts and the image references in CI. For each base image or runtime component (node, nginx, a database, a sidecar) record the exact image and tag or digest, whether it is pinned, whether it runs as root, and its known vulnerabilities (a trivy image scan when the image is available, otherwise match the tag against advisories with `web_search`). Name the component as specifically as you can, image, tag and advisory, because a vague "outdated image" is not actionable. A deprecated, end-of-life or unpinned base image is a finding without a CVE: file it low or medium with its end-of-life date through `create_vulnerability_report`; file through `create_dependency_report` when you have a CVE or GHSA id and a version.
