---
name: source-aware-whitebox
description: Coordination playbook for source-aware white-box testing with static triage and dynamic validation
---

# Source-Aware White-Box Coordination

Source is available, so plan for static triage and dynamic proof together.

## What Is Already Done

Before any agent starts, the runner runs opengrep, gitleaks (the working tree and every git ref) and trivy over each mounted repository. Raw output is in `/workspace/.source-aware/<repo>/`, and every grouped hit is a candidate in the static candidate ledger (`list_static_candidates`) that must be closed before the scan can finish. Nobody re-runs those three.

## What Each Repository Still Needs

- An AST-structural pass (`sg` and/or tree-sitter) — the source_aware_sast skill, which every white-box specialist has, covers it.
- A CI/CD owner for every repository with workflows (`ci_cd_pipeline_security`), and a mobile owner when `android/` or `ios/` code exists (`mobile_application_security`). When the infrastructure repository that defines CI cloud roles is not mounted, say so in the coverage evidence.
- Static review of the surfaces dynamic testing cannot reach — admin and staff APIs, impersonation and delegated access, workers, WebSocket consumers — with the same depth as the live ones.
- Owners for the static candidates: assign hunters by component so every candidate in the ledger gets confirmed, ruled out or left as a stated proof gap.
- A dependency-provenance pass — not just known CVEs, but supply-chain hygiene: typosquatted or confusable package names, a dependency resolving to an unexpected registry or scope, lockfile integrity (a pinned version whose hash or source does not match the registry), and packages with known-malicious advisories. Assign it with the `dependency_cve_scanning` and `npx_confusion` skills; it is a distinct finding class that a CVE-only pass misses.

## Delegation

- Keep hunters specialized by component and risk class, and point them at the candidates and code paths triage ranked, and at the running app when one can be started.
- Static findings are hypotheses: a hunter proves them dynamically where it can, and files a static-only trace at reduced confidence only when running the code proved impossible.
