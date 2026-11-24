---
name: ci_cd_pipeline_security
description: CI/CD pipeline security for repositories — GitHub Actions script injection, OIDC cloud-role trust scope, secrets reachable from unreviewed code, unprotected deploys, and build provenance (image or artifact planted under a release tag)
---

# CI/CD Pipeline Security

White-box class: one owner per repository with a `.github/workflows/` (or
GitLab/Circle/Buildkite config). A pipeline that ships to production is the
shortest path from "can push a branch" to "runs code in production", so review
every workflow file in every repository, not only the one with the obvious bug.

The attacker is whoever can trigger the workflow: a fork PR author, any
collaborator with write access, or a stolen developer token. State which one
each finding needs.

## Checklist (every workflow file)

1. **Triggers.** `pull_request_target`, `workflow_run`, `issue_comment` run with
   secrets on attacker-influenced input. `push` with no `branches:` filter and
   `workflow_dispatch` with no ref check run whatever branch someone pushes.
2. **Script injection.** `${{ }}` inside `run:` pastes text into shell source.
   Beyond `github.event.*` titles and bodies, check `github.head_ref`,
   `github.ref_name`, tag names, `inputs.*`, and `env.*` / step outputs that
   were filled from any of those. Git ref names may contain `"`, `;` and `$()`.
3. **Secrets reachable from unreviewed code.** A job that holds a secret and
   then checks out or executes PR-head code (`pip install -r` from the PR,
   `npm install` with lifecycle scripts, a local action, a test run) gives that
   secret to the PR author. Secrets at workflow-level `env:` reach every job;
   repository or organization secrets outside a protected `environment:` are
   readable by any branch that edits the workflow.
4. **OIDC trust.** Find the cloud role each workflow assumes
   (`aws-actions/configure-aws-credentials` `role-to-assume`, GCP workload
   identity, Azure federated credentials) and its trust policy in the IaC
   repository when it is mounted. A `sub` of `repo:org/repo:*` lets any branch,
   tag or PR run take the role. Production roles should require
   `ref:refs/heads/main` or `environment:production`.
5. **Deploy gates.** A production deploy job without `environment:` protection
   (required reviewers, branch restriction) is deployable from any ref by any
   writer. Look for "bypass freeze" style inputs.
6. **Provenance.** Builds from unreviewed branches pushing to the production
   registry; deploys selecting the artifact by a tag name that a branch build
   can create first ("skip build if tag exists"); release tags pointing at
   commits not on the protected branch.
7. **Self-approval and branch protection.** Bot keys or PATs that can approve
   PRs or bypass branch rules, exposed to PR-triggered jobs or to
   `workflow_dispatch` from any branch.
8. **Pinning.** Third-party actions by tag rather than full commit SHA (the
   static baseline flags these; weigh them by what the job can reach).

## Validation

Pipelines are proved from source; do not push branches, open PRs, or run
workflows against the real repository. A finding needs: the trigger and who
can fire it, the exact line where attacker input or code meets the secret or
role, and what that secret or role reaches (cite the trust policy or the
deploy step). Mark the impact `not_demonstrated` reachability when the IaC that
grants the role is not mounted, and say which file would settle it.

## False Positives

- Fork PRs get no secrets and a read-only token unless `pull_request_target`
  or an explicit secret pass-through is used.
- `${{ }}` of values the attacker cannot set (`github.sha`, `github.run_id`,
  `secrets.*`, constants).
- A role whose trust policy is already scoped to the protected branch or a
  protected environment.
