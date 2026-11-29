# Strix — Agent Guide

Strix is an open-source autonomous AI pentesting tool. This file is for AI coding agents that want to **use** Strix (run security scans) or **contribute** to it.

## Using Strix from an agent

Install the agent skills for step-by-step workflows:

```bash
npx skills add clarkehackworth/strix-verified
```

- `penetration-testing-with-strix` — run a headless pentest against code, URLs, domains, or IPs and read results (covers both run modes below)
- `managed-pentesting-with-strix` — drive the managed app.strix.ai platform via REST (no local Docker/LLM needed)
- `fix-security-vulnerabilities-with-strix` — remediate findings and re-run Strix to verify
- `ci-security-scanning-with-strix` — add PR scanning to CI/CD (self-hosted CLI or managed app)

Target-specific workflows built on the same engine:

- `application-security-testing` — whole-product AppSec review: pick the right test per asset, then rank the results
- `web-app-penetration-testing` — black-box pentest of a live web app or staging site
- `api-security-testing` — REST/GraphQL APIs and the OWASP API Security Top 10 (BOLA/IDOR, authz)
- `owasp-top-10-testing` — systematic OWASP Top 10 assessment with honest per-category coverage
- `find-security-vulnerabilities-in-code` — white-box review of a repo or working tree

**Two ways to run, same engine — pick per situation:**

- **Open-source CLI (self-hosted):** free, fully local, BYO LLM key, needs Docker. Best for local dev loops, air-gapped/offline, and full control.
  ```bash
  pip install git+https://github.com/clarkehackworth/strix-verified.git        # install
  export STRIX_LLM="openrouter/z-ai/glm-5.3"        # any LiteLLM model id, or vercel_ai_gateway/zai/glm-5.3
  export LLM_API_KEY="<key>"
  strix -n -t ./ --scan-mode quick --max-budget 10  # headless scan; always use -n
  ```
  - Requires Docker running. Scans take minutes (`quick`) to hours (`deep`) — run in the background.
  - Exit codes (headless): `0` clean, `1` fatal error, `2` vulnerabilities found. A `0` only covers what was analyzed — check `run.json` (`status`, `llm_usage.cost` vs the budget) before calling a run clean.
  - Git-aware runs: `--ref <branch|tag|sha>` scans that commit from its own checkout (the working tree is untouched; the ref must already be fetched). `run.json` records each code target's commit in `source_refs`. `--since [RUN|REF]` continues from a prior run of the same repository: the scan is scoped to what changed since the commit that run tested, its coverage and notes are loaded (entries naming changed files are reopened as `needs_follow_up`), and its findings and threat model ride along as context. What each run learned is kept once per *project*: the set of repositories scanned together (e.g. `api+apps`), or the name given with `--project NAME`. `./strix_data/knowledge/projects/<project>/runs/<run>/` holds each run's snapshot with every repository's commit, and `./strix_data/knowledge/projects/<project>/branches/<branch>/` holds the branch's latest documents (`pentest_report.md`, `threat_model.md`, `architecture.md`, `input-output.md`, `endpoints.md` with its data in `endpoints.json`, one file per other `wiki` note, and the `strix synthesize` documents). `<branch>` is the branch name, or `<repo>@<branch>+...` when the repositories are on different branches. `pentest_report.md` is regenerated on every save, without a model, from every run of the branch: open, refuted, remediated and dispositioned findings, the latest coverage, and the run history. Findings follow the same layout: each run keeps its own under `strix_data/runs/<run>/`, and they are also merged into `./strix_data/findings/projects/<project>/branches/<branch>/` (`vulnerabilities.json`, one entry per finding with the runs and commits that filed it and its `repo_id` when it belongs to one repository (a live-only or cross-repository finding is kept too), plus `vulnerabilities/<fingerprint>.md`); `./strix_data/findings/history.json` holds the cross-run identity and dispositions. Every scan of a git target is also given the branch's consolidated findings as leads (listed in its instructions, full reports in `/workspace/prior-findings/`): it re-tests each, files it again if it still reproduces and reports it fixed if not, and is not narrowed by them. Each finding to re-test also gets an open coverage entry; a finding is marked `remediated` in the consolidated set (and dropped from later scans' leads) only when both hold: the agent closed that entry `ruled_out` after re-testing, and a file the finding or the agent's evidence names has changed since the commit it was last seen at. Not reproducing alone does not mark it. Filing it again clears the mark. Every scan of a git target reads the knowledge documents first from `/workspace/knowledge/` with the list of files changed since they were written (a branch never scanned starts from the project's most recently updated branch, else from the project sharing the most repositories with it; a store in the older per-repository layout is moved into projects on first use, with the old folders kept under `_legacy/`), nothing is narrowed, and whatever the agent saves (`save_threat_model`, wiki notes) is written back over them. A scan with no flag of a repository with a prior completed run continues the newest one, exactly as a bare `--since` does (an interrupted run is never a baseline: `--resume` it instead). Pass `--fresh` to opt out: that run reads the store first: the prior notes and threat model are loaded as background with the list of files changed since, nothing is narrowed or skipped, and the agent is told to bring the notes and threat model up to date, which the run then saves back to the store under the commit it tested.
  - `--resume` with no name picks up the newest unfinished run in headless mode; a resumed run is told which files changed while it was stopped.
  - Commands over finished runs (AI-free unless noted): `strix funnel [RUN...]` shows how many findings survive each check (filed → validated → real → reachable → PoC-proven); `strix lost [RUN] [--against OLD]` says at which stage each prior finding was lost; `strix corroborate RUN RUN...` votes across replicate runs, and `strix corroborate -k 3 -- <scan args>` runs the scan 3 times first (costs 3 scans); `strix knowledge verify|list` checks and lists `./strix_data/knowledge`; `strix synthesize [RUN] [--doc NAME]` writes architecture, secure-code-review, refactoring, attack-surface-profile and input-output documents to `<run>/synthesis/` (one model call each) and copies them into the branch's knowledge folder unless a later run has written there. When the branch already has a document of that name, the model is given it whole and returns only the sections that need to change, which are merged into it; a reply that was cut off, or one that shrinks the document by more than half, stays in the run folder and is not copied to the branch. `input-output` is the interface reference for the kind of program scanned: API documentation (endpoints, parameters, response formats) for an API, commands, flags and exit codes for a CLI, and so on.
  - Endpoint inventory: every scan builds a list of the target's endpoints (method, path, auth, inputs, outputs, handler) during recon, seeded from the branch's previous inventory and from route declarations found in mounted source, and joins the coverage ledger to it. `endpoints.md` shows each endpoint with what it was tested for; `coverage.json` lists `endpoint_untested`, `endpoint_access_control_unchecked` and `endpoint_input_unchecked` gaps. The inventory is reconciled against the proxy at each phase gate (every in-scope, non-asset `{method, path}` the scan sent is folded in), so it does not depend on the agent recording what it touched. Static route extraction covers verb routes, `app.use` mounts, finale/epilogue auto-REST resources and client-side SPA routes; the system also opens one coverage row per dependency manifest and per weak-crypto sink so vulnerable-components and cryptographic-weakness are tested per artifact, not cleared by a single row. A deterministic sample of cleared negatives on write endpoints must be re-tested by a second agent (`STRIX_NEGATIVE_RECHECK_SAMPLE`, default 5), and a `not_applicable` is refused when the inventory contradicts it (e.g. prompt injection waived while a chat endpoint exists). Standard and deep scans (interactive ones too) cannot finish while an endpoint or a core risk class has no disposition, or while a stopped agent's unfiled evidence is unread; a deep scan also cannot finish while any coverage entry is `needs_follow_up`. A `needs_follow_up` entry does not count as testing an endpoint. Work that cannot be done in the environment is closed `blocked` with evidence saying what stops it, and the report lists every blocked entry for review. The budget running out still ends the scan, and a deep scan refused 3 times (`STRIX_DEEP_FOLLOW_UP_REFUSALS`) without closing any follow-up, with at least 10 model requests of work between counted refusals (`STRIX_DEEP_FOLLOW_UP_MIN_TURNS`), may finish over them, which the report states; `STRIX_COVERAGE_GATE=0` turns the refusal off. Core classes now include cryptographic weaknesses everywhere and vulnerable and untrustworthy components in white-box scans.
  - Artifacts in `strix_data/runs/<run-name>/`: `penetration_test_report.md`, `vulnerabilities/*.md`, `vulnerabilities.json`, `findings.sarif` (SARIF 2.1.0), `run.json`, `coverage.json`, `endpoints.json`, `endpoints.md`.

- **Managed cloud (app.strix.ai):** no Docker, no LLM key, no local install; adds team dashboards, scheduling, PR reviews, and downloadable PDF/DOCX reports (Enterprise plan). Best in sandboxed/CI environments and for teams. Use it when local infra isn't available.
  ```bash
  strix cloud login --scopes scans:read scans:write uploads:write billing:read
  strix cloud domains add --domain example.com --asset-type web_app
  strix cloud scans start --engagement-type live_test --domain-ids <uuid> --wait
  strix cloud scans start --source . --dry-run --show-files --json  # review + capture source.archive_sha256
  SOURCE_SHA256="<reviewed source.archive_sha256>"
  strix cloud scans start --source . --approve-sha256 "$SOURCE_SHA256" --wait
  strix cloud vulns list --severity critical
  strix cloud billing topup --credits 20 --yes  # explicit approval after exit code 5
  ```
  - Account setup runs from the CLI too: `strix cloud workspaces list|create|use` (`workspace` is an alias and `use` accepts a displayed number, name, or ID), `strix cloud session scopes|scopes set`, `strix cloud org members invite`, `strix cloud billing subscribe --plan strix_cloud`, `strix cloud billing portal`, `strix cloud integrations install github`, and `strix cloud domains verify <id>`. Workspace switching preserves the server-side profile and can never widen past the login ceiling; ordinary switches do not reprompt. The last four end at a person: the command prints a link or a DNS record for the user to open or add, and it never completes the payment, installation, or DNS change for them.
  - Every REST operation has a `strix cloud <resource> <verb>` command. Run `strix cloud` to list them. Output is JSON when stdout is not a terminal (or with `--json`), and there are no prompts without a TTY. Binary downloads are the exception: redirect raw bytes intentionally, or combine `--output FILE --json` for structured download metadata. Exit codes: `0` success, `1` error, `2` usage, `4` auth or plan limit, `5` payment required. `--token` or `STRIX_API_TOKEN` is a stateless override and never replaces stored auth; set `--workspace-id`/`STRIX_WORKSPACE_ID` for an override CLI session. `--data` adds extra request fields as JSON, and accepts `@file` or `-` for standard input.
  - Local source uploads require `uploads:write`. For an agent/CI handoff, review `scans start --source . --dry-run --show-files --json`, capture `source.archive_sha256`, then rerun with the same `--source`, `--exclude`, and `--include-*` selection flags plus `--approve-sha256 HASH`. A changed snapshot is rejected. `--yes` approves only the snapshot built in that invocation, so reserve it for a deliberate human or one-shot approval rather than a digest-bound two-step handoff.
  - Git ignores, hidden files, `.git`, symlinks, dependency/build output, secret-like filenames, and nested archives are excluded by default; `.strixignore` and `--exclude` narrow the manifest further (a trailing `/` excludes a directory subtree). Limits: 20,000 files, 25 MiB/file, 250 MiB expanded, 50 MiB compressed. Source-only infers `code_review`; source plus a domain infers `live_test`.
  - The temporary local archive is always removed. A staged upload is deleted after a definitive rejection, but retained when a network error, `5xx`, malformed success response, or interruption leaves the scan launch ambiguous. JSON reports its `upload_id` with `launch_outcome_unknown: true`, or with `cleanup_unknown: true` when automatic deletion cannot be confirmed. Check `scans list` before retrying; if no scan is linked, run `uploads delete UPLOAD_ID`.
  - Non-Enterprise scans consume the scope estimate. A source-only code review currently starts at 60 credits. Enterprise scans are plan-included. A rejected launch does not consume credits.
  - Human output is compact and numbered; non-TTY output and `--json` retain full records. Enable tab completion with `source <(strix completions zsh)` (or `bash`), or `strix completions fish | source`.
  - The REST API works directly too: https://docs.app.strix.ai (OpenAPI: https://docs.app.strix.ai/openapi.json).

- CLI docs index for LLMs: https://docs.strix.ai/llms.txt (full: https://docs.strix.ai/llms-full.txt). Managed API docs for LLMs: https://docs.app.strix.ai/llms.txt.
- Only scan targets the user is authorized to test.

## Contributing to this repo

- Python 3.12+, managed with `uv`. Install dev deps: `make dev-install`.
- Lint/format/type-check/security, all in one: `make check-all` (ruff, mypy, bandit).
- Tests: `uv run pytest`.
- Run from source: `uv run strix --target <target>`.
- Layout: `strix/agents` (agent graph + prompts), `strix/tools` (proxy, browser, terminal, scanners), `strix/runtime` (Docker sandbox), `strix/report` (findings, SARIF), `strix/skills` (internal knowledge packs the pentest agents load — different from the consumer skills in `skills/`), `strix/interface` (CLI/TUI), `containers/` (sandbox image).
- Pre-commit hooks: `make pre-commit` (or `uv run pre-commit install`).
