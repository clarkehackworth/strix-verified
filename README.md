<p align="center">
  <a href="https://github.com/clarkehackworth/strix-verified">
    <img src="https://github.com/usestrix/.github/raw/main/imgs/cover.png" alt="Strix Banner" width="100%">
  </a>
</p>

<div align="center">

# Strix Verified

### A more deterministic AI vulnerability scanner. Autonomous AI hackers, with every finding verified and every scan's coverage enforced in code.

<sub>A fork of <a href="https://github.com/usestrix/strix">usestrix/strix</a>.</sub>

<br/>


<a href="https://github.com/clarkehackworth/strix-verified"><img src="https://img.shields.io/github/stars/clarkehackworth/strix-verified?style=flat-square" alt="GitHub Stars"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-3b82f6?style=flat-square" alt="License"></a>


</div>


---

## How This Fork Differs From Upstream

**Strix Verified is a more deterministic vulnerability scanner.** It is a fork of [usestrix/strix](https://github.com/usestrix/strix) that keeps the autonomous-agent approach but makes the outcome less dependent on model judgment: findings are proven by re-running their PoCs, scan coverage is gated, and results are reproducible across runs. Upstream relies on prompts to ask agents to validate findings, stay in scope, and cover the attack surface. **This fork moves those checks into code**, so a finding counts only when the system observed it, and a scan cannot finish quietly with whole vulnerability classes untested. Full details: [Scanning & Verification Architecture](docs/advanced/architecture.mdx).

**Finding verification**
- **PoC oracle** - every filed `poc_script_code` is re-run in the sandbox under a marker + exit-code contract (`STRIX_POC_START` / `STRIX_POC_CONTROL` / `STRIX_POC_EVIDENCE`, exit `0`/`3`/`4`). In `enforce` mode (default) a PoC that doesn't demonstrate the finding is refused, and `confidence: high` requires a verified PoC.
- **Independent validators** - the runner spawns a fresh-context validator per finding (or a majority-vote panel with `STRIX_VALIDATOR_COUNT`). It sees the claim and PoC, never the reporter's reasoning, and tries to refute it. Refuted findings are kept for human review, never deleted.
- **Graded, not just filed** - each finding gets a disposition (`confirmed`, `validated`, `poc_verified`, `dormant`, `needs_review`, …), a proof-fidelity level (`full_exploit` → `theoretical`), and a 0-100 priority score across severity / exploitability / confidence / scope. `reachability=not_demonstrated` keeps a proven weakness whose attacker path wasn't shown instead of dropping it.
- **`--fail-on-verified`** - CI exit code counts only system-verified findings. SARIF carries `properties.strix.verification`.

**Guardrails and coverage**
- **Roles in code** - the root agent can't file or edit findings; validators can't file, spawn, or be stopped. `STRIX_MAX_ACTIVE_AGENTS` caps running workers (parked ones don't count, including on resume); `STRIX_LLM_MAX_CONCURRENCY` caps concurrent model turns across workers and validators.
- **Stalled-worker salvage** - a worker silent for `STRIX_WORKER_SILENT_SECONDS` is reported to its parent; a stalled or stopped worker's last output is kept as a `needs_follow_up` coverage entry, and related surfaces can't be closed `ruled_out` until it is resolved.
- **Tracked phases** (headless) - `recon → threat_model → testing → validation → report`, each with a budget share and a gate checked by `advance_phase` / `finish_scan`.
- **Core risk-class gate** - 36 core classes (39 for white-box: + vulnerable components, CI/CD, mobile) spanning OWASP + PortSwigger topics (SQLi, XSS, SSRF, CSRF, IDOR, XXE, CORS, clickjacking, cache poisoning/deception, request smuggling, prototype pollution, prompt injection, cryptographic weaknesses, …) must each be covered by an agent holding that class's skill, or get an explicit `not_applicable`, before testing can close. A `not_applicable` the endpoint inventory contradicts is refused, and agents are capped at 2 (deep) / 3 (standard) vulnerability-class skills each. Standard and deep scans, interactive included, enforce this (`STRIX_COVERAGE_GATE=0` turns it off).
- **Endpoint inventory** - recon builds a list of every endpoint (static routes, `app.use` mounts, auto-REST resources, OpenAPI, SPA routes, plus the branch's previous inventory), reconciled against proxy traffic at each phase gate. Testing can't close while an endpoint is untested, has no access-control check, or (for writes) never had its input exercised. Written to `endpoints.json` / `endpoints.md`.
- **Negative re-check** - a deterministic sample of cleared negatives (writes first, `STRIX_NEGATIVE_RECHECK_SAMPLE`) must be re-tested by a different agent.
- **Static pre-pass + call graph** - for source targets the runner runs opengrep, gitleaks (tree and history) and trivy before agents start; every grouped hit must be closed (`confirmed` / `ruled_out` / `open_proof_gap` / `not_applicable`). A sandbox-built call graph labels reachability and gives agents `code_callers` / `code_callees`.
- **Scope enforcement** - headless proxy replays and reports aimed at out-of-scope hosts are refused; stray hosts seen in traffic are recorded in `run.json`.
- **Audit log** - `STRIX_AUDIT_LOG` writes redacted verbatim LLM exchanges; `strix trace` shows the exchanges behind any finding.
- **Model tiers** - `STRIX_LIGHT_MODEL` for recon/tooling agents, `STRIX_FALLBACK_MODEL` on content refusals, `STRIX_VALIDATOR_MODEL` to decorrelate validators.
- **Budget by default** - `--max-budget` defaults by scan mode (quick $10, standard $25, deep $50); `none` disables it.

**Memory across runs (git targets)**
- **`--ref`, `--since`, `--fresh`** - scan a pinned commit from its own checkout; re-scans continue the newest prior run by default, scoped to what changed, with coverage, notes, threat model and findings carried over.
- **Knowledge store** - `strix_data/knowledge/projects/<project>/…` (a project is the set of repos scanned together, or `--project NAME`) keeps per-run snapshots and each branch's latest documents, including `pentest_report.md` and the endpoint inventory; `strix_data/findings/…` keeps consolidated per-branch findings that every later scan re-tests. A finding is marked `remediated` only when re-testing ruled it out *and* its code changed.
- **Finding history** - content-addressed fingerprints with human dispositions (`strix disposition set <fp> false_positive`) fed back to validators.

**New commands** (AI-free unless noted)

```bash
strix verify [RUN]               # artifacts agree with each other
strix reprove [RUN]              # re-run stored PoCs in a fresh sandbox (hits targets again)
strix trace [RUN] ID             # model exchanges behind a finding
strix funnel [RUN...]            # filed → validated → real → reachable → PoC-proven
strix lost [RUN] --against OLD   # where each missing prior finding was lost
strix corroborate RUN RUN...     # vote across replicate runs (-k N runs N scans)
strix knowledge verify|list      # integrity of ./strix_data/knowledge
strix synthesize [RUN]           # (model calls) architecture, code review, attack surface, I/O docs
strix disposition list|set|clear # human dispositions on findings
```

**Also**
- More skills: cryptographic weakness, vulnerable components, clickjacking (trusted pixel-click PoC), CORS, web cache poisoning/deception, WebSocket, client-side controls, input validation, plus GraphQL, SQLi, info-disclosure and counterevidence extensions.
- Output moved from `strix_runs/` to `strix_data/runs/`, alongside `knowledge/` and `findings/`.
- Per-agent context meter and compaction count in the TUI and web viewer (recorded in `run.json`'s `agent_context`).
- Context controls: `STRIX_DROP_REASONING_HISTORY` stops replaying past reasoning; `STRIX_CONTEXT_SUMMARY_EXTRA_BODY` passes extra params (e.g. disable thinking) to the compaction call.
- Prompts and skills pinned by `tests/prompt_baseline.json`; `strix.bench.variance`, `strix.bench.ground_truth` and `strix.bench.challenge_recall` (OWASP Juice Shop challenges found) measure run-to-run variance and recall.

All new settings are documented in the [configuration reference](docs/advanced/configuration.mdx#finding-verification-and-guardrails).

---


## Strix Overview

Strix are autonomous AI penetration testing agents that act just like real hackers - they run your code dynamically, find vulnerabilities, and validate them through actual proofs-of-concept. Built for developers and security teams who need fast, accurate security testing without the overhead of manual pentesting or the false positives of static analysis tools.

**Key Capabilities:**

- **Full pentesting toolkit** - reconnaissance, exploitation, and validation out of the box
- **Multi-agent orchestration** - teams of AI pentesters that collaborate and scale
- **Real exploit validation** - working PoCs, not false positives like legacy vulnerability scanners
- **Developer‑first CLI** - actionable findings with remediation guidance
- **Auto‑fix & reporting** - generate patches and compliance-ready pentest reports


<br>


<div align="center">
  <a href="https://github.com/clarkehackworth/strix-verified">
    <img src=".github/screenshot.png" alt="Strix Demo" width="1000" style="border-radius: 16px;">
  </a>
</div>


## Use Cases

- **Application Security Testing** - Detect and validate critical vulnerabilities in your applications
- **Rapid Penetration Testing** - Get penetration tests done in hours, not weeks, with compliance reports
- **Bug Bounty Automation** - Automate bug bounty research and generate PoCs for faster reporting
- **CI/CD Integration** - Run tests in CI/CD to block vulnerabilities before reaching production

## 🚀 Quick Start

**Prerequisites:**
- Docker (running)
- Go 1.24+ (source installs run the TUI with `go run`; wheels bundle it)
- An LLM API key from any [supported provider](docs/llm-providers/overview.mdx) (OpenAI, Anthropic, Google, etc.)

### Installation & First Scan

```bash
# Install from source (Python 3.12+, uv)
git clone https://github.com/clarkehackworth/strix-verified.git && cd strix-verified
make dev-install
# Only if Go isn't on PATH at runtime: prebuild the TUI sidecar instead
# (cd strix/interface/tui && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../../bin/strix-tui ./cmd/strix-tui)

# Configure your AI provider
export STRIX_LLM="vercel_ai_gateway/zai/glm-5.3"   # Vercel AI Gateway
# export STRIX_LLM="openrouter/z-ai/glm-5.3"       # OpenRouter
export LLM_API_KEY="your-api-key"

# Run your first security assessment
uv run strix --target ./app-directory
```

> [!NOTE]
> First run automatically pulls the sandbox Docker image. Results are saved to `strix_data/runs/<run-name>`

### Updating

```bash
git pull && make dev-install
```

---

## 🤖 Use Strix from Your Coding Agent

Strix is agent-ready. Give Claude Code, Cursor, Codex, or any [SKILL.md-compatible](https://agentskills.io) agent the ability to run pentests, fix findings, and set up CI scanning:

```bash
npx skills add clarkehackworth/strix-verified
```

This installs nine skills for running pentests, fixing findings, and CI scanning, against code, web apps, APIs, and the OWASP Top 10.

See [`AGENTS.md`](AGENTS.md) for the quick reference.

---

## ✨ Features

### Agentic Pentesting Tools

Strix agents come equipped with a comprehensive offensive security toolkit - the same tools used by professional penetration testers and ethical hackers:

- **HTTP Interception Proxy** - Full request/response manipulation and analysis with Caido
- **Browser Exploitation** - Automated browser for testing XSS, CSRF, clickjacking, and auth bypass flows
- **Shell & Command Execution** - Interactive terminal for exploit development and post-exploitation
- **Custom Exploit Runtime** - Python sandbox for writing and validating proof-of-concept exploits
- **Reconnaissance & OSINT** - Automated attack surface mapping, subdomain enumeration, and fingerprinting
- **Static & Dynamic Code Analysis** - SAST + DAST capabilities for comprehensive application security testing
- **Vulnerability Knowledge Base** - Structured findings with CVSS scoring and OWASP classification

### Comprehensive Vulnerability Scanner

Strix identifies, validates, and exploits a wide range of security vulnerabilities across the OWASP Top 10 and beyond:

- **Broken Access Control** - IDOR, privilege escalation, auth bypass
- **Injection Attacks** - SQL injection, NoSQL injection, OS command injection, SSTI
- **Server-Side Vulnerabilities** - SSRF, XXE, insecure deserialization, RCE
- **Client-Side Attacks** - XSS (stored/reflected/DOM), prototype pollution, CSRF
- **Business Logic Flaws** - Race conditions, payment manipulation, workflow bypass
- **Authentication & Session** - JWT attacks, session fixation, credential stuffing vectors
- **Infrastructure & Cloud** - Misconfigurations, exposed services, cloud security issues
- **API Security** - Broken authentication, mass assignment, rate limiting bypass

### Graph of Agents (Multi-Agent Pentesting)

Advanced multi-agent orchestration for comprehensive automated penetration testing:

- **Distributed Pentesting** - Specialized AI agents for recon, exploitation, and post-exploitation
- **Scalable Security Testing** - Parallel execution across multiple targets for fast, comprehensive coverage
- **Dynamic Coordination** - Agents share discoveries, chain vulnerabilities, and collaborate like a red team

---

## 🖥️ Local Web Viewer

Every scan writes its results to disk as it runs. Bring them up in a local dashboard with a single command:

```bash
# Open the most recent run
strix view

# ...or open a specific run by name
strix view my-run-name

# Expose the viewer on all IPv4 interfaces at a fixed port
strix view --host 0.0.0.0 --port 8080 --no-open
```

The dashboard shows the findings, a live map of the agent team, and past runs. Nothing leaves your machine, and the UI ships prebuilt. `strix view` binds to `127.0.0.1` and prints a tokened link that grants access to the run, so share it carefully.



---

## Usage Examples

### Basic Usage

```bash
# Scan a local codebase
strix --target ./app-directory

# Security review of a GitHub repository
strix --target https://github.com/org/repo

# Black-box web application assessment
strix --target https://your-app.com
```

### API Testing (OpenAPI / Swagger / Postman)

Point Strix at an API contract and it tests every declared endpoint instead of
having to discover them by crawling. Pair the spec with the live base URL so the
agent knows where to send traffic:

```bash
# OpenAPI / Swagger file, Postman export, or a live collection by id
strix --target ./openapi.yaml --target https://api.your-app.com
strix --target postman://<collection-uuid> --target https://api.your-app.com
```


### Advanced Testing Scenarios

```bash
# Grey-box authenticated testing
strix --target https://your-app.com --instruction "Perform authenticated testing using credentials: user:pass"

# Multi-target testing (source code + deployed app)
strix -t https://github.com/org/app -t https://your-app.com

# Targets from a file, one target per non-empty, non-comment line
strix --target-list ./targets.txt
```

See the [CLI reference](docs/usage/cli.mdx) for every option, including scan modes, diff scope, instruction files, and budgets.

### Headless Mode

Run Strix programmatically without interactive UI using the `-n/--non-interactive` flag - perfect for servers and automated jobs. The CLI prints real-time vulnerability findings and the final report before exiting. Exits with non-zero code when vulnerabilities are found.

```bash
strix -n --target https://your-app.com
```

### CI/CD (GitHub Actions)

Strix can be added to your pipeline to run a security test on pull requests with a lightweight GitHub Actions workflow:

```yaml
name: strix-penetration-test

on:
  pull_request:

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0

      - name: Install Strix
        run: |
          git clone https://github.com/clarkehackworth/strix-verified.git /tmp/strix
          pip install /tmp/strix

      - name: Run Strix
        env:
          STRIX_LLM: ${{ secrets.STRIX_LLM }}
          LLM_API_KEY: ${{ secrets.LLM_API_KEY }}

        run: strix -n -t ./ --scan-mode quick
```

> [!TIP]
> In CI pull request runs, Strix automatically scopes quick reviews to changed files, which is why the
> checkout above fetches full history. See the
> [CI/CD documentation](docs/integrations/github-actions.mdx) for the details.

### Configuration

```bash
export STRIX_LLM="vercel_ai_gateway/zai/glm-5.3"   # Vercel AI Gateway
# export STRIX_LLM="openrouter/z-ai/glm-5.3"       # OpenRouter
export LLM_API_KEY="your-api-key"

# Optional
export LLM_API_BASE="your-api-base-url"  # if using a local model, e.g. Ollama, LMStudio
```

> [!NOTE]
> Strix automatically saves your configuration to `~/.strix/cli-config.json`, so you don't have to re-enter it on every run.
> See the [configuration reference](docs/advanced/configuration.mdx) for every environment variable.

#### Sign in with a ChatGPT subscription

Instead of a metered API key, you can run Strix on your ChatGPT Plus/Pro subscription:

```bash
strix auth login chatgpt             # sign in with your ChatGPT account
export STRIX_LLM="chatgpt/gpt-5.4"   # chatgpt/<model> runs on the subscription
strix auth status                    # show the active sign-in, or logout to forget it
```

#### Connect your own MCP servers

Strix can connect to Model Context Protocol (MCP) servers you list and expose their tools to the agent during a run. Create `~/.strix/mcp-servers.json` with a JSON list of local `stdio` servers or remote `http` servers:

```json
[
  {
    "name": "github",
    "transport": "http",
    "url": "https://api.githubcopilot.com/mcp/",
    "auth": { "kind": "bearer", "token": "your-token" },
    "allowed_tools": ["list_issues"]
  }
]
```

Each server's tools are namespaced by `name`, for example `github_list_issues`. See the [MCP documentation](docs/integrations/mcp.mdx) for the full schema, tool filtering, and `stdio` servers.

**Recommended models for best results:**

- [Z.ai GLM-5.3 on Vercel AI Gateway](https://vercel.com/ai-gateway/models/glm-5.3) - `vercel_ai_gateway/zai/glm-5.3` (recommended)
- [Z.ai GLM-5.3 on OpenRouter](https://openrouter.ai/z-ai/glm-5.3) - `openrouter/z-ai/glm-5.3` (recommended)
- [DeepSeek V4.1 Flash on OpenRouter](https://openrouter.ai/deepseek/deepseek-v4.1-flash-1017) - `openrouter/deepseek/deepseek-v4.1-flash-1017`
- [OpenAI GPT-6.1 Sol](https://openai.com/api/) - `openai/gpt-6.1-sol` (needs [Daybreak](https://openai.com/daybreak/) access)
- [Anthropic Claude Opus 5.5](https://claude.com/platform/api) - `anthropic/claude-opus-5-5` (needs [CVP](https://support.claude.com/en/articles/14604842-cyber-verification-program) access)
- [Google Gemini 4 Argon](https://cloud.google.com/vertex-ai) - `vertex_ai/gemini-4-argon` (needs [Fairwind](https://deepmind.google/fairwind-program/) access)
- [DeepSeek V4 Pro](https://platform.deepseek.com) - `deepseek/deepseek-v4-pro`
- [Moonshot Kimi K3.1 Pro](https://platform.kimi.ai) - `moonshot/kimi-k3.1-pro`

See the [LLM Providers documentation](docs/llm-providers/overview.mdx) for all supported providers including Vertex AI, Bedrock, Azure, and local models.

## Documentation

Documentation lives in [`docs/`](docs/) - including detailed guides for usage, CI/CD integrations, skills, and advanced configuration.

Fork-specific docs live in this repo: [Scanning & Verification Architecture](docs/advanced/architecture.mdx), [configuration reference](docs/advanced/configuration.mdx), and [CLI reference](docs/usage/cli.mdx).

## Upstream Sync

Forked from [usestrix/strix](https://github.com/usestrix/strix) at `a1ccf777`; synced through upstream `95686be7` (v1.8.0 and later).

## Contributing

We welcome contributions of code, docs, and new skills - check out our [Contributing Guide](CONTRIBUTING.md) to get started or open a [pull request](https://github.com/clarkehackworth/strix-verified/pulls)/[issue](https://github.com/clarkehackworth/strix-verified/issues).
