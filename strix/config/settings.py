"""Strix application settings — pydantic-settings powered."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


ReasoningEffort = Literal["none", "minimal", "low", "medium", "high", "xhigh", "max"]
ApiType = Literal["responses", "chat_completions"]

DEFAULT_MAX_TURNS = 500


def _lowercase(value: object) -> object:
    """Enum-like env values are matched case-insensitively (``None`` is ``none``)."""
    return value.strip().lower() if isinstance(value, str) else value


_BASE_CONFIG = SettingsConfigDict(
    case_sensitive=False,
    populate_by_name=True,
    extra="ignore",
)


class LlmSettings(BaseSettings):
    model_config = _BASE_CONFIG

    model: str | None = Field(default=None, alias="STRIX_LLM")
    api_type: ApiType | None = Field(
        default=None,
        validation_alias=AliasChoices("STRIX_API_TYPE", "STRIX_FORCE_API"),
        description="Force 'responses' or 'chat_completions' API path",
    )
    api_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("LLM_API_KEY", "OPENAI_API_KEY"),
        repr=False,
    )
    api_base: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "LLM_API_BASE",
            "OPENAI_API_BASE",
            "OPENAI_BASE_URL",
            "LITELLM_BASE_URL",
            "OLLAMA_API_BASE",
        ),
    )
    extra_headers: dict[str, str] | None = Field(
        default=None,
        alias="LLM_EXTRA_HEADERS",
        repr=False,
    )
    extra_body: dict[str, Any] | None = Field(
        default=None,
        alias="LLM_EXTRA_BODY",
        repr=False,
    )
    reasoning_effort: ReasoningEffort = Field(default="high", alias="STRIX_REASONING_EFFORT")
    # Governed-gateway run limits. STRIX_DEVIN_MAX_* are the legacy names.
    max_cost: float | None = Field(
        default=None,
        gt=0,
        allow_inf_nan=False,
        validation_alias=AliasChoices("STRIX_MAX_COST", "STRIX_DEVIN_MAX_ACU"),
    )
    max_requests: int | None = Field(
        default=None,
        gt=0,
        validation_alias=AliasChoices("STRIX_MAX_REQUESTS", "STRIX_DEVIN_MAX_REQUESTS"),
    )
    max_input_tokens: int | None = Field(
        default=None,
        gt=0,
        validation_alias=AliasChoices("STRIX_MAX_INPUT_TOKENS", "STRIX_DEVIN_MAX_INPUT_TOKENS"),
    )
    max_prompt_bytes: int | None = Field(
        default=None,
        gt=0,
        validation_alias=AliasChoices("STRIX_MAX_PROMPT_BYTES", "STRIX_DEVIN_MAX_PROMPT_BYTES"),
    )
    input_cost_per_mtok: float | None = Field(
        default=None, ge=0, allow_inf_nan=False, alias="STRIX_LLM_INPUT_COST_PER_MTOK"
    )
    output_cost_per_mtok: float | None = Field(
        default=None, ge=0, allow_inf_nan=False, alias="STRIX_LLM_OUTPUT_COST_PER_MTOK"
    )
    cached_input_cost_per_mtok: float | None = Field(
        default=None, ge=0, allow_inf_nan=False, alias="STRIX_LLM_CACHED_INPUT_COST_PER_MTOK"
    )
    force_required_tool_choice: bool = Field(
        default=False,
        alias="STRIX_FORCE_REQUIRED_TOOL_CHOICE",
    )
    parallel_tool_calls: bool = Field(
        default=False,
        alias="STRIX_PARALLEL_TOOL_CALLS",
    )
    prompt_cache: bool = Field(
        default=True,
        alias="STRIX_PROMPT_CACHE",
    )
    # Providers cache prompts in fixed-size token blocks, so a fully cached prompt
    # can read back up to a block short. 128 covers the largest common size
    # (OpenAI; DeepSeek and GLM use 64, vLLM defaults to 16).
    cache_block_tokens: int = Field(default=128, ge=1, alias="STRIX_CACHE_BLOCK_TOKENS")
    openrouter_sticky_sessions: bool = Field(
        default=False,
        alias="STRIX_OPENROUTER_STICKY_SESSIONS",
    )
    # Opt-in: park the scan instead of failing it when the provider account
    # runs out of quota or credits.
    pause_on_provider_quota: bool = Field(
        default=False,
        alias="STRIX_PAUSE_ON_PROVIDER_QUOTA",
    )
    disable_streaming: bool = Field(
        default=False,
        alias="LLM_DISABLE_STREAMING",
    )
    timeout: int = Field(default=300, alias="LLM_TIMEOUT")
    preflight_timeout: int = Field(default=30, ge=1, alias="LLM_PREFLIGHT_TIMEOUT")
    stream_idle_timeout: int = Field(default=300, ge=0, alias="LLM_STREAM_IDLE_TIMEOUT")
    stream_first_event_timeout: int = Field(
        default=120, ge=0, alias="LLM_STREAM_FIRST_EVENT_TIMEOUT"
    )
    stream_total_timeout: int = Field(default=600, ge=0, alias="LLM_STREAM_TOTAL_TIMEOUT")
    max_tool_calls_per_turn: int = Field(
        default=32,
        ge=0,
        alias="LLM_MAX_TOOL_CALLS_PER_TURN",
    )

    @field_validator("api_type", "reasoning_effort", mode="before")
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        return _lowercase(value)


class TierSettings(BaseSettings):
    """Model tiers: a cheaper model for low-stakes work, a fallback for refusals."""

    model_config = _BASE_CONFIG

    # Used for recon/tooling-only sub-agents and, unless STRIX_DEDUPE_MODEL is
    # set, for deduplication. Uses the main model's credentials.
    light_model: str | None = Field(default=None, alias="STRIX_LIGHT_MODEL")
    # Tried once when the provider refuses an agent's request on content policy.
    fallback_model: str | None = Field(default=None, alias="STRIX_FALLBACK_MODEL")
    # JSON map of agent type -> model: a skill name ("xss"), a skill category
    # ("vulnerabilities", "reconnaissance") or "validator". Skill names win
    # over categories; uses the main model's credentials.
    agent_models: dict[str, str] = Field(default_factory=dict, alias="STRIX_AGENT_MODELS")


class DedupeSettings(BaseSettings):
    model_config = _BASE_CONFIG

    model: str | None = Field(default=None, alias="STRIX_DEDUPE_MODEL")
    reasoning_effort: ReasoningEffort | None = Field(
        default=None,
        alias="STRIX_DEDUPE_REASONING_EFFORT",
    )
    api_key: str | None = Field(default=None, alias="DEDUPE_LLM_API_KEY", repr=False)
    api_base: str | None = Field(default=None, alias="DEDUPE_LLM_API_BASE")
    extra_headers: dict[str, str] | None = Field(
        default=None,
        alias="DEDUPE_LLM_EXTRA_HEADERS",
        repr=False,
    )
    extra_body: dict[str, Any] | None = Field(
        default=None,
        alias="DEDUPE_LLM_EXTRA_BODY",
        repr=False,
    )

    @field_validator("reasoning_effort", mode="before")
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        return _lowercase(value)


PocVerifyMode = Literal["off", "warn", "enforce"]


class VerificationSettings(BaseSettings):
    """Code-enforced checks on findings, agents, and scope.

    These move rules the prompt used to ask for into code: the system re-runs
    each PoC, an independent validator agent re-checks each finding, roles are
    limited by toolset, and out-of-scope hosts are refused.
    """

    model_config = _BASE_CONFIG

    # ``enforce`` rejects a report whose runnable PoC does not demonstrate the
    # finding, and refuses ``confidence: high`` without a verified PoC.
    # ``warn`` records the verdict and never rejects. ``off`` skips execution.
    poc_verify: PocVerifyMode = Field(default="enforce", alias="STRIX_POC_VERIFY")
    poc_timeout_seconds: int = Field(default=120, ge=5, le=1800, alias="STRIX_POC_TIMEOUT")
    # Spawn a fresh-context validator agent for every filed finding.
    validate_reports: bool = Field(default=True, alias="STRIX_VALIDATE_REPORTS")
    validator_model: str | None = Field(default=None, alias="STRIX_VALIDATOR_MODEL")
    validator_max_turns: int = Field(default=80, ge=5, alias="STRIX_VALIDATOR_MAX_TURNS")
    # How many independent validators judge each finding (majority vote).
    validator_count: int = Field(default=1, ge=1, le=5, alias="STRIX_VALIDATOR_COUNT")
    # Cap on sub-agents working at once. Spawning refuses past this many running
    # workers; at the model call, workers AND validators share this many places,
    # held until the agent stops running, others queuing first-come first-served.
    # 0 disables the cap.
    max_active_agents: int = Field(default=16, ge=0, alias="STRIX_MAX_ACTIVE_AGENTS")
    # Global cap on agents (workers + validators; the root is exempt) calling the
    # LLM at once — a throttle for a shared or slow model backend. Unlike
    # max_active_agents this gates each model call (not tool calls), so it serializes
    # validators behind workers. 0 disables it (unlimited).
    llm_max_concurrency: int = Field(default=0, ge=0, alias="STRIX_LLM_MAX_CONCURRENCY")
    # Tell a parent once when a running worker has made no LLM/tool progress for this
    # long, so it can sit in wait_for_agents instead of polling. 0 disables.
    worker_silent_seconds: int = Field(default=600, ge=0, alias="STRIX_WORKER_SILENT_SECONDS")
    # Refuse proxy replays and reports aimed at hosts outside the authorized
    # targets. Applies to headless runs only: interactively the user can widen
    # scope in conversation, which no allowlist computed at start can follow.
    scope_enforce: bool = Field(default=True, alias="STRIX_SCOPE_ENFORCE")
    # Comma-separated hosts (and their subdomains) to allow beyond the targets.
    scope_extra_hosts: str = Field(default="", alias="STRIX_SCOPE_EXTRA_HOSTS")
    # Run the white-box static baseline (opengrep, gitleaks, trivy) in code
    # before the agents start, and require every candidate to be closed.
    static_prepass: bool = Field(default=True, alias="STRIX_STATIC_PREPASS")
    static_max_candidates: int = Field(default=150, ge=1, alias="STRIX_STATIC_MAX_CANDIDATES")
    # Build a call graph of the source in the pre-pass and expose it as tools.
    call_graph: bool = Field(default=True, alias="STRIX_CALL_GRAPH")
    # Track the scan as explicit phases with completion checks and budget shares.
    phases: bool = Field(default=True, alias="STRIX_PHASES")
    # Standard and deep scans: refuse to close testing, or to finish, while a core
    # risk class or an inventoried endpoint has no disposition in the coverage
    # ledger. Applies to interactive scans too. Off: the gaps are only reported.
    coverage_gate: bool = Field(default=True, alias="STRIX_COVERAGE_GATE")
    # Deep scans: refused finishes, with no fewer needs_follow_up rows open than at
    # the refusal before, after which the scan may finish over them. The budget
    # cannot end a scan on a free (local) model, so this is what does. 0: no cap.
    deep_follow_up_refusals: int = Field(default=3, ge=0, alias="STRIX_DEEP_FOLLOW_UP_REFUSALS")
    # Model requests (any agent's) the scan must make after a counted refusal
    # before the next one counts, so calling finish_scan again without working
    # the follow-ups does not run the count up.
    deep_follow_up_min_turns: int = Field(default=10, ge=0, alias="STRIX_DEEP_FOLLOW_UP_MIN_TURNS")
    # How many cleared write-endpoint negatives a standard/deep scan must have a
    # second agent re-test before testing closes. 0 disables negative spot-checks.
    negative_recheck_sample: int = Field(default=5, ge=0, alias="STRIX_NEGATIVE_RECHECK_SAMPLE")
    # Fraction of all cleared endpoint negatives to re-test, when larger than the
    # flat sample above. Capped at 25 re-tests so a big surface cannot explode cost.
    negative_recheck_fraction: float = Field(
        default=0.2, ge=0.0, le=1.0, alias="STRIX_NEGATIVE_RECHECK_FRACTION"
    )
    # How many findings classed as a practice (and not confirmed by a validator) a
    # standard scan must have a second agent re-check; a deep scan re-checks all.
    # 0 disables it.
    practice_recheck_sample: int = Field(default=3, ge=0, alias="STRIX_PRACTICE_RECHECK_SAMPLE")
    # Verbatim, redacted LLM request/response log (opt-in).
    audit_log: bool = Field(default=False, alias="STRIX_AUDIT_LOG")

    @field_validator("poc_verify", mode="before")
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        return _lowercase(value)

    def extra_hosts(self) -> list[str]:
        return [h.strip().lower() for h in self.scope_extra_hosts.split(",") if h.strip()]


class ActionApprovalSettings(BaseSettings):
    model_config = _BASE_CONFIG

    enabled: bool = Field(default=False, alias="STRIX_ACTION_APPROVALS")
    mode: Literal["auto", "ask"] = Field(default="ask", alias="STRIX_ACTION_APPROVAL_MODE")
    model: str | None = Field(default=None, alias="STRIX_ACTION_APPROVAL_MODEL")
    timeout_seconds: float = Field(
        default=300, gt=0, allow_inf_nan=False, alias="STRIX_ACTION_APPROVAL_TIMEOUT_SECONDS"
    )
    on_timeout: Literal["block", "allow"] = Field(
        default="block", alias="STRIX_ACTION_APPROVAL_ON_TIMEOUT"
    )
    api_key: str | None = Field(default=None, alias="ACTION_APPROVAL_API_KEY", repr=False)
    api_base: str | None = Field(default=None, alias="ACTION_APPROVAL_API_BASE")

    @field_validator("mode", "on_timeout", mode="before")
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        return _lowercase(value)


class ContextSettings(BaseSettings):
    """Context-window management: per-tool-output caps and history compaction."""

    model_config = _BASE_CONFIG

    auto_compact: bool = Field(default=True, alias="STRIX_CONTEXT_AUTO_COMPACT")
    compact_buffer_tokens: int = Field(default=20_000, gt=0, alias="STRIX_CONTEXT_BUFFER_TOKENS")
    keep_tokens: int = Field(default=8_000, gt=0, alias="STRIX_CONTEXT_KEEP_TOKENS")
    fallback_context_tokens: int = Field(
        default=200_000, gt=0, alias="STRIX_CONTEXT_FALLBACK_TOKENS"
    )
    # Drop earlier reasoning items from the history sent each turn. Roughly half of
    # a long agent session is replayed thinking; local reasoning models (Qwen) ignore
    # it anyway, but OpenAI reasoning models require it paired with its tool call.
    drop_reasoning_history: bool = Field(default=False, alias="STRIX_DROP_REASONING_HISTORY")
    # Send a one-line stub in place of a state-read result (list_endpoints,
    # list_coverage, ...) once the same call has been made again later. Each
    # first replacement costs the prompt cache from that result onwards.
    stub_repeated_reads: bool = Field(default=True, alias="STRIX_STUB_REPEATED_READS")
    # Extra request body for the compaction summary call only, e.g.
    # {"chat_template_kwargs": {"enable_thinking": false}} so a local reasoning
    # model spends its tokens on the summary, not on thinking.
    summary_extra_body: dict[str, Any] | None = Field(
        default=None, alias="STRIX_CONTEXT_SUMMARY_EXTRA_BODY"
    )
    summary_max_tokens: int = Field(default=4_096, gt=0, alias="STRIX_CONTEXT_SUMMARY_TOKENS")
    tool_output_max_tokens: int = Field(default=8_000, gt=0, alias="STRIX_TOOL_OUTPUT_MAX_TOKENS")
    tool_output_max_lines: int = Field(default=2_000, gt=0, alias="STRIX_TOOL_OUTPUT_MAX_LINES")
    # Floor above the truncation-notice size so a preview always fits.
    tool_output_max_bytes: int = Field(
        default=50 * 1024, ge=1024, alias="STRIX_TOOL_OUTPUT_MAX_BYTES"
    )


class RuntimeSettings(BaseSettings):
    model_config = _BASE_CONFIG

    image: str = Field(
        default="ghcr.io/usestrix/strix-sandbox:1.4.2",
        alias="STRIX_IMAGE",
    )
    backend: str = Field(default="docker", alias="STRIX_RUNTIME_BACKEND")
    # Max screenshot/image tool outputs kept live per agent context (0 = none).
    max_context_images: int = Field(default=3, ge=0, alias="STRIX_MAX_CONTEXT_IMAGES")
    # Limit the sandbox's outbound traffic to the authorized hosts (iptables, an ipset
    # and a DNS forwarder in the container, which then gets no NET_ADMIN). Unset: on
    # when a live target is staging or production. 0: off. 1: on for every run. When
    # on and the rules cannot be loaded, the scan does not start.
    egress_allowlist: bool | None = Field(default=None, alias="STRIX_EGRESS_ALLOWLIST")


class TelemetrySettings(BaseSettings):
    model_config = _BASE_CONFIG

    enabled: bool = Field(default=True, alias="STRIX_TELEMETRY")
    run_record_timings: bool = Field(default=False, alias="STRIX_RUN_RECORD_TIMINGS")


WebSearchProvider = Literal["auto", "perplexity", "exa"]
ExaSearchType = Literal["auto", "fast", "instant", "deep-lite", "deep", "deep-reasoning"]


class IntegrationSettings(BaseSettings):
    model_config = _BASE_CONFIG

    perplexity_api_key: str | None = Field(
        default=None,
        alias="PERPLEXITY_API_KEY",
        repr=False,
    )
    exa_api_key: str | None = Field(
        default=None,
        alias="EXA_API_KEY",
        repr=False,
    )
    web_search_provider: WebSearchProvider = Field(
        default="auto",
        alias="STRIX_WEB_SEARCH_PROVIDER",
    )
    exa_search_type: ExaSearchType = Field(
        default="auto",
        alias="STRIX_EXA_SEARCH_TYPE",
    )
    exa_num_results: int = Field(
        default=5,
        ge=1,
        le=100,
        alias="STRIX_EXA_NUM_RESULTS",
    )
    postman_api_key: str | None = Field(
        default=None,
        alias="POSTMAN_API_KEY",
        repr=False,
    )
    # Issue trackers the local viewer can file findings into. A tracker's
    # "Sync" button appears only when its required fields are all set.
    jira_url: str | None = Field(default=None, alias="JIRA_URL")
    # Jira Cloud: account email + API token (basic auth). Leave the email unset
    # to send the token as a Bearer personal access token (Server/Data Center).
    jira_email: str | None = Field(default=None, alias="JIRA_EMAIL")
    jira_api_token: str | None = Field(default=None, alias="JIRA_API_TOKEN", repr=False)
    jira_project_key: str | None = Field(default=None, alias="JIRA_PROJECT_KEY")
    jira_issue_type: str = Field(default="Bug", alias="JIRA_ISSUE_TYPE")
    linear_api_key: str | None = Field(default=None, alias="LINEAR_API_KEY", repr=False)
    linear_team_id: str | None = Field(default=None, alias="LINEAR_TEAM_ID")


class ViewerSettings(BaseSettings):
    model_config = _BASE_CONFIG

    # Base URL of the Strix relay the local viewer proxies to for email
    # verification and encrypted report delivery. The browser never talks to
    # the relay directly; the local server is the only caller.
    app_url: str = Field(default="https://app.strix.ai", alias="STRIX_APP_URL")


class Settings(BaseSettings):
    model_config = _BASE_CONFIG

    llm: LlmSettings = Field(default_factory=LlmSettings)
    dedupe: DedupeSettings = Field(default_factory=DedupeSettings)
    verification: VerificationSettings = Field(default_factory=VerificationSettings)
    tiers: TierSettings = Field(default_factory=TierSettings)
    action_approvals: ActionApprovalSettings = Field(default_factory=ActionApprovalSettings)
    runtime: RuntimeSettings = Field(default_factory=RuntimeSettings)
    context: ContextSettings = Field(default_factory=ContextSettings)
    telemetry: TelemetrySettings = Field(default_factory=TelemetrySettings)
    integrations: IntegrationSettings = Field(default_factory=IntegrationSettings)
    viewer: ViewerSettings = Field(default_factory=ViewerSettings)
