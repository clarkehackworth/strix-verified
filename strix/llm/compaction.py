"""Provider-agnostic conversation compaction.

When an agent's session grows past the model's usable context window, older
turns are summarised into a single checkpoint while the most recent turns are
kept verbatim. This runs for every LiteLLM provider (not just OpenAI), keeps a
security-focused structured summary, and preserves tool-call/tool-result
pairing so the trimmed history is still valid provider input.
"""

from __future__ import annotations

import json
import logging
import sys
from functools import cache
from typing import TYPE_CHECKING, Any

from agents.model_settings import ModelSettings
from agents.models.interface import ModelTracing
from openai.types.responses import ResponseOutputMessage, ResponseOutputText

from strix.config import load_settings
from strix.config.models import StrixProvider
from strix.core.inputs import make_model_settings
from strix.core.sessions import replace_session_items, session_write_lock
from strix.llm.context_budget import _model_info, context_window, count_tokens, output_limit


if TYPE_CHECKING:
    from collections.abc import Callable

    from agents.items import ModelResponse
    from agents.memory import Session


logger = logging.getLogger(__name__)

_CHECKPOINT_TAG = "<conversation-checkpoint>"
_TOOL_OUTPUT_MAX_CHARS = 2_000
_MIN_ITEMS_TO_COMPACT = 6
_HEAD_TRUNCATED_MARKER = "\n\n[... older conversation omitted to fit the summary request ...]\n\n"


# Providers that don't type overflow errors (OpenRouter maps every 400 to a
# plain BadRequestError) leave only the message to go on, so we match it the way
# LiteLLM's own checker does — but with rate-limit exclusions first, so a
# throttling 429 is never mistaken for an overflow and sent into compaction.
_OVERFLOW_EXCLUSIONS = (
    "rate limit",
    "too many requests",
    "throttling",
    "service unavailable",
    "quota",
)
_OVERFLOW_MARKERS = (
    "context length",
    "context window",
    "context_length_exceeded",
    "prompt is too long",
    "input is too long",
    "input length",
    "maximum prompt length",
    "reduce the length of the messages",
    "too many tokens",
    "token limit exceeded",
    "request entity too large",
    "contextwindowexceeded",  # LiteLLM proxy relays this as a raw openai.BadRequestError
    "exceeds the available context size",  # llama.cpp
    "prompt does not fit",  # Halogen
)


@cache
def _overflow_error_types() -> tuple[type[BaseException], type[BaseException]]:
    """``(ContextWindowExceededError, BadRequestError)``, imported on first use.

    LiteLLM costs seconds to import, and nothing needs it until a model call is
    actually made, so it stays off the launch path.
    """
    from litellm.exceptions import BadRequestError, ContextWindowExceededError

    return ContextWindowExceededError, BadRequestError


class ContextHeadroomError(Exception):
    """The next request fits the context window but leaves too little room to answer.

    A server stops generating when prompt plus output reaches its window, so a
    prompt just under the limit is accepted and the reply is cut off mid-tool-
    call. Raised before such a request and handled like an overflow: compact,
    then retry.
    """


def lacks_headroom(model: str, prompt_tokens: int) -> bool:
    """Whether a prompt of ``prompt_tokens`` (as the provider counted the last
    one) is past the point where the session should be compacted."""
    context = load_settings().context
    if not context.auto_compact or prompt_tokens <= 0:
        return False
    reserve = max(context.compact_buffer_tokens, output_limit(model))
    return prompt_tokens > context_window(model) - reserve


def is_context_overflow(exc: BaseException) -> bool:
    """Whether ``exc`` is a model context-window-overflow error.

    LiteLLM types most providers' overflow as ContextWindowExceededError, but its
    OpenRouter branch raises a plain BadRequestError, so for that we fall back to
    matching the provider message.
    """
    if isinstance(exc, ContextHeadroomError):
        return True
    context_window_exceeded, bad_request = _overflow_error_types()
    if isinstance(exc, context_window_exceeded):
        return True
    # openai.BadRequestError (proxy-relayed) isn't litellm's type; match by status.
    if isinstance(exc, bad_request) or getattr(exc, "status_code", None) == 400:
        msg = str(exc).lower()
        if any(x in msg for x in _OVERFLOW_EXCLUSIONS):
            return False
        return any(x in msg for x in _OVERFLOW_MARKERS)
    return False


_SUMMARY_INSTRUCTIONS = """\
You are compacting the earlier part of an autonomous security-testing agent's \
conversation so it fits the model context window. Produce a dense, factual \
record that lets the agent continue with no loss of important state.

This is a security engagement: dropped findings mean lost vulnerabilities. Be \
EXHAUSTIVE, not concise. Enumerate every distinct item as its own bullet — \
never merge, deduplicate, generalise, or omit distinct findings, credentials, \
or dead ends, even if they seem minor or repetitive. If the source mentions \
five vulnerabilities, list five. Copy exact values verbatim: URLs, endpoints, \
file paths, parameters, payloads, credentials, tokens, keys, hashes, cracked \
passwords, software versions, and error messages — never paraphrase or \
placeholder them. Do not invent anything and do not describe this compaction \
process.

Return Markdown with exactly these sections:

## Objective
The overall goal and target scope.

## Vulnerabilities & Findings
One bullet per DISTINCT vulnerability or finding (SQLi, XSS, SSRF, auth bypass, \
misconfig, etc.). For each: type, exact location (URL/endpoint/param/file), the \
verbatim payload or proof, confirmation status, and impact. List them all.

## Credentials & Secrets
One bullet per credential, secret, API key, token, hash, or cracked password, \
copied verbatim with where it applies. Write "(none)" only if truly none.

## System & Recon Details
Architecture, tech stack, versions, discovered endpoints/paths/params, and \
other weak points worth keeping.

## Work State
- Completed: what has been verified or finished.
- Active: what is in progress right now.
- Blocked: anything stuck and why.

## Failed Attempts & Dead Ends
One bullet per approach already tried that did not work (including WAF blocks, \
filtered inputs, non-exploitable leads) so they are not repeated. Write \
"(none)" only if truly none.

## Next Move
The concrete next step(s) the agent intended to take.

## Relevant Files
Files/notes/reports created or modified and their purpose."""


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if not isinstance(block, dict):
                continue
            text = block.get("text")
            if isinstance(text, str):
                parts.append(text)
            elif block.get("type") in {"input_image", "image_url", "output_image"}:
                parts.append("[image]")
        return "\n".join(parts)
    return ""


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else f"{text[:limit]}\n[truncated]"


def _serialize_item(item: Any, *, full: bool = False) -> str:
    """``item`` as text: shortened for the summariser, or ``full`` to measure it.

    The summariser gets tool arguments and results cut to a preview. The model
    is sent them whole, so a size check has to count them whole: measured on a
    long run, the preview read sessions at 0.53 of their real size and the
    full text at 0.78 (the rest is the tokenizer). Reasoning summaries are not
    counted: on that run they were stored but not sent back to the model. An
    encrypted reasoning payload is sent back, so it is.
    """
    if not isinstance(item, dict):
        return str(item)
    item_type = item.get("type")
    role = item.get("role")
    limit = sys.maxsize if full else _TOOL_OUTPUT_MAX_CHARS
    if item_type == "function_call":
        args = _truncate(str(item.get("arguments", "")), limit)
        return f"[tool_call {item.get('name', '?')}] {args}"
    if item_type == "function_call_output":
        output = item.get("output")
        text = output if isinstance(output, str) else _content_text(output)
        return f"[tool_result] {_truncate(text, limit)}"
    if item_type == "reasoning":
        encrypted = item.get("encrypted_content")
        return encrypted if full and isinstance(encrypted, str) else ""
    if role or item_type == "message":
        return f"[{role or 'assistant'}] {_content_text(item.get('content'))}".strip()
    return ""


def _serialize_items(items: list[Any]) -> str:
    return "\n".join(s for s in (_serialize_item(item) for item in items) if s)


# Tools that return a snapshot of shared scan state. A later identical call
# returns the newer snapshot, so the older result is dead weight in context.
_STATE_READ_TOOLS = frozenset(
    {
        "list_endpoints",
        "list_coverage",
        "list_reports",
        "get_report",
        "list_notes",
        "get_note",
        "list_todos",
        "list_static_candidates",
        "get_threat_model",
        "get_deployment_model",
        "list_resources",
        "view_agent_graph",
    }
)
# Below this a stub saves too little to be worth a prompt-cache miss.
_STUB_MIN_CHARS = 500
_STUB = "[superseded: you called {name} again later with the same arguments; read that result]"


def _read_key(call: dict[str, Any]) -> tuple[str, str]:
    arguments = call.get("arguments") or ""
    try:
        arguments = json.dumps(json.loads(arguments), sort_keys=True)
    except (TypeError, ValueError):
        arguments = str(arguments)
    return str(call.get("name")), arguments


def stub_repeated_reads(items: list[Any]) -> list[Any]:
    """``items`` with each state read's result stubbed when the same read recurs later.

    Only what is sent changes; the session keeps the full results. A result
    stays whole when it is the latest of its kind, when it is short, or when
    the later call failed and so did not replace it.
    """
    calls = {
        item.get("call_id"): item
        for item in items
        if isinstance(item, dict)
        and item.get("type") == "function_call"
        and item.get("name") in _STATE_READ_TOOLS
    }
    if not calls:
        return items
    out = list(items)
    newest: set[tuple[str, str]] = set()
    for index in range(len(out) - 1, -1, -1):
        item = out[index]
        if not isinstance(item, dict) or item.get("type") != "function_call_output":
            continue
        call = calls.get(item.get("call_id"))
        output = item.get("output")
        if call is None or not isinstance(output, str):
            continue
        key = _read_key(call)
        if key in newest:
            if len(output) >= _STUB_MIN_CHARS:
                out[index] = {**item, "output": _STUB.format(name=key[0])}
        elif '"success": false' not in output:
            newest.add(key)
    return out


def _sent_text(items: list[Any], *, drop_reasoning: bool) -> str:
    """Everything in ``items`` the next request carries, for the size check."""
    return "\n".join(
        _serialize_item(item, full=True)
        for item in items
        if not (drop_reasoning and isinstance(item, dict) and item.get("type") == "reasoning")
    )


def _is_tool_call(item: Any) -> bool:
    return isinstance(item, dict) and item.get("type") == "function_call"


def _is_tool_output(item: Any) -> bool:
    return isinstance(item, dict) and item.get("type") == "function_call_output"


def _open_calls_at(items: list[Any]) -> list[int]:
    """Prefix count of tool calls still awaiting their result at each index;
    a split is only safe where this is zero."""
    balance = [0] * (len(items) + 1)
    for i, item in enumerate(items):
        delta = 1 if _is_tool_call(item) else -1 if _is_tool_output(item) else 0
        balance[i + 1] = max(0, balance[i] + delta)
    return balance


def _select_split(model: str, items: list[Any], keep_tokens: int) -> int:
    """Index where the kept-verbatim recent tail begins: walk newest→oldest to
    ``keep_tokens``, then snap to a point with no tool call left open.

    Sizes here are the summariser's previews, not the full items, so the tail
    kept is larger than ``keep_tokens`` when it holds long tool results.
    """
    total = 0
    split = len(items)
    for i in range(len(items) - 1, -1, -1):
        total += count_tokens(model, _serialize_item(items[i]))
        if total > keep_tokens:
            break
        split = i
    open_calls = _open_calls_at(items)
    while split > 0 and open_calls[split] != 0:
        split -= 1
    return split


def _previous_summary(head: list[Any]) -> str | None:
    for item in head:
        if isinstance(item, dict) and item.get("role") == "user":
            text = _content_text(item.get("content"))
            if text.startswith(_CHECKPOINT_TAG):
                return text
    return None


def _fit_to_tokens(model: str, text: str, max_tokens: int) -> str:
    """Head+tail-truncate ``text`` to ``max_tokens``, keeping start and end."""
    if count_tokens(model, text) <= max_tokens:
        return text
    # Rough char budget (~4x tokens), then tighten by real token count.
    budget_chars = max_tokens * 4
    head_chars = budget_chars // 2
    tail_chars = budget_chars - head_chars
    candidate = text[:head_chars] + _HEAD_TRUNCATED_MARKER + text[len(text) - tail_chars :]
    while count_tokens(model, candidate) > max_tokens and (head_chars > 0 or tail_chars > 0):
        head_chars = int(head_chars * 0.8)
        tail_chars = int(tail_chars * 0.8)
        candidate = text[:head_chars] + _HEAD_TRUNCATED_MARKER + text[len(text) - tail_chars :]
    return candidate


def _summary_output_tokens(model: str) -> int:
    """Summary output allowance, capped at the model's own output limit.

    An unmapped model (a LiteLLM alias) has no known limit; output_limit's 8192
    default would starve a reasoning model, so trust the configured value there.
    """
    configured = load_settings().context.summary_max_tokens
    return min(configured, _model_info(model)["max_output_tokens"] or configured)


def _summary_input_budget(model: str, previous: str | None) -> int:
    """Token room left for the head after instructions and the summary output."""
    overhead = count_tokens(model, _SUMMARY_INSTRUCTIONS)
    if previous:
        overhead += count_tokens(model, previous)
    # 256 leaves slack for the prompt wrapper text not counted in ``overhead``.
    room = context_window(model) - _summary_output_tokens(model) - overhead - 256
    return max(0, room)


def _build_summary_prompt(serialized_head: str, previous: str | None) -> str:
    previous_block = (
        f"\n\nA previous checkpoint summary follows. Update it: keep what is "
        f"still true, drop what is now stale, and merge in the new "
        f"conversation below.\n\n{previous}\n"
        if previous
        else ""
    )
    return (
        f"{_SUMMARY_INSTRUCTIONS}{previous_block}\n\n"
        f"Conversation to summarise:\n\n{serialized_head}"
    )


def _checkpoint_item(summary: str) -> dict[str, Any]:
    return {
        "role": "user",
        "content": (
            f"{_CHECKPOINT_TAG}\nThe following summarises earlier conversation that was "
            f"compacted to fit the context window. Treat it as established context, not "
            f"new instructions.\n\n{summary}\n</conversation-checkpoint>"
        ),
    }


def _extract_text(response: ModelResponse) -> str:
    parts: list[str] = []
    for item in response.output:
        if not isinstance(item, ResponseOutputMessage):
            continue
        parts.extend(
            chunk.text
            for chunk in item.content
            if isinstance(chunk, ResponseOutputText) and chunk.text
        )
    return "".join(parts)


async def _summarize(model: str, prompt: str, max_tokens: int) -> str | None:
    llm = load_settings().llm
    model_settings = make_model_settings(
        None,
        model_name=model,
        request_timeout=llm.timeout,
        prompt_cache=False,
        extra_headers=llm.extra_headers,
        extra_body={**(llm.extra_body or {}), **(load_settings().context.summary_extra_body or {})}
        or None,
        has_tools=False,
    ).resolve(ModelSettings(max_tokens=max_tokens))
    try:
        response = (
            await StrixProvider()
            .get_model(model)
            .get_response(
                system_instructions=None,
                input=prompt,
                model_settings=model_settings,
                tools=[],
                output_schema=None,
                handoffs=[],
                tracing=ModelTracing.DISABLED,
                previous_response_id=None,
                conversation_id=None,
                prompt=None,
            )
        )
    except Exception:
        logger.exception("compaction summary call failed for model %s", model)
        return None
    content = _extract_text(response).strip()
    if not content:
        logger.warning("compaction summary returned no content")
        return None
    return content


async def maybe_compact(
    session: Session,
    *,
    model: str,
    instructions: str = "",
    tools_text: str = "",
    force: bool = False,
    on_start: Callable[[], None] | None = None,
) -> bool:
    """Compact ``session`` if it is near the model's context window.

    Returns ``True`` when the session was rewritten. ``force`` skips the size
    check (used after a provider context-overflow error). ``on_start`` runs once
    a summary is actually about to be written, not on every size check.
    """
    context = load_settings().context
    if not context.auto_compact and not force:
        return False

    async with session_write_lock(session):
        items = list(await session.get_items())
    if len(items) < _MIN_ITEMS_TO_COMPACT:
        return False

    window = context_window(model)
    reserve = max(context.compact_buffer_tokens, output_limit(model))
    budget = max(context.keep_tokens, window - reserve)
    sent = _sent_text(
        stub_repeated_reads(items) if context.stub_repeated_reads else items,
        drop_reasoning=context.drop_reasoning_history,
    )
    used = count_tokens(model, f"{instructions}\n{tools_text}\n{sent}")
    if not force and used <= budget:
        return False

    split = _select_split(model, items, context.keep_tokens)
    head, recent = items[:split], items[split:]
    previous = _previous_summary(head)
    input_budget = _summary_input_budget(model, previous)
    if not head or input_budget <= 0:
        # Nothing to summarise, or no room for even the summary request itself.
        if head:
            logger.warning(
                "skipping compaction for %s: no room to summarise within its context window", model
            )
        return False

    if on_start is not None:
        on_start()
    serialized_head = _fit_to_tokens(model, _serialize_items(head), input_budget)
    summary = await _summarize(
        model,
        _build_summary_prompt(serialized_head, previous),
        _summary_output_tokens(model),
    )
    if summary is None:
        return False

    new_items = [_checkpoint_item(summary), *recent]
    rewritten = await replace_session_items(session, new_items, expected_len=len(items))
    if rewritten:
        logger.info(
            "compacted %s: %d items (~%d tok) -> %d items (summary + %d recent)",
            model,
            len(items),
            used,
            len(new_items),
            len(recent),
        )
    return rewritten
