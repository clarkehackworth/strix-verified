"""Shared test fixtures."""

from __future__ import annotations

import os


# LiteLLM downloads its price map at import unless told to use the bundled one.
# Tests that price models would otherwise depend on the network, and on whatever
# upstream published today. Set before anything imports litellm.
os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"

from typing import TYPE_CHECKING, Any

import pytest

from strix.config import loader
from strix.config.settings import TierSettings, VerificationSettings
from strix.interface.tui import approval_history
from strix.report import secrets


if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture(autouse=True)
def _isolate_mcp_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Keep the whole suite from reading the developer's real MCP config.

    ``run_strix_scan`` connects the MCP servers listed in
    ``~/.strix/mcp-servers.json`` and threads an inventory of them into the
    prompt context. Without isolation, any test that drives the runner on a
    machine that has a real config would do real network I/O and see MCP
    connections it never asked for. Point the loader at a path that does not
    exist so it resolves to "no connections", and clear the per-run selection
    env vars. Tests that exercise the loader itself set their own
    ``STRIX_MCP_CONFIG`` after this runs and so override it.
    """
    missing = tmp_path_factory.mktemp("mcp-isolation") / "no-servers.json"
    monkeypatch.setenv("STRIX_MCP_CONFIG", str(missing))
    monkeypatch.delenv("STRIX_MCP_ONLY", raising=False)
    monkeypatch.delenv("STRIX_MCP_EXCLUDE", raising=False)


@pytest.fixture(autouse=True)
def _isolate_cli_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Keep the developer's ``~/.strix/cli-config.json`` out of ``load_settings``.

    Settings saved there (e.g. ``STRIX_DROP_REASONING_HISTORY``) otherwise switch
    on code paths a test never asked for. Tests of the loader set their own path.
    """
    missing = tmp_path_factory.mktemp("cli-config-isolation") / "cli-config.json"
    monkeypatch.setattr(loader, "_DEFAULT_PATH", missing)
    monkeypatch.setattr(loader, "_override", None)
    monkeypatch.setattr(loader, "_cached", None)


@pytest.fixture(autouse=True)
def _plain_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make Rich output identical on every developer's machine.

    Many CLI tests force ``isatty()`` to ``True`` to exercise the human-readable
    code path and then assert on the plain text. Rich picks its color system
    from ``TERM``, ``COLORTERM``, and ``FORCE_COLOR``, so on a real terminal
    those assertions would meet ANSI escape codes instead of the words they
    look for. A dumb terminal renders the same text without any styling.
    """
    monkeypatch.setenv("TERM", "dumb")
    for name in ("COLORTERM", "FORCE_COLOR", "NO_COLOR", "TTY_COMPATIBLE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _isolate_wallet_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep a developer's real mppx wallet out of the top-up tests.

    ``strix cloud billing topup`` chooses the Stripe Link flow or the
    preconfigured mppx wallet from these variables, so leaving them set would
    silently switch which branch a test runs.
    """
    for name in ("MPPX_ACCOUNT", "MPPX_STRIPE_SECRET_KEY", "MPPX_STRIPE_PAYMENT_METHOD"):
        monkeypatch.delenv(name, raising=False)


def quiet_feature_settings() -> dict[str, Any]:
    """The ``verification`` and ``tiers`` sections for tests that stub runner settings.

    Every code-enforced check is off and no extra model tier is set, so a test
    that drives ``run_strix_scan`` exercises only what it set up: no pre-pass,
    phases, validators, scope gate or light model. Values are explicit so the
    developer's environment cannot switch one back on.
    """
    return {
        "verification": VerificationSettings(
            STRIX_POC_VERIFY="off",
            STRIX_VALIDATE_REPORTS=False,
            STRIX_SCOPE_ENFORCE=False,
            STRIX_STATIC_PREPASS=False,
            STRIX_CALL_GRAPH=False,
            STRIX_PHASES=False,
            STRIX_AUDIT_LOG=False,
        ),
        "tiers": TierSettings(STRIX_LIGHT_MODEL=None, STRIX_FALLBACK_MODEL=None),
    }


@pytest.fixture(autouse=True)
def _no_read_stubbing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Repeated-read stubbing is on by default and attaches a model-input filter
    to every run config. Many tests drive run cycles with stand-in run configs,
    or check the filter chain when nothing is enabled, so it is off for the
    suite; the tests that cover it turn it back on."""
    monkeypatch.setenv("STRIX_STUB_REPEATED_READS", "0")


@pytest.fixture(autouse=True)
def _isolate_approval_history(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Keep approval history out of the developer's real ``~/.strix``."""
    monkeypatch.setattr(
        approval_history, "HISTORY_DIR", tmp_path_factory.mktemp("approval-history")
    )


@pytest.fixture(autouse=True)
def _no_leftover_secrets() -> Iterator[None]:
    """The secret registry is process-wide, so one test's values would redact another's output."""
    yield
    secrets.clear()
