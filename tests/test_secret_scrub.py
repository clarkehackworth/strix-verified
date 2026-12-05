"""Credentials Strix knows about never reach an artifact, a log or telemetry; resume keeps them."""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
import stat
from typing import TYPE_CHECKING, Any, Self

import pytest

from strix.core.paths import runtime_state_dir
from strix.core.sessions import open_agent_session
from strix.interface.tui import approval_history
from strix.llm import audit_log
from strix.report import history, secrets
from strix.report.state import ReportState
from strix.report.writer import (
    INSTRUCTION_STATE_FILENAME,
    atomic_write_text,
    read_run_record,
    write_run_record,
)
from strix.telemetry import posthog, scarf
from strix.telemetry.logging import _stream_handler, setup_scan_logging
from strix.tools.test_objects import tools as test_objects


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


SECRET = "Sup3r-S3cret!"  # noqa: S105


@pytest.fixture(autouse=True)
def _clean_registry() -> Iterator[None]:
    secrets.clear()
    yield
    secrets.clear()


# --- instruction parsing ------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # The forms docs/usage/instructions.mdx shows.
        ("Login with email: test@example.com, password: TestPass123", {"TestPass123"}),
        ("Use API key header: X-API-Key: abc123. Focus on rate limits", {"abc123"}),
        ("- Admin: admin@example.com / AdminPass123", {"AdminPass123"}),
        # The structured credentials block.
        (
            "<credentials><username>bob</username><password> hunter2! </password>"
            "<api_key>KEY-99887766</api_key><token>tok_abcdef</token></credentials>",
            {"hunter2!", "KEY-99887766", "tok_abcdef"},
        ),
        (
            "<apikey>ak-12345678</apikey> <cookie>sid=abcdef123456</cookie>",
            {"ak-12345678", "abcdef123456"},
        ),
        # key: value and key=value, any case, quoted or not.
        ("PASSWORD=Hunter2Hunter2", {"Hunter2Hunter2"}),
        ('passwd: "two words here"', {"two words here"}),
        ("pwd='qu0ted-one' pass: Plain-0ne", {"qu0ted-one", "Plain-0ne"}),
        ('{"client_secret": "s3cr3t-json", "api key": "k-1234567"}', {"s3cr3t-json", "k-1234567"}),
        ("apikey=AK1234567 access key: AKIAABCDEFGH1234", {"AK1234567", "AKIAABCDEFGH1234"}),
        ("session_id=AbC123456", {"AbC123456"}),
        ("https://app.test/reset?token=Zx81aaQQ&next=/home", {"Zx81aaQQ"}),
        # A password that is an ordinary word is still a password.
        ("password: changeme", {"changeme"}),
        # Bearer, with and without the header name.
        ("Authorization: Bearer eyJabc.def.ghi-123456", {"eyJabc.def.ghi-123456"}),
        ("send bearer: tok-9f8e7d6c", {"tok-9f8e7d6c"}),
        ("send it as Bearer eyJhbGciOiJIUzI1NiJ9.e30.abc", {"eyJhbGciOiJIUzI1NiJ9.e30.abc"}),
        # Every cookie of a Cookie header.
        ("Cookie: sid=abcdef123456; csrf=zyx987654", {"abcdef123456", "zyx987654"}),
    ],
)
def test_instruction_credentials_are_registered(text: str, expected: set[str]) -> None:
    assert secrets.register_instruction_secrets(text) > 0
    scrubbed = secrets.scrub(text)
    for value in expected:
        assert value not in scrubbed
    assert secrets.REDACTED in scrubbed


@pytest.mark.parametrize(
    "text",
    [
        "password: <password>",
        "password: ${APP_PASSWORD} token={{ token }}",
        "pwd=xxxxxxxx secret: ********",
        "token: required, session: optional, cookie: none, secret=null, password: true",
        "password: abc12",  # shorter than MIN_LENGTH
        "session: expired and token: rotating",  # ordinary words after a non-password key
        "the compass: northwest1, passenger: someone99",  # a key inside another word
        "Focus on session handling and token expiry. Do not test /admin.",
        "",
    ],
)
def test_placeholders_and_ordinary_words_are_not_registered(text: str) -> None:
    assert secrets.register_instruction_secrets(text) == 0
    assert secrets.scrub(text) is text


def test_instruction_text_is_not_changed() -> None:
    text = f"password: {SECRET}"
    secrets.register_instruction_secrets(text)
    assert SECRET in text  # the agent's prompt is built from this string


# --- scrub ----------------------------------------------------------------------


def test_scrub_is_a_no_op_with_nothing_registered() -> None:
    text = "password: whatever-it-is " * 1000
    assert secrets.scrub(text) is text


def test_scrub_replaces_json_escaped_forms_and_longest_first() -> None:
    secrets.register('pa"ss\\wörd')
    secrets.register("abcdef")
    secrets.register("abcdefXYZ")
    for ensure_ascii in (True, False):
        dumped = json.dumps({"v": 'pa"ss\\wörd', "w": "abcdefXYZ"}, ensure_ascii=ensure_ascii)
        assert json.loads(secrets.scrub(dumped)) == {"v": secrets.REDACTED, "w": secrets.REDACTED}


# --- run.json and resume ----------------------------------------------------------


def test_run_record_is_redacted_and_resume_reads_the_real_instruction(tmp_path: Path) -> None:
    instruction = f"Diff scope preamble.\n\nLogin as bob@x.test, password: {SECRET}"
    record = {"run_name": "r", "instruction": instruction, "user_instruction": instruction}
    write_run_record(tmp_path, record)

    on_disk = (tmp_path / "run.json").read_text(encoding="utf-8")
    assert SECRET not in on_disk
    assert secrets.REDACTED in on_disk
    assert record["instruction"] == instruction  # the running scan keeps the real text

    kept = runtime_state_dir(tmp_path) / INSTRUCTION_STATE_FILENAME
    assert stat.S_IMODE(kept.stat().st_mode) == 0o600

    secrets.clear()  # a new process: --resume
    resumed = read_run_record(tmp_path)
    assert resumed["instruction"] == instruction
    assert resumed["user_instruction"] == instruction
    # ...and that process redacts again, including everything else it writes.
    write_run_record(tmp_path, resumed)
    assert SECRET not in (tmp_path / "run.json").read_text(encoding="utf-8")
    atomic_write_text(tmp_path / "note.md", f"logged in with {SECRET}")
    assert (tmp_path / "note.md").read_text(encoding="utf-8") == "logged in with [redacted]"


def test_a_newer_instruction_is_not_replaced_by_the_kept_one(tmp_path: Path) -> None:
    write_run_record(tmp_path, {"instruction": f"password: {SECRET}"})
    write_run_record(tmp_path, {"instruction": "Focus on IDOR"})  # resume with a new --instruction
    secrets.clear()
    assert read_run_record(tmp_path)["instruction"] == "Focus on IDOR"


def test_an_instruction_without_credentials_keeps_nothing_on_the_side(tmp_path: Path) -> None:
    write_run_record(tmp_path, {"instruction": "Focus on IDOR"})
    assert not (runtime_state_dir(tmp_path) / INSTRUCTION_STATE_FILENAME).exists()
    assert read_run_record(tmp_path)["instruction"] == "Focus on IDOR"


def test_run_record_written_before_redaction_is_registered_on_read(tmp_path: Path) -> None:
    (tmp_path / "run.json").write_text(
        json.dumps({"instruction": f"password: {SECRET}"}), encoding="utf-8"
    )
    assert read_run_record(tmp_path)["instruction"] == f"password: {SECRET}"
    assert secrets.scrub(SECRET) == secrets.REDACTED


def test_redacted_instruction_without_its_original_warns(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    (tmp_path / "run.json").write_text(
        json.dumps({"instruction": "password: [redacted]"}), encoding="utf-8"
    )
    with caplog.at_level(logging.WARNING, logger="strix.report.writer"):
        read_run_record(tmp_path)
    assert "Pass --instruction again" in caplog.text


def test_scan_config_registers_the_instruction_and_a_resume_instruction() -> None:
    state = ReportState("secret-scrub-test")
    state.set_scan_config(
        {"user_instructions": f"password: {SECRET}", "resume_instruction": "token: N3w-T0ken-1"}
    )
    assert secrets.scrub(f"{SECRET} N3w-T0ken-1") == "[redacted] [redacted]"


# --- the other writers ------------------------------------------------------------


def test_test_object_registry_and_export_are_redacted(tmp_path: Path) -> None:
    state_dir = runtime_state_dir(tmp_path)
    test_objects.hydrate_test_objects_from_disk(state_dir)
    try:
        seeded = test_objects.seed_provisioned_accounts(
            f"<credentials><username>bob@x.test</username><password>{SECRET}</password>"
            "</credentials>"
        )
        assert seeded == 1
        # An agent registers the password as if it were an identifier.
        test_objects.register(f"user-9-{SECRET}", "account", "agent")
        assert SECRET not in (state_dir / "test_objects.json").read_text(encoding="utf-8")
        exported = (tmp_path / "test_objects.csv").read_text(encoding="utf-8")
        assert SECRET not in exported
        assert "bob@x.test" in exported
    finally:
        test_objects.hydrate_test_objects_from_disk(tmp_path / "unused")


@pytest.mark.parametrize(
    ("module", "path_attr", "storage_attr", "persist"),
    [
        ("strix.tools.notes.tools", "_notes_path", "_notes_storage", "_persist"),
        ("strix.tools.todo.tools", "_todos_path", "_todos_storage", "_persist"),
        ("strix.tools.coverage.tools", "_coverage_path", "_coverage_storage", "_persist_locked"),
        ("strix.tools.threat_model.tools", "_store_path", "_MODELS", "_persist_locked"),
        ("strix.tools.deployment.tools", "_store_path", "_MODEL", "_persist_locked"),
    ],
)
def test_tool_ledgers_are_redacted_on_disk(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    module: str,
    path_attr: str,
    storage_attr: str,
    persist: str,
) -> None:
    tools = importlib.import_module(module)
    secrets.register(SECRET)
    path = tmp_path / "ledger.json"
    monkeypatch.setattr(tools, path_attr, path)
    monkeypatch.setattr(tools, storage_attr, {"entry": {"content": f"login works with {SECRET}"}})
    getattr(tools, persist)()
    assert json.loads(path.read_text(encoding="utf-8")) == {
        "entry": {"content": "login works with [redacted]"}
    }


def test_finding_history_is_redacted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secrets.register(SECRET)
    monkeypatch.setattr(history, "_STORE_DIR", tmp_path)
    monkeypatch.setattr(history, "_STORE_PATH", tmp_path / "history.json")
    history._save_locked({"fp": {"title": f"Default password {SECRET}"}})
    assert json.loads((tmp_path / "history.json").read_text(encoding="utf-8")) == {
        "fp": {"title": "Default password [redacted]"}
    }


def test_approval_history_is_redacted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secrets.register(SECRET)
    monkeypatch.setattr(approval_history, "HISTORY_DIR", tmp_path / "approvals")
    approval_history.record_approval_history(tmp_path / "run", "a1", f"curl -u bob:{SECRET} x")
    written = next((tmp_path / "approvals").iterdir()).read_text(encoding="utf-8")
    assert SECRET not in written
    assert secrets.REDACTED in written


# --- transcripts, logs, telemetry ---------------------------------------------------


def test_audit_log_redacts_registered_values_its_patterns_miss(tmp_path: Path) -> None:
    secrets.register(SECRET)
    path = tmp_path / "llm_audit.jsonl"
    audit_log.configure_audit_log(path)
    try:
        audit_log.record_exchange(
            model="m",
            system_instructions="sys",
            model_input=f"log in as bob with {SECRET}",  # no key the patterns know
            output=[{"type": "message", "content": [{"text": f"used {SECRET}"}]}],
        )
    finally:
        audit_log.configure_audit_log(None)
    line = path.read_text(encoding="utf-8")
    assert SECRET not in line
    assert json.loads(line)["input"][0]["content"] == "log in as bob with [redacted]"
    assert not audit_log.audit_failed()


def test_scan_log_is_redacted_including_tracebacks(tmp_path: Path) -> None:
    secrets.register(SECRET)
    teardown = setup_scan_logging(tmp_path, debug=False)
    try:
        log = logging.getLogger("strix.test_secret_scrub")
        log.info("login body: password=%s", SECRET)
        log.error("request failed", exc_info=ValueError(f"401 for {SECRET}"))
    finally:
        teardown()
    text = (tmp_path / "strix.log").read_text(encoding="utf-8")
    assert SECRET not in text
    assert "password=[redacted]" in text
    assert "401 for [redacted]" in text


def test_console_log_handler_redacts() -> None:
    secrets.register(SECRET)
    record = logging.LogRecord("strix.x", logging.ERROR, __file__, 1, "bad %s", (SECRET,), None)
    handler = _stream_handler(debug=True)
    handler.filter(record)
    assert SECRET not in handler.format(record)


def test_telemetry_never_sends_a_registered_value(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[str] = []

    class _Response:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_: object) -> None:
            return None

    def fake_post(url: str, **kwargs: Any) -> _Response:
        sent.append(url + json.dumps(kwargs.get("json"), default=str))
        return _Response()

    secrets.register(SECRET)
    for module in (posthog, scarf):
        monkeypatch.setattr(module, "_is_enabled", lambda: True)
        monkeypatch.setattr(module.requests, "post", fake_post)
        assert module._send("scan_started", {"model": f"proxy/{SECRET}", "scan_mode": "quick"})
    assert len(sent) == 2
    for payload in sent:
        assert "Sup3r" not in payload
        assert "redacted" in payload


def test_agent_session_store_is_owner_only_and_keeps_the_credential(tmp_path: Path) -> None:
    """The one store that is not redacted: a resumed agent reads its conversation back."""
    secrets.register(SECRET)
    path = runtime_state_dir(tmp_path) / "agents.db"
    session = open_agent_session("root", path)

    async def round_trip() -> list[Any]:
        await session.add_items([{"role": "user", "content": f"password: {SECRET}"}])
        return list(await session.get_items())

    try:
        items = asyncio.run(round_trip())
    finally:
        session.close()
    assert items[0]["content"] == f"password: {SECRET}"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
