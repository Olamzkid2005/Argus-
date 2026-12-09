"""Persistence-boundary guards for argument redaction (Phase 11.2.2, P-G).

The helper-level matrix in ``test_phase11_cross_redactor_guard.py`` proves the
redactors agree. It does not prove that anything *calls* them correctly, and the
audit's finding was precisely about a call site: ``react_agent`` persisted
``agent_decisions.arguments`` through the weakest of the three helpers, so a
credential in a CLI argument list reached the audit log intact.

These tests therefore assert against what a store actually receives:

* the real ``AgentDecisionRepository``, driven through ``ReActAgent``, with the
  database cursor captured -- so the check sees the JSON that would be inserted;
* the real ``SQLiteContinuityJournal``, with the row read back out of SQLite;
* the observation store, the second call site that passed the same weak helper;
* the subprocess path, which must keep receiving the *original* arguments.

A helper that redacts correctly while a caller skips it is still a leak, and a
"fix" that redacts the arguments a tool is about to execute would break every
token-authenticated tool. Both halves are pinned here.
"""

from __future__ import annotations

import contextlib
import json

import pytest

from agent.agent_action import AgentAction
from agent.auth_sessions import REDACTED
from agent.continuity_repository import TOOL_STARTED, SQLiteContinuityJournal
from agent.engagement_observations import extract_observations
from agent.react_agent import ReActAgent
from agent.tool_registry import ToolRegistry
from database.repositories import agent_decision_repository
from tools.tool_runner import ToolRunner

CANARY = "PG-CANARY-123"
CANARY_TWO = "PG-CANARY-456"

#: The decision-record shape: a mapping whose values are CLI arguments, a target
#: URL and a header mapping. Every one of the five audited shapes, together.
SECRET_BEARING_ARGUMENTS: dict = {
    "args": [f"--password={CANARY}", "--token", CANARY_TWO],
    "target": f"https://admin:{CANARY}@target.example/path",
    "headers": {"Authorization": f"Bearer {CANARY}"},
    "password": CANARY,
}

SURVIVING = (CANARY, CANARY_TWO)


def _leaked(blob: str) -> list[str]:
    return [c for c in SURVIVING if c in blob]


class _CapturingCursor:
    """Minimal DB-API cursor that records the parameters of each execute."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple]] = []

    def execute(self, statement: str, params: tuple | None = None) -> None:
        self.calls.append((statement, params or ()))

    def fetchone(self):
        return None

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


@contextlib.contextmanager
def _captured_cursor():
    cursor = _CapturingCursor()
    yield cursor


# ---------------------------------------------------------------------------
# agent_decisions -- the exposure the audit measured
# ---------------------------------------------------------------------------


def test_agent_decisions_never_receive_a_credential(monkeypatch) -> None:
    """The real repository, driven through the real agent, sees no secret.

    ``record_decision`` builds the row; this captures the parameters at the
    ``cursor.execute`` boundary, so what is asserted is what would be written.
    """
    captured: list[_CapturingCursor] = []

    @contextlib.contextmanager
    def _capture():
        cursor = _CapturingCursor()
        captured.append(cursor)
        yield cursor

    monkeypatch.setattr(agent_decision_repository, "db_cursor", _capture)

    agent = ReActAgent(ToolRegistry(), engagement_id="ENG-phase11-pg")
    agent.decision_repo = agent_decision_repository.AgentDecisionRepository(
        db_conn="postgresql://unused"
    )
    agent.record_decision(
        AgentAction(tool="sqlmap", arguments=SECRET_BEARING_ARGUMENTS), 1
    )

    assert captured, "precondition: the decision repository must have been called"
    statement, params = captured[0].calls[0]
    assert "INSERT INTO agent_decisions" in statement

    persisted = " ".join(str(p) for p in params)
    assert not _leaked(persisted), (
        "a credential reached agent_decisions.arguments. The values are "
        "intentionally not printed."
    )
    # And the record is still useful: the marker is present, the target kept.
    assert REDACTED in persisted
    assert "target.example" in persisted


def test_agent_decisions_keep_the_original_for_execution(monkeypatch) -> None:
    """Persisting a redacted copy must not rewrite the caller's arguments."""
    @contextlib.contextmanager
    def _capture():
        yield _CapturingCursor()

    monkeypatch.setattr(agent_decision_repository, "db_cursor", _capture)

    agent = ReActAgent(ToolRegistry(), engagement_id="ENG-phase11-pg")
    agent.decision_repo = agent_decision_repository.AgentDecisionRepository(
        db_conn="postgresql://unused"
    )
    arguments = dict(SECRET_BEARING_ARGUMENTS)
    action = AgentAction(tool="sqlmap", arguments=arguments)

    agent.record_decision(action, 1)

    assert action.arguments["password"] == CANARY, (
        "record_decision mutated the action's arguments; the tool would then "
        "execute with a redaction marker instead of the credential"
    )


# ---------------------------------------------------------------------------
# Continuity journal -- a real row, read back
# ---------------------------------------------------------------------------


def test_continuity_rows_never_contain_a_credential(tmp_path) -> None:
    """Read the stored row back out of SQLite, not the helper's return value."""
    journal = SQLiteContinuityJournal(str(tmp_path / "continuity.db"))
    payload = {
        "target": f"https://admin:{CANARY}@target.example/path",
        "args": [f"--password={CANARY}"],
        "headers": {"Authorization": f"Bearer {CANARY_TWO}"},
        "request_body": {"password": CANARY},
    }

    event = journal.append(
        "ENG-phase11-pg",
        TOOL_STARTED,
        tool="sqlmap",
        action_id="ACT-phase11-pg",
        payload=payload,
    )

    stored = json.dumps(event.payload)
    assert not _leaked(stored), (
        "a credential reached the continuity journal. The values are "
        "intentionally not printed."
    )

    # Read the row back through the journal itself, so the assertion is about
    # what is durable rather than about the object handed to _insert.
    reread = journal.events("ENG-phase11-pg")
    assert reread, "precondition: the event must be readable back"
    durable = json.dumps(reread[0].payload)
    assert not _leaked(durable)


def test_continuity_still_scrubs_a_known_secret_passed_out_of_band(tmp_path) -> None:
    """The ``secrets`` argument is additional protection and must survive.

    This is the continuity repository's own known-secret scrubbing, which is
    layered on top of argument redaction. Unifying the redactors must not drop
    it: a secret the caller knows about can appear in free text where no
    key or flag shape identifies it.
    """
    journal = SQLiteContinuityJournal(str(tmp_path / "continuity.db"))
    journal.append(
        "ENG-phase11-pg",
        TOOL_STARTED,
        tool="sqlmap",
        action_id="ACT-phase11-pg",
        payload={"note": f"the tool printed {CANARY} in its banner"},
        secrets=[CANARY],
    )
    durable = json.dumps(journal.events("ENG-phase11-pg")[0].payload)
    assert CANARY not in durable


def test_continuity_still_redacts_structured_body_keys(tmp_path) -> None:
    """Body-key scrubbing is separate from argument redaction; keep it."""
    journal = SQLiteContinuityJournal(str(tmp_path / "continuity.db"))
    journal.append(
        "ENG-phase11-pg",
        TOOL_STARTED,
        tool="sqlmap",
        action_id="ACT-phase11-pg",
        payload={"request_body": {"anything": "value-shaped-like-a-body"}},
    )
    stored = journal.events("ENG-phase11-pg")[0].payload
    assert stored["request_body"] == REDACTED


# ---------------------------------------------------------------------------
# Observation store -- the second call site that used the weak helper
# ---------------------------------------------------------------------------


def test_observations_extracted_from_arguments_never_carry_a_credential() -> None:
    """``react_agent`` fed this path the same weak redactor as the decision log."""
    for engine_name in ("logging_utils", "auth_sessions"):
        if engine_name == "logging_utils":
            from utils.logging_utils import redact_tool_arguments as redactor
        else:
            from agent.auth_sessions import redact_arguments as redactor

        records = extract_observations(
            "ENG-phase11-pg",
            "sqlmap",
            redactor(SECRET_BEARING_ARGUMENTS),
            success=True,
            summary="scan finished",
            result={"findings": [], "output": "ok"},
        )
        stored = json.dumps([r.__dict__ if hasattr(r, "__dict__") else str(r) for r in records])
        assert not _leaked(stored), (
            f"{engine_name} still leaks a credential into observations"
        )


# ---------------------------------------------------------------------------
# Subprocess arguments are never redacted
# ---------------------------------------------------------------------------


def test_real_execution_arguments_stay_intact() -> None:
    """Redaction is for records. The tool must still receive the credential.

    ``_redact_sensitive_args`` deliberately returns the argument list unchanged
    and mirrors credentials into ``TOOL_*`` environment variables instead: an
    earlier version rewrote them and broke every token-authenticated tool.
    """
    original = ["wpscan", f"--api-token={CANARY}", "--password", CANARY_TWO]
    args, env = ToolRunner._redact_sensitive_args(list(original), {})

    assert args == original, (
        "the execution path received redacted arguments; tools would fail to "
        "authenticate"
    )
    # The env mirror is a bonus for tools that support it, not a substitution.
    assert env.get("TOOL_API_TOKEN") == CANARY


@pytest.mark.parametrize("canary", SURVIVING)
def test_redaction_helpers_do_not_touch_the_callers_list(canary: str) -> None:
    from agent.auth_sessions import redact_arguments as auth_redact
    from runtime.execution_engine import redact_arguments as engine_redact
    from utils.logging_utils import redact_tool_arguments as canonical_redact

    for fn in (canonical_redact, auth_redact, engine_redact):
        arguments = ["tool", f"--password={canary}"]
        fn(arguments)
        assert arguments == ["tool", f"--password={canary}"]
