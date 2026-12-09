"""Cross-redactor credential guard (Phase 11.2.2, contract P-G).

Three argument redactors existed and they disagreed:

===================  ==========================================  ===============
helper               what it inspects                            CLI shapes
===================  ==========================================  ===============
``utils.logging_utils``  keys, values, CLI flags, URLs, headers   all five
``agent.auth_sessions``  mapping keys only                        none
``runtime.execution_engine``  keys, ``user:pass@`` URLs, ``Bearer`` prefix   partial
===================  ==========================================  ===============

The audit measured the consequence rather than assuming it: an observation
record persisted through ``agent_decisions.arguments`` used the weakest of the
three, and a credential in a CLI argument list survived it untouched, because
that helper never looked at string values at all.

The tests below are written against the *public* helper names, because callers
import those names. What changes with the fix is who they delegate to, not what
they are called.

Input shapes mirror reality: ``AgentAction.arguments`` is a ``dict`` whose
values are frequently CLI argument lists, target URLs and header mappings, so
every shape is exercised both as a bare CLI list and as a mapping value.

The canaries are synthetic. Failure messages name the shape and never echo the
input, so a failing run cannot print a credential even a fake one.
"""

from __future__ import annotations

import pytest

from agent.auth_sessions import REDACTED as AUTH_REDACTED
from agent.auth_sessions import redact_arguments as auth_redact
from runtime.execution_engine import REDACTED as ENGINE_REDACTED
from runtime.execution_engine import redact_arguments as engine_redact
from utils.logging_utils import REDACTED as CANONICAL_REDACTED
from utils.logging_utils import redact_tool_arguments as canonical_redact

#: Synthetic canaries. Never real credentials.
CANARY = "PG-CANARY-123"
CANARY_TWO = "PG-CANARY-456"
CANARY_THREE = "PG-CANARY-789"

ALL_CANARIES = (CANARY, CANARY_TWO, CANARY_THREE)

#: Every public argument redactor, by the name callers import.
REDACTORS = {
    "logging_utils": canonical_redact,
    "auth_sessions": auth_redact,
    "execution_engine": engine_redact,
}

#: The five shapes the audit measured, as a bare CLI argument list -- the shape
#: that reaches ``execution_engine`` and ``logging_utils`` directly.
CLI_SHAPES: dict[str, list[str]] = {
    "cli_password_equals": ["nmap", f"--password={CANARY}", "target.example"],
    "cli_password_separate": ["nmap", "--password", CANARY, "target.example"],
    "url_userinfo": [f"https://admin:{CANARY}@target.example/path"],
    "bearer_header": [f"Authorization: Bearer {CANARY}"],
}

#: The same five shapes in the mapping form ``AgentAction.arguments`` actually
#: takes. ``json_password`` only exists in this form: a mapping key is the shape.
MAPPING_SHAPES: dict[str, dict] = {
    "cli_password_equals": {"args": [f"--password={CANARY}"]},
    "cli_password_separate": {"args": ["--password", CANARY]},
    "url_userinfo": {"target": f"https://admin:{CANARY}@target.example/path"},
    "bearer_header": {"headers": {"Authorization": f"Bearer {CANARY}"}},
    "json_password": {"password": CANARY},
}


def _masked(text: object) -> str:
    """Render a value for a failure message with every canary masked.

    A redaction test that prints its own failure input would leak exactly what
    it is meant to catch, so no assertion message in this file interpolates a
    redactor's raw output or its input.
    """
    rendered = str(text)
    for canary in ALL_CANARIES:
        rendered = rendered.replace(canary, "<CANARY>")
    return rendered


def _assert_no_canary(value: object, *, redactor: str, shape: str) -> None:
    """Assert that no canary survived, naming the pair, never the payload."""
    rendered = str(value)
    surviving = [c for c in ALL_CANARIES if c in rendered]
    assert not surviving, (
        f"{redactor} leaked a credential for shape {shape!r}: "
        f"{len(surviving)} canary/canaries survived redaction. "
        "The value is intentionally not printed."
    )


# ---------------------------------------------------------------------------
# 1. Every public redactor removes every measured shape
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("shape", sorted(CLI_SHAPES))
@pytest.mark.parametrize("redactor", sorted(REDACTORS))
def test_every_redactor_removes_cli_argument_shapes(redactor: str, shape: str) -> None:
    """The CLI list form is what reaches the execution engine and the logs."""
    out = REDACTORS[redactor](CLI_SHAPES[shape])
    _assert_no_canary(out, redactor=redactor, shape=f"cli/{shape}")


@pytest.mark.parametrize("shape", sorted(MAPPING_SHAPES))
@pytest.mark.parametrize("redactor", sorted(REDACTORS))
def test_every_redactor_removes_mapping_shapes(redactor: str, shape: str) -> None:
    """The mapping form is what reaches ``agent_decisions.arguments``."""
    out = REDACTORS[redactor](MAPPING_SHAPES[shape])
    _assert_no_canary(out, redactor=redactor, shape=f"mapping/{shape}")


def test_all_five_measured_shapes_are_covered() -> None:
    """Guard against a shape silently disappearing from the matrix."""
    assert set(CLI_SHAPES) | set(MAPPING_SHAPES) == {
        "cli_password_equals",
        "cli_password_separate",
        "url_userinfo",
        "bearer_header",
        "json_password",
    }


# ---------------------------------------------------------------------------
# 2. The three redactors agree, and agree on the marker
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("shape", sorted(CLI_SHAPES))
def test_redactors_agree_on_cli_shapes(shape: str) -> None:
    """Divergence is the defect: semantically equivalent input, one answer."""
    results = {name: fn(CLI_SHAPES[shape]) for name, fn in REDACTORS.items()}
    baseline = results["logging_utils"]
    for name, value in results.items():
        assert value == baseline, (
            f"{name} disagrees with logging_utils for shape {shape!r}. "
            "All public argument redactors must return the same value."
        )


@pytest.mark.parametrize("shape", sorted(MAPPING_SHAPES))
def test_redactors_agree_on_mapping_shapes(shape: str) -> None:
    results = {name: fn(MAPPING_SHAPES[shape]) for name, fn in REDACTORS.items()}
    baseline = results["logging_utils"]
    for name, value in results.items():
        assert value == baseline, (
            f"{name} disagrees with logging_utils for mapping shape {shape!r}. "
            "All public argument redactors must return the same value."
        )


def test_one_redaction_marker_is_used_everywhere() -> None:
    """A single marker, so a reader of any record knows what was removed."""
    assert CANONICAL_REDACTED == "[REDACTED]"
    assert AUTH_REDACTED == CANONICAL_REDACTED
    assert ENGINE_REDACTED == CANONICAL_REDACTED

    for shape, value in {**CLI_SHAPES, **MAPPING_SHAPES}.items():
        for name, fn in REDACTORS.items():
            out = fn(value)
            assert CANONICAL_REDACTED in str(out), (
                f"{name} did not emit the canonical marker for shape {shape!r}"
            )
            assert "***REDACTED***" not in str(out), (
                f"{name} still emits the competing marker for shape {shape!r}"
            )


# ---------------------------------------------------------------------------
# 3. Multiple secrets in one input
# ---------------------------------------------------------------------------


def test_multiple_secrets_in_one_cli_list_are_all_removed() -> None:
    payload = [
        "curl",
        f"--password={CANARY}",
        "--token",
        CANARY_TWO,
        f"https://admin:{CANARY_THREE}@target.example/path",
    ]
    for name, fn in REDACTORS.items():
        out = fn(payload)
        _assert_no_canary(out, redactor=name, shape="multi/cli")


def test_multiple_secrets_in_one_mapping_are_all_removed() -> None:
    payload = {
        "args": [f"--password={CANARY}", "--token", CANARY_TWO],
        "headers": {"Authorization": f"Bearer {CANARY_THREE}"},
        "password": CANARY,
    }
    for name, fn in REDACTORS.items():
        out = fn(payload)
        _assert_no_canary(out, redactor=name, shape="multi/mapping")


def test_redaction_is_idempotent() -> None:
    """Re-redacting a record must not corrupt or double-mark it."""
    for name, fn in REDACTORS.items():
        once = fn(MAPPING_SHAPES["cli_password_equals"])
        twice = fn(once)
        assert once == twice, f"{name} is not idempotent"


# ---------------------------------------------------------------------------
# 4. Key-level coverage must not regress when the helpers unify
# ---------------------------------------------------------------------------
#
# The two weaker helpers redacted any key containing session/token/auth. The
# canonical helper deliberately keeps telemetry readable, so the unification
# must not quietly stop redacting genuine credential keys.


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "token",
        "api_key",
        "authorization",
        "cookie",
        "session",
        "session_id",
        "csrf",
        "auth_header",
        "access_key",
        "private_key",
    ],
)
def test_credential_keys_are_redacted_by_every_redactor(key: str) -> None:
    payload = {key: CANARY}
    for name, fn in REDACTORS.items():
        out = fn(payload)
        assert out[key] != CANARY, f"{name} stopped redacting key {key!r}"


@pytest.mark.parametrize(
    "key",
    ["input_tokens", "output_tokens", "token_budget", "sessions", "user_sessions"],
)
def test_telemetry_counts_stay_readable(key: str) -> None:
    """Counts are not credentials; over-redaction destroys the audit trail."""
    payload = {key: 1234}
    for name, fn in REDACTORS.items():
        out = fn(payload)
        assert out[key] == 1234, f"{name} over-redacted the telemetry key {key!r}"


@pytest.mark.parametrize("key", ["session", "session_id", "session_ids"])
def test_session_identifiers_are_redacted_but_their_count_is_not(key: str) -> None:
    """``session`` is a credential; ``sessions`` is how many there were.

    Broadening the key markers to keep the two weaker helpers' coverage must not
    swallow the plural count: the budget ledger reports ``sessions`` and an
    erased number cannot be reconciled.
    """
    payload = {key: CANARY}
    for name, fn in REDACTORS.items():
        out = fn(payload)
        _assert_no_canary(out, redactor=name, shape=f"key/{key}")
        assert out[key] == CANONICAL_REDACTED


# ---------------------------------------------------------------------------
# 5. The redactors never mutate their input
# ---------------------------------------------------------------------------


def test_redaction_does_not_mutate_the_caller_input() -> None:
    """Redaction is for records; the caller keeps the original for execution."""
    original = {"args": [f"--password={CANARY}"], "password": CANARY}
    snapshot = {"args": [f"--password={CANARY}"], "password": CANARY}
    for name, fn in REDACTORS.items():
        fn(original)
        assert original == snapshot, f"{name} mutated the caller's arguments"
