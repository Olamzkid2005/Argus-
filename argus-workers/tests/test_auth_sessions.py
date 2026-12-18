"""Tests for identity-scoped auth sessions and secret hygiene (Stage 5.2)."""

import json
import os

import pytest

from agent import auth_env
from agent.auth_context import AuthContext
from agent.auth_sessions import (
    REDACTED,
    AuthExpiredError,
    AuthSessionError,
    EngagementAuthSessions,
    clear_engagement_sessions,
    collects_secrets,
    get_engagement_sessions,
    persist_auth_context,
    redact_arguments,
    redact_text,
)


@pytest.fixture(autouse=True)
def _clean_process_auth():
    auth_env.clear()
    clear_engagement_sessions()
    yield
    auth_env.clear()
    clear_engagement_sessions()


def make_context(email: str, cookie: str, authorization: str | None = None) -> AuthContext:
    return AuthContext(
        session=object(),
        cookie_string=cookie,
        authorization=authorization,
        email=email,
        password=f"{email}-password",
        login_url="https://app.example.com/login",
    )


@pytest.fixture
def sessions():
    return EngagementAuthSessions()


class TestIdentityScoping:
    def test_two_identities_keep_separate_sessions(self, sessions):
        sessions.store("eng-1", "alice", make_context("alice@example.com", "sid=alice"))
        sessions.store("eng-1", "bob", make_context("bob@example.com", "sid=bob"))

        assert sessions.headers_for("eng-1", "alice")["Cookie"] == "sid=alice"
        assert sessions.headers_for("eng-1", "bob")["Cookie"] == "sid=bob"
        assert sessions.identities("eng-1") == ["alice", "bob"]

    def test_context_for_returns_only_the_named_identity(self, sessions):
        sessions.store("eng-1", "alice", make_context("alice@example.com", "sid=alice"))
        sessions.store("eng-1", "bob", make_context("bob@example.com", "sid=bob"))
        assert sessions.context_for("eng-1", "alice").cookie_string == "sid=alice"
        assert sessions.context_for("eng-1", "nobody") is None

    def test_an_unknown_identity_never_receives_another_user_s_session(self, sessions):
        sessions.store("eng-1", "alice", make_context("alice@example.com", "sid=alice"))
        with pytest.raises(AuthSessionError, match="no authentication session"):
            sessions.headers_for("eng-1", "mallory")

    def test_sessions_are_scoped_by_engagement(self, sessions):
        sessions.store("eng-1", "alice", make_context("alice@example.com", "sid=one"))
        sessions.store("eng-2", "alice", make_context("alice@example.com", "sid=two"))
        assert sessions.headers_for("eng-1", "alice")["Cookie"] == "sid=one"
        assert sessions.headers_for("eng-2", "alice")["Cookie"] == "sid=two"

    def test_identity_is_required(self, sessions):
        with pytest.raises(AuthSessionError, match="scoped to an identity"):
            sessions.store("eng-1", "", make_context("alice@example.com", "sid=alice"))

    def test_snapshot_contains_no_tokens_or_credentials(self, sessions):
        sessions.store("eng-1", "alice", make_context("alice@example.com", "sid=alice", "Bearer abc"))
        snapshot = sessions.snapshot("eng-1")
        assert snapshot[0]["identity"] == "alice"
        assert "sid=alice" not in str(snapshot)
        assert "Bearer abc" not in str(snapshot)
        assert "password" not in str(snapshot).lower()


class TestExpiryAndRefresh:
    def test_a_valid_session_is_verified_and_timestamped(self, sessions):
        sessions.store("eng-1", "alice", make_context("alice@example.com", "sid=alice"))
        session = sessions.verify("eng-1", "alice", lambda _ctx: True)
        assert session.expired is False
        assert session.last_verified_at

    def test_one_refresh_is_attempted_after_expiry(self, sessions):
        sessions.store("eng-1", "alice", make_context("alice@example.com", "sid=old"))
        state = {"valid": False}

        def check(ctx):
            return state["valid"]

        def refresh(session):
            state["valid"] = True
            return make_context("alice@example.com", "sid=new")

        session = sessions.verify("eng-1", "alice", check, refresh)
        assert session.context.cookie_string == "sid=new"
        assert session.refresh_count == 1
        assert session.expired is False
        assert sessions.headers_for("eng-1", "alice")["Cookie"] == "sid=new"

    def test_a_failed_refresh_raises_a_clear_auth_error(self, sessions):
        sessions.store("eng-1", "alice", make_context("alice@example.com", "sid=old"))
        with pytest.raises(AuthExpiredError, match="pause for operator credentials"):
            sessions.verify(
                "eng-1",
                "alice",
                lambda _ctx: False,
                lambda _session: make_context("alice@example.com", "sid=still-bad"),
            )

    def test_only_one_refresh_is_allowed(self, sessions):
        sessions.store("eng-1", "alice", make_context("alice@example.com", "sid=old"))
        state = {"calls": 0}

        def refresh(session):
            state["calls"] += 1
            return make_context("alice@example.com", "sid=new")

        with pytest.raises(AuthExpiredError, match="single allowed refresh"):
            sessions.verify("eng-1", "alice", lambda _ctx: False, refresh)
        assert state["calls"] == 1
        assert sessions.get("eng-1", "alice").expired is True

    def test_expired_session_headers_are_not_handed_out(self, sessions):
        sessions.store("eng-1", "alice", make_context("alice@example.com", "sid=alice"))
        sessions.invalidate("eng-1", "alice")
        with pytest.raises(AuthExpiredError, match="marked expired"):
            sessions.headers_for("eng-1", "alice")


class TestSecretHygiene:
    def test_redact_arguments_removes_credentials_and_tokens(self):
        redacted = redact_arguments(
            {
                "target": "https://app.example.com",
                "password": "hunter2",
                "headers": {"Authorization": "Bearer abc"},
                "nested": [{"api_key": "k-1"}, "safe"],
            }
        )
        assert redacted["target"] == "https://app.example.com"
        assert redacted["password"] == REDACTED
        assert redacted["headers"]["Authorization"] == REDACTED
        assert redacted["nested"][0]["api_key"] == REDACTED
        assert redacted["nested"][1] == "safe"
        assert "hunter2" not in str(redacted)

    def test_redact_text_removes_known_secret_values(self):
        assert redact_text("cookie sid=abc used", ["sid=abc"]) == f"cookie {REDACTED} used"

    def test_collects_secrets_detects_leaks(self):
        assert collects_secrets("password=hunter2", ["hunter2"]) is True
        assert collects_secrets("nothing here", ["hunter2"]) is False


class TestAuthTransport:
    def test_shared_store_is_scoped_by_engagement(self):
        first = get_engagement_sessions("eng-shared-1")
        again = get_engagement_sessions("eng-shared-1")
        other = get_engagement_sessions("eng-shared-2")
        assert first is again
        assert first is not other

    def test_persist_publishes_to_identity_scoped_subprocess_env(self):
        context = make_context(
            "alice@example.com", "sid=alice", "Bearer alice-token"
        )
        persist_auth_context("eng-persist", context)

        stored = get_engagement_sessions("eng-persist").context_for(
            "eng-persist", "alice@example.com"
        )
        assert stored is not None
        assert stored.cookie_string == "sid=alice"
        assert stored.authorization == "Bearer alice-token"
        overlay = auth_env.env_for("alice@example.com", "eng-persist")
        assert '"sid": "alice"' in overlay["ARGUS_AUTH_COOKIES"]
        assert overlay["ARGUS_AUTH_BEARER"] == "alice-token"
        assert (
            overlay["ARGUS_API_AUTH_HEADER"]
            == "Authorization: Bearer alice-token"
        )
        assert "ARGUS_AUTH_HEADERS" not in os.environ
        assert "sid=alice" not in os.environ.get("ARGUS_AUTH_HEADERS", "")

    def test_persist_ignores_unauthenticated_context(self):
        unauthenticated = AuthContext(email="alice@example.com", password="pw")
        persist_auth_context("eng-unauth", unauthenticated)
        assert get_engagement_sessions("eng-unauth").identities("eng-unauth") == []
        assert auth_env.env_for("alice@example.com", "eng-unauth") == {}

    def test_two_identities_never_share_subprocess_env(self):
        persist_auth_context(
            "eng-two", make_context("alice@example.com", "sid=alice")
        )
        persist_auth_context(
            "eng-two", make_context("bob@example.com", "sid=bob")
        )
        alice = auth_env.env_for("alice@example.com", "eng-two")
        bob = auth_env.env_for("bob@example.com", "eng-two")
        assert '"sid": "alice"' in alice["ARGUS_AUTH_COOKIES"]
        assert '"sid": "bob"' in bob["ARGUS_AUTH_COOKIES"]
        assert "bob" not in str(alice)
        # Untagged resolution is ambiguous with two sessions open.
        assert auth_env.env_for_invocation("", "eng-two") == {}

    def test_expired_session_raises_instead_of_continuing_anonymously(self):
        sessions = EngagementAuthSessions()
        sessions.store(
            "eng-expired", "alice@example.com", make_context("alice@example.com", "sid=alice")
        )
        sessions.invalidate("eng-expired", "alice@example.com")

        with pytest.raises(AuthExpiredError, match="pause"):
            auth_env.env_for("alice@example.com", "eng-expired")
        with pytest.raises(AuthExpiredError, match="pause"):
            auth_env.env_for_invocation("", "eng-expired")

    def test_release_forgets_the_engagement_credentials(self):
        sessions = EngagementAuthSessions()
        sessions.store(
            "eng-release", "alice@example.com", make_context("alice@example.com", "sid=alice")
        )
        assert auth_env.env_for("alice@example.com", "eng-release")
        sessions.release("eng-release")
        assert auth_env.env_for("alice@example.com", "eng-release") == {}
        assert auth_env.known_identities("eng-release") == []

    def test_hydrate_from_checkpoints_registers_each_identity(self, monkeypatch):
        monkeypatch.setenv("DATABASE_URL", "postgresql://test")
        monkeypatch.setenv("AUTH_CHECKPOINT_KEY", "test-key-present")
        monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
        monkeypatch.setattr(
            "agent.auth_checkpoint.load_auth_checkpoints",
            lambda _engagement: [
                ("alice@example.com", make_context("alice@example.com", "sid=alice")),
                ("bob@example.com", make_context("bob@example.com", "sid=bob")),
            ],
        )

        loaded = auth_env.hydrate_from_checkpoints("eng-hydrate")

        assert loaded == ["alice@example.com", "bob@example.com"]
        assert '"sid": "alice"' in auth_env.env_for(
            "alice@example.com", "eng-hydrate"
        )["ARGUS_AUTH_COOKIES"]
        assert '"sid": "bob"' in auth_env.env_for(
            "bob@example.com", "eng-hydrate"
        )["ARGUS_AUTH_COOKIES"]


def test_auth_env_allowlist_covers_tools_that_read_credentials():
    for name in (
        "llm_polyglot",
        "sqli_polyglot",
        "llm_exploit_sample",
        "playwright-xss",
        "sqlmap",
        "api-spec",
        "graphql",
    ):
        assert auth_env.tool_accepts_auth(name), name
    assert not auth_env.tool_accepts_auth("nmap")
    assert not auth_env.tool_accepts_auth("semgrep")


def test_api_spec_auth_header_is_derived_from_session_authorization():
    auth_env.register_identity(
        "alice@example.com",
        headers={"Authorization": "Basic dXNlcjpwdw=="},
        engagement_id="eng-api",
    )
    env = auth_env.env_for("alice@example.com", "eng-api")
    assert env["ARGUS_API_AUTH_HEADER"] == "Authorization: Basic dXNlcjpwdw=="


def test_checkpoint_helper_cli_prints_env_only_for_auth_tools(monkeypatch, capsys):
    def fake_hydrate(engagement_id):
        auth_env.register_identity(
            "alice@example.com",
            cookies={"sid": "alice-cli"},
            engagement_id=engagement_id,
        )
        return ["alice@example.com"]

    monkeypatch.setattr(auth_env, "hydrate_from_checkpoints", fake_hydrate)
    code = auth_env.main(
        [
            "--engagement-id",
            "eng-cli",
            "--tool",
            "llm_polyglot",
            "--identity",
            "alice@example.com",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert '"sid": "alice-cli"' in payload["ARGUS_AUTH_COOKIES"]

    assert auth_env.main(["--engagement-id", "eng-cli", "--tool", "nuclei"]) == 0
    assert json.loads(capsys.readouterr().out) == {}


def test_checkpoint_helper_cli_pauses_on_expired_session(monkeypatch, capsys):
    monkeypatch.setattr(auth_env, "hydrate_from_checkpoints", lambda _eng: [])
    auth_env.mark_expired("alice@example.com", "eng-expired-cli")
    code = auth_env.main(
        [
            "--engagement-id",
            "eng-expired-cli",
            "--tool",
            "llm_polyglot",
            "--identity",
            "alice@example.com",
        ]
    )
    captured = capsys.readouterr()
    assert code == 4
    assert captured.out == ""
    assert "expired" in captured.err
