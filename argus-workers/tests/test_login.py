"""Tests for tools.login — Category: class"""

import pytest

from agent import auth_env
from agent.auth_context import AuthContext
from agent.auth_sessions import clear_engagement_sessions, get_engagement_sessions
from tool_core.base import ToolContext
from tool_core.result import ToolStatus, UnifiedToolResult
from tools.login import LoginTool


@pytest.fixture(autouse=True)
def _clean_auth_state():
    auth_env.clear()
    clear_engagement_sessions()
    yield
    auth_env.clear()
    clear_engagement_sessions()


def _ok_result():
    return UnifiedToolResult(
        tool_name="login",
        status=ToolStatus.SUCCESS,
        stdout='{"status": "logged_in"}',
    )


class TestLoginTool:
    """Tests for the LoginTool class."""

    def test_instantiation(self):
        """Class requires constructor args."""
        instance = LoginTool()
        assert instance is not None

    def test_str_repr(self):
        """String and repr work on instantiated object."""
        instance = LoginTool()
        assert isinstance(str(instance), str)
        assert isinstance(repr(instance), str)


def test_login_wrapper_persists_session_for_next_tool_call(monkeypatch):
    """The wrapper must not discard the AuthContext it just established."""
    import tools.login as login_module

    ctx = AuthContext(
        session=object(),
        cookie_string="sid=alice",
        authorization="Bearer alice-token",
        email="alice@example.com",
        password="pw",
    )
    monkeypatch.setattr(
        login_module,
        "run_login",
        lambda **_kwargs: (_ok_result(), ctx),
    )

    result = LoginTool().execute(
        ToolContext(
            target="https://app.example.com",
            engagement_id="eng-wrapper",
        )
    )

    assert result.status is ToolStatus.SUCCESS
    stored = get_engagement_sessions("eng-wrapper").context_for(
        "eng-wrapper", "alice@example.com"
    )
    assert stored is not None
    assert stored.cookie_string == "sid=alice"
    overlay = auth_env.env_for("alice@example.com", "eng-wrapper")
    assert '"sid": "alice"' in overlay["ARGUS_AUTH_COOKIES"]
    assert overlay["ARGUS_AUTH_BEARER"] == "alice-token"
    assert overlay["ARGUS_API_AUTH_HEADER"] == "Authorization: Bearer alice-token"


def test_two_logins_keep_separate_sessions(monkeypatch):
    import tools.login as login_module

    contexts = {
        "alice@example.com": AuthContext(
            session=object(),
            cookie_string="sid=alice",
            email="alice@example.com",
            password="pw-a",
        ),
        "bob@example.com": AuthContext(
            session=object(),
            cookie_string="sid=bob",
            email="bob@example.com",
            password="pw-b",
        ),
    }

    def _fake_login(**kwargs):
        return _ok_result(), contexts[kwargs["email"]]

    monkeypatch.setattr(login_module, "run_login", _fake_login)

    for email in ("alice@example.com", "bob@example.com"):
        tool_ctx = ToolContext(
            target="https://app.example.com",
            engagement_id="eng-two",
        )
        tool_ctx._email = email
        tool_ctx._password = "pw"
        LoginTool().execute(tool_ctx)

    store = get_engagement_sessions("eng-two")
    assert store.context_for("eng-two", "alice@example.com").cookie_string == "sid=alice"
    assert store.context_for("eng-two", "bob@example.com").cookie_string == "sid=bob"
    alice_env = auth_env.env_for("alice@example.com", "eng-two")
    bob_env = auth_env.env_for("bob@example.com", "eng-two")
    assert '"sid": "alice"' in alice_env["ARGUS_AUTH_COOKIES"]
    assert '"sid": "bob"' in bob_env["ARGUS_AUTH_COOKIES"]
    assert "bob" not in str(alice_env)


def test_failed_login_persists_nothing(monkeypatch):
    import tools.login as login_module

    failed_ctx = AuthContext(email="alice@example.com", password="wrong")
    monkeypatch.setattr(
        login_module,
        "run_login",
        lambda **_kwargs: (
            UnifiedToolResult(
                tool_name="login",
                status=ToolStatus.NONZERO_EXIT,
                stdout='{"status": "failed"}',
                stderr="invalid credentials",
            ),
            failed_ctx,
        ),
    )

    LoginTool().execute(
        ToolContext(target="https://app.example.com", engagement_id="eng-fail")
    )

    assert get_engagement_sessions("eng-fail").context_for(
        "eng-fail", "alice@example.com"
    ) is None
    assert auth_env.env_for("alice@example.com", "eng-fail") == {}
