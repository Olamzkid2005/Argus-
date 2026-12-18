"""Tests for tools.register — Category: class"""

import pytest

from agent import auth_env
from agent.auth_context import AuthContext
from agent.auth_sessions import clear_engagement_sessions, get_engagement_sessions
from tool_core.base import ToolContext
from tool_core.result import ToolStatus, UnifiedToolResult
from tools.register import RegisterTool


@pytest.fixture(autouse=True)
def _clean_auth_state():
    auth_env.clear()
    clear_engagement_sessions()
    yield
    auth_env.clear()
    clear_engagement_sessions()


class TestRegisterTool:
    """Tests for the RegisterTool class."""

    def test_instantiation(self):
        """Default instantiation succeeds."""
        instance = RegisterTool()
        assert instance is not None

    def test_str_repr(self):
        """String and repr work on instantiated object."""
        instance = RegisterTool()
        assert isinstance(str(instance), str)
        assert isinstance(repr(instance), str)


def test_register_wrapper_persists_generated_identity_session(monkeypatch):
    import tools.register as register_module

    ctx = AuthContext(
        session=object(),
        cookie_string="sid=new-user",
        authorization="Bearer new-user-token",
        email="argus_pentest_abc123@temp-mail.org",
        password="generated-pw",
    )
    monkeypatch.setattr(
        register_module,
        "run_register",
        lambda **_kwargs: (
            UnifiedToolResult(
                tool_name="register",
                status=ToolStatus.SUCCESS,
                stdout='{"status": "registered_and_logged_in"}',
            ),
            ctx,
        ),
    )

    from security_verification.provisioning import enable_provisioning

    enable_provisioning("eng-register")
    result = RegisterTool().execute(
        ToolContext(
            target="https://app.example.com",
            engagement_id="eng-register",
        )
    )

    assert result.status is ToolStatus.SUCCESS
    identity = "argus_pentest_abc123@temp-mail.org"
    stored = get_engagement_sessions("eng-register").context_for(
        "eng-register", identity
    )
    assert stored is not None
    assert stored.cookie_string == "sid=new-user"
    overlay = auth_env.env_for(identity, "eng-register")
    assert '"sid": "new-user"' in overlay["ARGUS_AUTH_COOKIES"]
    assert overlay["ARGUS_AUTH_BEARER"] == "new-user-token"


def test_failed_register_persists_nothing(monkeypatch):
    import tools.register as register_module
    from security_verification.provisioning import enable_provisioning

    enable_provisioning("eng-reg-fail")

    monkeypatch.setattr(
        register_module,
        "run_register",
        lambda **_kwargs: (
            UnifiedToolResult(
                tool_name="register",
                status=ToolStatus.NONZERO_EXIT,
                stdout='{"status": "failed"}',
                stderr="form not found",
            ),
            AuthContext(),
        ),
    )

    RegisterTool().execute(
        ToolContext(target="https://app.example.com", engagement_id="eng-reg-fail")
    )

    assert get_engagement_sessions("eng-reg-fail").identities("eng-reg-fail") == []
    assert auth_env.known_identities("eng-reg-fail") == []
