"""Phase 6: the engagement policy is re-evaluated before every AEE script.

A session is provisioned once and can execute many scripts. The workspace-creation
check alone would let a policy expire, a testing window close, an authentication
session age out or a target be excluded between two scripts. These tests prove the
second dispatch is refused *before* the backend starts.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from aee.contracts import ScriptRequest
from aee.manager import PolicyViolation
from runtime.engagement_policy import clear_auth_registries, clear_policy_cache
from tests.aee_support import AGENT, ENGAGEMENT, TASK, build_bundle, make_request

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


class _RecordingBackend:
    """Counts dispatches so a refusal can be proven to precede execution."""

    def __init__(self, inner):
        self.inner = inner
        self.calls = 0

    def execute(self, *args, **kwargs):
        self.calls += 1
        return self.inner.execute(*args, **kwargs)

    def __getattr__(self, name):
        return getattr(self.inner, name)


def _document(**overrides) -> dict:
    doc = {
        "schema_version": 1,
        "targets": {"authorized_domains": ["example.com"]},
    }
    doc.update(overrides)
    return doc


@pytest.fixture
def wired(tmp_path, monkeypatch):
    bundle = build_bundle(tmp_path)
    recording = _RecordingBackend(bundle.backend)
    bundle.backend = recording
    bundle.manager.backend = recording
    clear_policy_cache()
    clear_auth_registries()
    yield bundle, recording
    clear_policy_cache()
    clear_auth_registries()


def _set_policy(monkeypatch, document):
    monkeypatch.setattr(
        "runtime.engagement_policy._read_policy_document",
        lambda _engagement_id: document,
    )
    clear_policy_cache()


def _provision(bundle):
    return bundle.manager.request_environment(make_request())


def _script(**overrides) -> ScriptRequest:
    payload = {
        "script_id": "script-1",
        "task_id": TASK,
        "agent_id": AGENT,
        "filename": "probe.py",
        "runtime": "python3",
        "content": "print(1)",
        "purpose": "probe",
        "authorized_targets": ("example.com",),
    }
    payload.update(overrides)
    return ScriptRequest(**payload)


class TestRecheckBeforeEveryScript:
    def test_first_script_runs_while_the_policy_permits_it(self, wired, monkeypatch):
        bundle, backend = wired
        _set_policy(monkeypatch, _document())
        session = _provision(bundle)
        result = bundle.manager.execute_script(session.session_id, _script())
        assert result.status.value == "succeeded"
        assert backend.calls == 1

    def test_policy_expiring_between_scripts_refuses_the_second_before_the_backend(
        self, wired, monkeypatch
    ):
        bundle, backend = wired
        _set_policy(monkeypatch, _document())
        session = _provision(bundle)
        bundle.manager.execute_script(session.session_id, _script())
        assert backend.calls == 1

        # The policy changes between the two dispatches.
        _set_policy(monkeypatch, _document(expires_at="2026-01-01T00:00:00+00:00"))
        with pytest.raises(PolicyViolation, match="policy"):
            bundle.manager.execute_script(
                session.session_id, _script(script_id="script-2", filename="probe2.py")
            )
        assert backend.calls == 1, "the backend must not have started the second script"

    def test_testing_window_closing_between_scripts_refuses_the_second(
        self, wired, monkeypatch
    ):
        bundle, backend = wired
        _set_policy(monkeypatch, _document())
        session = _provision(bundle)
        bundle.manager.execute_script(session.session_id, _script())

        past = (datetime.now(UTC) - timedelta(days=2)).isoformat()
        earlier = (datetime.now(UTC) - timedelta(days=1)).isoformat()
        _set_policy(monkeypatch, _document(windows=[{"start": past, "end": earlier}]))
        with pytest.raises(PolicyViolation, match="window"):
            bundle.manager.execute_script(
                session.session_id, _script(script_id="script-3", filename="probe3.py")
            )
        assert backend.calls == 1

    def test_authentication_removed_between_scripts_refuses_the_second(
        self, wired, monkeypatch
    ):
        from agent.auth_sessions import AuthContext, EngagementAuthSessions
        from runtime.engagement_policy import register_auth_sessions

        bundle, backend = wired
        _set_policy(monkeypatch, _document())
        session = _provision(bundle)
        bundle.manager.execute_script(session.session_id, _script())

        # Now the engagement requires authentication, and no session exists.
        _set_policy(
            monkeypatch,
            _document(authentication={"required": True, "context": "engagement-session"}),
        )
        with pytest.raises(PolicyViolation, match="authenticat"):
            bundle.manager.execute_script(
                session.session_id, _script(script_id="script-4", filename="probe4.py")
            )
        assert backend.calls == 1

        # Providing the session lets the next script through.
        sessions = EngagementAuthSessions()
        sessions.store(ENGAGEMENT, "engagement-session", AuthContext(cookie_string="s=1"))
        register_auth_sessions(ENGAGEMENT, sessions)
        result = bundle.manager.execute_script(
            session.session_id, _script(script_id="script-5", filename="probe5.py")
        )
        assert result.status.value == "succeeded"
        assert backend.calls == 2

    def test_target_excluded_between_scripts_refuses_the_second(self, wired, monkeypatch):
        bundle, backend = wired
        _set_policy(monkeypatch, _document())
        session = _provision(bundle)
        bundle.manager.execute_script(session.session_id, _script())

        _set_policy(
            monkeypatch,
            _document(targets={"excluded_domains": ["example.com"]}),
        )
        with pytest.raises(PolicyViolation, match="exclud"):
            bundle.manager.execute_script(
                session.session_id, _script(script_id="script-6", filename="probe6.py")
            )
        assert backend.calls == 1

    def test_unclassifiable_script_is_refused_under_a_method_policy(
        self, wired, monkeypatch
    ):
        bundle, backend = wired
        _set_policy(monkeypatch, _document(prohibited_methods=["denial_of_service"]))
        session = _provision(bundle)
        with pytest.raises(PolicyViolation, match="classif"):
            bundle.manager.execute_script(
                session.session_id, _script(purpose="run a generic probe")
            )
        assert backend.calls == 0

    def test_classifiable_script_is_decided_by_the_authored_registry(
        self, wired, monkeypatch
    ):
        bundle, backend = wired
        _set_policy(monkeypatch, _document(prohibited_methods=["cloud_metadata_access"]))
        session = _provision(bundle)
        with pytest.raises(PolicyViolation, match="cloud_metadata_access"):
            bundle.manager.execute_script(
                session.session_id,
                _script(
                    filename="probe7.py",
                    environment={"ARGUS_TOOL": "cloud_metadata_probe"},
                ),
            )
        assert backend.calls == 0

    def test_rate_limit_without_a_target_host_is_refused(self, wired, monkeypatch):
        bundle, backend = wired
        _set_policy(monkeypatch, _document(rate_limits={"requests_per_second": 2}))
        # A session with no target cannot name a host, so the declared rate
        # cannot be enforced and the script is refused rather than run unthrottled.
        session = bundle.manager.request_environment(make_request(authorized_targets=()))
        with pytest.raises(PolicyViolation, match="rate limit"):
            bundle.manager.execute_script(
                session.session_id,
                _script(filename="probe8.py", authorized_targets=()),
            )
        assert backend.calls == 0

    def test_rate_limit_with_a_host_takes_the_existing_slot(self, wired, monkeypatch):
        from runtime.rate_limiter import PER_HOST_LIMITER

        bundle, backend = wired
        _set_policy(monkeypatch, _document(rate_limits={"requests_per_second": 5}))
        session = _provision(bundle)
        original = PER_HOST_LIMITER.rps
        # Put the limiter in a known, enabled state so a slot is definitely
        # recorded; an earlier test may have disabled it, which would make a
        # before/after comparison pass or fail for reasons unrelated to this path.
        PER_HOST_LIMITER.set_rate(5)
        PER_HOST_LIMITER._host_timestamps.pop("example.com", None)
        try:
            result = bundle.manager.execute_script(
                session.session_id, _script(filename="probe9.py")
            )
            assert result.status.value == "succeeded"
            stamps = PER_HOST_LIMITER._host_timestamps.get("example.com", [])
            assert stamps, "the AEE path must acquire the existing per-host slot"
        finally:
            PER_HOST_LIMITER.set_rate(original)
            PER_HOST_LIMITER._host_timestamps.pop("example.com", None)
