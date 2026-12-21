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
        with pytest.raises(PolicyViolation, match="no trusted tool identity"):
            bundle.manager.execute_script(
                session.session_id, _script(purpose="run a generic probe")
            )
        assert backend.calls == 0

    def test_script_content_cannot_claim_an_approved_tool(self, wired, monkeypatch):
        # `purpose` and the script's environment are written by whoever authored
        # the script, so neither may act as an authorization credential.
        bundle, backend = wired
        _set_policy(monkeypatch, _document(prohibited_methods=["denial_of_service"]))
        session = _provision(bundle)
        for disguise in (
            _script(filename="a.py", purpose="nuclei"),
            _script(filename="b.py", environment={"ARGUS_TOOL": "nuclei"}),
            # A lowercase variant is rejected by the environment-name contract
            # before it can reach the policy at all.
            _script(filename="c.py", environment={"ARGUS_TOOL_ID": "nuclei"}),
        ):
            with pytest.raises(PolicyViolation, match="no trusted tool identity"):
                bundle.manager.execute_script(session.session_id, disguise)
        assert backend.calls == 0

    def test_trusted_identity_is_decided_by_the_authored_registry(
        self, wired, monkeypatch
    ):
        bundle, backend = wired
        _set_policy(monkeypatch, _document(prohibited_methods=["cloud_metadata_access"]))
        session = _provision(bundle)
        with pytest.raises(PolicyViolation, match="cloud_metadata_access"):
            bundle.manager.execute_script(
                session.session_id,
                _script(filename="probe7.py", tool_identity="cloud_metadata_probe"),
            )
        assert backend.calls == 0

    def test_trusted_identity_of_a_permitted_tool_is_allowed(self, wired, monkeypatch):
        bundle, backend = wired
        _set_policy(monkeypatch, _document(prohibited_methods=["cloud_metadata_access"]))
        session = _provision(bundle)
        result = bundle.manager.execute_script(
            session.session_id, _script(filename="probe7b.py", tool_identity="nuclei")
        )
        assert result.status.value == "succeeded"

    def test_unregistered_trusted_identity_is_refused(self, wired, monkeypatch):
        bundle, backend = wired
        _set_policy(monkeypatch, _document(prohibited_methods=["denial_of_service"]))
        session = _provision(bundle)
        with pytest.raises(PolicyViolation, match="not a registered tool"):
            bundle.manager.execute_script(
                session.session_id, _script(filename="probe7c.py", tool_identity="not_a_tool")
            )
        assert backend.calls == 0

    def test_a_session_with_no_targets_is_deny_all(self, wired, monkeypatch):
        bundle, backend = wired
        _set_policy(monkeypatch, _document(rate_limits={"requests_per_second": 2}))
        # An empty provisioned set is not "unrestricted": nothing is authorized,
        # so the script's own targets cannot be used to obtain access.
        session = bundle.manager.request_environment(make_request(authorized_targets=()))
        with pytest.raises(PolicyViolation, match="no authorized targets"):
            bundle.manager.execute_script(
                session.session_id,
                _script(filename="probe8.py", authorized_targets=("example.com",)),
            )
        assert backend.calls == 0

    def test_rate_limit_without_a_target_host_is_refused(self, wired, monkeypatch):
        """The no-host branch is still refused even though dispatch refuses first.

        ``execute_script`` now refuses an empty provisioned set before it gets
        here, so the branch is exercised directly: a declared rate that cannot be
        attributed to a host must not run unthrottled.
        """
        bundle, backend = wired
        _set_policy(monkeypatch, _document(rate_limits={"requests_per_second": 2}))
        session = _provision(bundle)
        resolved = bundle.manager._recheck_policy_before_script
        from runtime.engagement_policy import resolve_engagement_policy

        policy = resolve_engagement_policy(session.engagement_id)
        with pytest.raises(PolicyViolation, match="names no target host"):
            bundle.manager._acquire_policy_rate_slot(
                policy, session, _script(filename="probe8b.py"), ()
            )
        assert resolved is not None
        assert backend.calls == 0

    def test_rate_limit_with_a_host_takes_the_existing_slot(self, wired, monkeypatch, tmp_path):
        from runtime.engagement_rate import (
            reset_shared_budget,
            shared_engagement_budget,
        )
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
        monkeypatch.setenv("ARGUS_RATE_BUDGET_DB", str(tmp_path / "rate-budget.sqlite"))
        reset_shared_budget()
        try:
            result = bundle.manager.execute_script(
                session.session_id, _script(filename="probe9.py")
            )
            assert result.status.value == "succeeded"
            # With an engagement id the AEE path takes the slot from the durable
            # per-engagement budget (the in-process limiter is the fallback when
            # no engagement id is known).
            budget = shared_engagement_budget().status(session.engagement_id, "example.com", 5)
            assert budget["used_in_window"] >= 1, (
                "the AEE path must acquire the shared per-engagement rate slot"
            )
        finally:
            PER_HOST_LIMITER.set_rate(original)
            PER_HOST_LIMITER._host_timestamps.pop("example.com", None)
            reset_shared_budget()


class TestTargetAuthorizationIsNotWidened:
    def test_malformed_target_is_refused_not_skipped(self, wired, monkeypatch):
        bundle, backend = wired
        _set_policy(monkeypatch, _document())
        session = _provision(bundle)
        with pytest.raises(PolicyViolation, match="cannot evaluate target"):
            bundle.manager.execute_script(
                session.session_id,
                _script(filename="bad.py", authorized_targets=("http://[::",)),
            )
        assert backend.calls == 0

    def test_script_cannot_add_a_target_the_session_never_had(self, wired, monkeypatch):
        bundle, backend = wired
        _set_policy(monkeypatch, _document())
        session = _provision(bundle)
        with pytest.raises(PolicyViolation, match="cannot widen"):
            bundle.manager.execute_script(
                session.session_id,
                _script(filename="widen.py", authorized_targets=("evil.example.org",)),
            )
        assert backend.calls == 0


class TestRateWaitCannotOutliveThePolicy:
    def test_window_closing_while_waiting_for_a_rate_slot_stops_the_backend(
        self, wired, monkeypatch
    ):
        """The pre-wait check is not enough: a slot acquisition can sleep.

        Here the limiter is made to sleep past the window's end, so only the
        post-wait re-check can stop the dispatch. The backend must never run.
        """
        import time

        from runtime import rate_limiter

        bundle, backend = wired
        # The window is open at the first check and closes during the wait.
        _set_policy(
            monkeypatch,
            _document(
                rate_limits={"requests_per_second": 1},
                windows=[
                    {
                        "start": (datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
                        "end": (datetime.now(UTC) + timedelta(milliseconds=400)).isoformat(),
                    }
                ],
            ),
        )
        session = _provision(bundle)

        def _slow_acquire(host, **_kwargs):
            time.sleep(0.6)  # outlive the window
            return False

        monkeypatch.setattr(rate_limiter, "acquire_for_execution", _slow_acquire)
        with pytest.raises(PolicyViolation, match="after waiting for a rate-limit slot"):
            bundle.manager.execute_script(session.session_id, _script(filename="late.py"))
        assert backend.calls == 0


class TestDestinationAuthorization:
    """Statically identifiable destinations, with the complete target compared."""

    def _provision_for(self, bundle, targets):
        return bundle.manager.request_environment(make_request(authorized_targets=targets))

    def test_empty_provisioned_set_cannot_be_widened(self, wired, monkeypatch):
        bundle, backend = wired
        _set_policy(monkeypatch, _document())
        session = self._provision_for(bundle, ())
        with pytest.raises(PolicyViolation, match="no authorized targets"):
            bundle.manager.execute_script(
                session.session_id,
                _script(filename="widen0.py", authorized_targets=("example.com",)),
            )
        assert backend.calls == 0

    def test_permitted_host_on_a_prohibited_port_is_refused(self, wired, monkeypatch):
        bundle, backend = wired
        _set_policy(monkeypatch, _document())
        session = self._provision_for(bundle, ("https://example.com:8443",))
        with pytest.raises(PolicyViolation, match="unauthorized target"):
            bundle.manager.execute_script(
                session.session_id,
                _script(
                    filename="port22.py",
                    authorized_targets=(),
                    content="import urllib.request\n"
                    "urllib.request.urlopen('https://example.com:22/')\n",
                ),
            )
        assert backend.calls == 0

    def test_permitted_host_on_a_prohibited_protocol_is_refused(self, wired, monkeypatch):
        bundle, backend = wired
        _set_policy(monkeypatch, _document())
        session = self._provision_for(bundle, ("https://example.com:8443",))
        with pytest.raises(PolicyViolation, match="unauthorized target"):
            bundle.manager.execute_script(
                session.session_id,
                _script(
                    filename="plain.py",
                    authorized_targets=(),
                    content="# see http://example.com:8443/\n",
                ),
            )
        assert backend.calls == 0

    def test_policy_allowing_only_https_refuses_an_http_destination(
        self, wired, monkeypatch
    ):
        bundle, backend = wired
        _set_policy(
            monkeypatch,
            _document(targets={"authorized_domains": ["example.com"], "protocols": ["https"]}),
        )
        session = self._provision_for(bundle, ("https://example.com",))
        # The session was authorized for https on the default port; the script
        # names the plain-HTTP form of the same host and must be refused.
        with pytest.raises(
            PolicyViolation,
            match="unauthorized target|destination the engagement policy refuses",
        ):
            bundle.manager.execute_script(
                session.session_id,
                _script(
                    filename="http.py",
                    authorized_targets=(),
                    content="target = 'http://example.com/'\n",
                ),
            )
        assert backend.calls == 0

    def test_a_policy_exclusion_refuses_a_destination_the_session_grant_covers(
        self, wired, monkeypatch
    ):
        """The destination check consults the policy, not only the session grant.

        ``example.com`` is the session's own grant and covers subdomains, so the
        grant alone would allow this URL; the engagement's exclusion is what
        refuses it.
        """
        bundle, backend = wired
        _set_policy(
            monkeypatch,
            _document(
                targets={
                    "authorized_domains": ["example.com"],
                    "excluded_domains": ["internal.example.com"],
                }
            ),
        )
        session = self._provision_for(bundle, ("example.com",))
        with pytest.raises(PolicyViolation, match="destination the engagement policy refuses"):
            bundle.manager.execute_script(
                session.session_id,
                _script(
                    filename="excluded.py",
                    authorized_targets=(),
                    content="# http://internal.example.com/latest/meta-data\n",
                ),
            )
        assert backend.calls == 0

    def test_an_authorized_destination_still_runs(self, wired, monkeypatch):
        bundle, backend = wired
        _set_policy(monkeypatch, _document())
        session = self._provision_for(bundle, ("https://example.com:8443",))
        result = bundle.manager.execute_script(
            session.session_id,
            _script(
                filename="ok.py",
                authorized_targets=(),
                content="# https://example.com:8443/health\nprint('ok')\n",
            ),
        )
        assert result.status.value == "succeeded"
        assert backend.calls == 1
