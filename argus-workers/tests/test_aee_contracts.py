"""Contract and lifecycle tests for AEE (Stage 1)."""

from __future__ import annotations

import pytest

from aee.contracts import (
    MAX_SCRIPT_BYTES,
    ContractError,
    EnvironmentSession,
    ExecutionProfile,
    ExecutionRequest,
    ExecutionStatus,
    NetworkPolicy,
    PolicyViolation,
    ScriptRequest,
    SessionState,
    StateTransitionError,
)
from aee.profiles import ProfileSelector, default_profiles


def request(**overrides):
    values = {
        "engagement_id": "eng-1",
        "task_id": "task-1",
        "agent_id": "agent-1",
        "objective": "probe the authorized host",
        "authorized_targets": ("example.com",),
        "requested_capabilities": (),
        "timeout_seconds": 30,
    }
    values.update(overrides)
    return ExecutionRequest(**values)


def session(state: SessionState = SessionState.CREATED) -> EnvironmentSession:
    return EnvironmentSession(
        session_id="aee-1",
        engagement_id="eng-1",
        task_id="task-1",
        agent_id="agent-1",
        profile=default_profiles()["python-basic"],
        backend_type="restricted_subprocess",
        workspace_path="/tmp/aee-1",
        created_at=0.0,
        state=state,
    )


class TestExecutionRequest:
    def test_normalizes_capabilities_and_targets(self):
        req = request(
            requested_capabilities=("HTTP", "http", "static"),
            authorized_targets=[" https://example.com ", "example.com", ""],
        )
        assert req.requested_capabilities == ("http", "static")
        assert req.authorized_targets == ("https://example.com", "example.com")

    @pytest.mark.parametrize(
        "field,value",
        [
            ("engagement_id", "../escape"),
            ("task_id", "a/b"),
            ("agent_id", ""),
            ("engagement_id", "x" * 200),
            ("objective", "   "),
        ],
    )
    def test_rejects_invalid_identity_or_objective(self, field, value):
        with pytest.raises(ContractError):
            request(**{field: value})

    @pytest.mark.parametrize("timeout", [0, -1, 3601, "60"])
    def test_rejects_invalid_timeout(self, timeout):
        with pytest.raises(ContractError):
            request(timeout_seconds=timeout)

    def test_is_immutable(self):
        req = request()
        with pytest.raises(Exception):
            req.timeout_seconds = 1


class TestExecutionProfile:
    def test_rejects_unsafe_env_name(self):
        with pytest.raises(ContractError):
            ExecutionProfile(
                profile_id="p",
                runtime="python3",
                env_allowlist=("NOT-SAFE",),
            )

    def test_network_policy_is_explicit(self):
        profiles = default_profiles()
        assert profiles["python-basic"].network_policy is NetworkPolicy.NONE
        assert profiles["http-testing"].network_policy is NetworkPolicy.TARGET_ONLY_STATIC

    def test_no_shipped_profile_claims_enforced_target_only_egress(self):
        """``TARGET_ONLY`` is a requirement the backend must meet, not a label.

        The restricted subprocess backend runs a script with the worker's own
        network access, so it cannot confine egress to the authorized targets.
        Shipping a profile that claims otherwise would overstate the guarantee.
        """
        for profile in default_profiles().values():
            assert profile.network_policy is not NetworkPolicy.TARGET_ONLY, (
                f"{profile.profile_id} claims enforced target-only egress"
            )

    def test_requiring_enforced_target_only_egress_is_refused(self, tmp_path):
        from aee.contracts import IsolationUnavailable
        from tests.aee_support import build_bundle, make_request

        bundle = build_bundle(tmp_path)
        with pytest.raises(IsolationUnavailable) as excinfo:
            bundle.manager.request_environment(
                make_request(
                    requested_capabilities=("http",),
                    require_enforced_isolation=("target_only_network",),
                )
            )
        assert "target_only_network" in str(excinfo.value)


class TestProfileSelection:
    @pytest.mark.parametrize(
        "capabilities,expected",
        [
            ((), "python-basic"),
            (("http",), "http-testing"),
            (("network",), "http-testing"),
            (("static_analysis",), "static-analysis"),
            (("web_assessment",), "web-assessment"),
            (("browser",), "web-assessment"),
            (("web_assessment", "http"), "web-assessment"),
        ],
    )
    def test_selection_is_deterministic(self, capabilities, expected):
        profile = ProfileSelector().select(request(requested_capabilities=capabilities))
        assert profile.profile_id == expected

    @pytest.mark.parametrize(
        "capability", ["container", "filesystem_isolation", "kernel_isolation"]
    )
    def test_unavailable_isolation_is_rejected(self, capability):
        with pytest.raises(PolicyViolation, match="isolation"):
            ProfileSelector().select(
                request(requested_capabilities=(capability,))
            )


class TestScriptRequest:
    def test_accepts_python_script(self):
        script = ScriptRequest(
            script_id="s1",
            task_id="t1",
            agent_id="a1",
            filename="probe.py",
            runtime="python3",
            content="print('ok')",
        )
        assert script.version == 0

    @pytest.mark.parametrize("filename", ["../probe.py", "a/b.py", "probe.sh", ""])
    def test_rejects_unsafe_or_wrong_filename(self, filename):
        with pytest.raises(ContractError):
            ScriptRequest(
                script_id="s1",
                task_id="t1",
                agent_id="a1",
                filename=filename,
                runtime="python3",
                content="print('ok')",
            )

    def test_rejects_oversized_script(self):
        with pytest.raises(ContractError, match="limit"):
            ScriptRequest(
                script_id="s1",
                task_id="t1",
                agent_id="a1",
                filename="probe.py",
                runtime="python3",
                content="#" * (MAX_SCRIPT_BYTES + 1),
            )

    def test_rejects_nul_and_unknown_runtime(self):
        with pytest.raises(ContractError):
            ScriptRequest(
                script_id="s1",
                task_id="t1",
                agent_id="a1",
                filename="probe.py",
                runtime="python3",
                content="print('\x00')",
            )
        with pytest.raises(ContractError, match="runtime"):
            ScriptRequest(
                script_id="s1",
                task_id="t1",
                agent_id="a1",
                filename="probe.py",
                runtime="bash",
                content="echo hi",
            )

    def test_rejects_unsafe_environment_name(self):
        with pytest.raises(ContractError):
            ScriptRequest(
                script_id="s1",
                task_id="t1",
                agent_id="a1",
                filename="probe.py",
                runtime="python3",
                content="print('ok')",
                environment={"LD_PRELOAD;rm": "x"},
            )


class TestSessionLifecycle:
    def test_normal_lifecycle_reaches_completed(self):
        current = session()
        for state in (
            SessionState.POLICY_CHECKED,
            SessionState.PROFILE_SELECTED,
            SessionState.PROVISIONING,
            SessionState.READY,
            SessionState.RUNNING,
            SessionState.COLLECTING,
            SessionState.PERSISTING,
            SessionState.PERSISTENCE_VERIFIED,
            SessionState.READY,
            SessionState.TERMINATING,
            SessionState.CLEANING,
            SessionState.COMPLETED,
        ):
            current.transition(state)
        assert current.state is SessionState.COMPLETED
        assert current.terminal is True
        assert len(current.state_history) == 12

    def test_invalid_transition_is_rejected(self):
        current = session()
        with pytest.raises(StateTransitionError):
            current.transition(SessionState.READY)
        current.transition(SessionState.POLICY_CHECKED)
        with pytest.raises(StateTransitionError):
            current.transition(SessionState.COMPLETED)

    def test_terminal_state_has_no_transitions(self):
        current = session(SessionState.COMPLETED)
        with pytest.raises(StateTransitionError):
            current.transition(SessionState.RUNNING)

    def test_noop_transition_is_allowed_for_idempotent_finalization(self):
        current = session(SessionState.READY)
        assert current.transition(SessionState.READY) is SessionState.READY

    def test_round_trips_through_dict(self):
        current = session()
        current.transition(SessionState.POLICY_CHECKED)
        restored = EnvironmentSession.from_dict(current.to_dict())
        assert restored.state is SessionState.POLICY_CHECKED
        assert restored.profile.profile_id == current.profile.profile_id
        assert restored.authorized_targets == current.authorized_targets


def test_execution_status_values_are_stable():
    assert ExecutionStatus.SUCCEEDED.value == "succeeded"
    assert ExecutionStatus.TIMED_OUT.value == "timed_out"
