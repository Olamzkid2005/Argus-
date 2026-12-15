"""P0.1: every AEE entry point must use the authoritative policy gate.

The execution recheck used to resolve the policy itself instead of calling
``runtime.engagement_policy.evaluate_execution_gate``, and public AEE tools
accepted an empty engagement identity, which skipped the session ownership
check. These tests pin both guarantees to the real manager and tool paths.
"""

from __future__ import annotations

import pytest

from aee.agent_tools import aee_execute_script, aee_request_environment
from aee.contracts import BudgetExceeded, PolicyViolation, ScriptRequest
from aee.manager import set_aee_manager
from runtime.engagement_policy import clear_auth_registries, clear_policy_cache
from tests.aee_support import AGENT, TASK, build_bundle, make_request


class _RecordingBackend:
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


def _script(**overrides) -> ScriptRequest:
    payload = {
        "script_id": "script-1",
        "task_id": TASK,
        "agent_id": AGENT,
        "filename": "probe.py",
        "runtime": "python3",
        "content": "print('ok')",
        "purpose": "probe",
        "authorized_targets": ("example.com",),
    }
    payload.update(overrides)
    return ScriptRequest(**payload)


@pytest.fixture
def wired(tmp_path, monkeypatch):
    bundle = build_bundle(tmp_path)
    recording = _RecordingBackend(bundle.backend)
    bundle.manager.backend = recording
    clear_policy_cache()
    clear_auth_registries()
    monkeypatch.setattr(
        "runtime.engagement_policy._read_policy_document",
        lambda _engagement_id: _document(),
    )
    clear_policy_cache()
    set_aee_manager(bundle.manager)
    yield bundle, recording, monkeypatch
    set_aee_manager(None)
    clear_policy_cache()
    clear_auth_registries()


def _set_policy(monkeypatch, document):
    monkeypatch.setattr(
        "runtime.engagement_policy._read_policy_document",
        lambda _engagement_id: document,
    )
    clear_policy_cache()


def test_authorized_aee_execution_succeeds(wired):
    bundle, backend, _monkeypatch = wired
    session = bundle.manager.request_environment(make_request())
    result = bundle.manager.execute_script(session.session_id, _script())
    assert result.status.value == "succeeded"
    assert backend.calls == 1


def test_unauthorized_target_is_rejected_before_execution(wired):
    bundle, backend, monkeypatch = wired
    session = bundle.manager.request_environment(make_request())
    _set_policy(
        monkeypatch,
        _document(
            targets={
                "authorized_domains": ["example.com"],
                "excluded_domains": ["example.com"],
            }
        ),
    )
    with pytest.raises(PolicyViolation, match="engagement policy"):
        bundle.manager.execute_script(session.session_id, _script())
    assert backend.calls == 0


def test_expired_engagement_is_rejected(wired):
    bundle, backend, monkeypatch = wired
    _set_policy(
        monkeypatch,
        _document(expires_at="2026-01-01T00:00:00+00:00"),
    )
    with pytest.raises(PolicyViolation, match="engagement policy"):
        bundle.manager.request_environment(make_request())
    assert backend.calls == 0


def test_expired_policy_after_provisioning_is_rejected_at_execution(wired):
    bundle, backend, monkeypatch = wired
    session = bundle.manager.request_environment(make_request())
    _set_policy(
        monkeypatch,
        _document(expires_at="2026-01-01T00:00:00+00:00"),
    )
    with pytest.raises(PolicyViolation, match="engagement policy"):
        bundle.manager.execute_script(session.session_id, _script())
    assert backend.calls == 0


def test_missing_engagement_identity_is_rejected(wired):
    bundle, backend, _monkeypatch = wired
    session = bundle.manager.request_environment(make_request())

    result = aee_execute_script(
        engagement_id="",
        task_id=TASK,
        agent_id=AGENT,
        session_id=session.session_id,
        filename="probe.py",
        content="print('x')",
    )
    assert result.success is False
    assert "engagement identity is required" in result.error

    request_result = aee_request_environment(
        engagement_id="",
        task_id=TASK,
        agent_id=AGENT,
        objective="probe",
        authorized_targets=["example.com"],
    )
    assert request_result.success is False
    assert "engagement identity is required" in request_result.error
    assert backend.calls == 0


def test_invalid_scope_is_rejected(wired):
    bundle, backend, _monkeypatch = wired
    with pytest.raises(PolicyViolation, match="cannot evaluate target"):
        bundle.manager.request_environment(
            make_request(authorized_targets=("http://[::",))
        )
    assert backend.calls == 0


def test_forbidden_method_is_rejected(wired):
    bundle, backend, monkeypatch = wired
    _set_policy(
        monkeypatch,
        _document(prohibited_methods=["cloud_metadata_access"]),
    )
    session = bundle.manager.request_environment(make_request())
    with pytest.raises(PolicyViolation, match="engagement policy"):
        bundle.manager.execute_script(
            session.session_id,
            _script(tool_identity="cloud_metadata_probe"),
        )
    assert backend.calls == 0


def test_exhausted_execution_limit_is_respected(tmp_path, monkeypatch):
    from aee import ExecutionBudget

    bundle = build_bundle(tmp_path, budget=ExecutionBudget(max_executions=1))
    backend = _RecordingBackend(bundle.backend)
    bundle.manager.backend = backend
    monkeypatch.setattr(
        "runtime.engagement_policy._read_policy_document",
        lambda _engagement_id: _document(),
    )
    clear_policy_cache()
    try:
        session = bundle.manager.request_environment(make_request())
        first = bundle.manager.execute_script(session.session_id, _script())
        assert first.status.value == "succeeded"
        with pytest.raises(BudgetExceeded):
            bundle.manager.execute_script(
                session.session_id, _script(script_id="script-2", filename="p2.py")
            )
    finally:
        clear_policy_cache()
    assert backend.calls == 1


def test_policy_evaluator_failure_fails_closed(wired):
    bundle, backend, monkeypatch = wired
    session = bundle.manager.request_environment(make_request())

    def _broken_gate(*args, **kwargs):
        raise RuntimeError("policy service down")

    monkeypatch.setattr(
        "runtime.engagement_policy.evaluate_execution_gate",
        _broken_gate,
    )
    with pytest.raises(PolicyViolation, match="could not be evaluated"):
        bundle.manager.execute_script(session.session_id, _script())
    assert backend.calls == 0


def test_every_aee_tool_requires_an_engagement_identity(wired):
    bundle, backend, _monkeypatch = wired
    session = bundle.manager.request_environment(make_request())
    result = aee_execute_script(
        engagement_id="",
        task_id=TASK,
        agent_id=AGENT,
        session_id=session.session_id,
        filename="probe.py",
        content="print('x')",
    )
    assert result.success is False
    assert "engagement identity is required" in result.error
    assert backend.calls == 0
