"""Artifact persistence tests for AEE (Stage 4)."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from aee.contracts import (
    ExecutionResult,
    ExecutionStatus,
    PersistenceError,
    PersistenceStatus,
    SessionState,
    StateTransitionError,
)
from tests.aee_support import build_bundle, make_request, make_script


def execution_result(**overrides) -> ExecutionResult:
    values = {
        "execution_id": "exec-1",
        "script_id": "script-1",
        "script_version": 1,
        "exit_code": 0,
        "status": ExecutionStatus.SUCCEEDED,
        "stdout": "hello",
        "stderr": "",
        "duration_ms": 12,
        "started_at": 1.0,
        "finished_at": 1.1,
    }
    values.update(overrides)
    return ExecutionResult(**values)


class TestScriptPersistence:
    def test_original_script_is_saved_byte_for_byte(self, tmp_path):
        store = build_bundle(tmp_path).store
        script = make_script(content="print('exact')\n")

        ref = store.store_script("eng-1", "task-1", script)

        path = store.base_dir / ref["path"]
        assert path.read_bytes() == script.content.encode("utf-8")
        assert ref["sha256"] == __import__("hashlib").sha256(path.read_bytes()).hexdigest()

    def test_versions_are_saved_separately(self, tmp_path):
        store = build_bundle(tmp_path).store
        import dataclasses

        first = dataclasses.replace(make_script(content="print(1)"), version=1)
        second = dataclasses.replace(make_script(content="print(2)"), version=2)

        ref1 = store.store_script("eng-1", "task-1", first)
        ref2 = store.store_script("eng-1", "task-1", second)

        assert ref1["path"] != ref2["path"]
        assert ref1["sha256"] != ref2["sha256"]
        assert store.latest_version("eng-1", "task-1") == 2

    def test_rewriting_a_version_with_different_content_fails(self, tmp_path):
        store = build_bundle(tmp_path).store
        import dataclasses

        script = dataclasses.replace(make_script(content="print(1)"), version=1)
        store.store_script("eng-1", "task-1", script)
        changed = dataclasses.replace(script, content="print(99)")

        with pytest.raises(PersistenceError, match="already exists"):
            store.store_script("eng-1", "task-1", changed)


class TestExecutionPersistence:
    def test_stdout_stderr_and_metadata_are_preserved(self, tmp_path):
        store = build_bundle(tmp_path).store
        result = execution_result(stdout="out", stderr="err", exit_code=3)

        ref = store.store_execution(
            "eng-1", "task-1", result, sequence=1, script_filename="probe.py"
        )

        document = json.loads((store.base_dir / ref["path"]).read_text("utf-8"))
        assert document["stdout"] == "out"
        assert document["stderr"] == "err"
        assert document["exit_code"] == 3
        assert document["script_version"] == 1
        assert document["status"] == "succeeded"
        log = store.base_dir / ref["log_path"]
        assert "## stdout" in log.read_text("utf-8")

    def test_secrets_are_redacted_before_persistence(self, tmp_path):
        store = build_bundle(tmp_path).store
        secret = "abcdefghijklmnop"
        result = execution_result(
            stdout=f'token = "{secret}"',
            stderr="password = 'hunter2hunter2'",
        )

        ref = store.store_execution(
            "eng-1", "task-1", result, sequence=1, script_filename="probe.py"
        )

        persisted = (store.base_dir / ref["path"]).read_text("utf-8")
        log_text = (store.base_dir / ref["log_path"]).read_text("utf-8")
        assert secret not in persisted
        assert secret not in log_text
        assert "[REDACTED]" in persisted

    def test_manifest_verification_detects_tampering(self, tmp_path):
        store = build_bundle(tmp_path).store
        script = make_script(content="print('manifest')")
        import dataclasses

        script = dataclasses.replace(script, version=1)
        ref = store.store_script("eng-1", "task-1", script)
        manifest = __import__("aee").ArtifactManifest(
            engagement_id="eng-1",
            task_id="task-1",
            script_refs=[ref],
            hashes={ref["path"]: "0" * 64},
            script_versions=[1],
            persistence_status=PersistenceStatus.PERSISTED,
        )

        problems = store.verify(manifest)

        assert any("hash mismatch" in problem for problem in problems)


class TestPersistenceRetryAndQuarantine:
    def test_transient_failure_is_retried(self, tmp_path):
        store = build_bundle(tmp_path).store
        calls = {"count": 0}

        def operation():
            calls["count"] += 1
            if calls["count"] < 3:
                raise OSError("transient disk error")
            return "ok"

        assert store.persist_with_retry(
            operation, attempts=3, base_delay_seconds=0
        ) == "ok"
        assert calls["count"] == 3

    def test_exhausted_retry_raises(self, tmp_path):
        store = build_bundle(tmp_path).store

        def operation():
            raise OSError("disk full")

        with pytest.raises(PersistenceError):
            store.persist_with_retry(operation, attempts=2, base_delay_seconds=0)

    def test_persistence_failure_quarantines_instead_of_reporting_success(
        self, tmp_path, monkeypatch
    ):
        bundle = build_bundle(tmp_path)
        session = bundle.manager.request_environment(make_request())

        def broken(*_args, **_kwargs):
            raise OSError("disk full")

        monkeypatch.setattr(bundle.store, "store_execution", broken)

        result = bundle.manager.execute_script(
            session.session_id, make_script(content="print('boom')")
        )

        stored = bundle.manager.get_session(session.session_id)
        assert result.persisted is False
        assert stored.state is SessionState.QUARANTINED
        entries = bundle.store.quarantine_entries()
        assert entries
        assert entries[0]["executable"] is False
        assert entries[0]["reason"]

    def test_quarantined_session_cannot_execute_again(self, tmp_path, monkeypatch):
        bundle = build_bundle(tmp_path)
        session = bundle.manager.request_environment(make_request())
        monkeypatch.setattr(
            bundle.store,
            "store_execution",
            lambda *_a, **_k: (_ for _ in ()).throw(OSError("disk full")),
        )
        bundle.manager.execute_script(
            session.session_id, make_script(content="print('boom')")
        )
        monkeypatch.undo()

        with pytest.raises(StateTransitionError):
            bundle.manager.execute_script(
                session.session_id, make_script(content="print('again')")
            )

        final = bundle.manager.finalize_task(session.session_id)
        assert final.task_state is SessionState.QUARANTINED
        assert final.persistence_outcome is PersistenceStatus.FAILED
        assert final.ok is False
        assert final.quarantine_status

    def test_expired_quarantine_is_removed(self, tmp_path):
        store = build_bundle(tmp_path).store
        entry = store.quarantine("eng-1", "task-1", reason="test", ttl_seconds=60)
        qpath = store.base_dir / entry["path"]
        assert qpath.exists()

        removed = store.expire_quarantine(now=time.time() + 120)

        assert str(qpath.resolve()) in removed
        assert not qpath.exists()


class TestArtifactsSurviveWorkspaceDestruction:
    def test_scripts_and_executions_outlive_the_workspace(self, tmp_path):
        bundle = build_bundle(tmp_path)
        session = bundle.manager.request_environment(make_request())
        content = "print('durable artifact')"
        result = bundle.manager.execute_script(
            session.session_id, make_script(content=content)
        )
        workspace = Path(session.workspace_path)

        script_path = bundle.store.base_dir / result.artifact_refs[0]["path"]
        execution_path = bundle.store.base_dir / result.artifact_refs[1]["path"]
        assert script_path.is_file()
        assert execution_path.is_file()

        final = bundle.manager.finalize_task(session.session_id)

        assert final.ok is True
        assert not workspace.exists()
        assert script_path.read_text("utf-8") == content
        document = json.loads(execution_path.read_text("utf-8"))
        assert "durable artifact" in document["stdout"]

    def test_finalization_is_idempotent(self, tmp_path):
        bundle = build_bundle(tmp_path)
        session = bundle.manager.request_environment(make_request())
        bundle.manager.execute_script(
            session.session_id, make_script(content="print('once')")
        )

        first = bundle.manager.finalize_task(session.session_id)
        second = bundle.manager.finalize_task(session.session_id)

        assert first.to_dict() == second.to_dict()
        assert second.task_state is SessionState.COMPLETED
