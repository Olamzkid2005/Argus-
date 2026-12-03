"""Restricted subprocess backend tests for AEE (Stage 3)."""

from __future__ import annotations

import dataclasses
import time
import types
from pathlib import Path

import pytest

from aee.contracts import (
    IsolationUnavailable,
    PolicyViolation,
    SessionState,
)
from tests.aee_support import (
    build_bundle,
    make_request,
    make_script,
    session_with_script,
)


def test_approved_script_executes(tmp_path):
    bundle = build_bundle(tmp_path)
    session, script = session_with_script(bundle, "print('hello from aee')")

    outcome = bundle.backend.execute(
        session, script, timeout_seconds=10, output_limit_bytes=4096
    )

    assert outcome.refused is False
    assert outcome.exit_code == 0
    assert "hello from aee" in outcome.stdout
    assert outcome.isolation["same_os_user"] is True
    assert outcome.isolation["filesystem_isolation_enforced"] is False


def test_disallowed_executable_is_rejected(tmp_path):
    bundle = build_bundle(tmp_path)
    session, script = session_with_script(bundle, "print('nope')")
    session.profile = dataclasses.replace(
        session.profile, approved_executables=("bash",)
    )

    outcome = bundle.backend.execute(
        session, script, timeout_seconds=10, output_limit_bytes=4096
    )

    assert outcome.refused is True
    assert outcome.exit_code is None
    assert any("not approved" in error for error in outcome.errors)


def test_script_filename_cannot_escape_workspace(tmp_path):
    bundle = build_bundle(tmp_path)
    session, script = session_with_script(bundle, "print('ok')")
    # Bypass contract validation on purpose: the backend must refuse a
    # traversal filename even if a future caller skips ScriptRequest.
    escaped = types.SimpleNamespace(
        runtime=script.runtime,
        filename="../escape.py",
        environment={},
    )

    outcome = bundle.backend.execute(
        session, escaped, timeout_seconds=10, output_limit_bytes=4096
    )

    assert outcome.refused is True
    assert any("inside the workspace" in error for error in outcome.errors)


def test_shell_metacharacters_are_data_not_commands(tmp_path):
    bundle = build_bundle(tmp_path)
    session, script = session_with_script(
        bundle,
        "print('; rm -rf / && echo injected')",
    )

    outcome = bundle.backend.execute(
        session, script, timeout_seconds=10, output_limit_bytes=4096
    )

    assert outcome.exit_code == 0
    assert "; rm -rf / && echo injected" in outcome.stdout


def test_timeout_terminates_the_whole_process_group(tmp_path):
    bundle = build_bundle(tmp_path)
    session, script = session_with_script(
        bundle,
        "\n".join(
            [
                "import subprocess, sys, time",
                "subprocess.Popen([sys.executable, '-c',",
                "  \"import time; time.sleep(1.5); open('survived.txt','w').write('x')\"])",
                "time.sleep(30)",
            ]
        ),
    )

    outcome = bundle.backend.execute(
        session, script, timeout_seconds=1, output_limit_bytes=4096
    )

    assert outcome.timed_out is True
    assert outcome.errors
    time.sleep(2.0)
    assert not (Path(session.workspace_path) / "survived.txt").exists()


def test_output_limit_truncates_and_is_reported(tmp_path):
    bundle = build_bundle(tmp_path)
    session, script = session_with_script(bundle, "print('x' * 5000)")
    session.profile = dataclasses.replace(session.profile, output_limit_bytes=1024)

    outcome = bundle.backend.execute(
        session, script, timeout_seconds=10, output_limit_bytes=1024
    )

    assert len(outcome.stdout) <= 1024
    assert outcome.stdout_truncated is True
    assert outcome.resource_usage["output_limit_bytes"] == 1024


def test_host_secrets_and_home_are_not_exposed(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-should-not-leak")
    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@host/db")
    bundle = build_bundle(tmp_path)
    session, script = session_with_script(
        bundle,
        "\n".join(
            [
                "import json, os",
                "print(json.dumps({",
                "  'key': os.environ.get('OPENAI_API_KEY'),",
                "  'db': os.environ.get('DATABASE_URL'),",
                "  'home': os.environ.get('HOME'),",
                "}))",
            ]
        ),
    )

    outcome = bundle.backend.execute(
        session, script, timeout_seconds=10, output_limit_bytes=4096
    )

    assert outcome.exit_code == 0
    assert "sk-should-not-leak" not in outcome.stdout
    assert "postgres://" not in outcome.stdout
    assert str(Path(session.workspace_path) / "home") in outcome.stdout
    assert "OPENAI_API_KEY" not in outcome.isolation["environment_keys"]


def test_required_isolation_is_refused_when_unavailable(tmp_path):
    bundle = build_bundle(tmp_path, network=False)

    with pytest.raises(IsolationUnavailable, match="network"):
        bundle.manager.request_environment(
            make_request(require_enforced_isolation=("network",))
        )


def test_capabilities_report_limits_honestly(tmp_path):
    bundle = build_bundle(tmp_path, network=False)
    capabilities = bundle.backend.capabilities()

    assert "no_shell" in capabilities.enforced
    assert "environment_allowlist" in capabilities.enforced
    assert "filesystem_isolation" in capabilities.unavailable
    assert "network_isolation" in capabilities.unavailable
    assert "filesystem_note" in capabilities.details


def test_network_profile_rejects_out_of_scope_urls(tmp_path):
    bundle = build_bundle(tmp_path)
    session = bundle.manager.request_environment(
        make_request(requested_capabilities=("http",))
    )

    with pytest.raises(PolicyViolation, match="unauthorized target"):
        bundle.manager.execute_script(
            session.session_id,
            make_script(content="print('http://evil.test/steal')"),
        )


def test_authorized_target_url_is_allowed(tmp_path):
    bundle = build_bundle(tmp_path)
    session = bundle.manager.request_environment(
        make_request(requested_capabilities=("http",))
    )

    result = bundle.manager.execute_script(
        session.session_id,
        make_script(content="# http://example.com/\nprint('scope ok')"),
    )

    assert result.status.value == "succeeded"
    assert "scope ok" in result.stdout


def test_environment_overrides_are_profile_gated(tmp_path):
    bundle = build_bundle(tmp_path)
    session, _script = session_with_script(bundle, "print('ok')")

    with pytest.raises(PolicyViolation, match="environment"):
        bundle.manager.execute_script(
            session.session_id,
            make_script(environment={"LD_PRELOAD": "/tmp/evil.so"}),
        )


def test_session_is_usable_for_another_script_version(tmp_path):
    bundle = build_bundle(tmp_path)
    session = bundle.manager.request_environment(make_request())

    first = bundle.manager.execute_script(
        session.session_id, make_script(content="print('v1')")
    )
    second = bundle.manager.execute_script(
        session.session_id, make_script(content="print('v2')")
    )

    assert first.script_version == 1
    assert second.script_version == 2
    assert bundle.manager.get_session(session.session_id).state is SessionState.READY
