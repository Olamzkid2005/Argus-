"""WS8: engagement-resolved scope resolution used by native tools.

The TypeScript native runner reads the same `resolve_effective_scope` answer
as the MCP worker through `run_engagement.py --scope` / `--lookup`. These
tests pin the snapshot shape, the missing-authority failure, and the CLI
contract.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from tools import effective_scope
from tools.effective_scope import EffectiveScope
from tools.run_engagement import ensure_engagement, resolve_engagement_scope

WORKERS_DIR = Path(__file__).resolve().parent.parent
SCRIPT = WORKERS_DIR / "tools" / "run_engagement.py"


def _no_scope_env(monkeypatch):
    for name in ("ARGUS_SCOPE_MODE", "ARGUS_ALLOWED_TARGETS", "ARGUS_ALLOW_UNSCOPED"):
        monkeypatch.delenv(name, raising=False)


def test_local_engagement_without_scope_is_deny_all(tmp_path, monkeypatch):
    _no_scope_env(monkeypatch)
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "engagements.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    engagement_id = ensure_engagement("ENG-scope-test-1", "https://scope-lab.example")

    payload = resolve_engagement_scope(engagement_id)

    assert payload["found"] is True
    assert payload["engagement_id"] == engagement_id
    assert payload["policy"] == "deny_all"
    assert payload["source"] == "deny_all"
    assert payload["authorized"] is False
    assert payload["scope"] == {"domains": [], "ipRanges": []}


def test_environment_allowlist_is_returned_for_the_engagement(tmp_path, monkeypatch):
    _no_scope_env(monkeypatch)
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "engagements.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    engagement_id = ensure_engagement("ENG-scope-test-2", "https://scope-lab.example")
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "https://scope-lab.example,10.20.0.0/16")

    payload = resolve_engagement_scope(engagement_id)

    assert payload["found"] is True
    assert payload["policy"] == "allowlist"
    assert payload["source"] == "environment_allowlist"
    assert payload["authorized"] is True
    assert "scope-lab.example" in payload["scope"]["domains"]
    assert "10.20.0.0/16" in payload["scope"]["ipRanges"]


def test_recorded_scope_snapshot_keeps_authority_and_fingerprint(tmp_path, monkeypatch):
    _no_scope_env(monkeypatch)
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "engagements.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    engagement_id = ensure_engagement("ENG-scope-test-3", "https://scope-lab.example")
    recorded = EffectiveScope(
        engagement_id=engagement_id,
        policy="allowlist",
        source="postgres_authorized_scope",
        scope={"domains": ["recorded.example"], "ipRanges": ["10.30.0.0/16"]},
        unscoped_allowed=False,
        fingerprint="sha256:fixture",
    )
    monkeypatch.setattr(effective_scope, "resolve_effective_scope", lambda _id: recorded)

    payload = resolve_engagement_scope(engagement_id)

    assert payload["policy"] == "allowlist"
    assert payload["source"] == "postgres_authorized_scope"
    assert payload["authorized"] is True
    assert payload["scope"] == {
        "domains": ["recorded.example"],
        "ipRanges": ["10.30.0.0/16"],
    }
    assert payload["fingerprint"] == "sha256:fixture"


def test_unavailable_authority_fails_closed_never_widens(tmp_path, monkeypatch):
    _no_scope_env(monkeypatch)
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "engagements.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    engagement_id = ensure_engagement("ENG-scope-test-4", "https://scope-lab.example")
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "https://scope-lab.example")

    def _boom(_id):
        raise RuntimeError("authority offline")

    monkeypatch.setattr(effective_scope, "resolve_effective_scope", _boom)

    payload = resolve_engagement_scope(engagement_id)

    assert payload["found"] is True
    assert payload["policy"] == "deny_all"
    assert payload["source"] == "authorization_unavailable"
    assert payload["authorized"] is False
    assert "authority offline" in payload["error"]


def test_missing_engagement_reports_found_false(tmp_path, monkeypatch):
    _no_scope_env(monkeypatch)
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "engagements.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")

    payload = resolve_engagement_scope("ENG-does-not-exist-1")

    assert payload["found"] is False
    assert payload["authorized"] is False


def test_missing_engagement_never_falls_back_to_the_environment_allowlist(tmp_path, monkeypatch):
    """A named engagement that does not exist is unresolved, not permission.

    Regression: ``resolve_effective_scope`` deliberately lets a *missing* record
    fall through to the environment allowlist, and this wrapper called it even
    when the engagement lookup returned no row — so a nonexistent engagement
    came back ``authorized: True`` whenever ARGUS_ALLOWED_TARGETS was set.
    """
    _no_scope_env(monkeypatch)
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "engagements.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "https://scope-lab.example")

    payload = resolve_engagement_scope("ENG-does-not-exist-2")

    assert payload["found"] is False
    assert payload["policy"] == "deny_all"
    assert payload["source"] == "authorization_unavailable"
    assert payload["authorized"] is False
    assert "not found" in payload["error"]
    assert payload["scope"] == {"domains": [], "ipRanges": []}


def test_scope_cli_prints_the_snapshot(tmp_path):
    env = dict(os.environ)
    for name in ("ARGUS_SCOPE_MODE", "ARGUS_ALLOWED_TARGETS", "ARGUS_ALLOW_UNSCOPED", "ARGUS_PYTHON"):
        env.pop(name, None)
    env["ARGUS_RUN_DB"] = str(tmp_path / "engagements.db")
    env["ARGUS_LOCAL_MODE"] = "1"
    env["HOME"] = str(tmp_path)
    created = subprocess.run(
        [sys.executable, str(SCRIPT), "--target", "https://scope-cli.example", "--json"],
        cwd=WORKERS_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    engagement_id = json.loads(created.stdout)["engagement_id"]

    resolved = subprocess.run(
        [sys.executable, str(SCRIPT), "--scope", engagement_id],
        cwd=WORKERS_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(resolved.stdout)
    assert payload["found"] is True
    assert payload["engagement_id"] == engagement_id
    assert payload["policy"] == "deny_all"

    env["ARGUS_SCOPE_MODE"] = "allowlist"
    env["ARGUS_ALLOWED_TARGETS"] = "scope-cli.example"
    resolved = subprocess.run(
        [sys.executable, str(SCRIPT), "--lookup", engagement_id],
        cwd=WORKERS_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    lookup = json.loads(resolved.stdout)
    assert lookup["found"] is True
    assert lookup["scope"]["policy"] == "allowlist"
    assert lookup["scope"]["source"] == "environment_allowlist"
    assert lookup["scope"]["authorized"] is True
