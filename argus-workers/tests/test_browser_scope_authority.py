"""DF-9: driver-supplied browser scope must not widen authoritative scope."""

from __future__ import annotations

import io
import json

import pytest


def test_requested_scope_within_authority_is_accepted(monkeypatch):
    from runtime import browser_egress

    monkeypatch.setattr(
        browser_egress,
        "_authoritative_browser_scope",
        lambda _engagement: (["app.example.com", "127.0.0.0/8"], "engagement record"),
    )
    browser_egress.enforce_requested_scope_authority(
        "ENG-1", ["app.example.com:443", "http://127.0.0.1:8080"]
    )


def test_driver_cannot_widen_allowlist_beyond_engagement_scope(monkeypatch):
    from runtime import browser_egress

    monkeypatch.setattr(
        browser_egress,
        "_authoritative_browser_scope",
        lambda _engagement: (["app.example.com"], "engagement record"),
    )
    with pytest.raises(browser_egress.BrowserEgressFailed, match="not authorized"):
        browser_egress.enforce_requested_scope_authority(
            "ENG-1", ["app.example.com:443", "evil.example:443"]
        )


def test_driver_wildcard_must_be_a_declared_wildcard(monkeypatch):
    from runtime import browser_egress

    monkeypatch.setattr(
        browser_egress,
        "_authoritative_browser_scope",
        lambda _engagement: (["app.example.com"], "engagement record"),
    )
    with pytest.raises(browser_egress.BrowserEgressFailed, match="wider"):
        browser_egress.enforce_requested_scope_authority(
            "ENG-1", ["*.example.com"]
        )
    monkeypatch.setattr(
        browser_egress,
        "_authoritative_browser_scope",
        lambda _engagement: (["*.example.com"], "engagement record"),
    )
    browser_egress.enforce_requested_scope_authority("ENG-1", ["*.example.com"])


def test_no_authority_configured_keeps_explicit_allowlist_behaviour(monkeypatch):
    from runtime import browser_egress

    monkeypatch.setattr(
        browser_egress, "_authoritative_browser_scope", lambda _engagement: None
    )
    browser_egress.enforce_requested_scope_authority("eng-test", ["anything.test"])


def test_unreadable_or_denied_authority_fails_closed(monkeypatch):
    from runtime import browser_egress

    def denied(_engagement):
        raise browser_egress.BrowserEgressFailed("the engagement has no authorization")

    monkeypatch.setattr(browser_egress, "_authoritative_browser_scope", denied)
    with pytest.raises(browser_egress.BrowserEgressFailed, match="no authorization"):
        browser_egress.enforce_requested_scope_authority("ENG-1", ["app.example.com"])


def test_environment_allowlist_is_loaded_as_authority(monkeypatch):
    from runtime import browser_egress

    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "app.example.com")
    authority = browser_egress._authoritative_browser_scope("ENG-1")
    assert authority is not None
    rules, source = authority
    assert "app.example.com" in rules
    assert source == "operator allowlist"
    with pytest.raises(browser_egress.BrowserEgressFailed):
        browser_egress.enforce_requested_scope_authority("ENG-1", ["other.example.com"])


def test_serve_stdio_refuses_widened_scope_before_launch(monkeypatch):
    from runtime import browser_egress

    monkeypatch.setattr(
        browser_egress,
        "_authoritative_browser_scope",
        lambda _engagement: (["app.example.com"], "engagement record"),
    )
    request = {
        "engagement_id": "ENG-1",
        "allowed_targets": ["app.example.com:443", "evil.example:443"],
        "mode": "allowlist",
        "run_root": "/tmp/argus-scope-test",
    }
    stdout = io.StringIO()
    code = browser_egress.serve_stdio(
        stdin=io.StringIO(json.dumps(request) + "\n"), stdout=stdout
    )
    assert code == 1
    answer = json.loads(stdout.getvalue().strip())
    assert answer["error"] in ("BrowserEgressFailed", "BrowserEgressAttestationError")
    assert "not authorized" in answer["reason"]


def test_local_mode_without_store_fails_closed(monkeypatch):
    from runtime import browser_egress

    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("ARGUS_LOCAL_DB", raising=False)
    with pytest.raises(browser_egress.BrowserEgressFailed, match="ARGUS_LOCAL_DB"):
        browser_egress._authoritative_browser_scope("ENG-1")


def test_postgres_mode_rejects_non_uuid_engagement(monkeypatch):
    from runtime import browser_egress

    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@127.0.0.1:1/nope")
    with pytest.raises(browser_egress.BrowserEgressFailed, match="not valid"):
        browser_egress._authoritative_browser_scope("ENG-1")
