"""One parser behind both authorization paths.

The scope validator decides what a run may touch, and the continuity reference
records *which* authorization a run was started under so a restart can refuse to
continue when it changed. They must agree exactly: if the two normalized the same
declaration differently, a legitimate resume would look like an authorization
change, and a widened allowlist could look unchanged.

These tests compare the two paths against each other, not against a hard-coded
expectation, so they fail if the implementations ever drift.
"""

from __future__ import annotations

import pytest

from tools import effective_scope
from tools.effective_scope import (
    compare_scope_reference,
    parse_environment_allowlist,
    resolve_effective_scope,
    scope_fingerprint,
)
from tools.scope_config import normalize_scope as shared_normalize_scope
from tools.scope_config import parse_environment_allowlist as shared_parser
from tools.scope_validator import ScopeValidator


@pytest.fixture()
def env(monkeypatch):
    def apply(**values):
        for key in ("ARGUS_SCOPE_MODE", "ARGUS_ALLOWED_TARGETS", "ARGUS_ALLOW_UNSCOPED"):
            monkeypatch.delenv(key, raising=False)
        for key, value in values.items():
            monkeypatch.setenv(key, value)

    return apply


def test_both_paths_import_the_same_parser():
    """Identity, not equivalence: a second copy is the bug this guards."""
    assert parse_environment_allowlist is shared_parser
    assert effective_scope.normalize_scope is shared_normalize_scope


def test_resolution_uses_the_shared_parser_verbatim(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="HTTPS://App.Example.com/x,10.0.0.5/24")

    resolved = resolve_effective_scope("ENG-1")
    parsed = shared_parser()

    assert resolved.scope == parsed
    assert resolved.source == "environment_allowlist"
    assert resolved.authorized is True


def test_the_validator_and_the_resolver_agree_on_the_same_declaration(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="app.example.com,10.0.0.5/24")

    resolved = resolve_effective_scope("ENG-1")
    validator = ScopeValidator(engagement_id="ENG-1", authorized_scope=resolved.scope)

    assert validator._scope["domains"] == resolved.scope["domains"]
    assert validator._scope["ipRanges"] == resolved.scope["ipRanges"]
    assert validator.is_in_scope("http://app.example.com/") is True
    assert validator.is_in_scope("http://10.0.0.9/") is True
    assert validator.is_in_scope("http://10.0.1.9/") is False


def test_equivalent_declarations_produce_the_same_fingerprint(env):
    """Case, order and host bits are not authorization differences."""
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="B.example.com,10.0.0.5/24,A.example.com")
    first = resolve_effective_scope("ENG-1")

    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="a.example.com 10.0.0.0/24\nb.example.com")
    second = resolve_effective_scope("ENG-1")

    assert first.scope == second.scope
    assert first.fingerprint == second.fingerprint


def test_a_widened_allowlist_changes_the_fingerprint(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="app.example.com")
    before = resolve_effective_scope("ENG-1")

    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="app.example.com,admin.example.com")
    after = resolve_effective_scope("ENG-1")

    assert before.fingerprint != after.fingerprint


def test_a_recorded_reference_survives_an_equivalent_resume(env):
    """The resume check compares fingerprints, so normalization must be stable."""
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="App.Example.com,10.0.0.5/24")
    recorded = resolve_effective_scope("ENG-1").reference()

    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="10.0.0.0/24 app.example.com")
    same, reason = compare_scope_reference(recorded, resolve_effective_scope("ENG-1"))
    assert same is True, reason


def test_a_recorded_reference_refuses_a_changed_allowlist(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="app.example.com")
    recorded = resolve_effective_scope("ENG-1").reference()

    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="app.example.com,evil.example.com")
    same, reason = compare_scope_reference(recorded, resolve_effective_scope("ENG-1"))

    assert same is False
    assert "changed" in reason


def test_the_fingerprint_covers_the_policy_not_just_the_entries():
    """An empty allowlist and an unscoped override must not collide."""
    empty = scope_fingerprint("allowlist", {"domains": [], "ipRanges": []})
    unscoped = scope_fingerprint("unscoped_override", {"domains": [], "ipRanges": []})
    assert empty != unscoped


def test_parsing_and_resolution_never_return_an_unnormalized_scope(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="B.Example.com,10.0.0.5/24")

    for scope in (shared_parser(), resolve_effective_scope("ENG-1").scope):
        assert scope == {"domains": ["b.example.com"], "ipRanges": ["10.0.0.0/24"]}
