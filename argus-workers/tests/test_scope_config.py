"""The environment allowlist parser: what was declared, and nothing more.

These tests pin two properties. Parsing is total (every shape of declaration
either becomes a normalized entry or is visibly left alone, never silently
dropped) and parsing is not authorization (a parsed entry matches only what the
validator compares it against, and a hostname is never resolved into an
address).
"""

from __future__ import annotations

import pytest

from tools.scope_config import normalize_scope, parse_environment_allowlist
from tools.scope_validator import ScopeValidator


@pytest.fixture()
def env(monkeypatch):
    """Set scope environment variables and clear the ones not under test."""

    def apply(**values):
        for key in ("ARGUS_SCOPE_MODE", "ARGUS_ALLOWED_TARGETS", "ARGUS_ALLOW_UNSCOPED"):
            monkeypatch.delenv(key, raising=False)
        for key, value in values.items():
            monkeypatch.setenv(key, value)

    return apply


# ── mode gating ─────────────────────────────────────────────────────────


def test_nothing_is_declared_without_an_allowlist_mode(env):
    env(ARGUS_ALLOWED_TARGETS="example.com")
    assert parse_environment_allowlist() == {"domains": [], "ipRanges": []}


def test_the_allowlist_is_read_in_allowlist_mode(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="example.com")
    assert parse_environment_allowlist()["domains"] == ["example.com"]


def test_the_allowlist_is_read_in_enforce_mode(env):
    env(ARGUS_SCOPE_MODE="enforce", ARGUS_ALLOWED_TARGETS="example.com")
    assert parse_environment_allowlist()["domains"] == ["example.com"]


def test_an_empty_declaration_is_empty_scope(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="   ")
    assert parse_environment_allowlist() == {"domains": [], "ipRanges": []}


# ── domains ────────────────────────────────────────────────────────────


def test_domains_are_lowercased_deduplicated_and_sorted(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="B.example.com,a.example.com,b.example.com")
    assert parse_environment_allowlist()["domains"] == ["a.example.com", "b.example.com"]


def test_a_wildcard_entry_is_preserved(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="*.example.com")
    assert parse_environment_allowlist()["domains"] == ["*.example.com"]


def test_scheme_path_and_port_are_stripped_from_entries(env):
    env(
        ARGUS_SCOPE_MODE="allowlist",
        ARGUS_ALLOWED_TARGETS="https://app.example.com:8443/login,http://api.example.com/v1",
    )
    assert parse_environment_allowlist()["domains"] == ["api.example.com", "app.example.com"]


def test_comma_and_whitespace_separators_both_work(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="a.example.com b.example.com,c.example.com")
    assert parse_environment_allowlist()["domains"] == [
        "a.example.com",
        "b.example.com",
        "c.example.com",
    ]


# ── addresses ──────────────────────────────────────────────────────────


def test_a_bare_ipv4_address_becomes_an_ip_range(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="10.1.2.3")
    parsed = parse_environment_allowlist()
    assert parsed["ipRanges"] == ["10.1.2.3/32"]
    assert parsed["domains"] == []


def test_a_cidr_block_is_normalized_to_its_network_address(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="10.0.0.5/24")
    assert parse_environment_allowlist()["ipRanges"] == ["10.0.0.0/24"]


def test_an_ipv6_address_is_an_ip_range(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="2001:db8::1")
    parsed = parse_environment_allowlist()
    assert parsed["ipRanges"] == ["2001:db8::1/128"]
    assert parsed["domains"] == []


def test_an_invalid_cidr_is_kept_visible_rather_than_dropped(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="10.0.0.0/33")
    assert parse_environment_allowlist()["ipRanges"] == ["10.0.0.0/33"]


# ── parsing is not authorization ───────────────────────────────────────


def test_a_hostname_is_never_resolved_into_an_address(env):
    """DNS must not turn a declared name into an undeclared address."""
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="localhost,app.example.com")
    parsed = parse_environment_allowlist()
    assert parsed["ipRanges"] == []
    assert parsed["domains"] == ["app.example.com", "localhost"]


def test_parsing_alone_does_not_authorize_an_unlisted_target(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="example.com")
    validator = ScopeValidator(engagement_id="ENG-1")
    assert validator.is_in_scope("http://example.com/") is True
    assert validator.is_in_scope("http://attacker.example.net/") is False


def test_a_declared_cidr_authorizes_only_inside_the_block(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="10.0.0.0/24")
    validator = ScopeValidator(engagement_id="ENG-1")
    assert validator.is_in_scope("http://10.0.0.7/") is True
    assert validator.is_in_scope("http://10.0.1.7/") is False


def test_an_unresolved_scope_stays_fail_closed(env):
    """No mode, no allowlist, no opt-in: nothing is authorized."""
    env()
    validator = ScopeValidator(engagement_id="ENG-1")
    assert validator.is_in_scope("http://example.com/") is False


def test_the_development_opt_in_does_not_come_from_the_parser(env):
    """The opt-in is a separate decision, not an allowlist entry."""
    env(ARGUS_ALLOW_UNSCOPED="1")
    assert parse_environment_allowlist() == {"domains": [], "ipRanges": []}


# ── normalization ──────────────────────────────────────────────────────


def test_normalize_scope_accepts_a_json_string():
    parsed = normalize_scope('{"domains": ["A.example.com"], "ipRanges": ["10.0.0.5/24"]}')
    assert parsed == {"domains": ["a.example.com"], "ipRanges": ["10.0.0.0/24"]}


def test_normalize_scope_ignores_junk_input():
    assert normalize_scope(None) == {"domains": [], "ipRanges": []}
    assert normalize_scope("not json") == {"domains": [], "ipRanges": []}
    assert normalize_scope({"domains": [""], "ipRanges": [" "]}) == {
        "domains": [],
        "ipRanges": [],
    }


# ── address forms and the port contract ────────────────────────────────


def test_a_bracketed_ipv6_with_a_port_is_an_ip_range(env):
    """The bracket form is the only unambiguous way to write IPv6 and a port."""
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="[2001:db8::1]:443")
    parsed = parse_environment_allowlist()
    assert parsed["ipRanges"] == ["2001:db8::1/128"]
    assert parsed["domains"] == []


def test_an_ipv6_network_is_normalized(env):
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="2001:db8::/32")
    assert parse_environment_allowlist()["ipRanges"] == ["2001:db8::/32"]


def test_a_port_is_ignored_because_the_allowlist_authorizes_hosts(env):
    """Documented contract: an entry authorizes the host, on every port.

    ``example.com:8443`` must not become either ``example.com:8443`` (which the
    validator cannot match) or a silently different host. It declares the host.
    """
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="example.com:8443")
    parsed = parse_environment_allowlist()

    assert parsed["domains"] == ["example.com"]
    assert parsed["ipRanges"] == []
