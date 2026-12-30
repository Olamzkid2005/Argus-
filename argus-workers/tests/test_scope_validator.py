"""
Tests for Scope Validator
"""

import pytest

from tools.scope_validator import (
    ScopeValidator,
    ScopeViolationError,
    authorize_target,
    validate_target_scope,
)


class TestScopeValidator:
    """Test suite for ScopeValidator"""

    def test_exact_domain_match(self):
        """Test exact domain matching"""
        validator = ScopeValidator(
            "eng-123", {"domains": ["staging.app.com"], "ipRanges": []}
        )

        assert validator.validate_target("https://staging.app.com/api")

    def test_exact_domain_mismatch_raises_error(self):
        """Test that non-matching domain raises error"""
        validator = ScopeValidator(
            "eng-123", {"domains": ["staging.app.com"], "ipRanges": []}
        )

        with pytest.raises(ScopeViolationError):
            validator.validate_target("https://production.app.com/api")

    def test_wildcard_subdomain_match(self):
        """Test wildcard subdomain matching"""
        validator = ScopeValidator(
            "eng-123", {"domains": ["*.dev.app.com"], "ipRanges": []}
        )

        assert validator.validate_target("https://test.dev.app.com/api")
        assert validator.validate_target("https://staging.dev.app.com/api")

    def test_wildcard_does_not_match_parent_domain(self):
        """Test that wildcard doesn't match parent domain"""
        validator = ScopeValidator(
            "eng-123", {"domains": ["*.dev.app.com"], "ipRanges": []}
        )

        with pytest.raises(ScopeViolationError):
            validator.validate_target("https://app.com/api")

    def test_ip_address_in_range(self):
        """Test IP address within CIDR range"""
        validator = ScopeValidator(
            "eng-123", {"domains": [], "ipRanges": ["10.0.0.0/24"]}
        )

        assert validator.validate_target("http://10.0.0.50/api")
        assert validator.validate_target("http://10.0.0.1/api")

    def test_ip_address_outside_range_raises_error(self):
        """Test that IP outside range raises error"""
        validator = ScopeValidator(
            "eng-123", {"domains": [], "ipRanges": ["10.0.0.0/24"]}
        )

        with pytest.raises(ScopeViolationError):
            validator.validate_target("http://10.0.1.50/api")

    def test_multiple_domains_any_match(self):
        """Test that any matching domain is valid"""
        validator = ScopeValidator(
            "eng-123", {"domains": ["staging.app.com", "dev.app.com"], "ipRanges": []}
        )

        assert validator.validate_target("https://staging.app.com/api")
        assert validator.validate_target("https://dev.app.com/api")

    def test_multiple_ip_ranges_any_match(self):
        """Test that any matching IP range is valid"""
        validator = ScopeValidator(
            "eng-123", {"domains": [], "ipRanges": ["10.0.0.0/24", "192.168.1.0/24"]}
        )

        assert validator.validate_target("http://10.0.0.50/api")
        assert validator.validate_target("http://192.168.1.100/api")

    def test_case_insensitive_domain_matching(self):
        """Test that domain matching is case insensitive"""
        validator = ScopeValidator(
            "eng-123", {"domains": ["staging.app.com"], "ipRanges": []}
        )

        assert validator.validate_target("https://STAGING.APP.COM/api")
        assert validator.validate_target("https://Staging.App.Com/api")

    def test_is_in_scope_returns_boolean(self):
        """Test that is_in_scope returns boolean without raising"""
        validator = ScopeValidator(
            "eng-123", {"domains": ["staging.app.com"], "ipRanges": []}
        )

        assert validator.is_in_scope("https://staging.app.com/api") is True
        assert validator.is_in_scope("https://production.app.com/api") is False

    def test_invalid_url_raises_error(self):
        """Test that invalid URL raises error"""
        validator = ScopeValidator(
            "eng-123", {"domains": ["staging.app.com"], "ipRanges": []}
        )

        with pytest.raises(ScopeViolationError):
            validator.validate_target("not-a-url")


class TestValidateTargetScope:
    """Tests for standalone validate_target_scope() function (blocker 36)"""

    def test_allowlist_mode_allows_matching_target(self):
        """allowlist mode allows target that matches allowed_patterns"""
        result = validate_target_scope(
            target="https://example.com/api",
            mode="allowlist",
            allowed_targets=["*example.com*"],
        )
        assert result is True

    def test_allowlist_mode_blocks_mismatched_target(self):
        """allowlist mode blocks target that doesn't match allowed_patterns"""
        result = validate_target_scope(
            target="https://evil.com/api",
            mode="allowlist",
            allowed_targets=["*example.com*"],
        )
        assert result is False

    def test_allowlist_mode_without_allowed_targets_blocks_all(self):
        """allowlist mode with no allowed_targets blocks all targets (fail-closed)"""
        result = validate_target_scope(
            target="https://anything.com",
            mode="allowlist",
            allowed_targets=[],
        )
        assert result is False

    def test_allowlist_mode_with_none_allowed_targets_blocks_all(self):
        """allowlist mode with None allowed_targets blocks all targets (fail-closed)"""
        result = validate_target_scope(
            target="https://anything.com",
            mode="allowlist",
            allowed_targets=None,
        )
        assert result is False

    def test_warn_mode_denies_mismatched_target(self):
        """F-01: legacy warn mode never authorizes an out-of-scope target"""
        result = validate_target_scope(
            target="https://evil.com",
            mode="warn",
            allowed_targets=["*example.com*"],
        )
        assert result is False

    def test_open_mode_denies_targets_outside_allowlist(self):
        """F-01: legacy open mode is parsed but still fail-closed"""
        result = validate_target_scope(
            target="https://anything.com",
            mode="open",
            allowed_targets=["*example.com*"],
        )
        assert result is False

    def test_blocked_targets_always_block(self):
        """blocked_targets are checked before mode — always block if matched"""
        result = validate_target_scope(
            target="https://malware.com",
            mode="open",
            allowed_targets=["*"],
            blocked_targets=["*malware*"],
        )
        assert result is False

    def test_blocked_targets_checked_in_allowlist_mode(self):
        """blocked targets block even in allowlist mode with matching allowed"""
        result = validate_target_scope(
            target="https://example.com/admin",
            mode="allowlist",
            allowed_targets=["*example.com*"],
            blocked_targets=["*example.com/admin*"],
        )
        assert result is False

    def test_empty_blocked_targets_does_not_block(self):
        """empty blocked_targets list should not block any target"""
        result = validate_target_scope(
            target="https://example.com",
            mode="allowlist",
            allowed_targets=["*example.com*"],
            blocked_targets=[],
        )
        assert result is True

    def test_legacy_authorized_scope_path_allows(self):
        """Explicit authorized_scope dict should use legacy ScopeValidator path"""
        result = validate_target_scope(
            target="https://staging.app.com/api",
            authorized_scope={"domains": ["staging.app.com"], "ipRanges": []},
        )
        assert result is True

    def test_legacy_authorized_scope_path_blocks(self):
        """Legacy ScopeValidator path should block out-of-scope targets"""
        result = validate_target_scope(
            target="https://production.app.com/api",
            authorized_scope={"domains": ["staging.app.com"], "ipRanges": []},
        )
        assert result is False

    def test_empty_authorized_scope_blocks_all(self, monkeypatch):
        """Empty authorized_scope dict blocks all targets (fail-closed by default)"""
        # "By default" has to be pinned: ARGUS_ALLOW_UNSCOPED is set in the
        # developer's .env, and inheriting it would test the opposite claim.
        monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)
        monkeypatch.delenv("ARGUS_SCOPE_MODE", raising=False)
        monkeypatch.delenv("ARGUS_ALLOWED_TARGETS", raising=False)
        result = validate_target_scope(
            target="https://anything.com",
            authorized_scope={},
        )
        assert result is False

    def test_unscoped_opt_in_does_not_reopen_an_explicitly_empty_scope(self, monkeypatch):
        """None means "no scope supplied"; {} means deny-all and must stay denied."""
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        result = validate_target_scope(
            target="https://anything.com",
            authorized_scope={},
        )
        assert result is False

    def test_unscoped_opt_in_does_not_reopen_an_empty_published_scope(self, monkeypatch):
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        monkeypatch.delenv("ARGUS_SCOPE_MODE", raising=False)
        monkeypatch.delenv("ARGUS_ALLOWED_TARGETS", raising=False)
        monkeypatch.setattr(
            "tools.scope_validator.process_scope", lambda _id: {"domains": [], "ipRanges": []}
        )

        assert validate_target_scope("https://anything.com", engagement_id="eng-empty") is False

    def test_an_authoritative_allowlist_mode_with_no_entries_is_deny_all(self, monkeypatch):
        """ARGUS_SCOPE_MODE=allowlist with no entries is a scope decision, not absence."""
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        monkeypatch.delenv("ARGUS_ALLOWED_TARGETS", raising=False)
        monkeypatch.setattr("tools.scope_validator.process_scope", lambda _id: None)

        assert validate_target_scope("https://anything.com", engagement_id="eng-allowlist") is False

    def test_unscoped_opt_in_accepts_a_valid_target_when_no_scope_exists(self, monkeypatch):
        """The opt-in still works for its documented purpose: no scope at all."""
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        monkeypatch.delenv("ARGUS_SCOPE_MODE", raising=False)
        monkeypatch.delenv("ARGUS_ALLOWED_TARGETS", raising=False)
        monkeypatch.setattr("tools.scope_validator.process_scope", lambda _id: None)

        assert validate_target_scope("https://lab.example.com/api", engagement_id="eng-none") is True

    def test_unscoped_opt_in_never_bypasses_target_parsing(self, monkeypatch):
        """The opt-in authorizes an absent scope, not a malformed target."""
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        monkeypatch.delenv("ARGUS_SCOPE_MODE", raising=False)
        monkeypatch.delenv("ARGUS_ALLOWED_TARGETS", raising=False)
        monkeypatch.setattr("tools.scope_validator.process_scope", lambda _id: None)

        assert validate_target_scope("example.com/path", engagement_id="eng-none") is False
        assert authorize_target("example.com/path", "eng-none").authorized is False

    def test_unscoped_opt_in_never_bypasses_blocked_targets(self, monkeypatch):
        """Blocked patterns are checked before the opt-in can allow the target."""
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        monkeypatch.delenv("ARGUS_SCOPE_MODE", raising=False)
        monkeypatch.delenv("ARGUS_ALLOWED_TARGETS", raising=False)
        monkeypatch.setattr("tools.scope_validator.process_scope", lambda _id: None)

        assert validate_target_scope(
            "https://evil.example/api",
            engagement_id="eng-none",
            blocked_targets=["*evil.example*"],
        ) is False

    def test_glob_pattern_matching_in_allowed(self):
        """Glob patterns in allowed_targets should match correctly"""
        result = validate_target_scope(
            target="https://sub.example.com",
            mode="allowlist",
            allowed_targets=["*example.com", "*example.org"],
        )
        assert result is True

        result = validate_target_scope(
            target="https://other.com",
            mode="allowlist",
            allowed_targets=["*example.com", "*example.org"],
        )
        assert result is False

    def test_combined_blocked_overrides_allowed(self):
        """blocked_targets should override allowed_targets when both match"""
        result = validate_target_scope(
            target="https://example.com/admin",
            mode="allowlist",
            allowed_targets=["*example.com*"],
            blocked_targets=["*admin*"],
        )
        assert result is False

    def test_blocked_checked_before_mode_even_in_open(self):
        """blocked_targets checked before mode, even in open mode"""
        result = validate_target_scope(
            target="https://evil.com",
            mode="open",
            blocked_targets=["*evil*"],
        )
        assert result is False

    def test_different_url_schemes_match_glob(self):
        """Target with different URL schemes should match glob patterns"""
        result = validate_target_scope(
            target="http://example.com",
            mode="allowlist",
            allowed_targets=["*example.com*"],
        )
        assert result is True

        result = validate_target_scope(
            target="https://example.com",
            mode="allowlist",
            allowed_targets=["*example.com*"],
        )
        assert result is True

        result = validate_target_scope(
            target="ftp://example.com",
            mode="allowlist",
            allowed_targets=["*example.com*"],
        )
        assert result is True

    def test_target_with_query_params_matches(self):
        """Target with query parameters should still match glob"""
        result = validate_target_scope(
            target="https://example.com/page?foo=bar&baz=qux",
            mode="allowlist",
            allowed_targets=["*example.com*"],
        )
        assert result is True

    def test_target_with_fragment_matches(self):
        """Target with fragment should still match glob"""
        result = validate_target_scope(
            target="https://example.com/page#section",
            mode="allowlist",
            allowed_targets=["*example.com*"],
        )
        assert result is True

    def test_legacy_authorized_scope_with_engagement_id(self):
        """Legacy ScopeValidator path works with engagement_id"""
        result = validate_target_scope(
            target="https://staging.app.com/api",
            engagement_id="eng-test-456",
            authorized_scope={"domains": ["staging.app.com"], "ipRanges": []},
        )
        assert result is True


class TestIsInternalAddress:
    """Tests for ScopeValidator.is_internal_address() — SSRF prevention."""

    def test_blocks_cloud_metadata_aws(self):
        assert ScopeValidator.is_internal_address("169.254.169.254") is True

    def test_blocks_cloud_metadata_gcp(self):
        assert ScopeValidator.is_internal_address("metadata.google.internal") is True

    def test_blocks_cloud_metadata_alibaba(self):
        assert ScopeValidator.is_internal_address("100.100.100.200") is True

    def test_blocks_loopback_localhost(self):
        assert ScopeValidator.is_internal_address("localhost") is True

    def test_blocks_loopback_ipv4(self):
        assert ScopeValidator.is_internal_address("127.0.0.1") is True

    def test_blocks_private_ip_10_dot(self):
        assert ScopeValidator.is_internal_address("10.0.0.1") is True

    def test_blocks_private_ip_172_dot(self):
        assert ScopeValidator.is_internal_address("172.16.0.1") is True

    def test_blocks_private_ip_192_168(self):
        assert ScopeValidator.is_internal_address("192.168.1.1") is True

    def test_blocks_link_local(self):
        assert ScopeValidator.is_internal_address("169.254.1.1") is True

    def test_blocks_multicast(self):
        assert ScopeValidator.is_internal_address("224.0.0.1") is True

    def test_allows_public_ip(self):
        assert ScopeValidator.is_internal_address("93.184.216.34") is False

    def test_allows_public_hostname(self):
        assert ScopeValidator.is_internal_address("example.com") is False

    def test_allows_empty_string(self):
        assert ScopeValidator.is_internal_address("") is False


class TestValidateUrlScheme:
    """Tests for ScopeValidator.validate_url_scheme()."""

    def test_allows_https(self):
        assert ScopeValidator.validate_url_scheme("https://example.com") == "https://example.com"

    def test_allows_http(self):
        assert ScopeValidator.validate_url_scheme("http://example.com") == "http://example.com"

    def test_raises_on_file_url(self):
        with pytest.raises(ValueError, match="Blocked non-HTTP URL"):
            ScopeValidator.validate_url_scheme("file:///etc/passwd")

    def test_raises_on_ftp(self):
        with pytest.raises(ValueError, match="Blocked non-HTTP URL"):
            ScopeValidator.validate_url_scheme("ftp://example.com")

    def test_raises_on_empty(self):
        with pytest.raises(ValueError, match="Blocked non-HTTP URL"):
            ScopeValidator.validate_url_scheme("")


class TestValidateSafeTarget:
    """Tests for ScopeValidator.validate_safe_target() — combined SSRF + scope."""

    def test_allows_public_target_in_scope(self):
        validator = ScopeValidator(
            "eng-123", {"domains": ["example.com"], "ipRanges": []}
        )
        assert validator.validate_safe_target("https://example.com/api")

    def test_blocks_ssrf_target_even_if_in_scope(self):
        validator = ScopeValidator(
            "eng-123", {"domains": ["*"], "ipRanges": []}
        )
        with pytest.raises(ScopeViolationError, match="internal or cloud-metadata"):
            validator.validate_safe_target("http://169.254.169.254")

    def test_blocks_out_of_scope_target(self):
        validator = ScopeValidator(
            "eng-123", {"domains": ["example.com"], "ipRanges": []}
        )
        with pytest.raises(ScopeViolationError, match="not in authorized scope"):
            validator.validate_safe_target("https://evil.com")

    def test_is_safe_target_returns_boolean(self):
        validator = ScopeValidator(
            "eng-123", {"domains": ["example.com"], "ipRanges": []}
        )
        assert validator.is_safe_target("https://example.com/api") is True
        assert validator.is_safe_target("https://evil.com") is False
        assert validator.is_safe_target("http://169.254.169.254") is False


class TestCheckBlocked:
    """Tests for _check_blocked helper"""

    def test_matches_blocked_pattern(self):
        from tools.scope_validator import _check_blocked
        assert _check_blocked("https://evil.com", ["*evil*"]) is True

    def test_no_match_returns_false(self):
        from tools.scope_validator import _check_blocked
        assert _check_blocked("https://good.com", ["*evil*"]) is False

    def test_none_blocked_list_returns_false(self):
        from tools.scope_validator import _check_blocked
        assert _check_blocked("https://example.com", None) is False

    def test_empty_blocked_list_returns_false(self):
        from tools.scope_validator import _check_blocked
        assert _check_blocked("https://example.com", []) is False

    def test_exact_match_in_blocked_list(self):
        from tools.scope_validator import _check_blocked
        assert _check_blocked("https://example.com/admin", ["*admin*"]) is True


class TestCheckAllowed:
    """Tests for _check_allowed helper"""

    def test_matching_target_returns_true(self):
        from tools.scope_validator import _check_allowed
        result = _check_allowed("https://example.com", ["*example.com*"], "allowlist")
        assert result is True

    def test_no_allowed_targets_in_allowlist_returns_false(self):
        from tools.scope_validator import _check_allowed
        result = _check_allowed("https://example.com", [], "allowlist")
        assert result is False

    def test_no_allowed_targets_in_warn_returns_false(self):
        from tools.scope_validator import _check_allowed
        result = _check_allowed("https://example.com", [], "warn")
        assert result is False

    def test_non_matching_target_in_allowlist_returns_false(self):
        from tools.scope_validator import _check_allowed
        result = _check_allowed("https://evil.com", ["*example.com*"], "allowlist")
        assert result is False

    def test_non_matching_target_in_warn_returns_false(self):
        from tools.scope_validator import _check_allowed
        result = _check_allowed("https://evil.com", ["*example.com*"], "warn")
        assert result is False

    def test_none_allowed_targets_in_allowlist_returns_false(self):
        from tools.scope_validator import _check_allowed
        result = _check_allowed("https://example.com", None, "allowlist")
        assert result is False

    def test_none_allowed_targets_in_warn_returns_false(self):
        from tools.scope_validator import _check_allowed
        result = _check_allowed("https://example.com", None, "warn")
        assert result is False


class TestEnvironmentScopeFallback:
    """A TUI engagement has no PostgreSQL scope row.

    The worker used to see "no scope" for those runs and reject every target,
    which is why the Gate A harness had to set ARGUS_ALLOW_UNSCOPED=1. The
    operator's declared allowlist is a real scope and must be enforced.
    """

    def test_declared_allowlist_is_enforced(self, monkeypatch):
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "127.0.0.1,lab.example.com")
        monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)

        validator = ScopeValidator("ENG-mwi09f2p-0", None)

        assert validator.validate_target("http://127.0.0.1:18080/api/data/10")
        assert validator.validate_target("https://lab.example.com/login")
        with pytest.raises(ScopeViolationError):
            validator.validate_target("https://sentinel.argus.invalid/do-not-scan")

    def test_wildcard_entries_are_honored(self, monkeypatch):
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "*.lab.example")
        monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)

        validator = ScopeValidator("ENG-1", {})

        assert validator.validate_target("https://api.lab.example/v1")
        with pytest.raises(ScopeViolationError):
            validator.validate_target("https://other.example")

    def test_no_declared_scope_stays_fail_closed(self, monkeypatch):
        monkeypatch.delenv("ARGUS_SCOPE_MODE", raising=False)
        monkeypatch.delenv("ARGUS_ALLOWED_TARGETS", raising=False)
        monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)

        validator = ScopeValidator("ENG-2", None)

        with pytest.raises(ScopeViolationError):
            validator.validate_target("https://lab.example")
