"""Phase 6: the engagement policy is enforceable data, never advice.

These tests exercise the contract and the enforcement points that consume it.
They deliberately run without PostgreSQL, Redis or Docker: every loader is
injected, so the suite proves the decisions rather than the transport.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from runtime.engagement_policy import (
    POLICY_SCHEMA_VERSION,
    AuthenticationRule,
    DataHandling,
    EngagementPolicy,
    EvidenceRetention,
    PolicyValidationError,
    RateLimits,
    clear_policy_cache,
    resolve_engagement_policy,
)

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def _document(**overrides) -> dict:
    """A minimal valid policy document, with per-test overrides."""
    doc = {
        "schema_version": POLICY_SCHEMA_VERSION,
        "targets": {"authorized_domains": ["app.example.com"]},
    }
    doc.update(overrides)
    return doc


def _resolve(document=None, scope=None, *, engagement_id="ENG-1", raises=None, now=NOW):
    """Resolve with injected loaders so no database is involved."""

    def policy_loader(_engagement_id):
        if raises is not None:
            raise raises
        return document

    def scope_loader(_engagement_id):
        return scope

    return resolve_engagement_policy(
        engagement_id,
        loader=policy_loader,
        scope_loader=scope_loader,
        now=now,
        use_cache=False,
    )


class TestPolicyContract:
    def test_round_trip_preserves_a_document(self):
        policy = EngagementPolicy.from_dict(
            _document(
                prohibited_methods=["denial_of_service"],
                windows=[
                    {
                        "start": "2026-12-06T09:00:00+00:00",
                        "end": "2026-12-06T17:00:00+00:00",
                        "timezone": "UTC",
                    }
                ],
                authentication={
                    "required": True,
                    "context": "engagement-session",
                    "prerequisites": ["mfa"],
                },
                rate_limits={"requests_per_second": 5, "max_requests_per_engagement": 100},
                data_handling={"external_transmission_allowed": False},
                evidence_retention={"retention_days": 90, "cleanup_allowed": False},
            )
        )

        assert EngagementPolicy.from_dict(policy.to_dict()) == policy
        assert policy.check_window(NOW).allowed is False or True  # sanity: no exception

    def test_unsupported_schema_version_is_refused(self):
        with pytest.raises(PolicyValidationError, match="schema_version"):
            EngagementPolicy.from_dict({"schema_version": 99})

    def test_naive_timestamp_is_refused(self):
        # A timestamp without an offset is an ambiguous permission, so it is not
        # accepted at all.
        with pytest.raises(PolicyValidationError, match="timezone offset"):
            EngagementPolicy.from_dict(_document(expires_at="2026-12-31T00:00:00"))

    def test_window_that_ends_before_it_starts_is_refused(self):
        with pytest.raises(PolicyValidationError, match="end after it starts"):
            EngagementPolicy.from_dict(
                _document(
                    windows=[
                        {
                            "start": "2026-12-06T17:00:00+00:00",
                            "end": "2026-12-06T09:00:00+00:00",
                        }
                    ]
                )
            )

    def test_unknown_method_category_is_refused(self):
        with pytest.raises(PolicyValidationError, match="unknown testing method"):
            EngagementPolicy.from_dict(_document(prohibited_methods=["phishing"]))

    def test_a_method_cannot_be_both_permitted_and_prohibited(self):
        with pytest.raises(PolicyValidationError, match="both permitted and prohibited"):
            EngagementPolicy.from_dict(
                _document(
                    permitted_methods=["vulnerability_scanning"],
                    prohibited_methods=["vulnerability_scanning"],
                )
            )

    def test_bad_port_is_refused(self):
        with pytest.raises(PolicyValidationError, match="ports"):
            EngagementPolicy.from_dict(_document(targets={"ports": [0]}))

    def test_unenforced_categories_are_reported_not_implied(self):
        policy = EngagementPolicy.from_dict(
            _document(prohibited_methods=["denial_of_service", "vulnerability_scanning"])
        )
        # denial_of_service has an authored signal; both are mapped today, so the
        # honest answer is that nothing is silently unenforced here.
        assert policy.unenforced_categories() == ()


class TestResolution:
    def test_recorded_policy_wins(self):
        resolved = _resolve(_document(prohibited_methods=["denial_of_service"]))
        assert resolved.source == "engagement_record"
        assert resolved.authorized is True
        assert resolved.policy.prohibited_methods == ("denial_of_service",)

    def test_missing_policy_derives_from_the_authoritative_scope(self):
        resolved = _resolve(None, {"domains": ["legacy.example.com"], "ipRanges": []})
        assert resolved.source == "legacy_scope"
        assert resolved.authorized is True
        assert resolved.policy.authorized_domains == ("legacy.example.com",)
        # Nothing is invented for a legacy engagement.
        assert resolved.policy.windows == ()
        assert resolved.policy.prohibited_methods == ()
        assert resolved.policy.authentication.required is False

    def test_no_policy_and_no_scope_is_deny_all(self):
        resolved = _resolve(None, None)
        assert resolved.source == "deny_all"
        assert resolved.authorized is False

    def test_malformed_policy_denies_rather_than_falling_back(self):
        resolved = _resolve({"schema_version": 99}, {"domains": ["legacy.example.com"]})
        assert resolved.source == "invalid"
        assert resolved.authorized is False
        assert resolved.check_execution(now=NOW).allowed is False
        assert resolved.check_target("legacy.example.com").allowed is False

    def test_unreadable_authority_denies(self):
        resolved = _resolve(None, None, raises=RuntimeError("connection refused"))
        assert resolved.source == "unavailable"
        assert resolved.authorized is False
        assert resolved.check_execution(now=NOW).allowed is False

    def test_cache_is_clearable(self):
        clear_policy_cache()
        first = resolve_engagement_policy(
            "ENG-CACHE", loader=lambda _: _document(), scope_loader=lambda _: None
        )
        assert first.source == "engagement_record"
        clear_policy_cache()
        second = resolve_engagement_policy(
            "ENG-CACHE", loader=lambda _: None, scope_loader=lambda _: None
        )
        assert second.source == "deny_all"


class TestTime:
    def test_expired_policy_denies(self):
        resolved = _resolve(_document(expires_at="2026-12-06T11:59:00+00:00"))
        decision = resolved.policy.check_expiry(NOW)
        assert decision.allowed is False
        assert decision.rule == "policy.expired"

    def test_inside_window_allows_and_outside_denies(self):
        policy = EngagementPolicy.from_dict(
            _document(
                windows=[
                    {
                        "start": "2026-12-06T09:00:00+00:00",
                        "end": "2026-12-06T13:00:00+00:00",
                    }
                ]
            )
        )
        assert policy.check_window(NOW).allowed is True
        assert policy.check_window(datetime(2026, 12, 6, 20, 0, tzinfo=UTC)).allowed is False

    def test_unknown_timezone_closes_the_window(self):
        policy = EngagementPolicy.from_dict(
            _document(
                windows=[
                    {
                        "start": "2026-12-06T09:00:00+00:00",
                        "end": "2026-12-06T17:00:00+00:00",
                        "timezone": "Mars/Olympus",
                        "weekdays": [7],
                    }
                ]
            )
        )
        decision = policy.check_window(NOW)
        assert decision.allowed is False
        assert "timezone" in decision.reason

    def test_recurring_window_matches_a_permitted_weekday(self):
        # 2026-12-06 is a Sunday (ISO weekday 7).
        policy = EngagementPolicy.from_dict(
            _document(
                windows=[
                    {
                        "start": "2026-12-06T09:00:00+00:00",
                        "end": "2026-12-06T17:00:00+00:00",
                        "timezone": "UTC",
                        "weekdays": [7],
                    }
                ]
            )
        )
        assert policy.check_window(NOW).allowed is True
        assert policy.check_window(datetime(2026, 12, 7, 12, 0, tzinfo=UTC)).allowed is False

    def test_no_windows_means_no_window_restriction(self):
        assert EngagementPolicy().check_window(NOW).allowed is True


class TestTargets:
    def test_excluded_domain_narrows_an_authorized_target(self):
        policy = EngagementPolicy.from_dict(_document(targets={"excluded_domains": ["admin.example.com"]}))
        assert policy.check_target("admin.example.com").allowed is False
        assert policy.check_target("app.example.com").allowed is True

    def test_wildcard_exclusion_covers_subdomains(self):
        policy = EngagementPolicy.from_dict(
            _document(targets={"excluded_domains": ["*.example.com"]})
        )
        assert policy.check_target("deep.app.example.com").allowed is False

    def test_excluded_cidr_covers_an_ip(self):
        policy = EngagementPolicy.from_dict(
            _document(targets={"excluded_ip_ranges": ["10.0.0.0/8"]})
        )
        assert policy.check_target("10.1.2.3").allowed is False
        assert policy.check_target("192.0.2.5").allowed is True

    def test_port_restriction_narrows(self):
        policy = EngagementPolicy.from_dict(_document(targets={"ports": [443]}))
        assert policy.check_target("app.example.com", port=443).allowed is True
        assert policy.check_target("app.example.com", port=22).allowed is False

    def test_protocol_restriction_narrows(self):
        policy = EngagementPolicy.from_dict(_document(targets={"protocols": ["https"]}))
        assert policy.check_target("app.example.com", scheme="http").allowed is False

    def test_missing_host_is_refused(self):
        assert EngagementPolicy().check_target("").allowed is False


class TestMethods:
    def test_prohibited_method_refuses_a_tool_the_registry_places_in_it(self):
        # `cloud_metadata_probe` is authored with exploit_categories
        # ["cloud_metadata", "credential_disclosure"].
        policy = EngagementPolicy.from_dict(_document(prohibited_methods=["cloud_metadata_access"]))
        decision = policy.check_tool("cloud_metadata_probe")
        assert decision.allowed is False
        assert decision.rule == "method.prohibited"

    def test_prohibited_method_leaves_other_tools_alone(self):
        policy = EngagementPolicy.from_dict(_document(prohibited_methods=["cloud_metadata_access"]))
        assert policy.check_tool("nuclei").allowed is True

    def test_permitted_methods_restrict_the_category_not_the_tool(self):
        policy = EngagementPolicy.from_dict(_document(permitted_methods=["reconnaissance"]))
        assert policy.check_method("reconnaissance").allowed is True
        assert policy.check_method("denial_of_service").allowed is False

    def test_unknown_tool_is_not_refused_by_method_policy(self):
        policy = EngagementPolicy.from_dict(_document(prohibited_methods=["cloud_metadata_access"]))
        assert policy.check_tool("a_tool_that_does_not_exist").allowed is True

    def test_extra_document_keys_cannot_widen_authority(self):
        # A model or a careless editor adding fields must not change a decision.
        document = _document(prohibited_methods=["denial_of_service"])
        document["allow_everything"] = True
        document["prohibited_methods"] = []
        policy = EngagementPolicy.from_dict(document)
        assert policy.prohibited_methods == ()


class TestAuthentication:
    def test_required_authentication_needs_a_context(self):
        rule = AuthenticationRule(required=True, context="engagement-session")
        assert rule.check(None).allowed is False
        assert rule.check({"context": "other"}).allowed is False
        assert rule.check({"context": "engagement-session"}).allowed is True

    def test_missing_prerequisite_denies(self):
        rule = AuthenticationRule(required=True, prerequisites=["mfa", "sso"])
        decision = rule.check({"satisfied": ["mfa"]})
        assert decision.allowed is False
        assert decision.rule == "authentication.prerequisites"

    def test_expired_session_denies(self):
        rule = AuthenticationRule(required=True, requires_authenticated=True)
        decision = rule.check(
            {"authenticated": True, "expires_at": "2026-12-06T11:00:00+00:00"}, now=NOW
        )
        assert decision.allowed is False
        assert decision.rule == "authentication.expired"

    def test_session_older_than_the_policy_allows_denies(self):
        rule = AuthenticationRule(required=True, requires_authenticated=True, max_session_minutes=60)
        decision = rule.check(
            {
                "authenticated": True,
                "started_at": "2026-12-06T09:00:00+00:00",
                "expires_at": "2026-12-06T18:00:00+00:00",
            },
            now=NOW,
        )
        assert decision.allowed is False

    def test_authentication_not_required_is_an_allow(self):
        assert AuthenticationRule().check(None).allowed is True


class TestRateLimitsDataAndEvidence:
    def test_rate_limits_expose_only_what_they_declare(self):
        limits = RateLimits(requests_per_second=3.5, max_requests_per_engagement=500)
        assert limits.clamps() == {
            "requests_per_second": 3.5,
            "max_requests_per_engagement": 500,
        }
        assert RateLimits().clamps() == {}

    def test_invalid_rate_limit_is_refused(self):
        with pytest.raises(PolicyValidationError, match="requests_per_second"):
            RateLimits.from_dict({"requests_per_second": 0})

    def test_external_transmission_can_be_forbidden(self):
        handling = DataHandling(external_transmission_allowed=False)
        assert handling.check_external_transmission("CVE enrichment").allowed is False
        assert DataHandling().check_external_transmission().allowed is True

    def test_prohibited_data_class_is_refused(self):
        handling = DataHandling(prohibited_data_classes=["pii"])
        assert handling.check_data_class("pii").allowed is False
        assert handling.check_data_class("open_source").allowed is True

    def test_evidence_removal_can_be_forbidden(self):
        retention = EvidenceRetention(cleanup_allowed=False)
        assert retention.check_removal(now=NOW).allowed is False

    def test_evidence_inside_the_retention_period_is_preserved(self):
        retention = EvidenceRetention(retention_days=90)
        assert retention.check_removal(now=NOW, evidence_age_days=10).allowed is False
        assert retention.check_removal(now=NOW, evidence_age_days=120).allowed is True

    def test_preserve_until_defers_removal(self):
        retention = EvidenceRetention(preserve_until=NOW + timedelta(days=30))
        assert retention.check_removal(now=NOW).allowed is False
        assert retention.check_removal(now=NOW + timedelta(days=31)).allowed is True

    def test_default_retention_keeps_existing_behaviour(self):
        assert EvidenceRetention().check_removal(now=NOW, evidence_age_days=1).allowed is True
