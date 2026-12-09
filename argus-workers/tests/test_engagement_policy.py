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


class TestTargetAllowlistNarrowing:
    """A policy allowlist narrows scope; it never replaces it."""

    def test_broader_engagement_scope_cannot_override_a_narrower_policy(self):
        policy = EngagementPolicy.from_dict(
            _document(targets={"authorized_domains": ["only.example.com"]})
        )
        # The scope validator may authorize the whole engagement; the policy
        # decides whether this particular host is part of it.
        assert policy.check_target("only.example.com").allowed is True
        assert policy.check_target("other.example.com").allowed is False
        decision = policy.check_target("other.example.com")
        assert decision.rule == "target.not_in_policy_allowlist"

    def test_policy_ip_allowlist_narrows(self):
        policy = EngagementPolicy.from_dict(
            _document(targets={"authorized_ip_ranges": ["192.0.2.0/24"]})
        )
        assert policy.check_target("192.0.2.10").allowed is True
        assert policy.check_target("198.51.100.7").allowed is False

    def test_excluded_domain_is_refused(self):
        policy = EngagementPolicy.from_dict(
            _document(targets={"excluded_domains": ["blocked.example.com"]})
        )
        assert policy.check_target("blocked.example.com").allowed is False

    def test_excluded_ip_is_refused(self):
        policy = EngagementPolicy.from_dict(
            _document(targets={"excluded_ip_ranges": ["203.0.113.0/24"]})
        )
        assert policy.check_target("203.0.113.9").allowed is False

    def test_bare_host_cannot_evade_an_explicit_port_restriction(self):
        policy = EngagementPolicy.from_dict(_document(targets={"ports": [443]}))
        decision = policy.check_target("app.example.com")  # no port, no scheme
        assert decision.allowed is False
        assert decision.rule == "target.port_unknown"

    def test_default_scheme_port_satisfies_the_restriction(self):
        policy = EngagementPolicy.from_dict(_document(targets={"ports": [443]}))
        # A normal https URL has no explicit port but is port 443.
        assert policy.check_target("app.example.com", port=None, scheme="https").allowed is True
        assert policy.check_target("app.example.com", port=None, scheme="http").allowed is False

    def test_no_policy_allowlist_leaves_authorization_unchanged(self):
        policy = EngagementPolicy.from_dict({"schema_version": POLICY_SCHEMA_VERSION})
        assert policy.check_target("anything.example.org").allowed is True
        assert policy.check_target("anything.example.org", port=8443).allowed is True

    def test_no_dns_resolution_permits_only_ip_literals(self):
        policy = EngagementPolicy.from_dict(_document(targets={"allow_dns_resolution": False}))
        assert policy.check_target("192.0.2.5").allowed is True
        assert policy.check_target("app.example.com").allowed is False


class TestPermittedMethodAllowlist:
    """A permitted-method allowlist must reach the tool decision."""

    def test_tool_outside_the_permitted_categories_is_refused(self):
        policy = EngagementPolicy.from_dict(_document(permitted_methods=["reconnaissance"]))
        decision = policy.check_tool("nuclei")  # authored phase: scanning
        assert decision.allowed is False
        assert decision.rule == "method.not_permitted"

    def test_tool_inside_the_permitted_categories_is_allowed(self):
        policy = EngagementPolicy.from_dict(_document(permitted_methods=["vulnerability_scanning"]))
        assert policy.check_tool("nuclei").allowed is True

    def test_unknown_tool_is_not_treated_as_permitted_under_an_allowlist(self):
        policy = EngagementPolicy.from_dict(_document(permitted_methods=["reconnaissance"]))
        decision = policy.check_tool("a_tool_the_registry_does_not_know")
        # A method allowlist cannot treat an unclassified tool as permitted: the
        # registry records no category, so there is no evidence it is allowed.
        assert decision.allowed is False
        assert decision.rule == "method.unmapped_tool"

    def test_unknown_tool_is_left_alone_under_a_prohibition_only_policy(self):
        policy = EngagementPolicy.from_dict(_document(prohibited_methods=["denial_of_service"]))
        # With no allowlist the policy only forbids categories it can name, and
        # the registry/approval/scope checks still decide.
        assert policy.check_tool("a_tool_the_registry_does_not_know").allowed is True

    def test_permitted_allowlist_and_prohibition_agree(self):
        # A tool can never be both permitted and prohibited (validation refuses
        # that), so the two rules are exercised where they can differ: the tool
        # is permitted by category but prohibited by the other category it holds.
        policy = EngagementPolicy.from_dict(
            _document(
                permitted_methods=["vulnerability_scanning", "reconnaissance"],
                prohibited_methods=["cloud_metadata_access"],
            )
        )
        decision = policy.check_tool("cloud_metadata_probe")
        assert decision.allowed is False
        assert decision.rule == "method.prohibited"


class TestAuthenticationExecution:
    def test_missing_required_authentication_is_refused(self):
        rule = AuthenticationRule(required=True, context="engagement-session")
        assert rule.check(None).allowed is False

    def test_wrong_context_is_refused(self):
        rule = AuthenticationRule(required=True, context="engagement-session")
        assert rule.check({"context": "other"}).allowed is False

    def test_expired_session_is_refused(self):
        rule = AuthenticationRule(required=True, requires_authenticated=True)
        decision = rule.check(
            {"authenticated": True, "expires_at": "2026-12-06T11:00:00+00:00"}, now=NOW
        )
        assert decision.allowed is False

    def test_over_age_session_is_refused_without_any_expires_at(self):
        # The maximum session age used to be checked only inside the expires_at
        # branch, so a session with no expiry escaped it.
        rule = AuthenticationRule(required=True, requires_authenticated=True, max_session_minutes=60)
        decision = rule.check(
            {"authenticated": True, "started_at": "2026-12-06T09:00:00+00:00"}, now=NOW
        )
        assert decision.allowed is False
        assert decision.rule == "authentication.expired"

    def test_session_without_a_start_time_cannot_prove_its_age(self):
        rule = AuthenticationRule(required=True, requires_authenticated=True, max_session_minutes=60)
        decision = rule.check({"authenticated": True}, now=NOW)
        assert decision.allowed is False

    def test_existing_sessions_still_work_when_authentication_is_not_required(self):
        assert AuthenticationRule().check({"context": "any"}).allowed is True
        assert AuthenticationRule().check(None).allowed is True


class TestResolutionFailClosed:
    def test_explicitly_empty_document_does_not_fall_back_to_the_scope(self):
        resolved = _resolve({}, {"domains": ["legacy.example.com"]})
        assert resolved.source == "invalid"
        assert resolved.authorized is False
        assert "empty" in resolved.error

    def test_empty_document_is_refused_by_the_contract(self):
        with pytest.raises(PolicyValidationError, match="empty"):
            EngagementPolicy.from_dict({})

    def test_unenforceable_restrictions_are_rejected_not_ignored(self):
        with pytest.raises(PolicyValidationError, match="not enforceable"):
            EngagementPolicy.from_dict(_document(data_handling={"storage_allowed": False}))
        with pytest.raises(PolicyValidationError, match="not enforceable"):
            EngagementPolicy.from_dict(_document(data_handling={"redaction_required": True}))

    def test_enforcement_report_states_what_is_unsupported(self):
        report = EngagementPolicy().enforcement_report()
        assert report["targets.authorized_domains"] == "enforced"
        assert report["evidence_retention"] == "enforced"
        assert report["data_handling.storage_allowed"] == "unsupported"

    def test_every_field_states_a_real_status_and_its_limit(self):
        """The report is only useful if it cannot quietly overstate itself.

        An ``enforced`` field must name the seam that enforces it; a ``partial``
        or ``unsupported`` field must say what it does not cover, so a reader
        cannot mistake it for a global guarantee.
        """
        detail = EngagementPolicy().enforcement_detail()
        assert detail, "the enforcement register must not be empty"
        allowed = {"enforced", "partial", "unsupported"}
        for field, entry in detail.items():
            assert entry["status"] in allowed, (field, entry["status"])
            assert entry.get("note", "").strip(), f"{field} has no stated limit"
            if entry["status"] == "enforced":
                assert entry["enforced"].strip(), f"{field} names no enforcing seam"
            if entry["status"] == "unsupported":
                assert entry["enforced"].strip() == "", (
                    f"{field} is unsupported but names a seam"
                )

    def test_the_partial_fields_are_exactly_the_known_limits(self):
        """Guard against a partial field being promoted without new enforcement.

        If one of these moves to ``enforced``, the seam that makes it global has
        to exist first; this test is the reminder to say so.
        """
        report = EngagementPolicy().enforcement_report()
        assert {field for field, status in report.items() if status == "partial"} == {
            "targets.allow_redirects",
            "rate_limits.requests_per_second",
            "data_handling.external_transmission_allowed",
        }
        assert {field for field, status in report.items() if status == "unsupported"} == {
            "rate_limits.max_requests_per_engagement",
            "data_handling.prohibited_data_classes",
            "data_handling.storage_allowed",
            "data_handling.reporting_allowed",
            "data_handling.redaction_required",
        }


class TestTargetProtocolAndAllowlistPresence:
    def test_bare_host_cannot_evade_a_protocol_restriction(self):
        policy = EngagementPolicy.from_dict(_document(targets={"protocols": ["https"]}))
        decision = policy.check_target("app.example.com")  # no scheme at all
        assert decision.allowed is False
        assert decision.rule == "target.protocol_unknown"

    def test_matching_protocol_still_passes(self):
        policy = EngagementPolicy.from_dict(_document(targets={"protocols": ["https"]}))
        assert policy.check_target("app.example.com", scheme="https", port=443).allowed is True

    def test_omitted_allowlist_is_not_a_restriction(self):
        policy = EngagementPolicy.from_dict({"schema_version": POLICY_SCHEMA_VERSION})
        assert policy.targets_allowlist_supplied is False
        assert policy.check_target("anything.example.org").allowed is True

    def test_explicitly_empty_allowlist_authorizes_nothing(self):
        policy = EngagementPolicy.from_dict(
            _document(targets={"authorized_domains": [], "authorized_ip_ranges": []})
        )
        assert policy.targets_allowlist_supplied is True
        decision = policy.check_target("app.example.com")
        assert decision.allowed is False
        assert decision.rule == "target.empty_policy_allowlist"

    def test_allowlist_presence_survives_a_round_trip(self):
        policy = EngagementPolicy.from_dict(
            _document(targets={"authorized_domains": [], "authorized_ip_ranges": []})
        )
        assert EngagementPolicy.from_dict(policy.to_dict()) == policy

    def test_sub_one_rate_limit_is_refused_not_rounded(self):
        with pytest.raises(PolicyValidationError, match="whole number"):
            RateLimits.from_dict({"requests_per_second": 0.5})

    def test_fractional_rate_limit_is_refused_not_truncated(self):
        # The sliding-window limiter compares a count against int(effective_rps),
        # so 1.5 would silently act as 1 while the document claimed 1.5.
        with pytest.raises(PolicyValidationError, match="whole number"):
            RateLimits.from_dict({"requests_per_second": 1.5})

    def test_whole_number_rate_limit_is_accepted(self):
        assert RateLimits.from_dict({"requests_per_second": 1}).requests_per_second == 1.0


def test_per_engagement_budget_is_not_reported_as_enforced():
    """A declared cap with no counter must stay visibly unsupported."""
    from runtime.engagement_policy import ENFORCEMENT

    report = EngagementPolicy().enforcement_report()
    assert report["rate_limits.max_requests_per_engagement"] == "unsupported"
    entry = ENFORCEMENT["rate_limits.max_requests_per_engagement"]
    assert entry["enforced"] == ""
    assert "not enforced" in entry["note"]
