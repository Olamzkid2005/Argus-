"""Shared egress authority and durable network audit: unit coverage.

These tests prove behavior, not existence: one DNS snapshot is used for both
validation and pinning, every resolved address is validated, a hostname grant
does not require its public IPs to be allowlisted, audit identities are
distinct per attempt, and a journal failure is a refusal rather than a silent
allow.
"""

from __future__ import annotations

import socket

import pytest

from agent.continuity_repository import (
    NETWORK_REQUEST,
    SQLiteContinuityJournal,
)
from runtime.egress_audit import (
    AuditUnavailable,
    NetworkAuditRecorder,
    new_invocation_id,
    new_network_request_id,
    redact_exception_text,
    redact_url,
    unknown_destination,
)
from runtime.egress_authority import (
    EgressAuthority,
    EgressRequest,
    normalize_address,
    normalize_host,
    resolve_snapshot,
)

ENGAGEMENT = "eng-authority"


def _journal(tmp_path) -> SQLiteContinuityJournal:
    return SQLiteContinuityJournal(str(tmp_path / "continuity.db"))


def _resolver(*addresses):
    return lambda host, port, *a, **k: [
        (socket.AF_INET6 if ":" in address else socket.AF_INET, 1, 6, "", (address, port, 0, 0))
        if ":" in address
        else (socket.AF_INET, 1, 6, "", (address, port))
        for address in addresses
    ]


# --- authority --------------------------------------------------------------


def test_hostname_normalization_and_idna():
    assert normalize_host("Example.COM.") == "example.com"
    assert normalize_host("bücher.example") == "xn--bcher-kva.example"
    assert normalize_host("[::1]") == "::1"
    assert normalize_host("") == ""


def test_out_of_scope_hostname_is_rejected_before_dns():
    calls = []

    def resolver(*args, **kwargs):
        calls.append(args)
        return []

    authority = EgressAuthority(
        ENGAGEMENT,
        allowed_targets=["example.com"],
        resolver=resolver,
    )
    verdict = authority.evaluate(
        EgressRequest("evil.test", 443, "https", addresses=())
    )

    assert verdict.allowed is False
    assert calls == []  # never resolved


def test_one_snapshot_is_shared_by_validation_and_pinning():
    calls = []

    def resolver(host, port, *args, **kwargs):
        calls.append((host, port))
        return [(socket.AF_INET, 1, 6, "", ("93.184.216.34", port))]

    authority = EgressAuthority(
        ENGAGEMENT, allowed_targets=["example.com"], resolver=resolver
    )
    verdict = authority.evaluate(EgressRequest("example.com", 443, "https"))

    assert verdict.allowed is True, verdict.reason
    assert len(calls) == 1
    assert verdict.addresses == ("93.184.216.34",)
    assert verdict.candidate_address == "93.184.216.34"


def test_hostname_grant_authorizes_public_ips_without_an_ip_entry():
    authority = EgressAuthority(
        ENGAGEMENT,
        allowed_targets=["example.com"],
        resolver=_resolver("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"),
    )
    verdict = authority.evaluate(EgressRequest("example.com", 443, "https"))

    assert verdict.allowed is True, verdict.reason
    assert len(verdict.addresses) == 2


def test_mixed_public_private_resolution_is_rejected():
    authority = EgressAuthority(
        ENGAGEMENT,
        allowed_targets=["example.com"],
        resolver=_resolver("93.184.216.34", "10.0.0.5"),
    )
    verdict = authority.evaluate(EgressRequest("example.com", 443, "https"))

    assert verdict.allowed is False
    assert "10.0.0.5" in verdict.reason
    assert "loopback/private/link-local" in verdict.reason


def test_metadata_is_always_denied():
    authority = EgressAuthority(
        ENGAGEMENT,
        allowed_targets=["169.254.169.254"],
        resolver=_resolver("169.254.169.254"),
    )
    verdict = authority.evaluate(
        EgressRequest("169.254.169.254", 80, "http")
    )

    assert verdict.allowed is False
    assert "metadata" in verdict.reason


@pytest.mark.parametrize("address", ["127.0.0.1", "10.1.2.3", "169.254.10.1", "::1", "fe80::1"])
def test_internal_addresses_require_explicit_grant_and_opt_in(monkeypatch, address):
    authority = EgressAuthority(
        ENGAGEMENT, allowed_targets=["example.com"], resolver=_resolver(address)
    )
    monkeypatch.delenv("ARGUS_ALLOW_INTERNAL_TARGETS", raising=False)

    verdict = authority.evaluate(EgressRequest("example.com", 80, "http"))

    assert verdict.allowed is False
    assert normalize_address(address) in verdict.reason


def test_explicit_ip_grant_with_opt_in_permits_internal(monkeypatch):
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")
    authority = EgressAuthority(
        ENGAGEMENT,
        allowed_targets=["example.com", "127.0.0.1"],
        resolver=_resolver("127.0.0.1"),
    )

    verdict = authority.evaluate(EgressRequest("example.com", 8080, "http"))

    assert verdict.allowed is True, verdict.reason


def test_wrong_port_is_rejected():
    authority = EgressAuthority(
        ENGAGEMENT,
        allowed_targets=["https://example.com:8443"],
        resolver=_resolver("93.184.216.34"),
    )

    allowed = authority.evaluate(EgressRequest("example.com", 8443, "https"))
    wrong = authority.evaluate(EgressRequest("example.com", 443, "https"))

    assert allowed.allowed is True, allowed.reason
    assert wrong.allowed is False


def test_unsupported_scheme_is_rejected():
    authority = EgressAuthority(ENGAGEMENT, allowed_targets=["example.com"])
    verdict = authority.evaluate(EgressRequest("example.com", 21, "ftp"))

    assert verdict.allowed is False
    assert "scheme" in verdict.reason


def test_resolve_snapshot_deduplicates_and_ipv4_maps():
    def resolver(host, port, *a, **k):
        return [
            (socket.AF_INET, 1, 6, "", ("1.2.3.4", port)),
            (socket.AF_INET, 1, 6, "", ("1.2.3.4", port)),
            (socket.AF_INET6, 1, 6, "", ("::ffff:1.2.3.4", port, 0, 0)),
            (socket.AF_INET6, 1, 6, "", ("2001:db8::1", port, 0, 0)),
        ]

    assert resolve_snapshot("example.com", 80, resolver) == ("1.2.3.4", "2001:db8::1")


# --- audit recorder ---------------------------------------------------------


def test_invocation_and_network_identities_are_distinct():
    invocation = new_invocation_id()
    first = new_network_request_id()
    second = new_network_request_id()

    assert invocation != first
    assert first != second


def test_phase_validation_and_lifecycle(tmp_path):
    journal = _journal(tmp_path)
    recorder = NetworkAuditRecorder(
        ENGAGEMENT, action_id="action-1", tool="web_scanner", journal=journal
    )
    request_id = new_network_request_id()

    recorder.attempted(
        request_id, host="example.com", port=443, addresses=["93.184.216.34"]
    )
    recorder.decision(
        request_id,
        allowed=True,
        reason="authorized",
        host="example.com",
        port=443,
        addresses=["93.184.216.34"],
        candidate_address="93.184.216.34",
    )
    recorder.result(
        request_id,
        outcome="connected",
        peer_address="93.184.216.34",
        host="example.com",
        port=443,
    )

    events = [
        event
        for event in journal.events(ENGAGEMENT)
        if event.event_type == NETWORK_REQUEST
    ]
    assert [event.phase for event in events] == ["attempted", "allowed", "completed"]
    assert events[0].payload["network_request_id"] == request_id
    assert "decision" not in events[0].payload
    assert events[1].payload["decision"] == "allow"
    assert events[2].payload["peer_address"] == "93.184.216.34"
    assert events[2].payload["outcome"] == "connected"
    journal.close()


def test_phase_validation_rejects_contradictions():
    from agent.continuity_repository import _validate_network_request

    with pytest.raises(ValueError, match="allowed"):
        _validate_network_request(
            {"network_request_id": "r1", "host": "example.com", "port": 80, "decision": "deny"},
            "allowed",
        )
    with pytest.raises(ValueError, match="terminal"):
        _validate_network_request(
            {"network_request_id": "r1", "host": "example.com", "port": 80},
            "completed",
        )
    with pytest.raises(ValueError, match="must not carry one"):
        _validate_network_request(
            {"network_request_id": "r1", "host": "example.com", "port": 80, "decision": "allow"},
            "attempted",
        )
    with pytest.raises(ValueError, match="phase"):
        _validate_network_request(
            {"network_request_id": "r1", "host": "example.com", "port": 80},
            "started",
        )


def test_malformed_destination_is_recorded_as_a_durable_denial(tmp_path):
    journal = _journal(tmp_path)
    recorder = NetworkAuditRecorder(ENGAGEMENT, tool="tool_runner", journal=journal)
    request_id = new_network_request_id()

    recorder.denied_unknown(
        request_id,
        raw_destination="https://user:pass@evil.test/?token=abc",
        exc=ValueError("targets carrying credentials are not authorized"),
    )

    events = [
        event
        for event in journal.events(ENGAGEMENT)
        if event.event_type == NETWORK_REQUEST
    ]
    assert len(events) == 1
    event = events[0]
    assert event.phase == "denied"
    assert event.payload["destination_known"] is False
    assert event.payload["host"] is None
    assert event.payload["port"] is None
    assert event.payload["parse_error"] == "ValueError"
    assert "user:pass" not in str(event.payload)
    assert "abc" not in event.payload["destination_raw"]
    journal.close()


def test_unknown_destination_never_fabricates_host_or_port():
    record = unknown_destination("https://x.test", ValueError("bad"))

    assert record["host"] is None
    assert record["port"] is None
    assert record["destination_known"] is False


def test_redaction_removes_userinfo_query_and_fragment():
    url = "https://user:secret@example.com/path?token=abc123&q=ok#access_token=zzz"

    cleaned = redact_url(url)

    assert "user:secret" not in cleaned
    assert "abc123" not in cleaned
    assert "zzz" not in cleaned
    assert "example.com" in cleaned
    assert "q=ok" in cleaned


def test_redact_exception_text_removes_tokens():
    exc = RuntimeError("failed to call https://example.com/?api_key=SECRET123 with Bearer abc.def")

    record = redact_exception_text(exc)

    assert record["error_class"] == "RuntimeError"
    assert "SECRET123" not in record["error_message"]
    assert "abc.def" not in record["error_message"]


class _BrokenJournal:
    def append(self, *args, **kwargs):
        raise OSError("database is locked")


def test_journal_failure_fails_closed():
    recorder = NetworkAuditRecorder(ENGAGEMENT, journal=_BrokenJournal())

    with pytest.raises(AuditUnavailable):
        recorder.attempted(
            new_network_request_id(), host="example.com", port=443
        )
    with pytest.raises(AuditUnavailable):
        recorder.decision(
            new_network_request_id(),
            allowed=True,
            reason="authorized",
            host="example.com",
            port=443,
        )


def test_best_effort_journal_failure_does_not_raise():
    recorder = NetworkAuditRecorder(ENGAGEMENT, journal=_BrokenJournal())

    recorder.result(
        new_network_request_id(),
        outcome="connected",
        host="example.com",
        port=443,
        required=False,
    )


def test_duplicate_idempotency_keys_do_not_duplicate_events(tmp_path):
    journal = _journal(tmp_path)
    recorder = NetworkAuditRecorder(ENGAGEMENT, journal=journal)
    request_id = new_network_request_id()

    for _ in range(2):
        recorder.attempted(request_id, host="example.com", port=443, required=False)

    events = [
        event
        for event in journal.events(ENGAGEMENT)
        if event.event_type == NETWORK_REQUEST
    ]
    assert len(events) == 1
    journal.close()


def test_invocation_record_is_not_a_connection_record(tmp_path):
    from agent.continuity_repository import TOOL_INVOCATION

    journal = _journal(tmp_path)
    recorder = NetworkAuditRecorder(ENGAGEMENT, tool="nmap", journal=journal)
    invocation = new_invocation_id()

    recorder.invocation(
        invocation,
        tool="nmap",
        target="https://example.com:443",
        allowed=True,
        reason="target-directed invocation within the run's scope",
        transport_status="STATIC_ONLY",
    )
    # A retry with the same identity is one logical record.
    recorder.invocation(
        invocation,
        tool="nmap",
        target="https://example.com:443",
        allowed=True,
        reason="target-directed invocation within the run's scope",
        transport_status="STATIC_ONLY",
    )

    all_events = journal.events(ENGAGEMENT)
    assert [event.event_type for event in all_events] == [TOOL_INVOCATION]
    event = all_events[0]
    assert event.payload["invocation_id"] == invocation
    assert event.payload["transport_status"] == "STATIC_ONLY"
    # No fabricated network identity: an invocation is a launch decision.
    assert "network_request_id" not in event.payload
    journal.close()


def test_invocation_is_not_counted_as_a_network_request(tmp_path):
    from agent.execution_timeline import build_execution_timeline

    journal = _journal(tmp_path)
    recorder = NetworkAuditRecorder(ENGAGEMENT, tool="nmap", journal=journal)
    recorder.invocation(
        new_invocation_id(),
        tool="nmap",
        target="https://example.com:443",
        allowed=True,
        reason="authorized",
        transport_status="STATIC_ONLY",
    )
    # One real connection next to the invocation.
    request_id = new_network_request_id()
    recorder.attempted(request_id, host="example.com", port=443)

    timeline = build_execution_timeline(ENGAGEMENT, journal)

    assert timeline.summary["network_requests"] == 1
    assert timeline.summary["network_incomplete"] == 1
    assert [item["network_request_id"] for item in timeline.network_requests] == [
        request_id
    ]
    # The invocation event is still visible in the raw event stream.
    assert any(
        event["event_type"] == "tool_invocation" for event in timeline.events
    )
    journal.close()


def test_idna_spellings_of_one_name_authorize_each_other():
    """A Unicode grant must match the punycode form a browser actually sends.

    ``parse_target`` lowercased and stripped the trailing dot but did not
    apply IDNA, while the request path normalizes with ``encode("idna")``. A
    scope entry written by a human (``bücher.example``) therefore parsed to
    the Unicode string, failed ``_valid_hostname``, fell through to glob
    matching and authorized nothing - a silent deny, and an asymmetry with
    the reverse spelling, which did work.
    """
    from runtime.egress_authority import EgressAuthority, EgressRequest

    def resolver(_host, _port, *_args, **_kwargs):
        return [(2, 1, 6, "", ("93.184.216.34", 0))]

    def allowed(grants, host):
        authority = EgressAuthority(
            allowed_targets=grants, blocked_targets=[], resolver=resolver
        )
        return authority.evaluate(
            EgressRequest(host=host, port=443, scheme="https", protocol="tcp")
        ).allowed

    assert allowed(["bücher.example"], "xn--bcher-kva.example") is True
    assert allowed(["xn--bcher-kva.example"], "bücher.example") is True
    assert allowed(["bücher.example"], "bücher.example") is True
    assert allowed(["https://bücher.example"], "xn--bcher-kva.example") is True
    # Folding spellings must not widen scope to a sibling or a suffix match.
    assert allowed(["bücher.example"], "evil.example") is False
    assert allowed(["example.com"], "evilexample.com") is False
