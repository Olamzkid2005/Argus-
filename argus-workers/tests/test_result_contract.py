"""Direct unit tests for the F-10 verification result contract."""

from __future__ import annotations

import json

from tools.verification.result_contract import (
    CONTRACT_VERSION,
    build_result,
    failure_result,
    is_authoritative_verification,
    is_verified,
    malformed_result,
    parse_verification_result,
)


def _canonical(**overrides):
    base = {
        "contract_version": CONTRACT_VERSION,
        "finding_id": "finding-1",
        "engagement_id": "engagement-1",
        "verifier": "finding_verifier",
        "verifier_version": "1.0",
        "state": "verified",
        "verified": True,
        "confidence": "high",
        "reason": "reproduced",
        "duration_ms": 12,
        "evidence_refs": ["evidence/proof.json"],
        "error": "",
        "data": {"payload": True},
    }
    base.update(overrides)
    return base


def test_build_result_state_inference_and_defaults():
    verified = build_result(
        verified=True,
        evidence_refs=["ref-1"],
        data={"evidence_refs": ["fallback-ref"], "detail": "x"},
        finding_id="finding-1",
        engagement_id="engagement-1",
        authoritative=True,
        persisted=True,
        verification_result_id="vr-1",
    )
    assert verified["contract_version"] == CONTRACT_VERSION
    assert verified["state"] == "verified"
    assert verified["verified"] is True
    assert verified["success"] is True
    assert is_authoritative_verification(verified) is True
    assert is_authoritative_verification(verified, finding_id="finding-1", engagement_id="engagement-1") is True

    # A verified reproduction without authority metadata stays diagnostic.
    diagnostic = build_result(verified=True, finding_id="finding-1", engagement_id="engagement-1")
    assert diagnostic["state"] == "verified"
    assert diagnostic["authoritative"] is False
    assert diagnostic["success"] is False
    assert is_authoritative_verification(diagnostic) is False
    assert verified["evidence_refs"] == ["ref-1"]
    assert verified["confidence"] == "low"

    negative = build_result(verified=False, reason="not reproduced")
    assert negative["state"] == "negative"
    assert negative["verified"] is False
    assert negative["success"] is False

    inconclusive = build_result(verified=None)
    assert inconclusive["state"] == "inconclusive"
    assert inconclusive["verified"] is None

    fallback_refs = build_result(
        verified=True,
        data={"evidence_refs": ["data-ref", 3, "  "]},
        evidence_refs="not-a-list",
    )
    assert fallback_refs["evidence_refs"] == ["data-ref"]

    invalid_data = build_result(verified=True, data=["not", "a", "dict"], duration_ms="bad")
    assert invalid_data["data"] == {}
    assert invalid_data["duration_ms"] == 0

    unknown_state = build_result(verified=True, state="bogus")
    assert unknown_state["state"] == "malformed"
    assert unknown_state["verified"] is None
    assert unknown_state["success"] is False

    bounded = build_result(verified=True, reason="x" * 5000)
    assert len(bounded["reason"]) == 4000


def test_malformed_and_failure_helpers():
    malformed = malformed_result("bad output", raw="secret raw text", finding_id="f1")
    assert malformed["state"] == "malformed"
    assert malformed["verified"] is None
    assert malformed["error"] == "bad output"
    assert "secret raw text" not in json.dumps(malformed)
    assert malformed["finding_id"] == "f1"

    failed = failure_result(
        "verifier timed out",
        finding_id="f1",
        engagement_id="e1",
        verifier="runner",
        verifier_version="2",
        duration_ms=99,
    )
    assert failed["state"] == "execution_failed"
    assert failed["verified"] is None
    assert failed["error"] == "verifier timed out"
    assert failed["verifier"] == "runner"
    assert failed["duration_ms"] == 99

    empty = failure_result("")
    assert empty["reason"] == "verifier execution failed"
    assert empty["error"] == "verifier execution failed"


def test_parse_canonical_states_and_json_string():
    for state, verified in (("verified", True), ("negative", False), ("inconclusive", None)):
        result = parse_verification_result(_canonical(state=state, verified=verified))
        assert result["state"] == state
        assert result["verified"] is verified
        assert is_verified(result) is (state == "verified")

    execution_failed = parse_verification_result(
        _canonical(state="execution_failed", verified=None, error="boom")
    )
    assert execution_failed["state"] == "execution_failed"
    assert execution_failed["error"] == "boom"

    from_json = parse_verification_result(json.dumps(_canonical()))
    assert from_json["state"] == "verified"
    assert from_json["finding_id"] == "finding-1"


def test_parse_canonical_rejects_invalid_envelopes():
    cases = [
        _canonical(contract_version=2),
        _canonical(state="bogus", verified=None),
        _canonical(state="malformed", verified=None),
        {k: v for k, v in _canonical().items() if k != "verified"},
        _canonical(verified="yes"),
        _canonical(state="verified", verified=False),
        _canonical(state="negative", verified=True),
        _canonical(reason=123),
        _canonical(data=["not", "object"]),
    ]
    for raw in cases:
        result = parse_verification_result(raw)
        assert result["state"] == "malformed", raw
        assert result["verified"] is None
        assert is_verified(result) is False


def test_parse_canonical_enforces_request_identity():
    mismatch_finding = parse_verification_result(
        _canonical(), finding_id="other-finding", engagement_id="engagement-1"
    )
    assert mismatch_finding["state"] == "malformed"
    assert "finding_id" in mismatch_finding["reason"]

    mismatch_engagement = parse_verification_result(
        _canonical(), finding_id="finding-1", engagement_id="other-engagement"
    )
    assert mismatch_engagement["state"] == "malformed"
    assert "engagement_id" in mismatch_engagement["reason"]

    matching = parse_verification_result(
        _canonical(), finding_id="finding-1", engagement_id="engagement-1"
    )
    assert matching["state"] == "verified"


def test_parse_rejects_bad_raw_inputs():
    assert parse_verification_result(b"\xff\xfe")["state"] == "malformed"
    assert parse_verification_result("")["state"] == "malformed"
    assert parse_verification_result("   ")["state"] == "malformed"
    assert parse_verification_result("{not json")["state"] == "malformed"
    assert parse_verification_result([1, 2])["state"] == "malformed"
    assert parse_verification_result(None)["state"] == "malformed"
    assert parse_verification_result(42)["state"] == "malformed"
    decoded = parse_verification_result(json.dumps(_canonical()).encode("utf-8"))
    assert decoded["state"] == "verified"


def test_legacy_envelope_parsing():
    verified = parse_verification_result(
        {"success": True, "data": {"verified": True, "reason": "ok", "confidence": "high"}}
    )
    assert verified["state"] == "verified"
    assert verified["confidence"] == "high"
    assert verified["reason"] == "ok"

    negative = parse_verification_result({"data": {"verified": False, "error": ""}})
    assert negative["state"] == "negative"

    inconclusive = parse_verification_result({"data": {"verified": None}})
    assert inconclusive["state"] == "inconclusive"

    failed = parse_verification_result(
        {"data": {"verified": False, "error": "tool crashed", "confidence": "low"}}
    )
    assert failed["state"] == "execution_failed"
    assert failed["error"] == "tool crashed"

    bare = parse_verification_result({"verified": True, "reason": "bare"})
    assert bare["state"] == "verified"

    text_fallback = parse_verification_result({"verified": False, "data": ""})
    assert text_fallback["state"] == "negative"

    with_refs = parse_verification_result(
        {
            "verifier": "legacy",
            "verifier_version": "3",
            "evidence_refs": ["a"],
            "data": {"verified": True, "finding_id": "f1", "engagement_id": "e1"},
        },
        finding_id="f1",
        engagement_id="e1",
    )
    assert with_refs["state"] == "verified"
    assert with_refs["verifier"] == "legacy"
    assert with_refs["evidence_refs"] == ["a"]


def test_legacy_envelope_rejections():
    contradictory = parse_verification_result(
        {"verified": True, "data": {"verified": False}}
    )
    assert contradictory["state"] == "malformed"
    assert "contradictory" in contradictory["reason"]

    no_payload = parse_verification_result({"success": False, "message": "none"})
    assert no_payload["state"] == "malformed"

    wrong_type = parse_verification_result({"data": {"verified": "true"}})
    assert wrong_type["state"] == "malformed"

    mismatch = parse_verification_result(
        {"data": {"verified": True, "finding_id": "f2", "engagement_id": "e1"}},
        finding_id="f1",
        engagement_id="e1",
    )
    assert mismatch["state"] == "malformed"
    assert "finding_id" in mismatch["reason"]

    mismatch_engagement = parse_verification_result(
        {"data": {"verified": True, "engagement_id": "e2"}},
        engagement_id="e1",
    )
    assert mismatch_engagement["state"] == "malformed"
    assert "engagement_id" in mismatch_engagement["reason"]


def test_is_verified_requires_a_canonical_verified_state():
    assert is_verified({"state": "verified"}) is True
    assert is_verified({"state": "negative"}) is False
    assert is_verified({"verified": True}) is False
    assert is_verified(None) is False
    assert is_verified("verified") is False


def test_legacy_authority_gaps_are_never_authoritative_success():
    # Missing identity: a legacy reproduction can stay diagnostic, never proof.
    missing_identity = parse_verification_result(
        {"success": True, "data": {"verified": True, "reason": "legacy"}},
        finding_id="f-1",
        engagement_id="e-1",
    )
    assert missing_identity["state"] == "verified"
    assert missing_identity["authoritative"] is False
    assert missing_identity["success"] is False
    assert is_authoritative_verification(
        missing_identity, finding_id="f-1", engagement_id="e-1"
    ) is False

    # Missing persistence metadata: authoritative but not persisted.
    missing_persistence = parse_verification_result(
        {
            "success": True,
            "data": {
                "verified": True,
                "finding_id": "f-1",
                "engagement_id": "e-1",
                "authoritative": True,
            },
        },
        finding_id="f-1",
        engagement_id="e-1",
    )
    assert missing_persistence["persisted"] is False
    assert missing_persistence["success"] is False
    assert is_authoritative_verification(
        missing_persistence, finding_id="f-1", engagement_id="e-1"
    ) is False

    # Missing verification result id: persisted flag alone is not durable proof.
    missing_result_id = parse_verification_result(
        {
            "contract_version": CONTRACT_VERSION,
            "finding_id": "f-1",
            "engagement_id": "e-1",
            "state": "verified",
            "verified": True,
            "authoritative": True,
            "persisted": True,
            "verification_result_id": "",
        },
        finding_id="f-1",
        engagement_id="e-1",
    )
    assert missing_result_id["state"] == "verified"
    assert missing_result_id["success"] is False
    assert is_authoritative_verification(
        missing_result_id, finding_id="f-1", engagement_id="e-1"
    ) is False

    # Authoritative claim without its own identity is rejected as malformed.
    missing_response_identity = parse_verification_result(
        {
            "contract_version": CONTRACT_VERSION,
            "state": "verified",
            "verified": True,
            "authoritative": True,
            "persisted": True,
            "verification_result_id": "vr-1",
        },
        finding_id="f-1",
        engagement_id="e-1",
    )
    assert missing_response_identity["state"] == "malformed"
    assert missing_response_identity["success"] is False
