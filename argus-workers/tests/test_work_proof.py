"""WP4 tests: independent reproducible proof, contracts and receipts."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from supervision import proof
from supervision.proof import ProofError
from tests.incremental_support import new_engagement


def _contract(**overrides):
    payload = {
        "contract_id": "vuln.sqli",
        "contract_version": "1.0",
        "inputs": ["target url", "parameter"],
        "target": "https://app.example.com/login",
        "auth": {"role": "anonymous"},
        "expected_observable": "database error or time delay",
        "control": {"expected_result": "no delay"},
        "evidence_capture": {"require_hash": False, "refs": ["artifact"]},
        "replay_steps": ["send payload", "observe response"],
        "success_criteria": "reproduced twice",
    }
    payload.update(overrides)
    return payload


def _row(now=None, **overrides):
    now = now or datetime.now(UTC)
    package = {
        "proof_status": "reproduced",
        "contract_id": "vuln.sqli",
        "contract_version": "1.0",
        "verifier_id": "finding_verifier",
        "verifier_version": "1.0",
        "real_http": True,
        "reproduced": True,
    }
    row = {
        "id": "vr-1",
        "engagement_id": "eng-1",
        "finding_id": "find-1",
        "proof_status": "reproduced",
        "supported": True,
        "completed": True,
        "reproduced": True,
        "blocked_reason": "",
        "contract_id": "vuln.sqli",
        "contract_version": "1.0",
        "verifier_id": "finding_verifier",
        "verifier_version": "1.0",
        "evidence": package,
        "evidence_refs": ["evidence/proof.json"],
        "control_refs": ["evidence/control.txt"],
        "control_result": "no delay",
        "artifacts": [{"path": "evidence/proof.json", "sha256": "abc"}],
        "authorization_context": {"authorized": True},
        "producer_work_item_id": "work-producer",
        "verifier_work_item_id": "work-verifier",
        "producer_agent_id": "web-agent",
        "verifier_agent_id": "verifier-agent",
        "created_at": now.isoformat(),
    }
    row.update(overrides)
    if isinstance(row.get("evidence"), dict):
        row["evidence"] = dict(row["evidence"])
        row["evidence"].update(overrides.get("evidence_patch", {}))
        row.pop("evidence_patch", None)
    return row


def _ref(**overrides):
    payload = {
        "engagement_id": "eng-1",
        "finding_id": "find-1",
        "verification_record_id": "vr-1",
        "contract_id": "vuln.sqli",
        "contract_version": "1.0",
        "verifier_id": "finding_verifier",
        "verifier_version": "1.0",
        "proof_status": "reproduced",
        "producer_work_item_id": "work-producer",
        "verifier_work_item_id": "work-verifier",
        "producer_agent_id": "web-agent",
        "verifier_agent_id": "verifier-agent",
        "evidence_refs": ["evidence/proof.json"],
    }
    payload.update(overrides)
    return payload


def test_separate_registered_verifier_with_valid_evidence_passes():
    result = proof.validate_independent_proof(
        _ref(),
        verification_row=_row(),
        contract=_contract(),
        artifact_checker=lambda paths, hashes: [],
    )
    assert result["authoritative"] is True
    assert result["producer_work_item_id"] == "work-producer"
    assert result["verifier_work_item_id"] == "work-verifier"


def test_producer_self_claim_and_same_execution_fail():
    with pytest.raises(ProofError, match="independent"):
        proof.validate_independent_proof(
            _ref(verifier_work_item_id="work-producer"),
            verification_row=_row(),
            contract=_contract(),
        )
    with pytest.raises(ProofError, match="independent"):
        proof.validate_independent_proof(
            _ref(verifier_agent_id="web-agent"),
            verification_row=_row(),
            contract=_contract(),
        )
    with pytest.raises(ProofError, match="never positive proof"):
        proof.validate_independent_proof(
            _ref(proof_status="unverified"),
            verification_row=_row(),
            contract=_contract(),
        )


def test_missing_contract_and_missing_control_fail():
    no_contract = _row()
    no_contract["evidence"] = {
        key: value
        for key, value in no_contract["evidence"].items()
        if key not in {"verification_contract", "contract"}
    }
    with pytest.raises(ProofError, match="contract is missing"):
        proof.validate_independent_proof(_ref(), verification_row=no_contract)

    contract = _contract()
    contract["control"] = {"expected_result": "no delay"}
    row = _row(control_refs=[], control_result="")
    with pytest.raises(ProofError, match="requires a control"):
        proof.validate_independent_proof(_ref(), verification_row=row, contract=contract)


def test_stale_record_and_missing_artifact_fail():
    old = datetime.now(UTC) - timedelta(days=90)
    with pytest.raises(ProofError, match="stale"):
        proof.validate_independent_proof(
            _ref(), verification_row=_row(now=old), contract=_contract()
        )

    def missing_artifacts(paths, hashes):
        return ["artifact 'evidence/proof.json' is missing"]

    with pytest.raises(ProofError, match="missing"):
        proof.validate_independent_proof(
            _ref(),
            verification_row=_row(),
            contract=_contract(),
            artifact_checker=missing_artifacts,
        )


def test_receipt_persists_and_objective_proof_resolves(tmp_path):
    db_path = str(tmp_path / "proof.db")
    engagement_id = new_engagement(
        db_path,
        org_id="00000000-0000-0000-0000-000000000001",
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    row = _row(engagement_id=engagement_id)
    ref = _ref(engagement_id=engagement_id)
    receipt = proof.build_verification_receipt(
        engagement_id=engagement_id,
        finding_id="find-1",
        objective_id="obj-1",
        proof_ref=ref,
        verification_row=row,
        contract=_contract(),
        artifact_checker=lambda paths, hashes: [],
    )
    stored = proof.store_verification_receipt(receipt, db_path=db_path)
    assert stored["receipt_id"] == receipt["receipt_id"]
    assert stored["proof_status"] == "reproduced"
    assert stored["evidence_refs"] == ["evidence/proof.json"]

    latest = proof.latest_verification_receipt(
        engagement_id, verification_result_id="vr-1", db_path=db_path
    )
    assert latest["receipt_id"] == receipt["receipt_id"]
    missing = proof.objective_proof_missing(
        engagement_id, ["vr-1"], proof_required=True, db_path=db_path
    )
    assert missing == []


def test_independent_proof_parses_json_evidence_for_contract_and_control():
    package = {
        "proof_status": "reproduced",
        "contract_id": "vuln.sqli",
        "contract_version": "1.0",
        "verifier_id": "finding_verifier",
        "verifier_version": "1.0",
        "real_http": True,
        "reproduced": True,
        "verification_contract": _contract(),
    }
    row = _row()
    row["evidence"] = json.dumps(package)
    result = proof.validate_independent_proof(
        _ref(),
        verification_row=row,
        contract=None,
        artifact_checker=lambda paths, hashes: [],
    )
    assert result["authoritative"] is True
    assert result["contract_validated"] is True

    package["verification_contract"] = _contract(control={"expected_result": "no delay"})
    failing = _row(control_refs=[], control_result="")
    failing["evidence"] = json.dumps(package)
    with pytest.raises(ProofError, match="requires a control"):
        proof.validate_independent_proof(
            _ref(),
            verification_row=failing,
            contract=None,
            artifact_checker=lambda paths, hashes: [],
        )


def test_build_receipt_reads_observed_result_from_json_evidence():
    package = {
        "proof_status": "reproduced",
        "contract_id": "vuln.sqli",
        "contract_version": "1.0",
        "verifier_id": "finding_verifier",
        "verifier_version": "1.0",
        "real_http": True,
        "reproduced": True,
        "observed_result": "delay of 5 seconds observed",
    }
    row = _row()
    row.pop("observed_result", None)
    row["evidence"] = json.dumps(package)
    receipt = proof.build_verification_receipt(
        engagement_id="eng-1",
        finding_id="find-1",
        objective_id="obj-1",
        proof_ref=_ref(),
        verification_row=row,
        contract=_contract(),
        artifact_checker=lambda paths, hashes: [],
    )
    assert receipt["observed_result"] == "delay of 5 seconds observed"


def test_objective_proof_missing_survives_json_evidence_row(tmp_path, monkeypatch):
    db_path = str(tmp_path / "proof-json.db")
    engagement_id = new_engagement(
        db_path,
        org_id="00000000-0000-0000-0000-000000000001",
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    row = _row(
        engagement_id=engagement_id,
        proof_status="reproduced",
        evidence=json.dumps({"note": "json evidence without contract"}),
    )
    monkeypatch.setattr(proof, "resolve_authoritative_row", lambda ref: row)
    missing = proof.objective_proof_missing(
        engagement_id, ["vr-1"], proof_required=True, db_path=db_path
    )
    assert missing == [
        "authoritative verification proof (valid, independent, current and reproducible)"
    ]


def test_objective_proof_missing_rejects_non_proof_refs(tmp_path):
    db_path = str(tmp_path / "proof-empty.db")
    engagement_id = new_engagement(
        db_path,
        org_id="00000000-0000-0000-0000-000000000001",
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    assert proof.objective_proof_missing(
        engagement_id, [], proof_required=True, db_path=db_path
    )
    assert proof.objective_proof_missing(
        engagement_id, ["bogus-ref"], proof_required=True, db_path=db_path
    )
