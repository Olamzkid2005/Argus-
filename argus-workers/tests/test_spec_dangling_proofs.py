"""F-04: SPEC dangling-proof audit and dry-run reconciliation."""

from __future__ import annotations

from types import SimpleNamespace

from spec.service import SpecService
from spec.verification_authority import VerificationRecordUnavailable


class _Store:
    def __init__(self, record):
        self.record = record
        self.updates = []

    def list_all(self, tenant_id, limit=50, offset=0):
        del tenant_id
        if offset:
            return []
        return [self.record][:limit]

    def get(self, tenant_id, experience_id):
        del tenant_id
        return self.record if self.record.experience_id == experience_id else None

    def update(self, record):
        self.updates.append(record)
        self.record = record
        return record

    def known_tenants(self):
        return {"tenant-1"}


def _record(**overrides):
    values = {
        "experience_id": "exp-1",
        "verification_result_id": "vr-1",
        "source_engagement_id": "eng-1",
        "evidence_engagement_id": "eng-1",
        "proof_status": "reproduced",
        "verification_contract_id": "contract-1",
        "verification_contract_version": "1.0",
        "verifier_id": "verifier-1",
        "verifier_version": "1.0",
        "evidence_refs": ["evidence/proof.json"],
        "verified_at": "2026-12-01T00:00:00+00:00",
        "state": "verified",
        "independently_verified": True,
        "error": "",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _authoritative():
    return {
        "id": "vr-1",
        "engagement_id": "eng-1",
        "finding_id": "finding-1",
        "proof_status": "reproduced",
        "reproduced": True,
        "supported": True,
        "completed": True,
        "blocked_reason": "",
        "contract_id": "contract-1",
        "contract_version": "1.0",
        "verifier_id": "verifier-1",
        "verifier_version": "1.0",
        "evidence": {
            "real_http": True,
            "proof_status": "reproduced",
            "contract_id": "contract-1",
            "contract_version": "1.0",
            "verifier_id": "verifier-1",
            "verifier_version": "1.0",
            "reproduced": True,
        },
        "authorization_context": {"authorized": True},
        "created_at": "2026-12-01T00:00:00+00:00",
        "evidence_refs": ["evidence/proof.json"],
        "control_refs": [],
        "artifacts": [],
    }


def test_missing_verification_row_is_reported_and_apply_quarantines(monkeypatch):
    def _missing(_result_id):
        raise VerificationRecordUnavailable("verification result 'vr-1' does not exist")

    monkeypatch.setattr(
        "spec.verification_authority.load_verification_record", _missing
    )
    record = _record()
    store = _Store(record)
    service = SpecService(store)

    dry = service.reconcile_dangling_proofs("tenant-1")
    assert len(dry) == 1
    assert dry[0]["experience_id"] == "exp-1"
    assert dry[0]["dry_run"] is True
    assert dry[0]["quarantined"] is False
    assert record.state == "verified"
    assert store.updates == []

    applied = service.reconcile_dangling_proofs("tenant-1", apply=True)
    assert len(applied) == 1
    assert applied[0]["quarantined"] is True
    assert record.state == "quarantined"
    assert record.independently_verified is False
    assert "dangling verification proof" in record.error
    assert len(store.updates) == 1


def test_valid_persisted_proof_is_not_flagged(monkeypatch):
    monkeypatch.setattr(
        "spec.verification_authority.load_verification_record",
        lambda _result_id: _authoritative(),
    )
    service = SpecService(_Store(_record()))
    assert service.audit_dangling_proofs("tenant-1") == []


def test_contradictory_persisted_proof_is_flagged(monkeypatch):
    row = _authoritative()
    row["engagement_id"] = "other-engagement"
    monkeypatch.setattr(
        "spec.verification_authority.load_verification_record",
        lambda _result_id: row,
    )
    issues = SpecService(_Store(_record())).audit_dangling_proofs("tenant-1")
    assert len(issues) == 1
    assert "different engagement" in issues[0]["issue"]


def test_cli_audit_reconcile_dry_run_and_apply(monkeypatch, capsys):
    from argparse import Namespace

    import cli.cmd.spec as spec_cmd

    def _missing(_result_id):
        raise VerificationRecordUnavailable("gone")

    monkeypatch.setattr(
        "spec.verification_authority.load_verification_record", _missing
    )
    record = _record()
    service = SpecService(_Store(record))
    monkeypatch.setattr(spec_cmd, "_service", lambda _args: service)
    monkeypatch.setattr(spec_cmd, "_require_tenant", lambda _args: "tenant-1")

    args = Namespace(spec_command="audit", json=False, reconcile=True, apply=False)
    assert spec_cmd.cmd_spec(args) == 0
    out = capsys.readouterr().out
    assert "dry-run" in out and "exp-1" in out
    assert record.state == "verified"

    args.apply = True
    assert spec_cmd.cmd_spec(args) == 0
    out = capsys.readouterr().out
    assert "quarantined" in out
    assert record.state == "quarantined"
