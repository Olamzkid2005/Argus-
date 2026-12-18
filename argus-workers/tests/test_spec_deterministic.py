"""Stricter deterministic-phase SPEC learning and local-tenant fallback."""

from __future__ import annotations

import pytest

from spec.deterministic import (
    canonical_proof_from_finding,
    record_deterministic_step,
    reset_deterministic_state,
    strict_proof_matches,
    submit_deterministic_outcome,
)


def _proof(**overrides) -> dict:
    proof = {
        "proof_status": "reproduced",
        "source_tool": "verification_agent",
        "contract_id": "contract-xss",
        "contract_version": "1.0.0",
        "verifier_id": "verification_agent",
        "verifier_version": "1.0.0",
        "verification_timestamp": "2026-12-01T00:00:00+00:00",
        "verification_result_id": "vr-1",
        "real_http": True,
        "evidence_refs": ["evidence/a.json"],
        "verification_result": "CONFIRMED",
    }
    proof.update(overrides)
    return proof


def _flat_finding(**overrides) -> dict:
    finding = {
        "type": "XSS",
        "source_tool": "verification_agent",
        "verification_result_id": "vr-1",
        "proof_status": "reproduced",
        "verification_contract_id": "contract-xss",
        "verification_contract_version": "1.0.0",
        "verifier_id": "verification_agent",
        "verifier_version": "1.0.0",
        "verification_timestamp": "2026-12-01T00:00:00+00:00",
        "real_http": True,
        "proof_evidence_refs": ["evidence/a.json"],
        "verification_status": "CONFIRMED",
        "evidence": {"proof_status": "reproduced"},
    }
    finding.update(overrides)
    return finding


class TestStrictRule:
    def test_complete_reproduced_proof_matches(self):
        assert strict_proof_matches(_proof(), "verification_agent") is True

    @pytest.mark.parametrize(
        "field,value",
        [
            ("proof_status", "supported"),
            ("verification_result_id", ""),
            ("contract_id", ""),
            ("contract_version", ""),
            ("verifier_id", ""),
            ("verifier_version", ""),
            ("real_http", None),
            ("real_http", False),
            ("evidence_refs", []),
            ("source_tool", ""),
        ],
    )
    def test_any_missing_proof_field_fails(self, field, value):
        proof = _proof(**{field: value})
        assert strict_proof_matches(proof, "verification_agent") is False

    def test_proof_must_name_the_executed_tool(self):
        proof = _proof(source_tool="nuclei")
        assert strict_proof_matches(proof, "verification_agent") is False

    def test_normalized_finding_shape_is_read(self):
        finding = {
            "title": "XSS",
            "tool": "verification_agent",
            "evidence": [_flat_finding()],
        }
        proof = canonical_proof_from_finding(finding)
        assert strict_proof_matches(proof, "verification_agent") is True


class TestSubmitStrict:
    @pytest.fixture(autouse=True)
    def _clean(self):
        reset_deterministic_state()
        yield
        reset_deterministic_state()

    def test_clean_unverified_tool_records_no_experience(
        self, monkeypatch
    ):
        submitted = []
        monkeypatch.setattr("spec.service.spec_enabled", lambda: True)
        monkeypatch.setattr(
            "spec.tenancy.resolve_engagement_tenant", lambda *a, **k: "local"
        )

        class _Service:
            def submit_outcome(self, submission, *, tenant_id, **kwargs):
                submitted.append((submission, tenant_id))
                return True

        monkeypatch.setattr(
            "spec.service.get_spec_service", lambda: _Service()
        )
        record_deterministic_step("ENG-1", "vuln_scan", "nuclei", {}, [], "ok")
        result = submit_deterministic_outcome(
            "ENG-1", "vuln_scan", "nuclei", [{"type": "XSS"}], "ok", "vuln_scan"
        )
        assert result is None
        assert submitted == []

    def test_verified_tool_is_submitted_with_steps(self, monkeypatch):
        submitted = []
        monkeypatch.setattr("spec.service.spec_enabled", lambda: True)
        monkeypatch.setattr(
            "spec.tenancy.resolve_engagement_tenant", lambda *a, **k: "local"
        )

        class _Service:
            def submit_outcome(self, submission, *, tenant_id, **kwargs):
                submitted.append((submission, tenant_id))
                return True

        monkeypatch.setattr(
            "spec.service.get_spec_service", lambda: _Service()
        )
        record_deterministic_step(
            "ENG-1", "verification", "nuclei", {"target": "https://x"}, [], "scan"
        )
        record_deterministic_step(
            "ENG-1",
            "verification",
            "verification_agent",
            {"target": "https://x"},
            [_flat_finding()],
            "confirmed",
        )
        result = submit_deterministic_outcome(
            "ENG-1",
            "verification",
            "verification_agent",
            [_flat_finding()],
            "confirmed",
            "finding_verification",
        )
        assert result is not None and result["accepted"] is True
        submission, tenant = submitted[0]
        assert tenant == "local"
        assert submission.objective == "verification"
        assert submission.category == "finding_verification"
        assert [step.tool for step in submission.steps] == [
            "nuclei",
            "verification_agent",
        ]
        assert submission.verification_result_id == "vr-1"
        # Replay of the same verification row is deduplicated.
        again = submit_deterministic_outcome(
            "ENG-1",
            "verification",
            "verification_agent",
            [_flat_finding()],
            "confirmed",
            "finding_verification",
        )
        assert again is None
        assert len(submitted) == 1

    def test_proof_for_another_tool_is_not_submitted(self, monkeypatch):
        submitted = []
        monkeypatch.setattr("spec.service.spec_enabled", lambda: True)
        monkeypatch.setattr(
            "spec.tenancy.resolve_engagement_tenant", lambda *a, **k: "local"
        )

        class _Service:
            def submit_outcome(self, submission, *, tenant_id, **kwargs):
                submitted.append(submission)
                return True

        monkeypatch.setattr(
            "spec.service.get_spec_service", lambda: _Service()
        )
        record_deterministic_step("ENG-1", "verification", "nuclei", {}, [], "x")
        finding = _flat_finding(source_tool="other-tool")
        assert (
            submit_deterministic_outcome(
                "ENG-1", "verification", "nuclei", [finding], "x"
            )
            is None
        )
        assert submitted == []


class TestLocalTenantFallback:
    def test_control_plane_miss_falls_back_to_local_store(self, monkeypatch):
        import control_plane.intelligence as cp
        import database.connection
        from database.sqlite_backend import SQLiteEngagementRepo
        from spec.tenancy import resolve_engagement_tenant

        monkeypatch.setenv("ARGUS_LOCAL_MODE", "")
        monkeypatch.delenv("ARGUS_SPEC_DB", raising=False)
        monkeypatch.setattr(database.connection, "local_mode_active", lambda: False)

        repo = SQLiteEngagementRepo(":memory:")
        engagement = repo.create(
            {"org_id": "local", "target": "https://www.vulnbank.org"}
        )
        monkeypatch.setattr(
            "spec.tenancy._local_tenant",
            lambda engagement_id: (
                "local" if engagement_id == engagement["id"] else ""
            ),
        )

        def _raise(*a, **k):
            raise ValueError("invalid UUID")

        monkeypatch.setattr(cp, "resolve_authority", _raise)
        assert resolve_engagement_tenant(engagement["id"]) == "local"

    def test_control_plane_tenant_wins(self, monkeypatch):
        import control_plane.intelligence as cp
        import database.connection
        from spec.tenancy import resolve_engagement_tenant

        monkeypatch.setenv("ARGUS_LOCAL_MODE", "")
        monkeypatch.setattr(database.connection, "local_mode_active", lambda: False)
        monkeypatch.setattr(
            cp,
            "resolve_authority",
            lambda engagement_id, *, require_tenant=True: type(
                "A", (), {"tenant_id": "tenant-pg"}
            )(),
        )
        monkeypatch.setattr(
            "spec.tenancy._local_tenant",
            lambda engagement_id: "tenant-local",
        )
        assert resolve_engagement_tenant("988b5db4-e1e4-42d5-9414-6d7fdc90aa57") == (
            "tenant-pg"
        )
