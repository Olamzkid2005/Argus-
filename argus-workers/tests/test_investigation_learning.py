"""Verification outcomes reach the SPEC learner through the intelligence runtime."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from orchestrator_pkg.planning.adaptive_planner import AdaptiveWorkflowPlanner
from orchestrator_pkg.planning.engagement_intelligence import (
    EngagementIntelligenceRuntime,
)
from orchestrator_pkg.planning.investigation_learning import (
    _canonical_proof,
    _finding_outcome,
    build_submission,
    replan_decisions_to_events,
)
from spec.models import EnvironmentProfile


class FakeSpecService:
    def __init__(self):
        self.submissions = []

    def submit_outcome(self, submission, *, tenant_id, **kwargs):
        self.submissions.append((submission, tenant_id))
        return True

    def learn_now(self, submission, *, tenant_id, **kwargs):
        self.submissions.append((submission, tenant_id))
        return SimpleNamespace(
            recorded=True, relation="diagnostic", reason="recorded"
        )


@pytest.fixture(autouse=True)
def _tenant(monkeypatch):
    import spec.tenancy

    monkeypatch.setattr(
        spec.tenancy,
        "resolve_engagement_tenant",
        lambda engagement_id, require=False: "tenant-1",
    )


def _runtime(service, engagement_id="eng-1"):
    return EngagementIntelligenceRuntime(
        engagement_id,
        AdaptiveWorkflowPlanner([]),
        spec_service=service,
    )


def _learn(service, **kwargs):
    kwargs.setdefault("synchronous", True)
    return _runtime(service).record_investigation_outcomes(**kwargs)


def test_failed_verification_is_diagnostic_history_without_stale_risk():
    service = FakeSpecService()
    finding = {
        "id": "f-1",
        "type": "XSS",
        "source_tool": "dalfox",
        "phase": "input_validation",
        "verification_status": "REJECTED",
        "verification_reason": "payload was not reflected",
        "evidence_refs": ["evidence:req-1"],
        # A finding cannot choose its tenant: only the engagement record can.
        "tenant_id": "attacker-chosen-tenant",
        "org_id": "attacker-chosen-org",
    }
    report = _learn(
        service,
        objective="confirm reflected XSS",
        findings=[finding],
    )
    assert report.submitted == 1
    assert report.accepted == 1
    assert report.diagnostics == 1
    assert report.verified == 0
    submission, tenant_id = service.submissions[0]
    assert tenant_id == "tenant-1"
    assert submission.failed is True
    # A failed verification is not a failed procedure step: it must not stale
    # a matching verified experience from an unrelated scan.
    assert submission.failure_kind == "verification"
    assert submission.proof_status == ""
    assert submission.objective == "confirm reflected XSS"
    assert submission.category == "XSS"
    assert submission.tool == "dalfox"
    assert submission.evidence_refs == ["evidence:req-1"]
    assert submission.action_id
    # The authoritative tenant wins over any tenant field in the finding.
    assert all(t_id == "tenant-1" for _submission, t_id in service.submissions)


def test_canonical_verified_finding_is_submitted_as_verified_candidate():
    service = FakeSpecService()
    finding = {
        "id": "f-2",
        "type": "SQLi",
        "source_tool": "sqlmap",
        "verification_status": "CONFIRMED",
        "_verified": True,
        "verification": {
            "verified": True,
            "proof_status": "reproduced",
            "verification_result_id": "vr-1",
            "contract_id": "sqli-reproduction",
            "contract_version": "1",
            "verifier_id": "sqlmap",
            "verifier_version": "1.8",
            "verification_timestamp": "2026-12-19T10:00:00+00:00",
            "real_http": True,
            "evidence_refs": ["artifact:/tmp/proof.json"],
        },
    }
    report = _learn(service, objective="confirm SQL injection", findings=[finding])
    assert report.verified == 1
    submission, _tenant = service.submissions[0]
    assert submission.independently_verified is True
    assert submission.failed is False
    assert submission.proof_status == "reproduced"
    assert submission.verification_result_id == "vr-1"
    assert submission.verification_contract_id == "sqli-reproduction"
    assert submission.verifier_id == "sqlmap"
    assert submission.real_http is True
    assert submission.evidence_refs == ["artifact:/tmp/proof.json"]


def test_verified_without_canonical_record_is_skipped_not_downgraded():
    service = FakeSpecService()
    finding = {
        "id": "f-3",
        "type": "XSS",
        "source_tool": "finding_verifier",
        "_verified": True,
        "verification": {"verified": True},
        "evidence_refs": ["evidence:1"],
    }
    report = _learn(service, findings=[finding])
    assert report.submitted == 0
    assert report.skipped == 1
    assert service.submissions == []
    assert "canonical" in report.decisions[0]["reason"]


def test_promoted_finding_proof_block_in_evidence_is_read():
    """The verification agent writes its proof block into ``evidence``."""
    service = FakeSpecService()
    finding = {
        "id": "f-5",
        "type": "SQLi",
        "source_tool": "verification_agent",
        "verification_status": "CONFIRMED",
        "verification_result_id": "vr-5",
        "evidence": {
            "proof_status": "reproduced",
            "verification_contract_id": "sql-injection-differential-response",
            "verification_contract_version": "1.0.0",
            "verifier_id": "finding_verifier.sqli_differential",
            "verifier_version": "1.0.0",
            "verification_timestamp": "2026-12-19T10:00:00+00:00",
            "real_http": True,
            "proof_evidence_refs": ["/tmp/proof-response.json"],
        },
    }
    report = _learn(service, findings=[finding])
    assert report.verified == 1
    submission, _tenant = service.submissions[0]
    assert submission.verification_result_id == "vr-5"
    assert submission.proof_status == "reproduced"
    assert submission.evidence_refs == ["/tmp/proof-response.json"]


def test_canonical_duplicate_replaces_the_weaker_copy():
    service = FakeSpecService()
    weak = {
        "id": "f-4",
        "type": "SQLi",
        "source_tool": "sqlmap",
        "_verified": True,
        "verification": {"verified": True},
        "evidence_refs": ["evidence:1"],
    }
    strong = {
        "id": "f-4",
        "type": "SQLi",
        "source_tool": "sqlmap",
        "_verified": True,
        "verification": {
            "verified": True,
            "proof_status": "reproduced",
            "verification_result_id": "vr-4",
            "contract_id": "sqli-reproduction",
            "contract_version": "1",
            "verifier_id": "sqlmap",
            "verifier_version": "1.8",
            "real_http": True,
            "evidence_refs": ["artifact:/tmp/proof.json"],
        },
    }
    report = _learn(service, findings=[weak, strong])
    assert report.verified == 1
    submission, _tenant = service.submissions[0]
    assert submission.verification_result_id == "vr-4"


def test_conflicting_observations_of_one_attempt_become_one_submission():
    """A failed copy must not create a second row beside the canonical proof."""
    service = FakeSpecService()
    failed = {
        "id": "f-6",
        "type": "SQLi",
        "source_tool": "sqlmap",
        "phase": "input_validation",
        "verification_status": "FAILED",
        "evidence_refs": ["evidence:first"],
    }
    verified = {
        "id": "f-6",
        "type": "SQLi",
        "source_tool": "sqlmap",
        "phase": "input_validation",
        "_verified": True,
        "verification": {
            "verified": True,
            "proof_status": "reproduced",
            "verification_result_id": "vr-6",
            "contract_id": "sqli-reproduction",
            "contract_version": "1",
            "verifier_id": "sqlmap",
            "verifier_version": "1.8",
            "verification_timestamp": "2026-12-19T10:00:00+00:00",
            "real_http": True,
            "evidence_refs": ["artifact:/tmp/proof-6.json"],
        },
    }
    report = _learn(service, findings=[failed, verified])
    assert report.attempted == 1
    assert report.submitted == 1
    assert report.verified == 1
    assert report.diagnostics == 0
    assert len(service.submissions) == 1
    assert service.submissions[0][0].verification_result_id == "vr-6"


def test_explicit_failure_beats_a_stale_verified_flag():
    """A persisted rejection is diagnostic history, not a skipped candidate."""
    service = FakeSpecService()
    finding = {
        "id": "f-7",
        "type": "XSS",
        "source_tool": "finding_verifier",
        "_verified": True,
        "verification_status": "REJECTED",
        "verification": {"verified": True, "proof_status": "not_reproduced"},
    }
    assert _finding_outcome(finding) == "failed"
    report = _learn(service, findings=[finding])
    assert report.verified == 0
    assert report.diagnostics == 1
    submission, _tenant = service.submissions[0]
    assert submission.failed is True
    assert submission.failure_kind == "verification"


def test_refused_queue_entry_is_not_counted_as_stored():
    class RefusingService:
        def submit_outcome(self, submission, *, tenant_id, **kwargs):
            return False

    report = _learn(
        RefusingService(),
        synchronous=False,
        findings=[
            {
                "id": "f-8",
                "type": "XSS",
                "source_tool": "dalfox",
                "verification_status": "FAILED",
            }
        ],
    )
    assert report.submitted == 1
    assert report.accepted == 0
    assert report.verified == 0
    assert report.diagnostics == 0
    assert report.decisions[0]["recorded"] is False


def test_missing_tenant_refuses_all_submissions(monkeypatch):
    service = FakeSpecService()
    import spec.tenancy

    monkeypatch.setattr(
        spec.tenancy, "resolve_engagement_tenant", lambda engagement_id, require=False: ""
    )
    report = _learn(
        service,
        findings=[
            {
                "id": "f-1",
                "type": "XSS",
                "source_tool": "dalfox",
                "verification_status": "FAILED",
            }
        ],
    )
    assert report.submitted == 0
    assert "tenant" in report.reason
    assert service.submissions == []


def test_duplicate_findings_are_submitted_once():
    service = FakeSpecService()
    finding = {
        "id": "f-1",
        "type": "XSS",
        "source_tool": "dalfox",
        "verification_status": "FAILED",
    }
    report = _learn(service, findings=[finding, dict(finding)])
    assert report.attempted == 1
    assert report.submitted == 1


def test_replan_decision_records_the_failed_approach_without_a_finding():
    service = FakeSpecService()
    decision = {
        "action": "replan",
        "reason": "verification failed: parameter is not injectable",
        "event": {
            "outcome": "failed",
            "tool": "sqlmap",
            "phase": "input_validation",
            "finding_id": "f-9",
            "failed_assumption": "parameter is injectable",
            "evidence_refs": ["evidence:req-9"],
        },
    }
    report = _learn(
        service,
        objective="confirm SQL injection",
        decisions=[decision],
    )
    assert report.diagnostics == 1
    submission, _tenant = service.submissions[0]
    assert submission.tool == "sqlmap"
    assert submission.rationale == "parameter is injectable"
    assert submission.failed is True
    assert submission.failure_kind == "verification"


def test_supervision_replan_row_is_adapted_to_a_diagnostic():
    row = {
        "id": "replan-1",
        "engagement_id": "eng-1",
        "task_id": "",
        "trigger_reason": "no new material progress for 400s across 3 activity event(s)",
        "failed_strategy": {
            "strategy_key": "web_parameter_angle_switch",
            "name": "Parameter and input-angle switch",
            "domain": "web",
            "methodology": "Test a different input location on an untested endpoint",
            "hypothesis": "parameter is injectable",
            "tools": ["sqlmap", "dalfox"],
            "failed_tools": ["sqlmap"],
        },
        "selected_strategy": {"strategy_key": "web_asset_route_discovery"},
        "outcome": "selected",
        "evidence_refs": ["evidence:req-1"],
    }
    events = replan_decisions_to_events([row])
    assert len(events) == 1
    assert events[0]["action"] == "replan"
    assert events[0]["event"]["tool"] == "sqlmap"
    assert events[0]["event"]["finding_id"] == "replan-1"
    assert events[0]["event"]["failed_assumption"] == "parameter is injectable"
    service = FakeSpecService()
    report = _learn(
        service,
        objective="confirm SQL injection",
        decisions=events,
    )
    assert report.diagnostics == 1
    submission, _tenant = service.submissions[0]
    assert submission.tool == "sqlmap"
    assert submission.objective == "confirm SQL injection"
    assert submission.rationale == "parameter is injectable"
    assert submission.evidence_refs == ["evidence:req-1"]
    assert submission.failed is True


def test_blocked_replan_row_maps_blocked_and_unattributed_row_is_skipped():
    blocked = {
        "id": "replan-2",
        "outcome": "blocked",
        "trigger_reason": "blocked: no viable alternative strategy remains",
        "failed_strategy": {"failed_tools": ["nuclei"]},
        "evidence_refs": [],
    }
    events = replan_decisions_to_events([blocked])
    assert len(events) == 1
    assert events[0]["action"] == "blocked"
    assert events[0]["event"]["tool"] == "nuclei"
    no_tool = {
        "id": "replan-3",
        "outcome": "blocked",
        "trigger_reason": "blocked: budget exhausted",
        "failed_strategy": {},
        "evidence_refs": [],
    }
    assert replan_decisions_to_events([no_tool]) == []


def test_confirmed_decision_does_not_add_a_diagnostic():
    service = FakeSpecService()
    decision = {
        "action": "confirmed",
        "event": {"outcome": "confirmed", "tool": "sqlmap"},
    }
    report = _learn(service, decisions=[decision])
    assert report.submitted == 0
    assert service.submissions == []


def test_not_evaluated_results_are_ignored():
    service = FakeSpecService()
    report = _learn(
        service,
        findings=[
            {"id": "f-1", "type": "XSS", "source_tool": "dalfox", "status": "PENDING"}
        ],
    )
    assert report.attempted == 0
    assert service.submissions == []


def test_submission_count_is_bounded():
    service = FakeSpecService()
    findings = [
        {
            "id": f"f-{index}",
            "type": "XSS",
            "source_tool": f"tool-{index}",
            "verification_status": "FAILED",
        }
        for index in range(5)
    ]
    report = _learn(service, findings=findings, max_submissions=2)
    assert report.attempted == 5
    assert report.submitted == 2
    assert report.skipped == 3
    assert len(service.submissions) == 2


def test_async_queue_acceptance_is_not_counted_as_stored():
    service = FakeSpecService()
    report = _learn(
        service,
        synchronous=False,
        findings=[
            {
                "id": "f-1",
                "type": "XSS",
                "source_tool": "dalfox",
                "verification_status": "FAILED",
            }
        ],
    )
    assert report.submitted == 1
    assert report.queued == 1
    assert report.accepted == 0
    assert report.diagnostics == 0
    assert report.verified == 0
    assert report.decisions[0]["recorded"] is False
    assert report.decisions[0]["queued"] is True
    assert report.decisions[0]["relation"] == "queued"


def test_mapping_environment_is_forwarded_to_the_submission():
    from collections import UserDict

    service = FakeSpecService()
    environment = UserDict(
        {"platform": "web", "service": "shop", "service_version": "1.2"}
    )
    _learn(
        service,
        synchronous=False,
        environment=environment,
        findings=[
            {
                "id": "f-1",
                "type": "XSS",
                "source_tool": "dalfox",
                "verification_status": "FAILED",
            }
        ],
    )
    submission, _tenant = service.submissions[0]
    assert submission.environment.service == "shop"
    assert submission.environment.service_version == "1.2"


def test_synchronous_mode_uses_the_learner_decision():
    service = FakeSpecService()
    report = _learn(
        service,
        findings=[
            {
                "id": "f-1",
                "type": "XSS",
                "source_tool": "dalfox",
                "verification_status": "FAILED",
            }
        ],
        synchronous=True,
    )
    assert report.accepted == 1
    assert report.decisions[0]["relation"] == "diagnostic"


def test_environment_is_forwarded_to_the_submission():
    service = FakeSpecService()
    environment = EnvironmentProfile(
        platform="web", service="demo-service", service_version="2.1"
    )
    _learn(
        service,
        findings=[
            {
                "id": "f-1",
                "type": "XSS",
                "source_tool": "dalfox",
                "verification_status": "FAILED",
            }
        ],
        environment=environment,
    )
    submission, _tenant = service.submissions[0]
    assert submission.environment.service == "demo-service"
    assert submission.environment.service_version == "2.1"


def test_runtime_without_spec_service_skips_learning():
    runtime = EngagementIntelligenceRuntime(
        "eng-1", AdaptiveWorkflowPlanner([]), spec_service=None
    )
    runtime.get_spec_service = lambda: None
    report = runtime.record_investigation_outcomes(
        findings=[
            {
                "id": "f-1",
                "type": "XSS",
                "source_tool": "dalfox",
                "verification_status": "FAILED",
            }
        ]
    )
    assert report.submitted == 0
    assert "SPEC" in report.reason


def test_classification_failure_is_reported_not_raised(monkeypatch):
    import orchestrator_pkg.planning.investigation_learning as learning

    def explode(**_kwargs):
        raise RuntimeError("bad finding shape")

    monkeypatch.setattr(learning, "outcome_attempts", explode)
    report = _learn(FakeSpecService(), findings=[{}])
    assert report.submitted == 0
    assert "bad finding shape" in report.reason


def test_a_storage_failure_does_not_break_the_verification_pass():
    class FailingService:
        def submit_outcome(self, submission, *, tenant_id, **kwargs):
            raise RuntimeError("store is down")

    report = _learn(
        FailingService(),
        synchronous=False,
        findings=[
            {
                "id": "f-1",
                "type": "XSS",
                "source_tool": "dalfox",
                "verification_status": "FAILED",
            }
        ],
    )
    assert report.submitted == 0
    assert report.skipped == 1
    assert "store is down" in report.decisions[0]["reason"]


def test_canonical_proof_requires_every_verifier_field():
    finding = {
        "_verified": True,
        "verification": {
            "proof_status": "reproduced",
            "verification_result_id": "vr-1",
            "contract_id": "xss-reproduction",
            "contract_version": "1",
            "verifier_id": "dalfox",
            # verifier_version is missing
            "real_http": True,
        },
        "evidence_refs": ["evidence:1"],
    }
    assert _finding_outcome(finding) == "verified"
    assert _canonical_proof(finding) is None


def test_build_submission_is_a_pure_conversion():
    """The helper never needs a service; the runtime owns submission."""
    from orchestrator_pkg.planning.investigation_learning import outcome_attempts

    attempts = outcome_attempts(
        findings=[
            {
                "id": "f-1",
                "type": "XSS",
                "source_tool": "dalfox",
                "verification_status": "FAILED",
            }
        ]
    )
    submission = build_submission(
        "eng-1", attempts[0], EnvironmentProfile(), objective="confirm XSS"
    )
    assert submission.engagement_id == "eng-1"
    assert submission.failed is True
