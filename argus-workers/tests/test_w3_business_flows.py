"""W3 acceptance tests: flow schema, state reader, variations, approval and templates."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from security_verification import flows
from security_verification.common import build_guard
from tests.tool_verification_support import fixture_url
from tools import run_engagement, vulnbank_regression

TEMPLATES = WORKERS / "flows" / "vulnbank"
FLOW_IDENTITY_HEADERS = {"alice": {}, "bob": {}}


@pytest.fixture(autouse=True)
def _isolated_w3(monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "assessments.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    yield
    import requests

    try:
        target = fixture_url("banking-lab")
        requests.post(f"{target}/api/reset", timeout=5)
    except Exception:
        pass


def _guard(target: str, engagement_id: str = "ENG-w3"):
    return build_guard(engagement_id=engagement_id, allowed_targets=[target])


def _blank_flow(**overrides):
    flow = {
        "id": "test-flow",
        "name": "Test flow",
        "description": "test",
        "identities": {"alice": "alice@test.com"},
        "limits": {
            "max_requests": 12,
            "max_attempts": 3,
            "max_parallel": 2,
            "max_amount_cents": 1_000_000,
        },
        "steps": [
            {
                "name": "step-one",
                "identity": "alice",
                "request": {"method": "POST", "path": "/api/transfer", "json": {"amount": -50}},
                "readback": {
                    "identity": "alice",
                    "method": "GET",
                    "path": "/api/account/alice",
                    "json_path": "balance",
                },
                "rule": {"kind": "forbidden_transition"},
            }
        ],
        "lab_only": True,
    }
    flow.update(overrides)
    return flow


def _load_template(name: str) -> dict:
    return json.loads((TEMPLATES / name).read_text(encoding="utf-8"))


# ── W3.1 schema and dry-run ─────────────────────────────────────────────


def test_flow_schema_validates_and_rejects_unknown_keys_or_code():
    info = flows.validate_flow(_blank_flow())
    assert info["limits"]["max_requests"] == 12
    with pytest.raises(flows.FlowValidationError):
        flows.validate_flow(_blank_flow(extra="not-allowed"))
    bad = _blank_flow()
    bad["steps"][0]["request"]["json"] = "import os; os.system('x')"
    with pytest.raises(flows.FlowValidationError):
        flows.validate_flow(bad)
    bad_concurrency = _blank_flow()
    bad_concurrency["steps"][0]["concurrency"] = 99
    with pytest.raises(flows.FlowValidationError):
        flows.validate_flow(bad_concurrency)


def test_dry_run_validates_scope_without_sending_state_changes():
    target = fixture_url("banking-lab")
    flow = _blank_flow()
    plan = flows.dry_run_flow(flow, target=target, guard=_guard(target))
    assert plan["dry_run"] is True
    assert plan["requests_sent"] == 0
    assert plan["plan"][0]["state_changing"] is True
    assert plan["plan"][0]["send"] is False
    # No balance change occurred.
    import requests

    assert requests.get(f"{target}/api/account/alice", timeout=5).json()["balance"] == 1000
    with pytest.raises(flows.FlowScopeError):
        flows.dry_run_flow(
            flow, target=target, guard=build_guard(engagement_id="ENG-w3", allowed_targets=["http://other.test"])
        )


def test_flow_templates_validate_and_dry_run_against_lab_target():
    target = fixture_url("banking-lab")
    files = sorted(TEMPLATES.glob("*.json"))
    assert len(files) >= 20
    for path in files:
        flow = json.loads(path.read_text(encoding="utf-8"))
        flows.validate_flow(flow)
        assert flow["lab_only"] is True
        assert flow.get("regression_item_id", "").startswith("VB-")
        assert flow.get("expected_rule")
        assert any("rule" in step or "readback" in step for step in flow["steps"])
        assert any("readback" in step for step in flow["steps"])
        plan = flows.dry_run_flow(flow, target=target, guard=_guard(target))
        assert plan["requests_sent"] == 0


# ── W3.2 state observer / verifier ──────────────────────────────────────


def test_negative_transfer_produces_finding_with_before_after_and_evidence_file():
    target = fixture_url("banking-lab")
    engagement_id = run_engagement.create_engagement(target)
    flow = _load_template("transfer_negative_amount.json")
    approval = flows.approve_flow(engagement_id, flow, approved_by="operator-1", target=target)
    result = flows.run_flow(
        flow,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target, engagement_id),
        engagement_id=engagement_id,
        approval=approval,
        lab_targets=[target],
    )
    verdict = flows.verify_flow_result(result)
    assert verdict.reproduced is True
    assert verdict.findings
    finding = verdict.findings[0]
    assert finding["type"] == "BUSINESS_FLOW_ABUSE"
    assert finding["evidence"]["state_before"] == 1000
    assert finding["evidence"]["state_after"] == 1500
    assert finding["evidence"]["control"]
    assert finding["evidence"]["approval"]["approved_by"] == "operator-1"
    assert result["evidence_file"] and Path(result["evidence_file"]).is_file()
    assert result["evidence_sha256"]


def test_rejected_transfer_and_http_200_noop_are_not_findings():
    target = fixture_url("banking-lab")
    strict = _blank_flow(id="strict-negative")
    strict["steps"][0]["request"]["path"] = "/api/transfer-strict"
    result = flows.run_flow(
        strict,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target),
        approval={"approved_by": "operator-1"},
        lab_targets=[target],
    )
    assert result["findings"] == []
    assert flows.verify_flow_result(result).reproduced is False

    noop = _blank_flow(id="noop-transfer")
    noop["steps"][0]["request"]["path"] = "/api/transfer-noop"
    noop_result = flows.run_flow(
        noop,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target),
        approval={"approved_by": "operator-1"},
        lab_targets=[target],
    )
    assert noop_result["findings"] == []
    assert noop_result["steps"][0]["state_changed"] is False
    verdict = flows.verify_flow_result(noop_result)
    assert verdict.reproduced is False


def test_unreadable_readback_is_inconclusive_not_a_pass():
    target = fixture_url("banking-lab")
    flow = _blank_flow(id="unreadable")
    flow["steps"][0]["readback"]["json_path"] = "balance.nested.missing"
    result = flows.run_flow(
        flow,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target),
        approval={"approved_by": "operator-1"},
        lab_targets=[target],
    )
    assert result["inconclusive"] is True
    verdict = flows.verify_flow_result(result)
    assert verdict.reproduced is None


def test_weak_reset_pin_template_reproduces_with_state_change():
    target = fixture_url("banking-lab")
    flow = _load_template("weak_reset_pin.json")
    result = flows.run_flow(
        flow,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target),
        approval={"approved_by": "operator-1"},
        lab_targets=[target],
    )
    assert result["findings"], result
    assert result["steps"][0]["state_before"]["value"] is False
    assert result["steps"][0]["state_after"]["value"] is True


# ── W3.3 variations, concurrency and caps ───────────────────────────────


def test_variation_controller_is_bounded_and_cap_limits_requests():
    expander = flows.VariationController(max_attempts=3)
    values = expander.expand({"kind": "boundary"}, flows.DEFAULT_LIMITS)
    assert values == [-100, 0, 999_999]
    with pytest.raises(flows.FlowValidationError):
        expander.expand(
            {"field": "amount", "values": [10_000_000]}, flows.DEFAULT_LIMITS
        )
    target = fixture_url("banking-lab")
    flow = _blank_flow(id="capped-variation")
    flow["limits"]["max_attempts"] = 2
    flow["steps"][0]["variation"] = {
        "field": "amount",
        "control_value": 100,
        "values": [-10, -20, -30, -40],
    }
    result = flows.run_flow(
        flow,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target),
        approval={"approved_by": "operator-1"},
        lab_targets=[target],
    )
    assert len(result["steps"]) == 2
    assert result.get("capped") is True
    assert result["limits"]["max_attempts"] == 2
    assert result["requests_made"] <= flow["limits"]["max_requests"]


def test_concurrent_duplicate_produces_state_result_and_errors_are_inconclusive():
    target = fixture_url("banking-lab")
    flow = _blank_flow(id="duplicate-race")
    flow["steps"][0]["request"]["path"] = "/api/transfer-race"
    flow["steps"][0]["request"]["json"] = {"amount": 100}
    flow["steps"][0]["concurrency"] = 2
    result = flows.run_flow(
        flow,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target),
        approval={"approved_by": "operator-1"},
        lab_targets=[target],
    )
    assert result["findings"]
    step = result["steps"][0]
    assert step["state_before"]["value"] == 1000
    assert step["state_after"]["value"] == 1200
    assert step["concurrency"]["statuses"] == [200, 200]

    failing = flows.run_concurrent(
        lambda _i: (_ for _ in ()).throw(RuntimeError("boom")), 2, max_parallel=2
    )
    assert failing["inconclusive"] is True
    with pytest.raises(flows.FlowValidationError):
        flows.run_concurrent(lambda _i: None, 5, max_parallel=2)


# ── W3.4 approval and lab policy ────────────────────────────────────────


def test_state_changing_flow_without_approval_is_refused_and_lab_target_enforced():
    target = fixture_url("banking-lab")
    flow = _blank_flow(id="needs-approval")
    refused = flows.run_flow(
        flow,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target),
    )
    assert refused["blocked_reason"]
    assert "approval" in refused["blocked_reason"]
    assert refused["requests_made"] == 0
    assert flows.verify_flow_result(refused).blocked is True

    external = fixtures_external = "https://example.com"
    external_flow = _blank_flow(id="external")
    result = flows.run_flow(
        external_flow,
        target=external,
        identities=FLOW_IDENTITY_HEADERS,
        guard=build_guard(engagement_id="ENG-w3", allowed_targets=[fixtures_external], mode="open"),
        approval={"approved_by": "operator-1"},
    )
    assert "lab-only" in result["blocked_reason"]
    assert result["requests_made"] == 0


# ── W3.6 regression matrix integration ──────────────────────────────────


def test_flow_result_feeds_regression_matrix(tmp_path):
    target = fixture_url("banking-lab")
    engagement_id = run_engagement.create_engagement(target)
    flow = _load_template("transfer_negative_amount.json")
    approval = flows.approve_flow(engagement_id, flow, approved_by="operator-1", target=target)
    evidence_dir = tmp_path / "data" / "evidence" / engagement_id
    result = flows.run_flow(
        flow,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target, engagement_id),
        engagement_id=engagement_id,
        approval=approval,
        evidence_dir=evidence_dir,
        lab_targets=[target],
    )
    record = flows.flow_result_to_regression_record(result)
    summary = vulnbank_regression.run_regression(
        target,
        records=[record],
        engagement_id=engagement_id,
        db_path=tmp_path / "assessments.db",
        data_dir=tmp_path / "data",
    )
    item = next(row for row in summary["items"] if row["item_id"] == "VB-TXN-001")
    assert item["coverage_status"] == "verified", (item, record)
    assert item["matrix_outcome"] == "Verified"


def test_persisted_approval_is_required_and_identity_sessions_are_resolved():
    import requests

    from agent.auth_context import AuthContext
    from agent.auth_sessions import get_engagement_sessions

    target = fixture_url("banking-lab")
    engagement_id = run_engagement.create_engagement(target)
    flows.approve_lab_target(engagement_id, target, approved_by="operator-1")
    flow = _blank_flow(id="persisted-approval", identities={"alice": "alice@test.com"})
    # An in-memory approval is not enough for an engagement-scoped flow.
    unrecorded = flows.run_flow(
        flow,
        target=target,
        identities={"alice": {}},
        guard=_guard(target, engagement_id),
        engagement_id=engagement_id,
        approval={"approved_by": "operator-1"},
    )
    assert unrecorded["blocked_reason"]
    assert "not recorded" in unrecorded["blocked_reason"]

    flow_approval = flows.approve_flow(
        engagement_id, flow, approved_by="operator-1", target=target
    )
    store = get_engagement_sessions(engagement_id)
    store.store(
        engagement_id,
        "alice@test.com",
        AuthContext(session=requests.Session(), cookie_string="sid=alice-session"),
    )
    resolved = flows.resolve_flow_identities(
        flow, {"alice": "alice@test.com"}, engagement_id
    )
    assert resolved["alice"]["Cookie"] == "sid=alice-session"
    result = flows.run_flow(
        flow,
        target=target,
        identities={"alice": "alice@test.com"},
        guard=_guard(target, engagement_id),
        engagement_id=engagement_id,
        approval=flow_approval,
    )
    assert result["blocked_reason"] == ""
    assert result["approved"] is True
    assert result["approval"]["approved_by"] == "operator-1"
    assert result["lab_target"] is True


def test_unapproved_loopback_is_not_lab_target_and_control_cleanup_execute():
    target = fixture_url("banking-lab")
    flow = _blank_flow(id="unapproved-lab")
    blocked = flows.run_flow(
        flow,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target),
        approval={"approved_by": "operator-1"},
    )
    assert "lab-only" in blocked["blocked_reason"]

    instrumented = _blank_flow(id="control-cleanup")
    instrumented["control"] = {
        "kind": "read-only baseline",
        "steps": [
            {
                "name": "baseline-read",
                "identity": "alice",
                "request": {"method": "GET", "path": "/api/account/alice"},
            }
        ],
    }
    instrumented["cleanup"] = [
        {
            "name": "restore-noop",
            "identity": "alice",
            "request": {"method": "POST", "path": "/api/transfer-noop", "json": {}},
        }
    ]
    result = flows.run_flow(
        instrumented,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target),
        approval={"approved_by": "operator-1", "target": target},
        lab_targets=[target],
    )
    assert result["control_run"]["executed"] is True
    assert result["control_run"]["baseline_readable"] is True
    assert result["control_run"]["steps"][0]["status_code"] == 200
    assert result["cleanup"]["executed"] is True
    assert result["cleanup"]["steps"][0]["status_code"] == 200
    assert result["findings"][0]["evidence"]["control_run"]["steps"]


def test_bounded_sampling_and_unsupported_flow_results():
    expander = flows.VariationController(max_attempts=4)
    limits = {**flows.DEFAULT_LIMITS, "max_samples": 3, "max_attempts": 2}
    pin_values = expander.expand({"kind": "pin_sample"}, limits)
    assert pin_values == ["000", "001"]
    card_values = expander.expand({"kind": "card_sample"}, limits)
    assert len(card_values) == 2
    assert len(set(card_values)) == 2

    target = fixture_url("banking-lab")
    flow = _blank_flow(id="sampled")
    flow["limits"]["max_samples"] = 2
    flow["limits"]["max_attempts"] = 2
    flow["steps"][0]["variation"] = {"field": "amount", "kind": "pin_sample"}
    result = flows.run_flow(
        flow,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target),
        approval={"approved_by": "operator-1", "target": target},
        lab_targets=[target],
    )
    assert result["sampling"][0]["count"] == 2
    assert result["sampling"][0]["max_samples"] == 2
    assert len(result["steps"]) <= 2

    unsupported = _blank_flow(id="unsupported-rule")
    unsupported["steps"][0]["rule"] = {"kind": "not_a_real_rule"}
    unsupported_result = flows.run_flow(
        unsupported,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target),
    )
    verdict = flows.verify_flow_result(unsupported_result)
    assert verdict.supported is False
    assert verdict.reproduced is None
    assert "unsupported" in verdict.reason


def test_all_vulnbank_templates_run_on_lab_fixture_and_feed_regression_matrix(tmp_path):
    import requests as req

    target = fixture_url("banking-lab")
    engagement_id = run_engagement.create_engagement(target)
    records = []
    for path in sorted(TEMPLATES.glob("*.json")):
        req.post(f"{target}/api/reset", timeout=5)
        flow = json.loads(path.read_text(encoding="utf-8"))
        approval = flows.approve_flow(
            engagement_id, flow, approved_by="operator-1", target=target
        )
        result = flows.run_flow(
            flow,
            target=target,
            identities=FLOW_IDENTITY_HEADERS,
            guard=_guard(target, engagement_id),
            engagement_id=engagement_id,
            approval=approval,
            evidence_dir=tmp_path / "data" / "evidence" / engagement_id,
            lab_targets=[target],
        )
        assert result["blocked_reason"] == "", (path.name, result)
        assert result["inconclusive"] is False, (path.name, result)
        statuses = [step.get("status_code") for step in result["steps"]]
        assert statuses and all(status and status < 400 for status in statuses), (path.name, statuses)
        assert result["findings"], path.name
        records.append(flows.flow_result_to_regression_record(result))
    summary = vulnbank_regression.run_regression(
        target,
        records=records,
        engagement_id=engagement_id,
        db_path=tmp_path / "assessments.db",
        data_dir=tmp_path / "data",
    )
    assert records
    assert all(rec["verifier_result"] == "reproduced" for rec in records)
    assert any(item["coverage_status"] == "verified" for item in summary["items"])


class _RecordingVerificationRepo:
    def __init__(self):
        self.records: list[dict] = []

    def record(self, **kwargs):
        self.records.append(kwargs)
        return "verif-row-1"


def test_flow_engine_attaches_findings_and_records_verification():
    target = fixture_url("banking-lab")
    engagement_id = run_engagement.create_engagement(target)
    flow = _load_template("transfer_negative_amount.json")
    approval = flows.approve_flow(
        engagement_id,
        flow,
        approved_by="operator-1",
        target=target,
    )
    repo = _RecordingVerificationRepo()
    result = flows.run_flow(
        flow,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target, engagement_id),
        engagement_id=engagement_id,
        approval=approval,
        lab_targets=[target],
        verification_repo=repo,
    )
    assert result["findings"]
    assert result["attachment"]["findings"] == len(result["findings"])
    assert result["finding_ids"]
    assert result["findings"][0]["finding_id"] == result["finding_ids"][0]
    assert result["verification_recorded"] is True
    assert len(repo.records) == len(result["findings"])
    record = repo.records[0]
    assert record["engagement_id"] == engagement_id
    assert record["finding_id"] == result["finding_ids"][0]
    assert record["contract"].contract_id == "business-flow-abuse"
    assert record["proof_status"] == "reproduced"
    assert result["findings"][0]["verification_id"] == "verif-row-1"
