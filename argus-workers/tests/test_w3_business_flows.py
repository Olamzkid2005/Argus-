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
from tools import regression_matrix, run_engagement

TEMPLATES = WORKERS / "flows" / "templates"
FLOW_IDENTITY_HEADERS = {"alice": {}, "bob": {}, "buyer": {}}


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


def _template_files(*domains: str) -> list[Path]:
    files = sorted(TEMPLATES.rglob("*.json"))
    if not domains:
        return files
    return [path for path in files if path.parent.name in domains]


def _load_template(name: str) -> dict:
    matches = [path for path in _template_files() if path.name == name]
    assert matches, name
    return json.loads(matches[0].read_text(encoding="utf-8"))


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
    files = _template_files()
    assert len(files) >= 20
    assert _template_files("banking")
    assert _template_files("ecommerce")
    for path in files:
        flow = json.loads(path.read_text(encoding="utf-8"))
        flows.validate_flow(flow)
        assert flow["lab_only"] is True
        assert flow.get("domain") or path.parent.name
        if path.parent.name == "banking":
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
    summary = regression_matrix.run_regression(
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


def test_generic_number_cap_domain_and_tags_validation():
    flow = _blank_flow(domain="generic", tags=["crud", "idor"])
    info = flows.validate_flow(flow)
    assert info["limits"]["max_number"] == 1_000_000
    with pytest.raises(flows.FlowValidationError):
        flows.validate_flow(_blank_flow(domain=""))
    with pytest.raises(flows.FlowValidationError):
        flows.validate_flow(_blank_flow(tags=["ok", 3]))
    capped = _blank_flow()
    capped["limits"] = {"max_number": 10}
    with pytest.raises(flows.FlowValidationError, match="max_number"):
        flows.validate_flow(capped)


def test_variation_supports_targets_and_dotted_paths():
    variation = {
        "kind": "values",
        "target": "json",
        "field": "meta.items[0].quantity",
        "values": [-1],
    }
    request = {
        "method": "POST",
        "path": "/api/cart",
        "json": {"meta": {"items": [{"quantity": 1}]}},
    }
    flows._validate_variation(variation, "variation", flows.DEFAULT_LIMITS)
    applied = flows._apply_variation(dict(request), variation, -1)
    assert applied["json"]["meta"]["items"][0]["quantity"] == -1
    query = flows._apply_variation(
        {"method": "GET", "path": "/api/x", "query": {"page": 1}},
        {"target": "query", "field": "page"},
        2,
    )
    assert query["query"]["page"] == 2
    with pytest.raises(flows.FlowValidationError):
        flows._validate_variation(
            {"kind": "values", "target": "cookie", "field": "a"},
            "variation",
            flows.DEFAULT_LIMITS,
        )


def test_expected_status_and_forbidden_value_rules():
    status_rule = {"kind": "expected_status", "expected_status": 400}
    assert flows._decide_step({"rule": status_rule}, status=200, before={}, after={}) == (
        "violation",
        True,
    )
    assert flows._decide_step({"rule": status_rule}, status=400, before={}, after={}) == (
        "expected_status",
        False,
    )
    value_rule = {"kind": "forbidden_value", "forbidden_values": ["shipped"]}
    readable = {"readable": True}
    decision = flows._decide_step(
        {"rule": value_rule},
        status=200,
        before={**readable, "value": "pending"},
        after={**readable, "value": "shipped"},
    )
    assert decision[0] == "violation"
    assert flows._decide_step(
        {"rule": value_rule},
        status=200,
        before={**readable, "value": "pending"},
        after={**readable, "value": "pending"},
    )[0] == "observed"
    with pytest.raises(flows.FlowValidationError):
        flows._validate_rule({"kind": "expected_status"}, "rule")


def test_ecommerce_template_declares_domain_and_targeted_variation():
    flow = _load_template("cart_negative_quantity.json")
    assert flow["domain"] == "ecommerce"
    assert "ecommerce" in flow["tags"]
    assert flow["variables"]["product_id"] == "SKU-1001"
    assert flow["steps"][0]["request"]["json"]["product_id"] == "{{product_id}}"
    flows.validate_flow(flow)
    assert flow["steps"][0]["variation"]["target"] == "json"


def test_generic_generators_and_path_append_targets():
    expander = flows.VariationController(max_attempts=6)
    limits = dict(flows.DEFAULT_LIMITS)
    assert expander.expand(
        {
            "kind": "sequence",
            "field": "order_id",
            "pattern": "ORD-{i:04d}",
            "count": 3,
        },
        limits,
    ) == ["ORD-0001", "ORD-0002", "ORD-0003"]
    assert expander.expand(
        {"kind": "number_range", "field": "q", "min": 0, "max": 10, "step": 5, "count": 3},
        limits,
    ) == [0, 5, 10]
    assert expander.expand({"kind": "null", "field": "x"}, limits) == [None]
    assert expander.expand(
        {"kind": "duplicate", "field": "x", "control_value": 7, "count": 2}, limits
    ) == [7, 7]
    assert expander.expand({"kind": "type_confusion", "field": "x"}, limits)[:3] == [
        None,
        "",
        0,
    ]
    random_values = expander.expand(
        {"kind": "random_sample", "field": "x", "min": 1, "max": 5, "count": 2}, limits
    )
    assert len(random_values) == 2
    assert all(1 <= value <= 5 for value in random_values)

    flows._validate_variation(
        {"kind": "sequence", "field": "order_id", "pattern": "ORD-{i:04d}", "count": 3},
        "variation",
        limits,
    )
    with pytest.raises(flows.FlowValidationError):
        flows._validate_variation(
            {"kind": "sequence", "field": "x", "pattern": "BAD-{x}"},
            "variation",
            limits,
        )

    path_variation = {"kind": "values", "target": "path", "values": ["/api/orders/ORD-0001"]}
    flows._validate_variation(path_variation, "variation", limits)
    req = flows._apply_variation(
        {"method": "GET", "path": "/api/x"}, path_variation, "/api/orders/ORD-0001"
    )
    assert req["path"] == "/api/orders/ORD-0001"
    with pytest.raises(flows.FlowValidationError):
        flows._apply_variation(
            {"method": "GET", "path": "/api/x"}, path_variation, "../etc/passwd"
        )

    appended = flows._apply_variation(
        {"method": "POST", "path": "/api/cart", "json": {"tags": ["a"]}},
        {"kind": "append", "field": "tags", "values": ["b"]},
        "b",
    )
    assert appended["json"]["tags"] == ["a", "b"]
    headers = flows._apply_variation(
        {"method": "GET", "path": "/api/x"},
        {"kind": "values", "target": "headers", "field": "X-Role", "values": ["admin"]},
        "admin",
    )
    assert headers["headers"] == {"X-Role": "admin"}


def test_variables_extract_validation():
    missing = _blank_flow(id="bad-placeholder")
    missing["steps"][0]["request"]["json"] = {"amount": "{{missing}}"}
    with pytest.raises(flows.FlowValidationError, match="unknown template variable"):
        flows.validate_flow(missing)

    early_capture = _blank_flow(id="early-capture")
    early_capture["steps"][0]["request"]["path"] = "/api/orders/{{captured.order_id}}"
    with pytest.raises(flows.FlowValidationError, match="unknown template variable"):
        flows.validate_flow(early_capture)

    bad_variable = _blank_flow(id="bad-variable")
    bad_variable["variables"] = {"bad-name": 1}
    with pytest.raises(flows.FlowValidationError):
        flows.validate_flow(bad_variable)

    bad_extract = _blank_flow(id="bad-extract")
    bad_extract["steps"][0]["extract"] = {"x": "cookie.a"}
    with pytest.raises(flows.FlowValidationError):
        flows.validate_flow(bad_extract)
    empty_extract = _blank_flow(id="empty-extract")
    empty_extract["steps"][0]["extract"] = {"x": "json."}
    with pytest.raises(flows.FlowValidationError):
        flows.validate_flow(empty_extract)

    absolute_path = _blank_flow(id="absolute-path-variation")
    absolute_path["steps"][0]["variation"] = {
        "kind": "values",
        "target": "path",
        "values": ["https://evil.example/x"],
    }
    with pytest.raises(flows.FlowValidationError):
        flows.validate_flow(absolute_path)

    with pytest.raises(flows.FlowValidationError):
        flows._render_request(
            {"method": "GET", "path": "/api/{{part}}"}, {"part": "../admin"}
        )

    missing_values = _blank_flow(id="forbidden-value-empty")
    missing_values["steps"][0]["rule"] = {"kind": "forbidden_value"}
    with pytest.raises(flows.FlowValidationError):
        flows.validate_flow(missing_values)


def test_flow_variables_are_interpolated_in_request_and_readback():
    target = fixture_url("banking-lab")
    flow = _blank_flow(id="variable-interpolation")
    flow["variables"] = {"who": "alice", "amount": -25}
    flow["steps"][0]["request"] = {
        "method": "POST",
        "path": "/api/transfer",
        "json": {
            "from": "{{who}}",
            "to": "bob",
            "amount": "{{amount}}",
            "currency": "NGN",
        },
    }
    flow["steps"][0]["readback"] = {
        "identity": "alice",
        "method": "GET",
        "path": "/api/account/{{who}}",
        "json_path": "balance",
    }
    flows.validate_flow(flow)
    result = flows.run_flow(
        flow,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target),
        approval={"approved_by": "operator-1"},
        lab_targets=[target],
    )
    assert result["findings"], result
    body = result["steps"][0]["request"]["body"]
    assert body["from"] == "alice"
    assert body["amount"] == -25
    assert result["steps"][0]["state_before"]["value"] == 1000


def test_flow_extract_captures_response_value_for_later_steps():
    target = fixture_url("banking-lab")
    flow = _blank_flow(id="extract-capture")
    flow["steps"] = [
        {
            "name": "create-card",
            "identity": "alice",
            "request": {
                "method": "POST",
                "path": "/api/virtual-cards",
                "json": {"name": "extract-card"},
            },
            "extract": {"card_id": "json.id"},
            "rule": {"kind": "expected_status", "expected_status": [200, 201]},
        },
        {
            "name": "raise-limit",
            "identity": "alice",
            "request": {
                "method": "POST",
                "path": "/api/virtual-cards/{{captured.card_id}}/limit",
                "json": {"credit_limit": 999999},
            },
            "readback": {
                "identity": "alice",
                "method": "GET",
                "path": "/api/virtual-cards/{{captured.card_id}}",
                "json_path": "credit_limit",
            },
            "rule": {"kind": "forbidden_transition"},
        },
    ]
    flows.validate_flow(flow)
    result = flows.run_flow(
        flow,
        target=target,
        identities=FLOW_IDENTITY_HEADERS,
        guard=_guard(target),
        approval={"approved_by": "operator-1"},
        lab_targets=[target],
    )
    assert result["blocked_reason"] == ""
    assert result["findings"], result
    assert result["steps"][1]["url"].endswith("/limit")
    assert result["steps"][1]["state_after"]["value"] == 999999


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


def test_all_flow_templates_run_on_lab_fixture_and_feed_regression_matrix(tmp_path):
    import requests as req

    target = fixture_url("banking-lab")
    engagement_id = run_engagement.create_engagement(target)
    records = []
    executed_domains = set()
    for path in _template_files():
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
        executed_domains.add(path.parent.name)
        if path.parent.name == "banking":
            records.append(flows.flow_result_to_regression_record(result))
    assert {"banking", "ecommerce"} <= executed_domains
    summary = regression_matrix.run_regression(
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
