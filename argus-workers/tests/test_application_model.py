"""Workstream 2: evidence-backed application behaviour model."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from security_verification.application_model import (
    ApplicationModel,
    Provenance,
    build_application_model,
)


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "assessments.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    yield


def test_model_records_actors_resources_operations_with_provenance():
    model = ApplicationModel("ENG-APP", "https://app.test")
    provenance = Provenance(
        source="observed_request",
        endpoint="https://app.test/api/transfer",
        method="POST",
        actor="alice",
        resource="transfer",
        evidence_refs=["exec-1"],
        confidence="observed",
        validation="confirmed",
    )
    model.record_actor("alice", kind="authenticated", roles=["customer"], provenance=provenance)
    model.record_resource("transfer", fields=["amount", "currency", "to"], provenance=provenance)
    operation = model.record_operation(
        method="POST",
        path="/api/transfer",
        action="transfer",
        resource_kind="transfer",
        actor="alice",
        request_fields=["amount", "currency", "to"],
        produces=["transfer"],
        provenance=provenance,
    )
    summary = model.planner_summary()
    assert summary["counts"]["actors"] == 1
    assert summary["counts"]["resources"] == 1
    assert summary["counts"]["operations"] == 1
    assert operation.action == "transfer"
    assert operation.resource_kind == "transfer"
    actor_entry = summary["operations"][0]
    assert actor_entry["confidence"] == "observed"
    assert actor_entry["validation"] == "confirmed"
    assert actor_entry["evidence"] == 1


def test_inferred_relationships_are_not_presented_as_confirmed():
    model = ApplicationModel("ENG-INF", "https://app.test")
    infer = Provenance(
        source="recon",
        endpoint="https://app.test/api/payments",
        confidence="inferred",
        validation="unconfirmed",
    )
    model.record_resource("payments", endpoints=["https://app.test/api/payments"], provenance=infer)
    model.record_operation(
        method="GET", path="/api/payments", resource_kind="payments", provenance=infer
    )
    model.record_operation(
        method="POST",
        path="/api/payments",
        action="create",
        resource_kind="payments",
        provenance=infer,
    )
    model.declared_dependencies()
    assert model.dependencies, "create → later operation dependency must be inferred"
    dependency = model.dependencies[0]
    assert dependency.provenance[-1].confidence == "inferred"
    assert dependency.provenance[-1].validation == "unconfirmed"
    summary = model.planner_summary()
    assert summary["dependencies"][0]["confidence"] == "inferred"


def test_recon_derivation_normalises_ids_and_discovers_auth_context():
    model = ApplicationModel("ENG-RECON", "https://app.test")
    model.derive_from_recon(
        {
            "target_url": "https://app.test",
            "live_endpoints": [
                "https://app.test/api/accounts/1234",
                "https://app.test/api/accounts/5678",
                "https://app.test/api/transfers",
            ],
            "auth_endpoints": ["https://app.test/api/login"],
            "has_login_page": True,
        }
    )
    keys = set(model.operations)
    # Two object ids collapse onto one operation.
    assert "GET /api/accounts/{id}" in keys
    assert "GET /api/transfers" in keys
    assert "GET /api/login" in keys
    assert {"anonymous", "authenticated"}.issubset(set(model.actors))
    summary = model.planner_summary()
    assert summary["counts"]["resources"] >= 2


def test_object_map_derivation_links_owner_and_provenance():
    raw_map = {
        "objects": [
            {
                "endpoint": "https://app.test/api/cards/7",
                "method": "GET",
                "object_type": "card",
                "object_id": "7",
                "owner": "alice",
                "role": "customer",
                "owner_response": {"status": 200, "fields": ["card_number", "limit"]},
                "other_identity_access": {"identity": "bob", "status": 403},
                "response_fields": ["card_number", "limit", "balance"],
                "sensitive_fields": ["card_number"],
            }
        ]
    }
    model = ApplicationModel("ENG-OBJ", "https://app.test")
    model.derive_from_object_map(raw_map)
    assert "card" in model.resources
    resource = model.resources["card"]
    assert "card_number" in resource.sensitive_fields
    operation = model.operations["GET /api/cards/{id}"]
    assert operation.requires_auth is True
    assert operation.provenance[-1].source == "object_map"
    assert operation.provenance[-1].validation == "confirmed"
    assert "alice" in model.actors


def test_429_and_timeout_do_not_invalidate_endpoint_but_404_does():
    model = ApplicationModel("ENG-HTTP", "https://app.test")
    model.record_operation(method="GET", path="/api/items", resource_kind="items", endpoint="https://app.test/api/items")
    rate = model.update_from_http_classification(
        "https://app.test/api/items", "GET", classification="rate_limited", status_code=429
    )
    assert rate["invalidated"] is False
    assert rate["replan_required"] is False
    assert model.endpoint_states["GET https://app.test/api/items"].valid is True
    assert model.replan_required is False

    timeout = model.update_from_http_classification(
        "https://app.test/api/items", "GET", classification="timeout"
    )
    assert timeout["invalidated"] is False
    assert model.endpoint_states["GET https://app.test/api/items"].valid is True

    not_found = model.update_from_http_classification(
        "https://app.test/api/items",
        "GET",
        classification="not_found",
        status_code=404,
        evidence_refs=["exec-404"],
    )
    assert not_found["invalidated"] is True
    assert not_found["replan_required"] is True
    assert model.endpoint_states["GET https://app.test/api/items"].valid is False
    assert model.replan_required is True
    assert "revisit the application model" in model.replan_reason
    operation = model.operations["GET /api/items"]
    assert operation.provenance[-1].validation == "invalidated"
    assert operation.provenance[-1].confidence == "observed"


def test_auth_failure_marks_operation_as_requiring_auth():
    model = ApplicationModel("ENG-AUTH", "https://app.test")
    model.record_operation(method="GET", path="/api/orders", resource_kind="orders")
    assert model.operations["GET /api/orders"].requires_auth is None
    model.update_from_http_classification(
        "https://app.test/api/orders", "GET", classification="auth_failure", status_code=401
    )
    operation = model.operations["GET /api/orders"]
    assert operation.requires_auth is True
    assert operation.provenance[-1].validation == "confirmed"


def test_persistence_round_trip_and_build_helper():
    model = build_application_model(
        "ENG-PERSIST",
        "https://app.test",
        recon={
            "target_url": "https://app.test",
            "api_endpoints": ["https://app.test/api/orders"],
        },
    )
    path = model.save()
    assert path.exists()
    loaded = ApplicationModel.load("ENG-PERSIST")
    assert loaded is not None
    assert "GET /api/orders" in loaded.operations
    assert loaded.target == "https://app.test"
    assert loaded.sources


def test_graph_projection_references_infrastructure_without_writing_graph_state():
    model = ApplicationModel("ENG-GRAPH", "https://app.test")
    model.record_operation(
        method="GET", path="/api/orders", endpoint="https://app.test/api/orders"
    )
    projection = model.to_graph_projection()
    observations = projection["infrastructure_observations"]
    assert observations and observations[0]["asset_type"] == "endpoint"
    application = projection["application"]
    assert any(node["type"] == "operation" for node in application["nodes"])
