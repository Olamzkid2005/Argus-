"""Shared support for Incremental Intelligence tests.

Every verified discovery is produced by the real SPEC service and the real
SQLite engagement record. Authoritative verification rows use the existing
``spec_authority_support`` helper so the production verification boundary is
exercised rather than mocked away.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any

from spec.learner import OutcomeSubmission
from spec.models import EnvironmentProfile, ProcedureStep
from tests import spec_authority_support as support


def new_engagement(
    db_path: str,
    *,
    org_id: str,
    target: str = "https://app.example.com",
    metadata: dict[str, Any] | None = None,
    authorized_scope: dict[str, Any] | str | None = None,
    status: str = "running",
) -> str:
    """Insert a real local engagement row and return its id."""
    from database.sqlite_backend import SQLiteEngagementRepo

    SQLiteEngagementRepo(db_path).close()  # ensure the schema exists
    engagement_id = f"eng-{uuid.uuid4()}"
    scope_value = (
        json.dumps(authorized_scope)
        if isinstance(authorized_scope, dict)
        else authorized_scope
    )
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """INSERT INTO engagements
               (id, org_id, target, target_url, status, metadata,
                authorized_scope, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))""",
            (
                engagement_id,
                org_id,
                target,
                target,
                status,
                json.dumps(metadata or {}),
                scope_value,
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return engagement_id


def default_environment(**overrides: Any) -> EnvironmentProfile:
    values: dict[str, Any] = {
        "platform": "linux",
        "operating_system": "debian",
        "service": "nginx",
        "service_version": "1.18",
        "initial_access": "unauthenticated assessment",
        "privileges": ["network access"],
    }
    values.update(overrides)
    return EnvironmentProfile.from_dict(values)


def login_context_metadata(
    *,
    extra: dict[str, Any] | None = None,
    environment: dict[str, Any] | None = None,
    technologies: list[str] | None = None,
    architecture: list[str] | None = None,
    security_controls: list[str] | None = None,
    conditions: list[str] | None = None,
    vulnerability_classes: list[str] | None = None,
    infrastructure: list[str] | None = None,
    asset_relationships: list[str] | None = None,
) -> dict[str, Any]:
    """Engagement metadata whose context describes a PHP login application."""
    env = environment or default_environment().to_dict()
    context = {
        "technologies": technologies
        if technologies is not None
        else ["nginx", "php", "mysql"],
        "architecture": architecture
        if architecture is not None
        else ["multi-tier web application"],
        "infrastructure": infrastructure
        if infrastructure is not None
        else ["reverse_proxy:nginx"],
        "asset_relationships": asset_relationships
        if asset_relationships is not None
        else ["has_authentication_flow"],
        "vulnerability_classes": vulnerability_classes
        if vulnerability_classes is not None
        else ["authentication-weakness"],
        "security_controls": security_controls
        if security_controls is not None
        else ["rate limiting absent"],
        "conditions": conditions
        if conditions is not None
        else ["default administrative credentials accepted"],
        "environment": env,
    }
    metadata: dict[str, Any] = {"intelligence_context": context}
    if extra:
        metadata.update(extra)
    return metadata


def verified_submission(
    *,
    engagement_id: str,
    contract: Any,
    action_id: str,
    category: str,
    objective: str,
    objective_tool: str = "hydra",
    tool_sequence: list[str] | None = None,
    steps: list[ProcedureStep] | None = None,
    environment: EnvironmentProfile | None = None,
    rationale: str = "the login form returned a distinct length for a valid credential",
    expected_result: str = "an authenticated session",
    evidence_refs: list[str] | None = None,
    actual_result: str = "authenticated as admin",
    verification_timestamp: str = "2026-12-01T00:00:00+00:00",
    extra_fields: dict[str, Any] | None = None,
    persist: bool = True,
) -> OutcomeSubmission:
    env = environment or default_environment()
    tools = tool_sequence or ["httpx", "hydra"]
    step_list = steps or [
        ProcedureStep(stage="discover", tool="httpx", parameters={"path": "/login"}),
        ProcedureStep(
            stage="brute-force",
            tool="hydra",
            parameters={"service": "http-post-form"},
        ),
    ]
    refs = evidence_refs or [f"evidence/{engagement_id}/login-proof.json"]
    submission = OutcomeSubmission(
        engagement_id=engagement_id,
        action_id=action_id,
        category=category,
        objective=objective,
        tool=objective_tool,
        tool_sequence=tools,
        steps=step_list,
        rationale=rationale,
        expected_result=expected_result,
        environment=env,
        proof_status="reproduced",
        verification_contract_id=contract.contract_id,
        verification_contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        verification_timestamp=verification_timestamp,
        real_http=True,
        evidence_refs=refs,
        tool_execution_refs=[f"exec-{engagement_id}-{action_id}"],
        verification_result="CONFIRMED",
        evidence_engagement_id=engagement_id,
        independently_verified=True,
        actual_result=actual_result,
        state_change="session cookie obtained",
    )
    if extra_fields:
        for key, value in extra_fields.items():
            setattr(submission, key, value)
    return support.persist(submission) if persist else submission


def learn_verified(
    spec_service: Any,
    *,
    tenant_id: str,
    engagement_id: str,
    contract: Any,
    action_id: str = "a-1",
    category: str = "authentication-weakness",
    objective: str = "bypass a login form using default administrative credentials",
    **kwargs: Any,
):
    submission = verified_submission(
        engagement_id=engagement_id,
        contract=contract,
        action_id=action_id,
        category=category,
        objective=objective,
        **kwargs,
    )
    decision = spec_service.learn_now(tenant_id=tenant_id, submission=submission)
    assert decision.record is not None and decision.record.is_reusable, decision
    return decision.record
