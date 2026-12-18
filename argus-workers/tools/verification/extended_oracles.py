"""Dispatch for the Stage 2-5 verification contracts in the Python engine.

The core reproduction engine implements the original differential oracles
(SQLi, redirect, LFI, JWT, CSRF). This module exposes the newer verifier
categories so a contract that lists ``python`` resolves to a real oracle.
"""

from __future__ import annotations

from typing import Any

from tools.verification.reproduction_engine import ReproductionOutcome

#: Categories handled here (all implemented by security_verification modules).
EXTENDED_CATEGORIES = frozenset(
    {
        "bola",
        "bopla",
        "business_flow",
        "session_lifecycle",
        "upload",
        "graphql_authz",
        "ai_prompt_injection",
        "mass_assignment",
        "rate_limit",
        "static_credential_storage",
        "static_code_sqli",
        "static_secret",
        "static_client_currency",
        "static_ai_config",
    }
)

STATIC_VERIFIERS = {
    "static_credential_storage": (
        "security_verification.static_proofs",
        "verify_plaintext_credential_storage",
    ),
    "static_code_sqli": (
        "security_verification.static_proofs",
        "verify_code_sqli",
    ),
    "static_secret": (
        "security_verification.static_proofs",
        "verify_hardcoded_secret",
    ),
    "static_client_currency": (
        "security_verification.static_proofs",
        "verify_client_controlled_currency",
    ),
    "static_ai_config": (
        "security_verification.static_proofs",
        "verify_ai_prompt_config_exposure",
    ),
}


def _verdict_outcome(verdict: Any, contract: Any, endpoint: str) -> dict[str, Any]:
    payload = verdict.to_dict() if hasattr(verdict, "to_dict") else dict(verdict)
    evidence = dict(payload.get("evidence") or {})
    evidence.setdefault("contract_id", contract.contract_id)
    evidence.setdefault("endpoint", endpoint)
    return ReproductionOutcome(
        reproduced=payload.get("reproduced"),
        supported=bool(payload.get("supported", True)),
        completed=bool(payload.get("completed", True)),
        blocked=bool(payload.get("blocked", False)),
        inconclusive=bool(payload.get("inconclusive", False)),
        reason=str(payload.get("reason") or ""),
        evidence=evidence,
        evidence_refs=tuple(payload.get("evidence_refs") or ()),
        control_refs=tuple(payload.get("control_refs") or ()),
        error=payload.get("error"),
        blocked_reason=str(payload.get("reason") or "") if payload.get("blocked") else "",
        contract=contract,
    ).to_dict()


def _missing_inputs(contract: Any, endpoint: str, required: str) -> dict[str, Any]:
    return ReproductionOutcome(
        reproduced=None,
        supported=True,
        completed=False,
        blocked=False,
        inconclusive=True,
        reason=f"contract {contract.contract_id!r} needs verifier inputs in finding evidence: {required}",
        evidence={"contract_id": contract.contract_id, "endpoint": endpoint},
        contract=contract,
    ).to_dict()


def reproduce_extended(
    contract: Any,
    finding: dict[str, Any],
    endpoint: str,
    guard: Any,
    *,
    bounded_allow_internal: bool = False,
) -> dict[str, Any] | None:
    """Run the Stage 2-5 oracle for *contract*, or return None if not handled."""
    category = contract.category
    if category not in EXTENDED_CATEGORIES:
        return None
    evidence_in = finding.get("evidence") or {}

    if category in STATIC_VERIFIERS:
        module_name, func_name = STATIC_VERIFIERS[category]
        import importlib

        module = importlib.import_module(module_name)
        verifier = getattr(module, func_name)
        repo_root = (
            finding.get("repo_root")
            or evidence_in.get("repo_root")
            or finding.get("target")
            or ""
        )
        if not repo_root:
            return _missing_inputs(contract, endpoint, "repo_root")
        verdict = verifier(
            finding,
            repo_root,
            commit=str(finding.get("commit") or evidence_in.get("commit") or ""),
            allowed_roots=finding.get("allowed_roots") or evidence_in.get("allowed_roots"),
        )
        return _verdict_outcome(verdict, contract, endpoint)

    from security_verification import (
        ai_security,
        bola,
        flows,
        graphql_authz,
        mass_assignment,
        rate_limit,
        session_lifecycle,
        upload,
    )

    if category in ("bola", "bopla"):
        raw_map = finding.get("object_map") or evidence_in.get("object_map")
        identities = finding.get("identities") or evidence_in.get("identities")
        if not raw_map or not identities:
            return _missing_inputs(contract, endpoint, "object_map and identities")
        from security_verification.object_map import ObjectMap

        object_map = ObjectMap(
            engagement_id=str(raw_map.get("engagement_id") or ""),
            target=str(raw_map.get("target") or ""),
            objects=[bola.object_from_dict(o) for o in raw_map.get("objects", [])],
        )
        if category == "bola":
            verdict = bola.verify_bola(
                object_map,
                identities=identities,
                guard=guard,
                login_control=finding.get("login_control"),
            )
        else:
            verdict = bola.verify_bopla(
                object_map,
                identities=identities,
                guard=guard,
                allow_privileged=bool(finding.get("allow_privileged")),
            )
        return _verdict_outcome(verdict, contract, endpoint)

    if category == "business_flow":
        flow_result = finding.get("flow_result") or evidence_in.get("flow_result")
        if isinstance(flow_result, dict):
            verdict = flows.verify_flow_result(flow_result)
            return _verdict_outcome(verdict, contract, endpoint)
        flow = finding.get("flow") or evidence_in.get("flow")
        target = str(finding.get("target") or evidence_in.get("target") or endpoint)
        if not flow:
            return _missing_inputs(contract, endpoint, "flow definition")
        result = flows.run_flow(
            flow,
            target=target,
            identities=finding.get("identities") or evidence_in.get("identities") or {},
            guard=guard,
            engagement_id=str(finding.get("engagement_id") or ""),
            approval=finding.get("approval") or evidence_in.get("approval"),
        )
        return _verdict_outcome(flows.verify_flow_result(result), contract, endpoint)

    if category == "upload":
        target = str(finding.get("target") or evidence_in.get("target") or endpoint)
        if not endpoint:
            return _missing_inputs(contract, endpoint, "upload endpoint")
        verdict = upload.verify_upload(
            target=target,
            endpoint=endpoint,
            guard=guard,
            field=str(finding.get("field") or evidence_in.get("field") or "file"),
            approved_lab=bool(finding.get("approved_lab") or evidence_in.get("approved_lab")),
        )
        return _verdict_outcome(verdict, contract, endpoint)

    if category == "session_lifecycle":
        protected_url = str(finding.get("protected_url") or evidence_in.get("protected_url") or endpoint)
        logout_url = str(finding.get("logout_url") or evidence_in.get("logout_url") or "")
        session_headers = finding.get("session_headers") or evidence_in.get("session_headers")
        if not logout_url or not session_headers:
            return _missing_inputs(contract, endpoint, "logout_url and session_headers")
        target = str(finding.get("target") or evidence_in.get("target") or f"{protected_url}")
        verdict = session_lifecycle.verify_session_lifecycle(
            guard=guard,
            target=target,
            protected_url=protected_url,
            logout_url=logout_url,
            session_headers=session_headers,
            expired_headers=finding.get("expired_headers") or evidence_in.get("expired_headers"),
            storage_url=str(finding.get("storage_url") or evidence_in.get("storage_url") or ""),
        )
        return _verdict_outcome(verdict, contract, endpoint)

    if category == "graphql_authz":
        admin_headers = finding.get("admin_headers") or evidence_in.get("admin_headers")
        user_headers = finding.get("user_headers") or evidence_in.get("user_headers")
        if not admin_headers or not user_headers:
            return _missing_inputs(contract, endpoint, "admin_headers and user_headers")
        verdict = graphql_authz.verify_graphql_authz(
            endpoint=endpoint,
            admin_headers=admin_headers,
            user_headers=user_headers,
            guard=guard,
            user_identity=str(finding.get("user_identity") or evidence_in.get("user_identity") or "bob"),
        )
        return _verdict_outcome(verdict, contract, endpoint)

    if category == "ai_prompt_injection":
        canary = str(finding.get("canary") or evidence_in.get("canary") or "")
        verdict = ai_security.verify_ai_security(
            endpoint=endpoint,
            guard=guard,
            field_name=str(finding.get("field_name") or evidence_in.get("field_name") or "message"),
            identity=str(finding.get("identity") or evidence_in.get("identity") or "alice"),
            canary=canary,
            cross_user_markers=finding.get("cross_user_markers")
            or evidence_in.get("cross_user_markers")
            or [],
        )
        return _verdict_outcome(verdict, contract, endpoint)

    if category == "mass_assignment":
        readback_url = str(finding.get("readback_url") or evidence_in.get("readback_url") or "")
        baseline = finding.get("baseline_payload") or evidence_in.get("baseline_payload")
        if not readback_url or not isinstance(baseline, dict):
            return _missing_inputs(contract, endpoint, "readback_url and baseline_payload")
        verdict = mass_assignment.verify_mass_assignment(
            endpoint=endpoint,
            method=str(finding.get("method") or evidence_in.get("method") or "POST"),
            baseline_payload=baseline,
            readback_url=readback_url,
            guard=guard,
            identity_headers=finding.get("identity_headers")
            or evidence_in.get("identity_headers")
            or {},
            candidate_fields=finding.get("candidate_fields")
            or evidence_in.get("candidate_fields"),
            allowed_fields=finding.get("allowed_fields") or evidence_in.get("allowed_fields"),
            allow_privileged=bool(finding.get("allow_privileged")),
            approval=finding.get("approval") or evidence_in.get("approval"),
        )
        return _verdict_outcome(verdict, contract, endpoint)

    if category == "rate_limit":
        verdict = rate_limit.verify_rate_limit(
            endpoint=endpoint,
            guard=guard,
            method=str(finding.get("method") or evidence_in.get("method") or "POST"),
            endpoint_class=str(
                finding.get("endpoint_class") or evidence_in.get("endpoint_class") or "login"
            ),
            burst=finding.get("burst") or evidence_in.get("burst"),
            policy_caps=finding.get("policy_caps") or evidence_in.get("policy_caps"),
            headers=finding.get("headers") or evidence_in.get("headers") or {},
        )
        return _verdict_outcome(verdict, contract, endpoint)

    return _missing_inputs(contract, endpoint, "contract-specific evidence")
