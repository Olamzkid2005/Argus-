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
        "csrf",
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

#: Contract verifier identity -> extended oracle category. The engine uses this
#: map to decide whether a contract's named verifier can actually run.
EXTENDED_VERIFIERS: dict[str, str] = {
    "bola.BOLAVerifier": "bola",
    "security_verification.bola.verify_bopla": "bopla",
    "security_verification.flows.verify_flow_result": "business_flow",
    "security_verification.session_lifecycle.verify_session_lifecycle": "session_lifecycle",
    "security_verification.upload.verify_upload": "upload",
    "security_verification.graphql_authz.verify_graphql_authz": "graphql_authz",
    "security_verification.ai_security.verify_ai_security": "ai_prompt_injection",
    "security_verification.mass_assignment.verify_mass_assignment": "mass_assignment",
    "security_verification.rate_limit.verify_rate_limit": "rate_limit",
    "security_verification.static_proofs.verify_plaintext_credential_storage": "static_credential_storage",
    "security_verification.static_proofs.verify_code_sqli": "static_code_sqli",
    "security_verification.static_proofs.verify_hardcoded_secret": "static_secret",
    "security_verification.static_proofs.verify_client_controlled_currency": "static_client_currency",
    "security_verification.static_proofs.verify_ai_prompt_config_exposure": "static_ai_config",
}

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
        csrf,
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
                allow_privileged=bool(
                    finding.get("allow_privileged")
                    if finding.get("allow_privileged") is not None
                    else evidence_in.get("allow_privileged")
                ),
                login_control=finding.get("login_control"),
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
        approval = finding.get("approval") or evidence_in.get("approval")
        lab_targets = finding.get("lab_targets") or evidence_in.get("lab_targets")
        if not lab_targets and isinstance(approval, dict) and approval.get("target"):
            lab_targets = [str(approval["target"])]
        result = flows.run_flow(
            flow,
            target=target,
            identities=finding.get("identities") or evidence_in.get("identities") or {},
            guard=guard,
            engagement_id=str(finding.get("engagement_id") or ""),
            approval=approval,
            lab_targets=lab_targets,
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
            page_url=str(finding.get("page_url") or evidence_in.get("page_url") or ""),
            lfi_endpoints=finding.get("lfi_endpoints") or evidence_in.get("lfi_endpoints"),
            engagement_id=str(finding.get("engagement_id") or ""),
        )
        return _verdict_outcome(verdict, contract, endpoint)

    if category == "csrf":
        from urllib.parse import urlsplit

        readback_url = str(
            finding.get("readback_url") or evidence_in.get("readback_url") or ""
        )
        readback_json_path = str(
            finding.get("readback_json_path")
            or evidence_in.get("readback_json_path")
            or evidence_in.get("json_path")
            or ""
        )
        if not readback_url or not readback_json_path:
            return _missing_inputs(
                contract, endpoint, "readback_url and readback_json_path"
            )
        target = str(finding.get("target") or evidence_in.get("target") or "")
        if not target:
            parts = urlsplit(endpoint)
            target = f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else endpoint
        page_url = str(
            finding.get("page_url") or evidence_in.get("page_url") or target
        )
        headers = finding.get("headers") or evidence_in.get("headers") or {}
        forms: list[dict[str, Any]] = []
        source = "declared"
        declared_forms = finding.get("forms") or evidence_in.get("forms")
        if isinstance(declared_forms, list):
            forms = [item for item in declared_forms if isinstance(item, dict)]
        else:
            declared_form = finding.get("form") or evidence_in.get("form")
            if isinstance(declared_form, dict):
                forms = [declared_form]
        import requests

        session = requests.Session()
        try:
            if not forms:
                source = "html-form"
                forms = csrf.discover_state_forms(
                    session, guard, target, page_url, headers=headers
                )
                if not forms:
                    source = "api-call"
                    forms = csrf.discover_state_api_calls(
                        session, guard, target, page_url, headers=headers
                    )
            if endpoint and endpoint.rstrip("/") != target.rstrip("/"):
                endpoint_path = urlsplit(endpoint).path.rstrip("/")
                matching = [
                    form
                    for form in forms
                    if urlsplit(str(form.get("action") or "")).path.rstrip("/")
                    == endpoint_path
                ]
                if matching:
                    forms = matching
            if not forms:
                return _missing_inputs(
                    contract, endpoint, "state-changing CSRF form or API call"
                )
            outcomes: list[dict[str, Any]] = []
            errors: list[str] = []
            for form in forms[:3]:
                if not isinstance(form, dict) or not form.get("csrf_field"):
                    continue
                try:
                    verdict = csrf.verify_csrf_flow(
                        target=target,
                        form=form,
                        guard=guard,
                        readback_url=readback_url,
                        readback_json_path=readback_json_path,
                        client=session,
                        headers=headers,
                        field_name=str(
                            finding.get("field_name")
                            or evidence_in.get("field_name")
                            or "display_name"
                        ),
                        cross_origin=bool(
                            finding.get("cross_origin", True)
                            if "cross_origin" in finding
                            else evidence_in.get("cross_origin", True)
                        ),
                    )
                    outcome = _verdict_outcome(verdict, contract, endpoint)
                    outcome.setdefault("evidence", {})["csrf_discovery"] = {
                        "source": source,
                        "page_url": page_url,
                        "forms_checked": len(outcomes) + 1,
                    }
                    outcomes.append(outcome)
                    if outcome.get("reproduced") is True:
                        return outcome
                except Exception as exc:  # noqa: BLE001 - one form failure is not a pass
                    errors.append(type(exc).__name__)
            if not outcomes:
                return _verdict_outcome(
                    {
                        "reproduced": None,
                        "completed": False,
                        "supported": True,
                        "inconclusive": True,
                        "reason": "CSRF form verification could not run",
                        "evidence": {"errors": errors, "source": source},
                    },
                    contract,
                    endpoint,
                )
            inconclusive = next(
                (
                    item
                    for item in outcomes
                    if item.get("inconclusive") or not item.get("completed")
                ),
                None,
            )
            return inconclusive or outcomes[-1]
        finally:
            session.close()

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
            login_url=str(finding.get("login_url") or evidence_in.get("login_url") or ""),
            expiry_credentials=finding.get("expiry_credentials") or evidence_in.get("expiry_credentials"),
            idle_timeout_seconds=float(finding.get("idle_timeout_seconds") or evidence_in.get("idle_timeout_seconds") or 0),
            absolute_timeout_seconds=float(finding.get("absolute_timeout_seconds") or evidence_in.get("absolute_timeout_seconds") or 0),
        )
        return _verdict_outcome(verdict, contract, endpoint)

    if category == "graphql_authz":
        admin_headers = finding.get("admin_headers", evidence_in.get("admin_headers"))
        user_headers = finding.get("user_headers", evidence_in.get("user_headers"))
        # An empty dict is a real anonymous comparison identity; absence (None)
        # means the scanner could not resolve any role headers.
        if admin_headers is None or user_headers is None:
            return _missing_inputs(contract, endpoint, "admin_headers and user_headers")
        verdict = graphql_authz.verify_graphql_authz(
            endpoint=endpoint,
            admin_headers=admin_headers,
            user_headers=user_headers,
            guard=guard,
            user_identity=str(finding.get("user_identity") or evidence_in.get("user_identity") or "bob"),
            identities=finding.get("identities") or evidence_in.get("identities"),
            max_fields=finding.get("max_fields") or evidence_in.get("max_fields"),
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
            config_url=str(finding.get("config_url") or evidence_in.get("config_url") or ""),
            auth_endpoints=finding.get("auth_endpoints") or evidence_in.get("auth_endpoints"),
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
            allow_privileged=bool(
                finding.get("allow_privileged")
                if finding.get("allow_privileged") is not None
                else evidence_in.get("allow_privileged")
            ),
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
            approval=finding.get("approval") or evidence_in.get("approval"),
            engagement_id=str(finding.get("engagement_id") or ""),
        )
        return _verdict_outcome(verdict, contract, endpoint)

    return _missing_inputs(contract, endpoint, "contract-specific evidence")
