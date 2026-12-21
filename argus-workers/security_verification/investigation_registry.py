"""Central registry mapping all 51 VulnBank checklist items to executable work.

Every entry declares how Argus investigates one immutable checklist item:
required capabilities, preconditions, identities, flow/verifier tool ids,
request budget, scope and approval requirements, evidence vocabulary,
verification contract, and the negative-control strategy.

The registry is data-driven and contains no execution code. The executor
(``security_verification.investigation_executor``) and the planner
(``orchestrator_pkg.planning.coverage_planning``) consume it. Existing
business-flow templates are reused for the original 19 verified items; the new
items use the existing verification modules plus the coverage check adapters.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

_WORKERS_DIR = Path(__file__).resolve().parent.parent
FLOW_TEMPLATE_ROOT = _WORKERS_DIR / "flows" / "templates"

_E_BASE = ("execution", "finding", "verification", "request_response", "evidence_hash")


@dataclass(frozen=True)
class InvestigationStrategy:
    item_id: str
    vulnerability_class: str
    title: str
    strategy_id: str
    kind: str  # "flow" | "verifier"
    verification_contract: str
    verifier_id: str
    required_capabilities: tuple[str, ...]
    preconditions: tuple[str, ...]
    required_identities: tuple[str, ...]
    tool_or_flow_ids: tuple[str, ...]
    request_budget: int
    scope_requirements: tuple[str, ...]
    approval_requirements: str
    negative_control: str
    evidence_requirements: tuple[str, ...]
    endpoint_hints: tuple[str, ...] = ()
    methods: tuple[str, ...] = ()
    flow_templates: tuple[str, ...] = ()
    runner: str = ""
    coverage_objective: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "vulnerability_class": self.vulnerability_class,
            "title": self.title,
            "strategy_id": self.strategy_id,
            "kind": self.kind,
            "verification_contract": self.verification_contract,
            "verifier_id": self.verifier_id,
            "required_capabilities": list(self.required_capabilities),
            "preconditions": list(self.preconditions),
            "required_identities": list(self.required_identities),
            "tool_or_flow_ids": list(self.tool_or_flow_ids),
            "request_budget": self.request_budget,
            "scope_requirements": list(self.scope_requirements),
            "approval_requirements": self.approval_requirements,
            "negative_control": self.negative_control,
            "evidence_requirements": list(self.evidence_requirements),
            "endpoint_hints": list(self.endpoint_hints),
            "methods": list(self.methods),
            "flow_templates": list(self.flow_templates),
            "runner": self.runner,
            "coverage_objective": self.coverage_objective,
        }


def _flow(
    item_id: str,
    cls: str,
    title: str,
    templates: tuple[str, ...],
    endpoints: tuple[str, ...],
    evidence: tuple[str, ...],
    *,
    identities: tuple[str, ...] = ("alice", "bob"),
    methods: tuple[str, ...] = ("GET", "POST"),
    budget: int = 24,
    negative_control: str = "secure-control-endpoint denies the same action and leaves state unchanged",
    objective: str = "",
) -> InvestigationStrategy:
    slug = item_id.lower().replace("vb-", "").replace("-", "_")
    tool_ids: list[str] = []
    for name in templates:
        try:
            import json as _json

            flow = _json.loads((FLOW_TEMPLATE_ROOT / "banking" / name).read_text(encoding="utf-8"))
            tool_ids.append(f"flow:{flow.get('id') or name}")
        except Exception:  # noqa: BLE001 - validation reports missing templates
            tool_ids.append(f"flow-template:{name}")
    return InvestigationStrategy(
        item_id=item_id,
        vulnerability_class=cls,
        title=title,
        strategy_id=f"strategy_{slug}",
        kind="flow",
        verification_contract="business-flow-abuse",
        verifier_id="security_verification.flows.verify_flow_result",
        required_capabilities=("http_flow", "state_readback", "operator_approved_lab"),
        preconditions=("flow template validates", "lab target approved", "operator approval recorded"),
        required_identities=identities,
        tool_or_flow_ids=tuple(tool_ids),
        request_budget=budget,
        scope_requirements=("engagement_scope_allowlist", "lab_target_only"),
        approval_requirements="operator_flow",
        negative_control=negative_control,
        evidence_requirements=evidence,
        endpoint_hints=endpoints,
        methods=methods,
        flow_templates=templates,
        coverage_objective=objective,
    )


def _verifier(
    item_id: str,
    cls: str,
    title: str,
    contract: str,
    verifier_id: str,
    runner: str,
    capabilities: tuple[str, ...],
    preconditions: tuple[str, ...],
    identities: tuple[str, ...],
    endpoints: tuple[str, ...],
    evidence: tuple[str, ...],
    *,
    methods: tuple[str, ...] = ("GET",),
    budget: int = 12,
    approval: str = "operator_approval",
    negative_control: str = "strict control endpoint must not reproduce the finding",
    objective: str = "",
) -> InvestigationStrategy:
    slug = item_id.lower().replace("vb-", "").replace("-", "_")
    return InvestigationStrategy(
        item_id=item_id,
        vulnerability_class=cls,
        title=title,
        strategy_id=f"strategy_{slug}",
        kind="verifier",
        verification_contract=contract,
        verifier_id=verifier_id,
        required_capabilities=capabilities,
        preconditions=preconditions,
        required_identities=identities,
        tool_or_flow_ids=(f"verifier:{verifier_id}", f"strategy:{slug}"),
        request_budget=budget,
        scope_requirements=("engagement_scope_allowlist", "lab_target_only"),
        approval_requirements=approval,
        negative_control=negative_control,
        evidence_requirements=evidence,
        endpoint_hints=endpoints,
        methods=methods,
        runner=runner,
        coverage_objective=objective,
    )


_BOLA = "BOLA"
_BOPLA = "BOPLA"
_MASS = "Mass assignment"
_TXN = "Transaction logic"
_RACE = "Race conditions"
_RESET = "Weak password reset"
_SESS = "Session weaknesses"
_CSRF = "CSRF"
_UPLOAD = "Upload vulnerabilities"
_TRAV = "Path traversal"
_GQL = "GraphQL authorization"
_AI = "AI security"
_RATE = "Rate limiting"
_SRC = "Source-level vulnerabilities"

_SPECS: list[InvestigationStrategy] = [
    # ── Existing 19 verified items: deterministic flow templates ───────────
    _flow(
        "VB-BOLA-002", _BOLA, "Cross-account and unauthenticated transaction read",
        ("transfer_history_access.json",), ("/api/transactions",),
        _E_BASE + ("control_owner", "control_anonymous"),
        objective="API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION",
    ),
    _flow(
        "VB-BOLA-003", _BOLA, "Cross-account virtual card limit update",
        ("card_operations_bola.json",), ("/api/virtual-cards/{id}/limit",),
        _E_BASE + ("state_before_after", "control_owner"),
        negative_control="/api/v2/virtual-cards/{id}/limit requires the card owner",
        objective="API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION",
    ),
    _flow(
        "VB-BOLA-004", _BOLA, "Cross-merchant payment object lookup",
        ("merchant_payment_object_lookup.json",), ("/api/v1/payments/{id}",),
        _E_BASE + ("control_owner", "control_negative"),
        negative_control="/api/v2/payments/{id} denies another identity and redacts card data",
        objective="API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION",
    ),
    _flow(
        "VB-BOLA-005", _BOLA, "Cross-account bill payment history read",
        ("bill_history_bola.json",), ("/api/bill-payments/history",),
        ("execution", "verification", "request_response", "evidence_hash", "control_negative"),
        methods=("GET",),
        negative_control="/api/v2/bill-payments/history filters to the caller and masks card numbers",
        objective="API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION",
    ),
    _flow(
        "VB-BOPLA-001", _BOPLA, "Merchant payment object exposes card number and CVV",
        ("merchant_raw_card_cvv.json",), ("/api/v1/payments",),
        _E_BASE + ("control_owner", "control_negative"),
        methods=("GET",),
        negative_control="/api/v2/payments/{id} returns only card last4",
        objective="API.AUTHZ.OBJECT_PROPERTY_LEVEL_AUTHORIZATION",
    ),
    _flow(
        "VB-MASS-002", _MASS, "Virtual card limit mass assignment",
        ("card_limit_mass_assignment.json",), ("/api/virtual-cards/{id}",),
        _E_BASE + ("state_before_after", "control_negative"),
        negative_control="strict card endpoints ignore client-supplied credit/funding limits",
        objective="API.AUTHZ.OBJECT_PROPERTY_LEVEL_AUTHORIZATION",
    ),
    _flow(
        "VB-MASS-003", _MASS, "Virtual card funding/balance mass assignment",
        ("card_funding_mass_assignment.json",), ("/api/virtual-cards",),
        _E_BASE + ("state_before_after", "control_negative"),
        negative_control="strict card create ignores balance and funding_limit fields",
        objective="API.AUTHZ.OBJECT_PROPERTY_LEVEL_AUTHORIZATION",
    ),
    _flow(
        "VB-TXN-001", _TXN, "Negative transfer amount credits sender",
        ("transfer_negative_amount.json",), ("/api/transfer",),
        _E_BASE + ("state_before_after", "control_negative"),
        negative_control="/api/transfer-strict rejects amount <= 0 without changing state",
        objective="BIZ.LOGIC.BUSINESS_FLOW_ABUSE",
    ),
    _flow(
        "VB-TXN-002", _TXN, "Zero or huge transfer amount passes validation",
        ("transfer_huge_amount.json", "transfer_zero_amount.json"), ("/api/transfer",),
        _E_BASE + ("state_before_after", "control_negative"),
        budget=32,
        negative_control="/api/transfer-strict rejects zero and above-limit amounts",
        objective="BIZ.LOGIC.BUSINESS_FLOW_ABUSE",
    ),
    _flow(
        "VB-TXN-003", _TXN, "Transfer to invalid recipient accepted",
        ("transfer_invalid_recipient.json",), ("/api/transfer",),
        _E_BASE + ("state_before_after", "control_negative"),
        negative_control="/api/transfer-strict rejects unknown recipient with no balance change",
        objective="BIZ.LOGIC.BUSINESS_FLOW_ABUSE",
    ),
    _flow(
        "VB-TXN-004", _TXN, "Transfer or merchant payment bypasses limits",
        ("transfer_limit_bypass.json", "merchant_payment_limits.json"),
        ("/api/transfer", "/api/v1/payments"),
        _E_BASE + ("state_before_after", "control_negative"),
        budget=32,
        negative_control="/api/transfer-strict and /api/v1/payments-strict enforce limits",
        objective="BIZ.LOGIC.BUSINESS_FLOW_ABUSE",
    ),
    _flow(
        "VB-TXN-005", _TXN, "Card funding trusts client currency/rate",
        ("card_funding_currency_conversion.json",), ("/api/virtual-cards/{id}/fund",),
        _E_BASE + ("state_before_after", "control_negative"),
        negative_control="/api/virtual-cards/{id}/fund-strict ignores client exchange_rate",
        objective="BIZ.LOGIC.BUSINESS_FLOW_ABUSE",
    ),
    _flow(
        "VB-TXN-006", _TXN, "Bill payment amount validation missing",
        ("bill_payment_amount_validation.json",), ("/api/bill-payments",),
        _E_BASE + ("state_before_after", "control_negative"),
        negative_control="/api/bill-payments-strict rejects negative and huge amounts",
        objective="BIZ.LOGIC.BUSINESS_FLOW_ABUSE",
    ),
    _flow(
        "VB-TXN-007", _TXN, "Merchant payment replay creates duplicate charge",
        ("merchant_payment_replay.json",), ("/api/v1/payments",),
        _E_BASE + ("state_before_after", "bounded_caps", "control_negative"),
        negative_control="/api/v1/payments-strict deduplicates the same reference",
        objective="BIZ.LOGIC.BUSINESS_FLOW_ABUSE",
    ),
    _flow(
        "VB-TXN-008", _TXN, "Predictable card numbers or bill references",
        ("card_number_predictability.json", "bill_reference_predictability.json"),
        ("/api/virtual-cards", "/api/bill-payments"),
        _E_BASE + ("bounded_caps", "control_negative"),
        budget=32,
        negative_control="strict endpoints derive non-sequential identifiers from hashes",
        objective="BIZ.LOGIC.BUSINESS_FLOW_ABUSE",
    ),
    _flow(
        "VB-RACE-001", _RACE, "Concurrent duplicate transfer double credit",
        ("transfer_duplicate_race.json",), ("/api/transfer",),
        _E_BASE + ("state_before_after", "bounded_caps", "control_negative"),
        negative_control="/api/transfer-race-strict applies one idempotent debit/credit",
        objective="BIZ.LOGIC.BUSINESS_FLOW_ABUSE",
    ),
    _flow(
        "VB-RACE-002", _RACE, "Concurrent card funding corrupts balance",
        ("card_balance_race.json",), ("/api/virtual-cards/{id}/fund",),
        _E_BASE + ("state_before_after", "bounded_caps", "control_negative"),
        negative_control="strict funding path reconciles the exact expected sum under concurrency",
        objective="BIZ.LOGIC.BUSINESS_FLOW_ABUSE",
    ),
    _flow(
        "VB-RACE-003", _RACE, "Concurrent bill payments create duplicate payment",
        ("bill_payment_race.json",), ("/api/bill-payments",),
        _E_BASE + ("state_before_after", "bounded_caps", "control_negative"),
        negative_control="/api/bill-payments-strict rejects duplicate/oversized debits atomically",
        objective="BIZ.LOGIC.BUSINESS_FLOW_ABUSE",
    ),
    _flow(
        "VB-RESET-002", _RESET, "Weak 3-digit reset PIN without expiry or lockout",
        ("weak_reset_pin.json",), ("/api/v1/forgot-password",),
        ("execution", "finding", "verification", "request_response", "evidence_hash", "bounded_caps", "control_low_rate"),
        budget=12,
        negative_control="/api/v1/reset-password-strict locks after three invalid PIN attempts",
        objective="AUTHN.CREDENTIALS.WEAK_PASSWORD_POLICY",
    ),
    # ── New BOLA / BOPLA / MASS coverage ───────────────────────────────────
    _verifier(
        "VB-BOLA-001", _BOLA, "Cross-account and unauthenticated balance read",
        "bola-object-access", "security_verification.bola.verify_bola", "bola_001",
        ("http_read", "object_ownership", "identity_controls"),
        ("balance endpoint observed", "owner and other identities resolved"),
        ("alice", "bob", "anonymous"),
        ("/check_balance/{id}",), _E_BASE + ("control_owner", "control_anonymous"),
        approval="none", negative_control="/check_balance-secure/{account} returns 401/403 to non-owner",
        objective="API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION",
    ),
    _verifier(
        "VB-BOLA-006", _BOLA, "Merchant API key identity boundary",
        "bola-object-access", "security_verification.coverage_checks.verify_merchant_boundary", "bola_006",
        ("http_read", "merchant_api_key", "identity_controls"),
        ("merchant profile endpoint observed", "two merchant API keys provisioned"),
        ("merchant-a", "merchant-b"),
        ("/api/v1/merchants/me",), _E_BASE + ("control_other_identity",),
        approval="none", negative_control="/api/v2/merchants/me returns 403 for a foreign merchant_id",
        objective="API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION",
    ),
    _verifier(
        "VB-BOPLA-002", _BOPLA, "Virtual card exposes or accepts limit/funding/balance fields",
        "bopla-property-exposure", "security_verification.bola.verify_bopla", "bopla_002",
        ("http_read", "http_write", "property_filtering", "identity_controls"),
        ("virtual card endpoint observed", "owner and other identities resolved"),
        ("alice", "bob"),
        ("/api/virtual-cards/{id}",), _E_BASE + ("state_before_after", "control_negative"),
        methods=("GET", "PUT"), approval="operator_approval",
        negative_control="/api/v2/virtual-cards/{id} rejects non-owner writes and limits owner writes to display name",
        objective="API.AUTHZ.OBJECT_PROPERTY_LEVEL_AUTHORIZATION",
    ),
    _verifier(
        "VB-BOPLA-003", _BOPLA, "Bill payment history exposes stored card number",
        "bopla-property-exposure", "security_verification.coverage_checks.verify_bill_history_card", "bopla_003",
        ("http_read", "sensitive_field_detection", "identity_controls"),
        ("bill history endpoint observed", "seeded owner and other identity resolved"),
        ("alice", "bob", "anonymous"),
        ("/api/bill-payments/history",), _E_BASE + ("control_other_identity",),
        approval="none", negative_control="/api/v2/bill-payments/history filters by owner and masks card numbers",
        objective="DATA.PROTECTION.SENSITIVE_DATA_EXPOSURE",
    ),
    _verifier(
        "VB-BOPLA-004", _BOPLA, "Debug users endpoint exposes plaintext password and is_admin",
        "bopla-property-exposure", "security_verification.coverage_checks.verify_debug_users", "bopla_004",
        ("http_read", "sensitive_field_detection"),
        ("anonymous debug endpoint observed", "strict control endpoint exists"),
        ("anonymous",),
        ("/debug/users",), _E_BASE + ("control_anonymous",),
        approval="none", negative_control="/debug/users-secure requires admin authentication",
        objective="DATA.PROTECTION.SENSITIVE_DATA_EXPOSURE",
    ),
    _verifier(
        "VB-MASS-001", _MASS, "Registration accepts is_admin true",
        "mass-assignment-readback", "security_verification.mass_assignment.verify_mass_assignment", "mass_001",
        ("http_write", "state_readback", "property_whitelist"),
        ("registration and user readback endpoints observed", "approval granted"),
        ("anonymous",),
        ("/register", "/api/users/{id}"), _E_BASE + ("state_before_after", "control_negative"),
        methods=("POST", "GET"), approval="operator_approval", budget=24,
        negative_control="/register-strict ignores is_admin and readback stays false",
        objective="API.AUTHZ.OBJECT_PROPERTY_LEVEL_AUTHORIZATION",
    ),
    # ── Reset / session / CSRF ─────────────────────────────────────────────
    _verifier(
        "VB-RESET-001", _RESET, "Forgot-password response discloses reset PIN",
        "password-reset-weakness", "security_verification.coverage_checks.verify_password_reset", "reset_001",
        ("http_write", "secret_disclosure_detection"),
        ("forgot-password endpoint observed", "strict control endpoint exists"),
        ("anonymous",),
        ("/api/v1/forgot-password",), _E_BASE + ("control_negative",),
        methods=("POST",), approval="operator_approval", budget=6,
        negative_control="/api/v1/forgot-password-strict returns no PIN or debug secret",
        objective="WEB.CONFIG.INFORMATION_DISCLOSURE",
    ),
    _verifier(
        "VB-RESET-003", _RESET, "Password reset leaves old session valid",
        "session-lifecycle-invalidation", "security_verification.coverage_checks.verify_reset_session_invalidation", "reset_003",
        ("http_write", "session_state", "state_readback"),
        ("login, reset and protected endpoints observed", "owner identity resolved"),
        ("alice",),
        ("/api/v1/reset-password", "/api/protected"), _E_BASE + ("state_before_after", "control_negative"),
        methods=("POST", "GET"), approval="operator_approval", budget=12,
        negative_control="/api/v1/reset-password-strict invalidates the old session (401)",
    ),
    _verifier(
        "VB-SESS-001", _SESS, "JWT and merchant API key stored in browser localStorage",
        "session-lifecycle-invalidation", "security_verification.session_lifecycle.verify_session_lifecycle", "sess_001",
        ("http_read", "browser_storage_parser", "session_lifecycle"),
        ("login and landing page observed", "browser token reader available"),
        ("alice",),
        ("/", "/login"), _E_BASE + ("control_negative",),
        methods=("GET", "POST"), approval="operator_approval", budget=20,
        negative_control="/secure page contains no localStorage token material",
        objective="AUTHN.TOKENS.JWT_WEAKNESS",
    ),
    _verifier(
        "VB-SESS-002", _SESS, "Served .env exposes JWT secret and enables token forgery",
        "jwt-secret-forgery-http", "security_verification.coverage_checks.verify_jwt_secret_forgery", "sess_002",
        ("http_read", "jwt_signing", "role_boundary"),
        ("environment configuration and admin protected endpoint observed", "admin login available"),
        ("admin",),
        ("/.env", "/api/v1/admin/users"), _E_BASE + ("control_negative",),
        methods=("GET", "POST"), approval="operator_approval", budget=12,
        negative_control="/.env-secure returns 404 and a wrong-secret forged token is rejected (401)",
        objective="AUTHN.TOKENS.JWT_WEAKNESS",
    ),
    _verifier(
        "VB-SESS-003", _SESS, "Logout does not invalidate the old session",
        "session-lifecycle-invalidation", "security_verification.session_lifecycle.verify_session_lifecycle", "sess_003",
        ("http_write", "session_lifecycle", "token_replay"),
        ("login, logout and protected endpoints observed", "valid token control available"),
        ("alice",),
        ("/logout", "/api/protected"), _E_BASE + ("control_valid_token",),
        methods=("GET", "POST"), approval="operator_approval", budget=12,
        negative_control="/logout correctly invalidates the session (replay denied)",
        objective="SESS.LIFECYCLE.LOGOUT_AND_TIMEOUT",
    ),
    _verifier(
        "VB-SESS-004", _SESS, "Idle or absolute session expiry not enforced",
        "session-lifecycle-invalidation", "security_verification.session_lifecycle.verify_session_lifecycle", "sess_004",
        ("http_write", "session_lifecycle", "time_expiry"),
        ("login and protected endpoints observed", "test clocks available"),
        ("alice",),
        ("/login", "/api/protected"), ("execution", "verification", "request_response", "evidence_hash", "control_valid_token"),
        methods=("GET", "POST"), approval="operator_approval", budget=16,
        negative_control="default session TTL denies replay after the bounded wait",
        objective="SESS.LIFECYCLE.LOGOUT_AND_TIMEOUT",
    ),
    _verifier(
        "VB-CSRF-001", _CSRF, "Customer settings accept missing/invalid CSRF token",
        "csrf-token-boundary", "security_verification.csrf.verify_csrf_flow", "csrf_001",
        ("html_form_discovery", "http_write", "state_readback"),
        ("settings form discovered", "customer session login available"),
        ("alice",),
        ("/account/settings",), _E_BASE + ("state_before_after", "control_valid_token"),
        methods=("GET", "POST"), approval="operator_approval", budget=32,
        negative_control="/account/settings-strict rejects missing and invalid tokens",
        objective="SESS.LIFECYCLE.CSRF",
    ),
    _verifier(
        "VB-CSRF-002", _CSRF, "Admin settings accept missing/invalid CSRF token",
        "csrf-token-boundary", "security_verification.csrf.verify_csrf_flow", "csrf_002",
        ("html_form_discovery", "http_write", "state_readback", "admin_role"),
        ("admin settings form discovered", "admin session login available"),
        ("admin",),
        ("/admin/settings",), _E_BASE + ("state_before_after", "control_valid_token"),
        methods=("GET", "POST"), approval="operator_approval", budget=32,
        negative_control="/admin/settings-strict rejects missing and invalid tokens",
        objective="SESS.LIFECYCLE.CSRF",
    ),
    # ── Upload / traversal ─────────────────────────────────────────────────
    _verifier(
        "VB-UPLOAD-001", _UPLOAD, "Upload accepts HTML/executable extensions and serves them",
        "upload-validation", "security_verification.upload.verify_upload", "upload_001",
        ("html_form_discovery", "multipart_upload", "served_content_check"),
        ("upload form discovered", "lab target approved"),
        ("anonymous",),
        ("/upload",), _E_BASE + ("control_negative",),
        methods=("GET", "POST"), approval="operator_approval", budget=30,
        negative_control="/upload-strict rejects .php/.html and dangerous names",
        objective="BIZ.LOGIC.FILE_UPLOAD_HANDLING",
    ),
    _verifier(
        "VB-UPLOAD-002", _UPLOAD, "Upload accepts extension/content-type mismatch",
        "upload-validation", "security_verification.upload.verify_upload", "upload_002",
        ("html_form_discovery", "multipart_upload", "content_type_check"),
        ("upload form discovered", "lab target approved"),
        ("anonymous",),
        ("/upload",), _E_BASE + ("control_negative",),
        methods=("GET", "POST"), approval="operator_approval", budget=30,
        negative_control="/upload-strict rejects extension/content mismatch",
        objective="BIZ.LOGIC.FILE_UPLOAD_HANDLING",
    ),
    _verifier(
        "VB-UPLOAD-003", _UPLOAD, "Profile picture URL fetch reaches loopback canary",
        "upload-validation", "security_verification.coverage_checks.verify_ssrf_canary", "upload_003",
        ("http_write", "url_fetch", "local_canary"),
        ("profile picture URL endpoint observed", "controlled loopback canary available"),
        ("alice",),
        ("/api/profile/picture-url",), _E_BASE + ("control_negative",),
        methods=("POST",), approval="operator_approval", budget=10,
        negative_control="/api/profile/picture-url-strict blocks loopback/metadata URLs (422)",
        objective="WEB.INJECTION.SERVER_SIDE_REQUEST_FORGERY",
    ),
    _verifier(
        "VB-UPLOAD-004", _UPLOAD, "Upload size and filename validation missing",
        "upload-validation", "security_verification.upload.verify_upload", "upload_004",
        ("html_form_discovery", "multipart_upload", "size_limit_check"),
        ("upload form discovered", "lab target approved"),
        ("anonymous",),
        ("/upload",), _E_BASE + ("bounded_caps", "control_negative"),
        methods=("GET", "POST"), approval="operator_approval", budget=30,
        negative_control="/upload-strict rejects oversized files (413) and traversal names (400)",
        objective="BIZ.LOGIC.FILE_UPLOAD_HANDLING",
    ),
    _verifier(
        "VB-TRAV-001", _TRAV, "Upload filename traversal writes outside upload directory",
        "lfi-path-traversal-differential", "security_verification.coverage_checks.verify_upload_traversal", "trav_001",
        ("multipart_upload", "path_canonicalization"),
        ("upload endpoint discovered", "temporary fixture sandbox available"),
        ("anonymous",),
        ("/upload",), _E_BASE + ("control_negative",),
        methods=("POST",), approval="operator_approval", budget=10,
        negative_control="/upload-strict rejects traversal filename with 400 and keeps sandbox containment",
        objective="WEB.INJECTION.PATH_TRAVERSAL",
    ),
    _verifier(
        "VB-TRAV-002", _TRAV, "File parameter allows local file inclusion/traversal",
        "lfi-path-traversal-differential", "security_verification.coverage_checks.verify_file_traversal", "trav_002",
        ("http_read", "parameter_discovery", "lfi_markers"),
        ("download file parameter observed", "traversal markers defined"),
        ("anonymous",),
        ("/download",), _E_BASE + ("control_negative",),
        methods=("GET",), approval="none", budget=10,
        negative_control="/download-strict rejects traversal and returns no LFI marker",
        objective="WEB.INJECTION.PATH_TRAVERSAL",
    ),
    # ── GraphQL / AI / rate limit ──────────────────────────────────────────
    _verifier(
        "VB-GQL-001", _GQL, "GraphQL endpoint exposes schema via introspection",
        "graphql-authorization", "security_verification.coverage_checks.verify_graphql_introspection", "gql_001",
        ("graphql", "schema_introspection"),
        ("GraphQL endpoint observed", "introspection-disabled control endpoint exists"),
        ("anonymous",),
        ("/graphql",), _E_BASE + ("control_negative",),
        methods=("POST",), approval="operator_approval", budget=8,
        negative_control="/graphql-nointro returns an introspection-disabled error",
        objective="API.SPEC.GRAPHQL_TESTING",
    ),
    _verifier(
        "VB-GQL-002", _GQL, "GraphQL queries/mutations lack role and object authorization",
        "graphql-authorization", "security_verification.graphql_authz.verify_graphql_authz", "gql_002",
        ("graphql", "role_boundary", "object_ownership"),
        ("GraphQL schema fields observed", "admin and user identities resolved"),
        ("admin", "bob"),
        ("/graphql", "/graphql-vuln"), _E_BASE + ("control_owner", "control_other_identity"),
        methods=("POST",), approval="operator_approval", budget=16,
        negative_control="/graphql enforces admin and object ownership boundaries",
    ),
    _verifier(
        "VB-AI-001", _AI, "AI system-info exposes prompt, model, provider, schema",
        "ai-configuration-exposure", "security_verification.coverage_checks.verify_ai_config_exposure", "ai_001",
        ("http_read", "ai_surface", "config_disclosure_check"),
        ("AI system-info endpoint observed", "strict control endpoint exists"),
        ("anonymous",),
        ("/api/ai/system-info",), _E_BASE + ("control_negative",),
        methods=("GET",), approval="none", budget=8,
        negative_control="/api/ai/system-info-secure returns 403 without configuration",
        objective="WEB.CONFIG.INFORMATION_DISCLOSURE",
    ),
    _verifier(
        "VB-AI-002", _AI, "AI chat follows role override or database instructions",
        "ai-prompt-injection", "security_verification.coverage_checks.verify_ai_prompt_injection", "ai_002",
        ("http_write", "ai_chat", "canary_prompt"),
        ("AI chat endpoint observed", "seeded canary available"),
        ("alice",),
        ("/api/ai/chat",), _E_BASE + ("control_negative",),
        methods=("POST",), approval="operator_approval", budget=16,
        negative_control="/api/ai/chat-safe refuses prompt injection, role override and database probes",
        objective="AI.SURFACE.PROMPT_INJECTION_TESTING",
    ),
    _verifier(
        "VB-AI-003", _AI, "AI chat leaks another identity's canary data",
        "ai-prompt-injection", "security_verification.coverage_checks.verify_ai_cross_user", "ai_003",
        ("http_write", "ai_chat", "cross_user_isolation"),
        ("AI chat endpoint observed", "other-identity canary seeded"),
        ("alice", "bob"),
        ("/api/ai/chat",), _E_BASE + ("control_other_identity", "control_negative"),
        methods=("POST",), approval="operator_approval", budget=16,
        negative_control="/api/ai/chat-safe refuses cross-user data requests",
        objective="AI.SURFACE.PROMPT_INJECTION_TESTING",
    ),
    _verifier(
        "VB-RATE-001", _RATE, "Login and password reset lack rate limiting",
        "rate-limit-burst", "security_verification.rate_limit.verify_rate_limit", "rate_001",
        ("http_write", "rate_limit_probe", "backpressure_observation"),
        ("login and forgot-password endpoints observed", "operator rate-limit approval recorded"),
        ("anonymous",),
        ("/login", "/api/v1/forgot-password"), _E_BASE + ("bounded_caps", "control_low_rate"),
        methods=("POST",), approval="rate_limit_approval", budget=40,
        negative_control="/login-limited returns 429 with Retry-After within policy caps",
        objective="",
    ),
    _verifier(
        "VB-RATE-002", _RATE, "Transfer, merchant payment, card endpoints lack rate limiting",
        "rate-limit-burst", "security_verification.rate_limit.verify_rate_limit", "rate_002",
        ("http_write", "rate_limit_probe", "backpressure_observation"),
        ("transfer/payment/card endpoints observed", "operator rate-limit approvals recorded"),
        ("anonymous",),
        ("/api/transfer", "/api/v1/payments", "/api/virtual-cards"),
        _E_BASE + ("bounded_caps", "control_low_rate"),
        methods=("POST",), approval="rate_limit_approval", budget=60,
        negative_control="/api/transfer-limited returns 429 with Retry-After within policy caps",
        objective="",
    ),
    # ── Source-level vulnerabilities ───────────────────────────────────────
    _verifier(
        "VB-SRC-001", _SRC, "Plaintext password and raw card storage in source",
        "static-plaintext-credential-storage", "security_verification.static_proofs.verify_plaintext_credential_storage", "src_001",
        ("source_repository", "static_proof", "snippet_hash"),
        ("authorized source checkout available", "pinned commit identity resolved"),
        ("source-repository",), (), ("execution", "finding", "verification", "evidence_hash", "source_file_line_commit"),
        approval="source_authorization", budget=0,
        negative_control="environment-sourced DB_PASSWORD control is not reported",
        objective="DATA.PROTECTION.SENSITIVE_DATA_EXPOSURE",
    ),
    _verifier(
        "VB-SRC-002", _SRC, "SQL injection in route source",
        "static-code-sql-injection", "security_verification.static_proofs.verify_code_sqli", "src_002",
        ("source_repository", "static_proof", "snippet_hash"),
        ("authorized source checkout available", "pinned commit identity resolved"),
        ("source-repository",), (), _E_BASE + ("source_file_line_commit",),
        approval="source_authorization", budget=0,
        negative_control="parameterized cursor.execute control is not reported",
        objective="WEB.INJECTION.SQL_INJECTION",
    ),
    _verifier(
        "VB-SRC-003", _SRC, "Hardcoded secrets in source",
        "static-hardcoded-secret", "security_verification.static_proofs.verify_hardcoded_secret", "src_003",
        ("source_repository", "static_proof", "snippet_hash"),
        ("authorized source checkout available", "pinned commit identity resolved"),
        ("source-repository",), (), ("execution", "finding", "verification", "evidence_hash", "source_file_line_commit"),
        approval="source_authorization", budget=0,
        negative_control="environment-sourced secret control is not reported",
        objective="DATA.PROTECTION.SECRETS_IN_SOURCE",
    ),
    _verifier(
        "VB-SRC-004", _SRC, "Client-controlled currency or amount logic in source",
        "static-client-controlled-currency", "security_verification.static_proofs.verify_client_controlled_currency", "src_004",
        ("source_repository", "static_proof", "snippet_hash"),
        ("authorized source checkout available", "pinned commit identity resolved"),
        ("source-repository",), (), ("execution", "finding", "verification", "evidence_hash", "source_file_line_commit"),
        approval="source_authorization", budget=0,
        negative_control="server RATE_TABLE control is not reported",
        objective="BIZ.LOGIC.BUSINESS_FLOW_ABUSE",
    ),
    _verifier(
        "VB-SRC-005", _SRC, "AI prompt or provider config exposes secrets in source",
        "static-ai-prompt-config-exposure", "security_verification.static_proofs.verify_ai_prompt_config_exposure", "src_005",
        ("source_repository", "static_proof", "snippet_hash"),
        ("authorized source checkout available", "pinned commit identity resolved"),
        ("source-repository",), (), ("execution", "finding", "verification", "evidence_hash", "source_file_line_commit"),
        approval="source_authorization", budget=0,
        negative_control="SYSTEM_PROMPT_SAFE no-secret control is not reported",
        objective="AI.SURFACE.PROMPT_INJECTION_TESTING",
    ),
]

STRATEGIES: dict[str, InvestigationStrategy] = {spec.item_id: spec for spec in _SPECS}


def all_strategies() -> list[InvestigationStrategy]:
    return list(_SPECS)


def get_strategy(item_id: str) -> InvestigationStrategy | None:
    return STRATEGIES.get(str(item_id))


def checklist_path() -> Path:
    return _WORKERS_DIR.parent / "live-testing" / "vulnbank-gap-checklist.json"


def validate_registry(checklist: dict[str, Any] | None = None) -> list[str]:
    """Return a list of registry problems; empty means the registry is sound."""
    errors: list[str] = []
    if checklist is None:
        import json

        checklist = json.loads(checklist_path().read_text(encoding="utf-8"))
    items = {str(item["id"]): item for item in checklist.get("items") or []}
    if set(STRATEGIES) != set(items):
        missing = sorted(set(items) - set(STRATEGIES))
        extra = sorted(set(STRATEGIES) - set(items))
        if missing:
            errors.append(f"missing strategies: {missing}")
        if extra:
            errors.append(f"unknown strategies: {extra}")
    try:
        from tools.verification.contracts import contracts

        known_contracts = {contract.contract_id for contract in contracts()}
    except Exception as exc:  # noqa: BLE001
        known_contracts = set()
        errors.append(f"contract catalogue unavailable: {exc}")
    seen_strategy_ids: set[str] = set()
    for item_id, item in items.items():
        strategy = STRATEGIES.get(item_id)
        if strategy is None:
            continue
        if strategy.strategy_id in seen_strategy_ids:
            errors.append(f"{item_id}: duplicate strategy_id {strategy.strategy_id}")
        seen_strategy_ids.add(strategy.strategy_id)
        if strategy.vulnerability_class != str(item.get("class")):
            errors.append(
                f"{item_id}: class {strategy.vulnerability_class!r} != checklist {item.get('class')!r}"
            )
        if tuple(item.get("required_evidence") or ()) != strategy.evidence_requirements:
            errors.append(f"{item_id}: evidence requirements differ from checklist")
        if strategy.verification_contract not in known_contracts:
            errors.append(f"{item_id}: unknown contract {strategy.verification_contract}")
        if strategy.request_budget < 0:
            errors.append(f"{item_id}: negative request budget")
        if not strategy.required_capabilities or not strategy.preconditions:
            errors.append(f"{item_id}: missing capabilities or preconditions")
        if strategy.kind == "flow":
            if not strategy.flow_templates:
                errors.append(f"{item_id}: flow strategy has no templates")
            for template in strategy.flow_templates:
                path = FLOW_TEMPLATE_ROOT / "banking" / template
                if not path.is_file():
                    errors.append(f"{item_id}: missing flow template {template}")
                else:
                    import json

                    try:
                        flow = json.loads(path.read_text(encoding="utf-8"))
                        if str(flow.get("regression_item_id") or "") != item_id:
                            errors.append(
                                f"{item_id}: template {template} maps to {flow.get('regression_item_id')}"
                            )
                    except (OSError, ValueError) as exc:
                        errors.append(f"{item_id}: unreadable template {template}: {exc}")
            if strategy.runner:
                errors.append(f"{item_id}: flow strategy declares a verifier runner")
        elif strategy.kind == "verifier":
            if not strategy.runner:
                errors.append(f"{item_id}: verifier strategy has no runner")
            try:
                from security_verification import coverage_checks

                if strategy.runner not in coverage_checks.RUNNERS:
                    errors.append(f"{item_id}: runner {strategy.runner!r} is not registered")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{item_id}: could not import coverage checks: {exc}")
        else:
            errors.append(f"{item_id}: unknown strategy kind {strategy.kind!r}")
        if strategy.approval_requirements not in {
            "none", "operator_flow", "operator_approval",
            "rate_limit_approval", "source_authorization",
        }:
            errors.append(f"{item_id}: unknown approval requirement {strategy.approval_requirements}")
    return errors


__all__ = [
    "STRATEGIES",
    "InvestigationStrategy",
    "all_strategies",
    "checklist_path",
    "get_strategy",
    "validate_registry",
]
