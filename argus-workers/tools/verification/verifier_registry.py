"""Registry of real verifier implementations per contract category (W6.2 gate)."""

from __future__ import annotations

import importlib
from typing import Any

PYTHON_BUILTIN_ORACLES: dict[str, str] = {
    "sql_injection": "tools.verification.reproduction_engine._reproduce_sqli",
    "open_redirect": "tools.verification.reproduction_engine._reproduce_open_redirect",
    "lfi": "tools.verification.reproduction_engine._reproduce_lfi",
    "jwt": "tools.verification.reproduction_engine._reproduce_jwt",
    "jwt_key_confusion": "tools.verification.reproduction_engine._reproduce_jwt_key_confusion",
    "csrf": "tools.verification.reproduction_engine._reproduce_csrf",
}
PYTHON_STAGE_ORACLES: dict[str, str] = {
    "bola": "security_verification.bola.verify_bola",
    "bopla": "security_verification.bola.verify_bopla",
    "business_flow": "security_verification.flows.verify_flow_result",
    "session_lifecycle": "security_verification.session_lifecycle.verify_session_lifecycle",
    "upload": "security_verification.upload.verify_upload",
    "graphql_authz": "security_verification.graphql_authz.verify_graphql_authz",
    "ai_prompt_injection": "security_verification.ai_security.verify_ai_security",
    "mass_assignment": "security_verification.mass_assignment.verify_mass_assignment",
    "rate_limit": "security_verification.rate_limit.verify_rate_limit",
    "static_credential_storage": "security_verification.static_proofs.verify_plaintext_credential_storage",
    "static_code_sqli": "security_verification.static_proofs.verify_code_sqli",
    "static_secret": "security_verification.static_proofs.verify_hardcoded_secret",
    "static_client_currency": "security_verification.static_proofs.verify_client_controlled_currency",
    "static_ai_config": "security_verification.static_proofs.verify_ai_prompt_config_exposure",
    "password_reset": "security_verification.coverage_checks.verify_password_reset",
    "ai_config_exposure": "security_verification.coverage_checks.verify_ai_config_exposure",
}

#: TypeScript browser verifier modules (category -> verifier file stem).
TYPESCRIPT_VERIFIER_MODULES: dict[str, str] = {
    "bola": "bola.ts",
    "xss_reflected": "xss.ts",
    "xss_stored": "xss.ts",
    "ssrf": "ssrf.ts",
    "lfi": "lfi.ts",
    "jwt": "jwt.ts",
    "secrets": "secrets.ts",
    "privilege_escalation": "priv-esc.ts",
}


def _resolve(path: str) -> Any:
    module_name, attr = path.rsplit(".", 1)
    try:
        module = importlib.import_module(module_name)
    except Exception:  # noqa: BLE001
        return None
    parent = getattr(module, attr, None)
    if parent is not None:
        return parent
    # Methods on the engine class live on the class, not the module.
    if attr.startswith("_reproduce_"):
        for value in vars(module).values():
            if isinstance(value, type) and hasattr(value, attr):
                return getattr(value, attr)
    return None


def python_oracles() -> dict[str, Any]:
    found: dict[str, Any] = {}
    for category, target in {**PYTHON_BUILTIN_ORACLES, **PYTHON_STAGE_ORACLES}.items():
        resolved = _resolve(target)
        if callable(resolved):
            found[category] = resolved
    return found


def typescript_categories() -> set[str]:
    from pathlib import Path

    root = (
        Path(__file__).resolve().parents[3]
        / "Argus-Tui/packages/opencode/src/argus/browser/verifiers"
    )
    return {
        category
        for category, filename in TYPESCRIPT_VERIFIER_MODULES.items()
        if (root / filename).is_file()
    }


def category_implementations() -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    for category in python_oracles():
        result.setdefault(category, set()).add("python")
    for category in typescript_categories():
        result.setdefault(category, set()).add("typescript")
    return result


def has_real_verifier(category: str, implementation: str) -> bool:
    return implementation in category_implementations().get(category, set())
