"""Versioned verification contracts — one catalogue for both implementations.

P6 makes a verification result a claim with a *contract*, not a bare boolean.
The catalogue in ``contracts/verification_contracts.json`` is the single source
of truth: the Python reproduction engine and the TypeScript browser verifiers
read the same file, so a category cannot mean one thing on one side and
something else on the other.

The rule enforced here is deliberately strict:

* a contract only lists an implementation in ``implementations`` when a real
  verifier exists for it — there is no "planned" entry that could be mistaken
  for support;
* a type with no matching contract, or one whose contract does not list the
  calling implementation, resolves to ``None`` and the caller must report
  ``UNSUPPORTED`` (never a simulated reproduction);
* the catalogue is versioned (``schema_version``) and cross-checked at load time,
  so a malformed translation of the shared file fails closed instead of
  silently dropping a category.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

CATALOG_PATH = (
    Path(__file__).resolve().parents[3] / "contracts" / "verification_contracts.json"
)

#: Implementations this catalogue can describe. Python is the worker engine;
#: TypeScript is the Argus TUI browser verifier runner.
IMPLEMENTATIONS = ("python", "typescript")

#: Bumped only when the *shape* of a contract changes. A caller that reads a
#: contract from another version must re-read the catalogue instead of guessing.
CONTRACT_SCHEMA_VERSION = 1


class ContractCatalogueError(RuntimeError):
    """The shared contract catalogue is missing or malformed."""


@dataclass(frozen=True)
class VerificationContract:
    """Everything a verification must establish before it may claim proof."""

    contract_id: str
    version: str
    category: str
    aliases: tuple[str, ...]
    verifier_id: str
    verifier_version: str
    implementations: tuple[str, ...]
    required_prerequisites: tuple[str, ...]
    authorization: dict[str, Any]
    target_types: tuple[str, ...]
    procedure: dict[str, Any]
    positive_oracle: str
    negative_oracle: str
    required_evidence: tuple[str, ...]
    required_controls: tuple[str, ...]
    limits: dict[str, Any]
    failure_semantics: dict[str, str]
    unsupported_conditions: tuple[str, ...]

    def supports(self, implementation: str) -> bool:
        """Whether *implementation* has a real verifier for this contract."""
        return implementation in self.implementations

    @property
    def per_request_timeout(self) -> float:
        return float(self.limits.get("per_request_timeout_seconds", 10.0))

    @property
    def total_timeout(self) -> float:
        return float(self.limits.get("total_timeout_seconds", 45.0))

    @property
    def max_requests(self) -> int:
        return int(self.limits.get("max_requests", 6))

    @property
    def max_redirects(self) -> int:
        return int(self.limits.get("max_redirects", 3))

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "version": self.version,
            "category": self.category,
            "aliases": list(self.aliases),
            "verifier_id": self.verifier_id,
            "verifier_version": self.verifier_version,
            "implementations": list(self.implementations),
            "required_prerequisites": list(self.required_prerequisites),
            "authorization": self.authorization,
            "target_types": list(self.target_types),
            "procedure": self.procedure,
            "positive_oracle": self.positive_oracle,
            "negative_oracle": self.negative_oracle,
            "required_evidence": list(self.required_evidence),
            "required_controls": list(self.required_controls),
            "limits": self.limits,
            "failure_semantics": self.failure_semantics,
            "unsupported_conditions": list(self.unsupported_conditions),
        }


def _normalise(value: str) -> str:
    return (value or "").strip().lower().replace(" ", "-").replace("_", "-")


def _read_catalogue(path: Path = CATALOG_PATH) -> tuple[dict[str, Any], bytes]:
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:  # missing catalogue must fail closed, not look empty
        raise ContractCatalogueError(
            f"verification contract catalogue is unreadable at {path}: {exc}"
        ) from exc
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ContractCatalogueError(
            f"verification contract catalogue is malformed at {path}: {exc}"
        ) from exc
    if not isinstance(payload, dict):
        raise ContractCatalogueError("verification contract catalogue is not an object")
    if payload.get("schema_version") != CONTRACT_SCHEMA_VERSION:
        raise ContractCatalogueError(
            "verification contract catalogue schema version "
            f"{payload.get('schema_version')!r} is not {CONTRACT_SCHEMA_VERSION}"
        )
    contracts = payload.get("contracts")
    if not isinstance(contracts, list) or not contracts:
        raise ContractCatalogueError("verification contract catalogue has no contracts")
    return payload, raw_bytes


def _build_contract(entry: dict[str, Any], index: int) -> VerificationContract:
    if not isinstance(entry, dict):
        raise ContractCatalogueError(f"contract {index} is not an object")

    def _text(name: str, *, default: str = "") -> str:
        value = entry.get(name, default)
        if not isinstance(value, str) or not value.strip():
            raise ContractCatalogueError(f"contract {index} has no {name}")
        return value.strip()

    def _tuple(name: str) -> tuple[str, ...]:
        value = entry.get(name) or []
        if not isinstance(value, list):
            raise ContractCatalogueError(f"contract {index}.{name} is not a list")
        return tuple(str(item) for item in value)

    implementations = _tuple("implementations")
    unknown = [impl for impl in implementations if impl not in IMPLEMENTATIONS]
    if unknown:
        raise ContractCatalogueError(
            f"contract {index} names unknown implementations {unknown}"
        )
    if not implementations:
        raise ContractCatalogueError(
            f"contract {index} has no real implementation and must not be listed"
        )

    procedure = entry.get("procedure")
    if not isinstance(procedure, dict):
        raise ContractCatalogueError(f"contract {index}.procedure is not an object")
    authorization = entry.get("authorization")
    if not isinstance(authorization, dict):
        raise ContractCatalogueError(f"contract {index}.authorization is not an object")
    limits = entry.get("limits")
    if not isinstance(limits, dict):
        raise ContractCatalogueError(f"contract {index}.limits is not an object")
    failure_semantics = entry.get("failure_semantics")
    if not isinstance(failure_semantics, dict):
        raise ContractCatalogueError(
            f"contract {index}.failure_semantics is not an object"
        )

    return VerificationContract(
        contract_id=_text("contract_id"),
        version=_text("version"),
        category=_text("category"),
        aliases=_tuple("aliases"),
        verifier_id=_text("verifier_id"),
        verifier_version=_text("verifier_version"),
        implementations=implementations,
        required_prerequisites=_tuple("required_prerequisites"),
        authorization=authorization,
        target_types=_tuple("target_types"),
        procedure=procedure,
        positive_oracle=_text("positive_oracle"),
        negative_oracle=_text("negative_oracle"),
        required_evidence=_tuple("required_evidence"),
        required_controls=_tuple("required_controls"),
        limits=limits,
        failure_semantics={str(k): str(v) for k, v in failure_semantics.items()},
        unsupported_conditions=_tuple("unsupported_conditions"),
    )


@lru_cache(maxsize=1)
def _catalogue() -> tuple[tuple[VerificationContract, ...], str]:
    payload, raw_bytes = _read_catalogue()
    contracts = tuple(
        _build_contract(entry, index)
        for index, entry in enumerate(payload["contracts"])
    )
    seen: dict[str, VerificationContract] = {}
    for contract in contracts:
        if contract.contract_id in seen:
            raise ContractCatalogueError(
                f"duplicate contract id {contract.contract_id!r}"
            )
        seen[contract.contract_id] = contract
    # The fingerprint is the digest of the *shared file bytes*, not of a
    # re-serialisation: both implementations must be able to compare it against
    # the artefact they read, and formatting differences must not hide drift.
    fingerprint = hashlib.sha256(raw_bytes).hexdigest()
    return contracts, fingerprint


def contracts() -> tuple[VerificationContract, ...]:
    """Every versioned contract in the catalogue."""
    return _catalogue()[0]


def catalogue_fingerprint() -> str:
    """Digest of the shared catalogue, so both implementations can compare it."""
    return _catalogue()[1]


def proof_statuses() -> tuple[str, ...]:
    """The canonical proof statuses the catalogue recognises (for parity tests)."""
    return tuple(str(value) for value in _read_catalogue()[0].get("proof_statuses", ()))


def contract_by_id(contract_id: str) -> VerificationContract | None:
    for contract in contracts():
        if contract.contract_id == contract_id:
            return contract
    return None


def _aliases_for(contract: VerificationContract) -> set[str]:
    return {_normalise(contract.category)} | {
        _normalise(alias) for alias in contract.aliases
    }


def resolve_contract(
    finding_type: str | None,
    *,
    implementation: str = "python",
) -> VerificationContract | None:
    """Resolve the contract for *finding_type* for one implementation.

    Returns ``None`` when no contract matches or when the matched contract does
    not name *implementation*. A caller must treat both as ``UNSUPPORTED``;
    returning a placeholder contract here is exactly the simulated proof P6
    forbids.
    """
    wanted = _normalise(finding_type or "")
    if not wanted:
        return None
    for contract in contracts():
        if wanted in _aliases_for(contract) and contract.supports(implementation):
            return contract
    return None


def supported_categories(implementation: str = "python") -> tuple[str, ...]:
    return tuple(
        contract.category
        for contract in contracts()
        if contract.supports(implementation)
    )


def catalogue_mismatch(contract: VerificationContract) -> str | None:
    """Explain why *contract* is not the catalogue's own contract.

    A caller can build a :class:`VerificationContract` by hand — for example by
    relabelling the generic SQL-injection contract as a CVE reproduction. Such
    a contract proves nothing: the catalogue is the single source of truth for
    what a contract id means, so a diverging copy must be refused rather than
    accepted on its own say-so.

    Returns:
        ``None`` when the contract is exactly the catalogued one, otherwise a
        message naming the difference.
    """
    catalogued = contract_by_id(contract.contract_id)
    if catalogued is None:
        return (
            f"contract {contract.contract_id!r} is not in the verification "
            "catalogue"
        )
    if catalogued != contract:
        differing = sorted(
            field
            for field in catalogued.__dataclass_fields__
            if getattr(catalogued, field) != getattr(contract, field)
        )
        return (
            f"contract {contract.contract_id!r} does not match the catalogue "
            f"(differs in: {', '.join(differing)})"
        )
    return None


def check_contract_passed(
    contract: VerificationContract,
    *,
    verifier_id: str,
    verifier_version: str,
    contract_version: str,
) -> str | None:
    """Explain why a claimed contract pass is not the contract's own pass.

    Promotion calls this before it writes ``CONFIRMED``: a caller that names a
    contract id but not the verifier/version that actually ran has not produced
    the contract's proof, and a mismatched version is a different procedure.
    """
    if verifier_id != contract.verifier_id:
        return (
            f"verifier {verifier_id!r} did not run contract "
            f"{contract.contract_id!r} (expected {contract.verifier_id!r})"
        )
    if verifier_version != contract.verifier_version:
        return (
            f"verifier version {verifier_version!r} is not "
            f"{contract.verifier_version!r} for contract {contract.contract_id!r}"
        )
    if contract_version != contract.version:
        return (
            f"contract version {contract_version!r} is not {contract.version!r} "
            f"for {contract.contract_id!r}"
        )
    return None
