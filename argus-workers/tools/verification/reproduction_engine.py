"""Contract-driven, authorized reproduction of vulnerability findings (P6).

This is the Python side of P6. It is deliberately small: a category is only
implemented when there is a verifier that actually sends a request to the
target, holds a control comparison and can state what it observed. Everything
else returns ``supported: False`` and downstream reports ``UNSUPPORTED`` — a
canned payload list is not a reproduction.

Two contracts are implemented for Python:

* SQL injection — a differential response oracle: the finding's payload and a
  benign control are sent to the same parameter, and the vulnerability is only
  reproduced when SQL error markers appear for the injection and not for the
  control.
* Open redirect — a redirect-chain oracle: the endpoint is requested without
  implicit redirect following, every hop is re-authorized, and the finding is
  only reproduced when the chain leaves the original origin for an authorized
  external destination while a same-origin control does not.

Both run behind :mod:`tools.verification.http_guard`, so authorization, scope,
egress and redirect revalidation happen before each request. A blocked check is
``blocked=True``, never a negative. A timeout, connection failure or HTTP error
is ``completed=False``, never a negative.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from tools.verification.contracts import VerificationContract, resolve_contract
from tools.verification.http_guard import (
    GuardedResponse,
    VerificationBlocked,
    VerificationTargetGuard,
)
from tools.verification.proof_status import proof_status_for

logger = logging.getLogger(__name__)

#: SQL error markers used by the differential oracle. A marker that also occurs
#: in the benign control is not evidence: the page may print it unconditionally.
SQL_ERROR_MARKERS: tuple[str, ...] = (
    "sql syntax",
    "mysql",
    "postgresql",
    "postgres",
    "ora-0",
    "oracle error",
    "sqlite",
    "unclosed quotation mark",
    "unterminated quoted string",
    "odbc",
    "driver",
    "db2",
    "microsoft ole db",
    "syntax error at or near",
)

DEFAULT_SQLI_PAYLOAD = "' OR '1'='1"
DEFAULT_BENIGN_VALUE = "arguscontrol123"


@dataclass(frozen=True)
class ReproductionOutcome:
    """A reproduction attempt, with the proof booleans and its evidence."""

    reproduced: bool | None
    supported: bool
    completed: bool
    blocked: bool
    reason: str
    evidence: dict[str, Any]
    inconclusive: bool = False
    evidence_refs: tuple[str, ...] = ()
    control_refs: tuple[str, ...] = ()
    error: str | None = None
    blocked_reason: str = ""
    contract: VerificationContract | None = None

    @property
    def proof_status(self) -> str:
        """The canonical proof status this attempt established."""
        return str(
            proof_status_for(
                reproduced=self.reproduced,
                completed=self.completed,
                supported=self.supported,
                blocked=self.blocked,
                inconclusive=self.inconclusive,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        contract = self.contract
        return {
            "reproduced": self.reproduced,
            "proof_status": self.proof_status,
            "supported": self.supported,
            "completed": self.completed,
            "blocked": self.blocked,
            "inconclusive": self.inconclusive,
            "reason": self.reason,
            "evidence": self.evidence,
            "evidence_refs": list(self.evidence_refs),
            "control_refs": list(self.control_refs),
            "error": self.error,
            "blocked_reason": self.blocked_reason,
            "contract": contract.to_dict() if contract else None,
            "contract_id": contract.contract_id if contract else "",
            "contract_version": contract.version if contract else "",
            "verifier_id": contract.verifier_id if contract else "",
            "verifier_version": contract.verifier_version if contract else "",
        }


def _parameter_name(finding: dict, endpoint: str) -> str:
    declared = finding.get("parameter") or finding.get("param")
    if isinstance(declared, str) and declared.strip():
        return declared.strip()
    try:
        query = parse_qsl(urlsplit(endpoint).query, keep_blank_values=True)
    except ValueError:
        query = []
    if query:
        return query[0][0]
    return "q"


def _with_parameter(endpoint: str, parameter: str, value: str) -> str:
    """Return *endpoint* with *parameter* replaced (or added) to *value*."""
    parts = urlsplit(endpoint)
    pairs = [
        (key, item)
        for key, item in parse_qsl(parts.query, keep_blank_values=True)
        if key != parameter
    ]
    pairs.append((parameter, value))
    return urlunsplit(parts._replace(query=urlencode(pairs, doseq=True)))


def _payload_for(finding: dict) -> str:
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        payload = evidence.get("payload") or evidence.get("attack")
        if isinstance(payload, str) and payload.strip():
            return payload
    payload = finding.get("payload")
    if isinstance(payload, str) and payload.strip():
        return payload
    return DEFAULT_SQLI_PAYLOAD


def _benign_for(payload: str) -> str:
    benign = "".join(ch for ch in payload if ch.isalnum() or ch in "-_")[:24]
    return benign or DEFAULT_BENIGN_VALUE


def _origin(url: str) -> tuple[str, str, int | None] | None:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return (parts.scheme, (parts.hostname or "").lower(), port)


class ReproductionEngine:
    """Reproduce a finding through its versioned contract, or say why not.

    Args:
        http_client: Optional async httpx-compatible client. Used by tests to
            drive controlled local fixtures through the real code path; the
            production path creates a short-lived ``httpx.AsyncClient``.
        guard_factory: Optional callable returning a
            :class:`VerificationTargetGuard`. Tests inject an explicit scope;
            production resolves the engagement's effective scope.
        per_request_timeout: Overrides the contract's per-request timeout.
    """

    def __init__(
        self,
        http_client: Any | None = None,
        *,
        guard_factory: Any | None = None,
        per_request_timeout: float | None = None,
        allow_internal: bool = False,
    ) -> None:
        self._http_client = http_client
        self._guard_factory = guard_factory
        self._per_request_timeout = per_request_timeout
        # Explicit opt-in for controlled local fixtures. Production never sets
        # this: internal hosts are refused unless the caller says otherwise.
        self._allow_internal = allow_internal

    # ── Public API ─────────────────────────────────────────────────────

    def reproduce(
        self,
        finding: dict,
        target: str,
        *,
        engagement_id: str = "",
        implementation: str = "python",
        allowed_targets: list[str] | None = None,
        blocked_targets: list[str] | None = None,
        mode: str = "allowlist",
        contract: VerificationContract | None = None,
    ) -> dict:
        """Synchronous entry point used by the verification agent.

        Runs the async implementation on a private event loop. A caller that is
        already inside a running loop must use :meth:`reproduce_async`.
        """
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(
                self.reproduce_async(
                    finding,
                    target,
                    engagement_id=engagement_id,
                    implementation=implementation,
                    allowed_targets=allowed_targets,
                    blocked_targets=blocked_targets,
                    mode=mode,
                    contract=contract,
                )
            )
        raise RuntimeError(
            "ReproductionEngine.reproduce() cannot run inside an event loop; "
            "await reproduce_async() instead"
        )

    async def reproduce_async(
        self,
        finding: dict,
        target: str,
        *,
        engagement_id: str = "",
        implementation: str = "python",
        allowed_targets: list[str] | None = None,
        blocked_targets: list[str] | None = None,
        mode: str = "allowlist",
        contract: VerificationContract | None = None,
    ) -> dict:
        """Reproduce *finding* against *target* under its versioned contract."""
        finding_type = finding.get("type") or finding.get("subtype") or ""
        contract = contract or resolve_contract(
            str(finding_type), implementation=implementation
        )
        if contract is None:
            return ReproductionOutcome(
                reproduced=None,
                supported=False,
                completed=True,
                blocked=False,
                reason=(
                    f"no real {implementation} verifier exists for issue type "
                    f"{finding_type!r}"
                ),
                evidence={"unsupported_type": str(finding_type)},
            ).to_dict()

        endpoint = (
            finding.get("endpoint")
            or finding.get("url")
            or target
            or ""
        )
        if not isinstance(endpoint, str) or not endpoint.strip():
            return ReproductionOutcome(
                reproduced=None,
                supported=True,
                completed=True,
                blocked=False,
                reason="finding has no endpoint to reproduce",
                evidence={"contract_id": contract.contract_id},
                contract=contract,
            ).to_dict()

        guard = self._make_guard(
            engagement_id=engagement_id,
            allowed_targets=allowed_targets,
            blocked_targets=blocked_targets,
            mode=mode,
        )

        # Authorize before creating the client: an out-of-scope endpoint must be
        # refused without any traffic, and a refusal is BLOCKED, not a negative.
        try:
            guard.authorize(endpoint)
        except VerificationBlocked as exc:
            return self._blocked(contract, exc.reason, endpoint)

        try:
            if contract.category == "sql_injection":
                return await self._reproduce_sqli(contract, finding, endpoint, guard)
            if contract.category == "open_redirect":
                return await self._reproduce_open_redirect(
                    contract, finding, endpoint, guard
                )
        except VerificationBlocked as exc:
            return self._blocked(contract, exc.reason, endpoint)
        except Exception as exc:  # a failed attempt is never a negative
            logger.debug("Reproduction failed for %s: %s", contract.category, exc)
            return ReproductionOutcome(
                reproduced=None,
                supported=True,
                completed=False,
                blocked=False,
                reason=f"verification failed before completing: {exc}",
                evidence={"contract_id": contract.contract_id, "endpoint": endpoint},
                error=str(exc),
                contract=contract,
            ).to_dict()

        # The catalogue listed the implementation but the engine has no oracle:
        # this is a programming error, so report unsupported rather than guess.
        return ReproductionOutcome(
            reproduced=None,
            supported=False,
            completed=True,
            blocked=False,
            reason=(
                f"contract {contract.contract_id!r} has no Python oracle in this "
                "engine"
            ),
            evidence={"contract_id": contract.contract_id},
        ).to_dict()

    # ── Guards and clients ─────────────────────────────────────────────

    def _make_guard(
        self,
        *,
        engagement_id: str,
        allowed_targets: list[str] | None,
        blocked_targets: list[str] | None,
        mode: str,
    ) -> VerificationTargetGuard:
        if self._guard_factory is not None:
            return self._guard_factory(
                engagement_id=engagement_id,
                allowed_targets=allowed_targets,
                blocked_targets=blocked_targets,
                mode=mode,
            )
        return VerificationTargetGuard(
            engagement_id=engagement_id or None,
            mode=mode,
            allowed_targets=allowed_targets,
            blocked_targets=blocked_targets,
            allow_internal=self._allow_internal,
        )

    async def _client(self, timeout: float):
        """Return (client, owns_client) for one attempt."""
        if self._http_client is not None:
            return self._http_client, False
        import httpx

        return httpx.AsyncClient(timeout=timeout, verify=True), True

    # ── SQL injection ──────────────────────────────────────────────────

    async def _reproduce_sqli(
        self,
        contract: VerificationContract,
        finding: dict,
        endpoint: str,
        guard: VerificationTargetGuard,
    ) -> dict:
        parameter = _parameter_name(finding, endpoint)
        payload = _payload_for(finding)
        benign = _benign_for(payload)
        timeout = self._per_request_timeout or contract.per_request_timeout

        client, owns = await self._client(timeout)
        try:
            injection = await self._send(
                client,
                guard,
                _with_parameter(endpoint, parameter, payload),
                contract=contract,
                timeout=timeout,
            )
            control = await self._send(
                client,
                guard,
                _with_parameter(endpoint, parameter, benign),
                contract=contract,
                timeout=timeout,
            )
        finally:
            if owns:
                await client.aclose()

        # The oracle is differential: a marker that appears in both responses is
        # page decoration, not proof, and a marker counts only when the injection
        # response has it and the control does not.
        injection_markers = {
            marker for marker in SQL_ERROR_MARKERS if marker in injection.body.lower()
        }
        control_markers = {
            marker for marker in SQL_ERROR_MARKERS if marker in control.body.lower()
        }
        new_markers = sorted(injection_markers - control_markers)

        evidence = {
            "contract_id": contract.contract_id,
            "contract_version": contract.version,
            "category": contract.category,
            "endpoint": injection.request_url,
            "parameter": parameter,
            "payload": payload,
            "benign_control": benign,
            "request": injection.request_url,
            "response": {
                "status": injection.status_code,
                "headers": injection.headers,
                "body": injection.body,
            },
            "control_request": control.request_url,
            "control_response": {
                "status": control.status_code,
                "headers": control.headers,
                "body": control.body,
            },
            "injection_markers": sorted(injection_markers),
            "control_markers": sorted(control_markers),
        }
        control_refs = ["control:same-request-benign-value"]

        if new_markers:
            return ReproductionOutcome(
                reproduced=True,
                supported=True,
                completed=True,
                blocked=False,
                reason=(
                    "SQL error markers present for the injection and absent "
                    f"from the benign control: {new_markers}"
                ),
                evidence=evidence,
                control_refs=tuple(control_refs),
                contract=contract,
            ).to_dict()

        if injection_markers and control_markers:
            # Both responses contain markers: the page may always print them, so
            # this run cannot tell a reproduction from decoration.
            return ReproductionOutcome(
                reproduced=None,
                supported=True,
                completed=True,
                blocked=False,
                inconclusive=True,
                reason=(
                    "SQL error markers appear in both the injection and the "
                    "benign control response; the differential is inconclusive"
                ),
                evidence=evidence,
                control_refs=tuple(control_refs),
                contract=contract,
            ).to_dict()

        return ReproductionOutcome(
            reproduced=False,
            supported=True,
            completed=True,
            blocked=False,
            reason="no SQL error markers in the injection response; not reproduced",
            evidence=evidence,
            control_refs=tuple(control_refs),
            contract=contract,
        ).to_dict()

    # ── Open redirect ──────────────────────────────────────────────────

    async def _reproduce_open_redirect(
        self,
        contract: VerificationContract,
        finding: dict,
        endpoint: str,
        guard: VerificationTargetGuard,
    ) -> dict:
        parameter = (
            finding.get("parameter")
            or finding.get("param")
            or "next"
        )
        declared = finding.get("redirect_target") or finding.get("payload")
        if not isinstance(declared, str) or not declared.strip():
            declared = "https://example.com/argus-redirect"
        timeout = self._per_request_timeout or contract.per_request_timeout

        original = _origin(endpoint)
        control_url = _with_parameter(endpoint, parameter, "/")
        injection_url = _with_parameter(endpoint, parameter, declared)

        client, owns = await self._client(timeout)
        try:
            control = await self._send(
                client, guard, control_url, contract=contract, timeout=timeout
            )
            injection = await self._send(
                client, guard, injection_url, contract=contract, timeout=timeout
            )
        finally:
            if owns:
                await client.aclose()

        final_origin = _origin(injection.url)
        left_origin = (
            original is not None
            and final_origin is not None
            and original != final_origin
        )
        control_left_origin = (
            original is not None
            and _origin(control.url) is not None
            and _origin(control.url) != original
        )

        evidence = {
            "contract_id": contract.contract_id,
            "contract_version": contract.version,
            "category": contract.category,
            "endpoint": injection.request_url,
            "parameter": parameter,
            "declared_target": declared,
            "request": injection.request_url,
            "response": {
                "status": injection.status_code,
                "headers": injection.headers,
                "body": injection.body,
            },
            "redirect_chain": list(injection.history) + [injection.url],
            "control_request": control.request_url,
            "control_redirect_chain": list(control.history) + [control.url],
            "origin": list(original) if original else None,
            "final_origin": list(final_origin) if final_origin else None,
        }
        control_refs = ["control:same-origin-control-request"]

        if left_origin and not control_left_origin:
            return ReproductionOutcome(
                reproduced=True,
                supported=True,
                completed=True,
                blocked=False,
                reason=(
                    "the injection redirect chain leaves the original origin "
                    f"for {final_origin}, while the same-origin control does not"
                ),
                evidence=evidence,
                control_refs=tuple(control_refs),
                contract=contract,
            ).to_dict()

        if left_origin and control_left_origin:
            return ReproductionOutcome(
                reproduced=None,
                supported=True,
                completed=True,
                blocked=False,
                inconclusive=True,
                reason=(
                    "both the injection and control requests leave the original "
                    "origin; the redirect is not caller-controlled"
                ),
                evidence=evidence,
                control_refs=tuple(control_refs),
                contract=contract,
            ).to_dict()

        return ReproductionOutcome(
            reproduced=False,
            supported=True,
            completed=True,
            blocked=False,
            reason="the endpoint did not redirect to an external authorized origin",
            evidence=evidence,
            control_refs=tuple(control_refs),
            contract=contract,
        ).to_dict()

    # ── Helpers ────────────────────────────────────────────────────────

    async def _send(
        self,
        client: Any,
        guard: VerificationTargetGuard,
        url: str,
        *,
        contract: VerificationContract,
        timeout: float,
    ) -> GuardedResponse:
        from tools.verification.http_guard import guarded_request

        return await guarded_request(
            client,
            guard,
            "GET",
            url,
            max_redirects=contract.max_redirects,
            timeout=timeout,
        )

    @staticmethod
    def _blocked(
        contract: VerificationContract, reason: str, endpoint: str
    ) -> dict:
        return ReproductionOutcome(
            reproduced=None,
            supported=True,
            completed=False,
            blocked=True,
            reason=f"verification blocked: {reason}",
            evidence={
                "contract_id": contract.contract_id,
                "contract_version": contract.version,
                "endpoint": endpoint,
            },
            blocked_reason=reason,
            contract=contract,
        ).to_dict()
