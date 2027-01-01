"""Contract-driven, authorized reproduction of vulnerability findings (P6).

This is the Python side of P6. It is deliberately small: a category is only
implemented when there is a verifier that actually sends a request to the
target, holds a control comparison and can state what it observed. Everything
else returns ``supported: False`` and downstream reports ``UNSUPPORTED`` — a
canned payload list is not a reproduction.

Five HTTP-oracle contracts are implemented for Python:

* SQL injection — a differential response oracle: the finding's payload and a
  benign control are sent to the same parameter, and the vulnerability is only
  reproduced when SQL error markers appear for the injection and not for the
  control.
* Open redirect — a redirect-chain oracle: the endpoint is requested without
  implicit redirect following, every hop is re-authorized, and the finding is
  only reproduced when the chain leaves the original origin for an authorized
  external destination while a same-origin control does not.
* Local file inclusion — a differential file-read oracle: the traversal payload
  and a benign filename are sent to the same parameter, and the finding is only
  reproduced when file markers appear for the injection and not for the control.
* JWT tampering — an authorization oracle: an ``alg:none`` token and an
  invalid-signature control are sent to the same protected endpoint, and the
  finding is only reproduced when the forged token is accepted while the control
  is denied. A token is never persisted: evidence carries only a fingerprint.
* CSRF — a token-enforcement oracle: the state-changing request is sent without
  a token and with a deliberately invalid token, and the finding is only
  reproduced when the tokenless request succeeds while the invalid-token control
  is rejected.

Both run behind :mod:`tools.verification.http_guard`, so authorization, scope,
egress and redirect revalidation happen before each request. A blocked check is
``blocked=True``, never a negative. A timeout, connection failure or HTTP error
is ``completed=False``, never a negative.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import re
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

#: Environment that says this process really is a test run, and is therefore
#: the only thing that may unlock loopback/private targets for verification.
TEST_ENVIRONMENT_VARIABLE = "ARGUS_VERIFICATION_TEST_ENV"

#: Contract verifier identity -> engine oracle. Dispatch must use the contract's
#: named verifier, never its category alone: two contracts can share a category
#: (for example "jwt") while naming different procedures.
PYTHON_CONTRACT_DISPATCH: dict[str, str] = {
    "finding_verifier.sqli_differential": "sql_injection",
    "finding_verifier.open_redirect_chain": "open_redirect",
    "finding_verifier.lfi_differential": "lfi",
    "finding_verifier.jwt_none_algorithm": "jwt_none_algorithm",
    "finding_verifier.jwt_key_confusion": "jwt_key_confusion",
    "finding_verifier.csrf_token_boundary": "csrf",
}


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


def _parameter_name(finding: dict, endpoint: str, default: str = "q") -> str:
    declared = finding.get("parameter") or finding.get("param")
    if isinstance(declared, str) and declared.strip():
        return declared.strip()
    try:
        query = parse_qsl(urlsplit(endpoint).query, keep_blank_values=True)
    except ValueError:
        query = []
    if query:
        return query[0][0]
    return default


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


#: Markers that prove file contents were returned by a traversal read. A marker
#: that also appears in the benign control is page decoration, not a file read.
LFI_MARKERS: tuple[str, ...] = (
    "root:x:0:0:",
    "root:*:0:0:",
    "daemon:x:",
    "nobody:x:",
    "bin:x:",
    "/bin/bash",
    "/bin/sh",
    "/usr/sbin/nologin",
    "[extensions]",
    "[fonts]",
    "for 16-bit app support",
)

DEFAULT_LFI_PAYLOAD = "../../../../etc/passwd"
DEFAULT_LFI_BENIGN = "index.html"

#: A JWT-shaped value the finding can carry to forge from.
JWT_PATTERN = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"
)

#: The form field a CSRF-protected request carries its token in.
DEFAULT_CSRF_FIELD = "csrf"
DEFAULT_CSRF_BODY = {"argus": "probe"}
INVALID_CSRF_TOKEN = "argus-invalid-csrf-token"


def _declared_value(finding: dict, *keys: str) -> str:
    """Return the first non-empty declared value under *keys*."""
    evidence = finding.get("evidence")
    sources = [finding]
    if isinstance(evidence, dict):
        sources.append(evidence)
    for source in sources:
        for key in keys:
            value = source.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def _declared_jwt(finding: dict) -> str:
    """Return the JWT the finding carries (or names in its description)."""
    direct = _declared_value(finding, "token", "jwt", "bearer", "authorization")
    if direct:
        match = JWT_PATTERN.search(direct.replace("Bearer ", ""))
        if match:
            return match.group(0)
    for key in ("payload", "attack", "description", "summary", "poc"):
        text = _declared_value(finding, key)
        match = JWT_PATTERN.search(text) if text else None
        if match:
            return match.group(0)
    return ""


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _forge_none_jwt(token: str) -> str:
    """Return *token* with an ``alg:none`` header and no signature."""
    parts = token.split(".")
    if len(parts) < 2 or not parts[1]:
        return ""
    header = _b64url(
        json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode()
    )
    return f"{header}.{parts[1]}."


def _tampered_signature_jwt(token: str) -> str:
    """Return *token* with a signature that cannot verify."""
    parts = token.split(".")
    if len(parts) < 2 or not parts[0] or not parts[1]:
        return ""
    return f"{parts[0]}.{parts[1]}.argus-invalid-signature"


def _b64url_decode(part: str):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _forge_hs256_jwt(jwt_str, key, sub=""):
    """Forge an HS256 token using an RSA public key as the HMAC secret."""
    parts = jwt_str.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception:
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    header = {**header, "alg": "HS256"}
    payload = dict(payload)
    if sub:
        payload["sub"] = sub
    signing_input = (
        _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    )
    good = _b64url_encode(
        hmac.new(key.encode(), signing_input.encode(), hashlib.sha256).digest()
    )
    bad = _b64url_encode(
        hmac.new(
            (key + ":not-the-key").encode(), signing_input.encode(), hashlib.sha256
        ).digest()
    )
    return f"{signing_input}.{good}", f"{signing_input}.{bad}"


def _fingerprint(value: str) -> str:
    """Bound a token to a non-reversible identifier for evidence."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


#: Algorithms that can be downgraded to HS256 with public-key material.
ASYMMETRIC_JWT_ALGORITHMS = frozenset(
    {
        "RS256",
        "RS384",
        "RS512",
        "ES256",
        "ES384",
        "ES512",
        "PS256",
        "PS384",
        "PS512",
    }
)


def _jwt_header(token: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3 or not parts[0]:
        return {}
    try:
        header = json.loads(_b64url_decode(parts[0]))
    except Exception:  # noqa: BLE001 - malformed header is unsupported
        return {}
    return header if isinstance(header, dict) else {}


def _jwt_payload(token: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3 or not parts[1]:
        return {}
    try:
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception:  # noqa: BLE001
        return {}
    return payload if isinstance(payload, dict) else {}


def _response_subject(body: str) -> str:
    """Return a subject claim echoed in a response body, when present."""
    text = str(body or "")
    try:
        parsed = json.loads(text)
    except Exception:  # noqa: BLE001 - response may be HTML-wrapped JSON
        parsed = None
    candidates: list[object] = [parsed]
    if isinstance(parsed, dict):
        for key in ("data", "user", "profile", "claims"):
            if isinstance(parsed.get(key), dict):
                candidates.append(parsed[key])
    for candidate in candidates:
        if isinstance(candidate, dict):
            for key in ("sub", "subject", "username", "user_id"):
                value = candidate.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()[:120]
    match = re.search(
        r'["\'](?:sub|subject|username|user_id)["\']\s*:\s*["\']([^"\']+)["\']',
        text,
    )
    return match.group(1).strip()[:120] if match else ""


def _csrf_form(finding: dict) -> tuple[dict[str, str], str]:
    """Return (form values without token fields, declared success marker)."""
    declared_form: object = None
    success_marker = _declared_value(finding, "success_marker", "marker")
    sources = [finding, finding.get("evidence")]
    for source in sources:
        if isinstance(source, dict) and isinstance(source.get("form"), dict):
            declared_form = source["form"]
            success_marker = success_marker or _declared_value(
                source, "success_marker", "marker"
            )
            break
    form: dict[str, str] = {}
    if isinstance(declared_form, dict):
        for key, value in declared_form.items():
            name = str(key)
            if any(
                marker in name.lower()
                for marker in ("csrf", "token", "authenticity")
            ):
                continue
            form[name] = str(value)
    return form or dict(DEFAULT_CSRF_BODY), success_marker


def _origin(url: str) -> tuple[str, str, int | None] | None:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return (parts.scheme, (parts.hostname or "").lower(), port)


def is_test_environment() -> bool:
    """Whether this process declares itself a verification test run.

    Only an explicit ``ARGUS_VERIFICATION_TEST_ENV`` opt-in counts. A test that
    needs loopback targets sets it; production never does, so ``allow_internal``
    cannot be turned on by configuration alone.
    """
    return os.environ.get(TEST_ENVIRONMENT_VARIABLE, "").strip().lower() in (
        "1",
        "true",
    )


class ReproductionEngine:
    """Reproduce a finding through its versioned contract, or say why not.

    Args:
        http_client: Optional async httpx-compatible client. Used by tests to
            drive controlled local fixtures through the real code path; the
            production path creates a short-lived ``httpx.AsyncClient``. An
            outcome produced with an injected client is never marked as having
            used the real network (``real_http`` False), so a mocked response
            cannot become a production-confirmed finding.
        guard_factory: Optional callable returning a
            :class:`VerificationTargetGuard`. Tests inject an explicit scope;
            production resolves the engagement's effective scope.
        per_request_timeout: Overrides the contract's per-request timeout.
        allow_internal: Explicit opt-in for controlled local fixtures. It is
            only honoured when the process declares itself a test environment
            (``ARGUS_VERIFICATION_TEST_ENV``), so production cannot be
            configured into scanning loopback/private hosts.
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
        # this: internal hosts are refused unless the caller says otherwise AND
        # the process is a declared test environment.
        self._allow_internal = allow_internal and is_test_environment()

    @property
    def uses_injected_client(self) -> bool:
        """Whether this engine was given a client instead of opening real HTTP."""
        return self._http_client is not None

    @property
    def real_http(self) -> bool:
        """Whether an outcome from this engine reflects real target traffic."""
        return not self.uses_injected_client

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
        """Reproduce *finding* against *target* under its versioned contract.

        Every outcome is stamped with ``evidence.real_http``: whether the run
        talked to the target through a real HTTP client or through one a test
        injected. Downstream confirmation refuses anything that is not real, so
        the stamp is decided here, by the engine that made the requests.
        """
        outcome = await self._reproduce_under_contract(
            finding,
            target,
            engagement_id=engagement_id,
            implementation=implementation,
            allowed_targets=allowed_targets,
            blocked_targets=blocked_targets,
            mode=mode,
            contract=contract,
        )
        evidence = outcome.get("evidence")
        if isinstance(evidence, dict):
            evidence["real_http"] = self.real_http
        return outcome

    async def _reproduce_under_contract(
        self,
        finding: dict,
        target: str,
        *,
        engagement_id: str,
        implementation: str,
        allowed_targets: list[str] | None,
        blocked_targets: list[str] | None,
        mode: str,
        contract: VerificationContract | None,
    ) -> dict:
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

        # Resolve the capability before authorization or any request: a
        # contract whose named verifier has no engine oracle is UNSUPPORTED,
        # never a request made under a different procedure.
        handler = PYTHON_CONTRACT_DISPATCH.get(contract.verifier_id)
        extended_category = None
        if handler is None:
            from tools.verification.extended_oracles import EXTENDED_VERIFIERS

            extended_category = EXTENDED_VERIFIERS.get(contract.verifier_id)
        if handler is None and extended_category is None:
            return ReproductionOutcome(
                reproduced=None,
                supported=False,
                completed=True,
                blocked=False,
                reason=(
                    f"contract {contract.contract_id!r} names verifier "
                    f"{contract.verifier_id!r}, which has no oracle in the "
                    "Python reproduction engine"
                ),
                evidence={
                    "contract_id": contract.contract_id,
                    "unsupported_verifier": contract.verifier_id,
                },
                contract=contract,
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
            if handler == "sql_injection":
                return await self._reproduce_sqli(contract, finding, endpoint, guard)
            if handler == "open_redirect":
                return await self._reproduce_open_redirect(
                    contract, finding, endpoint, guard
                )
            if handler == "lfi":
                return await self._reproduce_lfi(contract, finding, endpoint, guard)
            if handler == "jwt_none_algorithm":
                return await self._reproduce_jwt(contract, finding, endpoint, guard)
            if handler == "jwt_key_confusion":
                return await self._reproduce_jwt_key_confusion(
                    contract, finding, endpoint, guard
                )
            if handler == "csrf":
                evidence_in = finding.get("evidence") or {}
                if finding.get("readback_url") or evidence_in.get("readback_url"):
                    from tools.verification.extended_oracles import reproduce_extended

                    extended = reproduce_extended(
                        contract,
                        finding,
                        endpoint,
                        guard,
                        bounded_allow_internal=self._allow_internal,
                    )
                    if extended is not None:
                        return extended
                return await self._reproduce_csrf(contract, finding, endpoint, guard)
            if extended_category is not None:
                from tools.verification.extended_oracles import reproduce_extended

                extended = reproduce_extended(
                    contract,
                    finding,
                    endpoint,
                    guard,
                    bounded_allow_internal=self._allow_internal,
                )
                if extended is not None:
                    return extended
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

    async def _client(self, timeout: float, guard: VerificationTargetGuard):
        """Return (client, owns_client) for one attempt.

        The production client pins each connection to the address the guard
        validated (DNS rebinding protection). An injected test client is
        returned unchanged and keeps its own ``real_http=False`` attestation.
        """
        if self._http_client is not None:
            return self._http_client, False
        from tools.verification.pinned_transport import (
            PinnedAsyncTransport,
            pinned_async_client,
            pinned_httpx_request,
        )

        raw = pinned_async_client(timeout=timeout, verify=True)
        return (
            PinnedAsyncTransport(raw, guard, pinned_request=pinned_httpx_request),
            True,
        )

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

        client, owns = await self._client(timeout, guard)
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

        client, owns = await self._client(timeout, guard)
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

    # ── Local file inclusion ───────────────────────────────────────────

    async def _reproduce_lfi(
        self,
        contract: VerificationContract,
        finding: dict,
        endpoint: str,
        guard: VerificationTargetGuard,
    ) -> dict:
        parameter = _parameter_name(finding, endpoint, default="file")
        payload = _payload_for(finding) if _declared_value(
            finding, "payload", "attack"
        ) else DEFAULT_LFI_PAYLOAD
        benign = DEFAULT_LFI_BENIGN
        timeout = self._per_request_timeout or contract.per_request_timeout

        client, owns = await self._client(timeout, guard)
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

        injection_markers = {
            marker for marker in LFI_MARKERS if marker in injection.body.lower()
        }
        control_markers = {
            marker for marker in LFI_MARKERS if marker in control.body.lower()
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
        control_refs = ["control:same-request-benign-filename"]

        if new_markers and injection.status_code < 400:
            return ReproductionOutcome(
                reproduced=True,
                supported=True,
                completed=True,
                blocked=False,
                reason=(
                    "file markers present for the traversal payload and absent "
                    f"from the benign control: {new_markers}"
                ),
                evidence=evidence,
                control_refs=tuple(control_refs),
                contract=contract,
            ).to_dict()

        if new_markers:
            # The payload appears to have reached a file, but the endpoint did
            # not return it successfully: an error page can echo file names.
            return ReproductionOutcome(
                reproduced=None,
                supported=True,
                completed=True,
                blocked=False,
                inconclusive=True,
                reason=(
                    "file markers appeared for the traversal payload but the "
                    f"response was HTTP {injection.status_code}; file content "
                    "was not proven to be returned"
                ),
                evidence=evidence,
                control_refs=tuple(control_refs),
                contract=contract,
            ).to_dict()

        if injection_markers and control_markers:
            return ReproductionOutcome(
                reproduced=None,
                supported=True,
                completed=True,
                blocked=False,
                inconclusive=True,
                reason=(
                    "file markers appear in both the traversal payload and the "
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
            reason="no file markers in the traversal response; not reproduced",
            evidence=evidence,
            control_refs=tuple(control_refs),
            contract=contract,
        ).to_dict()

    # ── JWT tampering ──────────────────────────────────────────────────

    async def _reproduce_jwt(
        self,
        contract: VerificationContract,
        finding: dict,
        endpoint: str,
        guard: VerificationTargetGuard,
    ) -> dict:
        token = _declared_jwt(finding)
        if not token:
            return ReproductionOutcome(
                reproduced=None,
                supported=False,
                completed=True,
                blocked=False,
                reason=(
                    "the finding carries no JWT to forge; the alg:none oracle "
                    "cannot run"
                ),
                evidence={"unsupported_type": "jwt_no_token"},
                contract=contract,
            ).to_dict()

        forged = _forge_none_jwt(token)
        control_token = _tampered_signature_jwt(token)
        if not forged or not control_token:
            return ReproductionOutcome(
                reproduced=None,
                supported=False,
                completed=True,
                blocked=False,
                reason="the declared JWT is not a three-part token to forge",
                evidence={"unsupported_type": "jwt_malformed"},
                contract=contract,
            ).to_dict()

        timeout = self._per_request_timeout or contract.per_request_timeout
        client, owns = await self._client(timeout, guard)
        try:
            injection = await self._send(
                client,
                guard,
                endpoint,
                contract=contract,
                timeout=timeout,
                headers={"Authorization": f"Bearer {forged}"},
            )
            control = await self._send(
                client,
                guard,
                endpoint,
                contract=contract,
                timeout=timeout,
                headers={"Authorization": f"Bearer {control_token}"},
            )
        finally:
            if owns:
                await client.aclose()

        forged_http_success = 200 <= injection.status_code < 300
        control_http_success = 200 <= control.status_code < 300
        # A followed redirect ends at a login page (often HTTP 200), which is
        # not acceptance of the protected resource.
        forged_redirect = (
            300 <= injection.status_code < 400 or bool(injection.history)
        )
        forged_accepted = forged_http_success and not forged_redirect
        control_accepted = control_http_success

        evidence = {
            "contract_id": contract.contract_id,
            "contract_version": contract.version,
            "category": contract.category,
            "endpoint": endpoint,
            "jwt_header": {"alg": "none", "typ": "JWT"},
            "declared_token_fingerprint": _fingerprint(token),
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
            "forged_http_success": forged_http_success,
            "control_http_success": control_http_success,
            "forged_redirect": forged_redirect,
            "forged_accepted": forged_accepted,
            "control_accepted": control_accepted,
        }
        control_refs = ["control:invalid-signature-token"]

        if forged_accepted and not control_accepted:
            return ReproductionOutcome(
                reproduced=True,
                supported=True,
                completed=True,
                blocked=False,
                reason=(
                    "the alg:none token was accepted while the "
                    "invalid-signature control was denied"
                ),
                evidence=evidence,
                control_refs=tuple(control_refs),
                contract=contract,
            ).to_dict()

        if forged_accepted and control_accepted:
            return ReproductionOutcome(
                reproduced=None,
                supported=True,
                completed=True,
                blocked=False,
                inconclusive=True,
                reason=(
                    "both the alg:none token and the invalid-signature control "
                    "were accepted; the endpoint does not validate signatures"
                ),
                evidence=evidence,
                control_refs=tuple(control_refs),
                contract=contract,
            ).to_dict()

        if forged_redirect:
            return ReproductionOutcome(
                reproduced=None,
                supported=True,
                completed=True,
                blocked=False,
                inconclusive=True,
                reason=(
                    "the alg:none token response was an HTTP redirect; "
                    "acceptance of the protected resource was not proven"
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
            reason="the alg:none token was rejected; JWT tampering not reproduced",
            evidence=evidence,
            control_refs=tuple(control_refs),
            contract=contract,
        ).to_dict()

    # ── JWT asymmetric-to-HMAC key confusion ───────────────────────────

    async def _reproduce_jwt_key_confusion(
        self,
        contract: VerificationContract,
        finding: dict,
        endpoint: str,
        guard: VerificationTargetGuard,
    ) -> dict:
        """Forge an HS256 token signed with an asymmetric public key."""
        token = _declared_jwt(finding)
        if not token:
            return ReproductionOutcome(
                reproduced=None,
                supported=False,
                completed=True,
                blocked=False,
                reason=(
                    "the finding carries no JWT to convert; the key-confusion "
                    "oracle cannot run"
                ),
                evidence={"unsupported_type": "jwt_key_confusion_no_token"},
                contract=contract,
            ).to_dict()

        header = _jwt_header(token)
        declared_alg = str(header.get("alg") or "").upper()
        if declared_alg not in ASYMMETRIC_JWT_ALGORITHMS:
            return ReproductionOutcome(
                reproduced=None,
                supported=False,
                completed=True,
                blocked=False,
                reason=(
                    "the declared JWT is not asymmetrically signed "
                    f"(alg={declared_alg or 'missing'}); asymmetric-to-HMAC key "
                    "confusion requires an RS/ES/PS token"
                ),
                evidence={
                    "unsupported_type": "jwt_not_asymmetric",
                    "declared_alg": declared_alg,
                },
                contract=contract,
            ).to_dict()

        # Asymmetric-to-HMAC key confusion needs the server's public key. A
        # symmetric secret in the finding describes a different finding; it
        # must not silently satisfy the public-key prerequisite.
        key_material = _declared_value(
            finding,
            "public_key_pem",
            "public_key",
        )
        if not key_material:
            return ReproductionOutcome(
                reproduced=None,
                supported=False,
                completed=True,
                blocked=False,
                reason=(
                    "the finding carries no explicit public_key_pem/public_key "
                    "material required to forge the HS256 token (hmac_secret, "
                    "signing_secret and generic pem are not public-key fields)"
                ),
                evidence={
                    "unsupported_type": "jwt_missing_public_key",
                    "declared_alg": declared_alg,
                },
                contract=contract,
            ).to_dict()

        payload = _jwt_payload(token)
        expected_subject = _declared_value(
            finding, "target_sub", "expected_subject", "expected_sub", "subject"
        ) or str(payload.get("sub") or payload.get("subject") or "").strip()
        pair = _forge_hs256_jwt(token, key_material, expected_subject)
        if not pair:
            return ReproductionOutcome(
                reproduced=None,
                supported=False,
                completed=True,
                blocked=False,
                reason="the declared JWT is not a three-part token to forge",
                evidence={"unsupported_type": "jwt_malformed"},
                contract=contract,
            ).to_dict()
        forged, control_token = pair

        timeout = self._per_request_timeout or contract.per_request_timeout
        client, owns = await self._client(timeout, guard)
        try:
            injection = await self._send(
                client,
                guard,
                endpoint,
                contract=contract,
                timeout=timeout,
                headers={"Authorization": f"Bearer {forged}"},
            )
            control = await self._send(
                client,
                guard,
                endpoint,
                contract=contract,
                timeout=timeout,
                headers={"Authorization": f"Bearer {control_token}"},
            )
        finally:
            if owns:
                await client.aclose()

        # Acceptance requires an explicit success status. Redirects and error
        # responses do not prove the protected resource accepted the identity.
        forged_http_success = 200 <= injection.status_code < 300
        control_http_success = 200 <= control.status_code < 300
        # A followed redirect ends at a login page (often HTTP 200), which is
        # not acceptance of the protected resource.
        forged_redirect = (
            300 <= injection.status_code < 400 or bool(injection.history)
        )
        forged_accepted = forged_http_success and not forged_redirect
        control_accepted = control_http_success
        returned_subject = _response_subject(injection.body)
        subject_matches: bool | None = None
        if expected_subject and returned_subject:
            subject_matches = returned_subject == expected_subject
        identity_confirmed = bool(
            expected_subject
            and returned_subject
            and subject_matches is True
        )
        unexpected_subject = bool(
            forged_accepted
            and not control_accepted
            and subject_matches is False
        )
        ambiguous_acceptance = bool(
            forged_accepted
            and not control_accepted
            and not identity_confirmed
            and not unexpected_subject
        )

        evidence = {
            "contract_id": contract.contract_id,
            "contract_version": contract.version,
            "category": contract.category,
            "endpoint": endpoint,
            "jwt_header": {"alg": "HS256", "source_alg": declared_alg},
            "declared_token_fingerprint": _fingerprint(token),
            "public_key_fingerprint": _fingerprint(key_material),
            "public_key_material_present": True,
            "target_subject": expected_subject[:120],
            "returned_subject": returned_subject[:120],
            "subject_expected": bool(expected_subject),
            "subject_matches": subject_matches,
            "identity_confirmed": identity_confirmed,
            "unexpected_subject": unexpected_subject,
            "ambiguous_acceptance": ambiguous_acceptance,
            "forged_http_success": forged_http_success,
            "control_http_success": control_http_success,
            "forged_redirect": forged_redirect,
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
            "forged_accepted": forged_accepted,
            "control_accepted": control_accepted,
        }
        control_refs = ("control:invalid-key-hs256-token",)

        if forged_accepted and control_accepted:
            return ReproductionOutcome(
                reproduced=None,
                supported=True,
                completed=True,
                blocked=False,
                inconclusive=True,
                reason=(
                    "both the forged HS256 token and its invalid-key control "
                    "were accepted; the endpoint does not enforce signatures"
                ),
                evidence=evidence,
                control_refs=control_refs,
                contract=contract,
            ).to_dict()

        if forged_accepted and not control_accepted:
            if unexpected_subject:
                return ReproductionOutcome(
                    reproduced=False,
                    supported=True,
                    completed=True,
                    blocked=False,
                    reason=(
                        "the forged HS256 token was accepted but the response "
                        "identified an unexpected subject; not confirmed"
                    ),
                    evidence=evidence,
                    control_refs=control_refs,
                    contract=contract,
                ).to_dict()
            if not identity_confirmed:
                return ReproductionOutcome(
                    reproduced=None,
                    supported=True,
                    completed=True,
                    blocked=False,
                    inconclusive=True,
                    reason=(
                        "the forged HS256 token received an HTTP success status "
                        "but the response did not identify the expected subject; "
                        "acceptance is ambiguous"
                    ),
                    evidence=evidence,
                    control_refs=control_refs,
                    contract=contract,
                ).to_dict()
            return ReproductionOutcome(
                reproduced=True,
                supported=True,
                completed=True,
                blocked=False,
                reason=(
                    "the HS256 token signed with the published public key was "
                    "accepted and the response identified the expected subject, "
                    "while the invalid-key control was denied"
                ),
                evidence=evidence,
                control_refs=control_refs,
                contract=contract,
            ).to_dict()

        if forged_redirect:
            return ReproductionOutcome(
                reproduced=None,
                supported=True,
                completed=True,
                blocked=False,
                inconclusive=True,
                reason=(
                    "the forged HS256 token response was an HTTP redirect; "
                    "acceptance of the protected resource was not proven"
                ),
                evidence=evidence,
                control_refs=control_refs,
                contract=contract,
            ).to_dict()

        return ReproductionOutcome(
            reproduced=False,
            supported=True,
            completed=True,
            blocked=False,
            reason=(
                "the forged HS256 token was rejected; asymmetric-to-HMAC key "
                "confusion not reproduced"
            ),
            evidence=evidence,
            control_refs=control_refs,
            contract=contract,
        ).to_dict()

    # ── CSRF ───────────────────────────────────────────────────────────

    async def _reproduce_csrf(
        self,
        contract: VerificationContract,
        finding: dict,
        endpoint: str,
        guard: VerificationTargetGuard,
    ) -> dict:
        method = (
            _declared_value(finding, "method") or "POST"
        ).upper()
        if method in ("GET", "HEAD"):
            return ReproductionOutcome(
                reproduced=None,
                supported=False,
                completed=True,
                blocked=False,
                reason=(
                    "the finding is not a state-changing request; CSRF token "
                    "enforcement cannot be tested with GET/HEAD"
                ),
                evidence={"unsupported_type": "csrf_not_state_changing"},
                contract=contract,
            ).to_dict()

        field = _declared_value(finding, "csrf_parameter", "parameter") or (
            DEFAULT_CSRF_FIELD
        )
        form, success_marker = _csrf_form(finding)
        timeout = self._per_request_timeout or contract.per_request_timeout

        client, owns = await self._client(timeout, guard)
        try:
            injection = await self._send(
                client,
                guard,
                endpoint,
                contract=contract,
                timeout=timeout,
                method=method,
                data=form,
            )
            control = await self._send(
                client,
                guard,
                endpoint,
                contract=contract,
                timeout=timeout,
                method=method,
                data={**form, field: INVALID_CSRF_TOKEN},
            )
        finally:
            if owns:
                await client.aclose()

        injection_body = injection.body.lower()
        injection_http_success = 200 <= injection.status_code < 300
        # A followed redirect ends at a login page (often HTTP 200), which is
        # not acceptance of the state-changing request.
        injection_redirect = (
            300 <= injection.status_code < 400 or bool(injection.history)
        )
        injection_ok = injection_http_success and not injection_redirect and (
            not success_marker or success_marker.lower() in injection_body
        )
        control_rejected = control.status_code >= 400 or (
            bool(success_marker) and success_marker.lower() not in control.body.lower()
        )

        evidence = {
            "contract_id": contract.contract_id,
            "contract_version": contract.version,
            "category": contract.category,
            "endpoint": endpoint,
            "method": method,
            "csrf_field": field,
            "form_fields": sorted(form),
            "success_marker": success_marker,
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
            "tokenless_redirected": injection_redirect,
            "tokenless_accepted": injection_ok,
            "invalid_token_rejected": control_rejected,
        }
        control_refs = ["control:invalid-csrf-token"]

        if injection_ok and control_rejected:
            return ReproductionOutcome(
                reproduced=True,
                supported=True,
                completed=True,
                blocked=False,
                reason=(
                    "the tokenless state-changing request succeeded while the "
                    "invalid-token control was rejected"
                ),
                evidence=evidence,
                control_refs=tuple(control_refs),
                contract=contract,
            ).to_dict()

        if injection_ok and not control_rejected:
            return ReproductionOutcome(
                reproduced=None,
                supported=True,
                completed=True,
                blocked=False,
                inconclusive=True,
                reason=(
                    "both the tokenless request and the invalid-token control "
                    "were accepted; token enforcement could not be established"
                ),
                evidence=evidence,
                control_refs=tuple(control_refs),
                contract=contract,
            ).to_dict()

        if injection_redirect:
            return ReproductionOutcome(
                reproduced=None,
                supported=True,
                completed=True,
                blocked=False,
                inconclusive=True,
                reason=(
                    "the tokenless state-changing request was redirected; "
                    "acceptance was not proven"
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
            reason=(
                "the tokenless state-changing request was not accepted; "
                "CSRF token enforcement holds"
            ),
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
        method: str = "GET",
        headers: dict[str, str] | None = None,
        data: Any | None = None,
    ) -> GuardedResponse:
        from tools.verification.http_guard import guarded_request

        return await guarded_request(
            client,
            guard,
            method,
            url,
            max_redirects=contract.max_redirects,
            headers=headers,
            data=data,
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
