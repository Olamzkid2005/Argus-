"""Shared plumbing for the Stage 2-5 verification oracles."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

#: Response headers whose values are safe and useful as verification evidence.
_EVIDENCE_HEADERS = frozenset(
    {
        "content-type",
        "retry-after",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "www-authenticate",
    }
)
_SECRET_VALUE_RE = re.compile(
    r"(?i)(authorization\s*[:=]\s*bearer\s+)(\S+)|"
    r"((?:password|passwd|secret|token|api[_-]?key|session|set-cookie)\s*[\"']?\s*[:=]\s*[\"']?)([^\s\"',;]+)"
)


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def redact_evidence(value: str, *, secrets: tuple[str, ...] = ()) -> str:
    """Remove credential-looking values from evidence text."""
    text = str(value or "")
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[redacted]")
    return _SECRET_VALUE_RE.sub(lambda m: (m.group(1) or m.group(3) or "") + "[redacted]", text)


_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:^|[_-])(?:password|passwd|secret|token|api[_-]?key|session(?:_id)?|"
    r"set[_-]?cookie|authorization|cookie)$"
)


def redact_json_payload(value: Any, *, secrets: tuple[str, ...] = ()) -> Any:
    """Redact an evidence object without breaking its JSON structure.

    String values pass through ``redact_evidence``. Sensitive scalar fields are
    replaced with ``[redacted]``; nested objects keep their shape so keys such
    as ``invalid_token`` stay parseable and only their sensitive leaves change.
    """
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            if _SENSITIVE_KEY_RE.search(name) and not isinstance(item, (dict, list)):
                redacted[name] = "" if item in (None, "") else "[redacted]"
            else:
                redacted[name] = redact_json_payload(item, secrets=secrets)
        return redacted
    if isinstance(value, list):
        return [redact_json_payload(item, secrets=secrets) for item in value]
    if isinstance(value, str):
        return redact_evidence(value, secrets=secrets)
    return value


def evidence_digest(payload: Any) -> str:
    """Stable SHA-256 of a JSON-serializable evidence object."""
    raw = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def is_test_environment() -> bool:
    import os

    return os.environ.get("ARGUS_VERIFICATION_TEST_ENV", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def build_guard(
    *,
    engagement_id: str = "",
    allowed_targets: list[str] | None = None,
    blocked_targets: list[str] | None = None,
    mode: str = "allowlist",
):
    from tools.verification.http_guard import VerificationTargetGuard

    return VerificationTargetGuard(
        engagement_id=engagement_id or None,
        mode=mode,
        allowed_targets=allowed_targets,
        blocked_targets=blocked_targets,
        allow_internal=is_test_environment(),
    )


#: Alias kept short for verifier modules.
make_guard = build_guard


def request(
    guard,
    method: str,
    url: str,
    *,
    session: Any | None = None,
    timeout: float = 10.0,
    allow_redirects: bool = False,
    **kwargs: Any,
):
    """Authorize *url* through *guard* and send one HTTP request.

    Raises :class:`tools.verification.http_guard.VerificationBlocked` when the
    destination is out of scope; callers turn that into ``blocked=True``.
    """
    guard.authorize(url)
    import requests

    sender = session if session is not None else requests
    return sender.request(
        method.upper(),
        url,
        timeout=timeout,
        allow_redirects=allow_redirects,
        **kwargs,
    )


def response_snapshot(
    resp: Any,
    *,
    max_chars: int = 800,
    secrets: tuple[str, ...] = (),
    include_body: bool = True,
) -> dict[str, Any]:
    """A redacted, bounded response representation safe for evidence."""
    headers = getattr(resp, "headers", {}) or {}
    picked = {
        str(k).lower(): str(v)
        for k, v in dict(headers).items()
        if str(k).lower() in _EVIDENCE_HEADERS
    }
    body = ""
    if include_body:
        try:
            body = resp.text or ""
        except Exception:  # noqa: BLE001 - evidence capture must not fail
            body = ""
        body = redact_evidence(body, secrets=secrets)[:max_chars]
    return {
        "status_code": getattr(resp, "status_code", None),
        "url": getattr(resp, "url", ""),
        "headers": picked,
        "body": body,
        "body_sha256": evidence_digest(body),
    }


def json_body(resp: Any) -> Any:
    """Parse a response JSON body, returning None on any failure."""
    try:
        return resp.json()
    except Exception:  # noqa: BLE001 - non-JSON responses are expected on HTTP errors
        return None


@dataclass
class Verdict:
    """Outcome of one verification attempt (compatible with ReproductionOutcome)."""

    reproduced: bool | None = None
    supported: bool = True
    completed: bool = True
    blocked: bool = False
    inconclusive: bool = False
    reason: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    evidence_refs: list[str] = field(default_factory=list)
    control_refs: list[str] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None

    @property
    def proof_status(self) -> str:
        from tools.verification.proof_status import proof_status_for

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
        return {
            "reproduced": self.reproduced,
            "supported": self.supported,
            "completed": self.completed,
            "blocked": self.blocked,
            "inconclusive": self.inconclusive,
            "reason": self.reason,
            "evidence": self.evidence,
            "evidence_refs": list(self.evidence_refs),
            "control_refs": list(self.control_refs),
            "error": self.error,
            "proof_status": self.proof_status,
        }


def record_verification(
    repo: Any,
    *,
    engagement_id: str,
    finding_id: str,
    contract: Any,
    verdict: Verdict | dict[str, Any],
    target: str = "",
) -> dict[str, Any]:
    """Write one verdict into the Python verification ledger.

    The caller supplies an open :class:`VerificationRepository` (or compatible
    object exposing ``record``). Returns whatever the repository returned.
    """
    if isinstance(verdict, Verdict):
        payload = verdict.to_dict()
    else:
        payload = dict(verdict)
    return repo.record(
        engagement_id=engagement_id,
        finding_id=finding_id,
        target=target,
        contract=contract,
        proof_status=payload.get("proof_status") or "inconclusive",
        reproduced=payload.get("reproduced"),
        # Evidence is kept as structured JSON plus explicit reference hashes.
        evidence={
            "reason": payload.get("reason", ""),
            "evidence": payload.get("evidence", {}),
            "evidence_refs": payload.get("evidence_refs", []),
            "control_refs": payload.get("control_refs", []),
        },
        evidence_refs=payload.get("evidence_refs", []),
        control_refs=payload.get("control_refs", []),
        completed=payload.get("completed", True),
        supported=payload.get("supported", True),
        blocked_reason=payload.get("reason", "") if payload.get("blocked") else "",
        error=payload.get("error"),
    )
