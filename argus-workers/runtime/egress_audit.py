"""Durable lifecycle records for outbound network requests.

The continuity journal is the only authoritative network audit store. This
module gives every enforcing path the same writer, with three properties the
security boundary depends on:

* **Distinct identities.** An ``invocation_id`` names one tool launch, an
  ``http_exchange_id`` one logical HTTP exchange and a ``network_request_id``
  one actual connection attempt. Retries, redirect hops and fallback addresses
  each get their own network identity; a static invocation check never
  produces a synthetic connection record.
* **Lifecycle ordering.** ``attempted`` is written before a connection is
  tried, the ``allowed``/``denied`` decision before it takes effect, and
  ``completed``/``failed`` only after the outcome is known. A crash between
  them leaves an incomplete lifecycle that the timeline reads as
  inconclusive, never as success.
* **Fail-closed persistence.** A required write that cannot be made raises
  :class:`AuditUnavailable`; callers refuse the connection instead of
  proceeding unaudited.

Only an explicit allowlist of fields is persisted. URLs are sanitized, and
headers, cookies, bodies, credentials and raw exception text are never passed
to the journal in the first place; the journal's own sanitizer is the second
line of defense, not the first.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from agent.continuity_repository import (
    NETWORK_REQUEST,
    TOOL_INVOCATION,
    ContinuityJournal,
    get_continuity_journal,
)

logger = logging.getLogger(__name__)

REDACTED = "[redacted]"

#: Query parameter names whose values are secrets.
_SECRET_PARAM_MARKERS: tuple[str, ...] = (
    "token",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "session",
    "sid",
    "auth",
    "key",
    "sig",
    "signature",
)

#: Bounded text fields: an audit row is a pointer plus a summary, not a blob.
MAX_FIELD_LENGTH = 1000


class AuditUnavailable(RuntimeError):
    """A required network audit record could not be made durable."""


def new_invocation_id() -> str:
    """Identity of one tool launch (never of a connection)."""
    return str(uuid.uuid4())


def new_network_request_id() -> str:
    """Identity of one connection attempt or independently observed request."""
    return str(uuid.uuid4())


def new_http_exchange_id() -> str:
    """Identity of one logical HTTP exchange, correlated to its connections."""
    return str(uuid.uuid4())


def _is_secret_param(name: str) -> bool:
    lowered = (name or "").lower()
    return any(marker in lowered for marker in _SECRET_PARAM_MARKERS)


def redact_url(url: str) -> str:
    """Sanitize a URL before it can reach any audit record.

    Removes userinfo, redacts secret-bearing query values (and the fragment,
    which can carry tokens too), and bounds the result. Returns a placeholder
    when the URL cannot be parsed at all.
    """
    text = str(url or "")
    if not text:
        return ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return REDACTED
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    query = parts.query
    if query:
        pairs = [
            (key, REDACTED if _is_secret_param(key) else value)
            for key, value in parse_qsl(query, keep_blank_values=True)
        ]
        query = urlencode(pairs, doseq=True)
    fragment = REDACTED if parts.fragment else ""
    cleaned = urlunsplit(
        (parts.scheme, netloc, parts.path, query, fragment)
    )
    return cleaned if len(cleaned) <= MAX_FIELD_LENGTH else cleaned[:MAX_FIELD_LENGTH] + "…"


def redact_exception_text(exc: BaseException | str) -> dict[str, str]:
    """A safe classification of a failure: class name plus redacted message.

    The raw exception string can embed a URL with credentials or a token from a
    header; only the redacted, bounded message is ever persisted.
    """
    if isinstance(exc, BaseException):
        name = type(exc).__name__
        message = str(exc)
    else:
        name = "Error"
        message = str(exc)
    try:
        from utils.logging_utils import redact_string

        message = redact_string(message)
    except Exception:  # noqa: BLE001 - redaction failure must not leak text
        message = REDACTED
    message = " ".join(message.split())
    if len(message) > MAX_FIELD_LENGTH:
        message = message[:MAX_FIELD_LENGTH] + "…"
    return {"error_class": name, "error_message": message}


def unknown_destination(raw: str, exc: BaseException | str) -> dict[str, Any]:
    """The explicit representation of a destination that could not be parsed.

    No hostname is invented and the port is ``None``: a fabricated host or a
    port zero would make an unparseable argument look like a real destination.
    """
    error = redact_exception_text(exc)
    return {
        "destination_known": False,
        "host": None,
        "port": None,
        "destination_raw": redact_url(raw) or REDACTED,
        "parse_error": error["error_class"],
    }


def _bounded(value: Any) -> Any:
    if isinstance(value, str) and len(value) > MAX_FIELD_LENGTH:
        return value[:MAX_FIELD_LENGTH] + "…"
    return value


class NetworkAuditRecorder:
    """Append one network request's lifecycle to the continuity journal."""

    def __init__(
        self,
        engagement_id: str,
        *,
        session_id: str = "",
        action_id: str = "",
        tool: str = "",
        journal: ContinuityJournal | None = None,
        slot_id: str = "",
        proxy_instance_id: str = "",
        policy_version: str = "",
    ) -> None:
        self.engagement_id = engagement_id or ""
        self.session_id = session_id or ""
        self.action_id = action_id or ""
        self.tool = tool or ""
        self._journal = journal
        # Attribution for a per-slot browser boundary. Empty for paths that do
        # not have a slot; it is never invented to make a record look richer.
        self.slot_id = slot_id or ""
        self.proxy_instance_id = proxy_instance_id or ""
        self.policy_version = policy_version or ""

    @property
    def journal(self) -> ContinuityJournal:
        if self._journal is None:
            # Deliberately not cached on failure: a journal that becomes
            # available later must make the boundary healthy again.
            self._journal = get_continuity_journal()
        return self._journal

    def _append(
        self,
        network_request_id: str,
        phase: str,
        payload: dict[str, Any],
        *,
        suffix: str,
        required: bool,
    ) -> None:
        body = {
            "network_request_id": network_request_id,
            **{key: _bounded(value) for key, value in payload.items()},
        }
        # A record from a browser slot must be attributable to that slot and to
        # the exact proxy policy that made the decision. These are added here
        # so every lifecycle event carries them, not just the decision.
        for key, value in (
            ("slot_id", self.slot_id),
            ("proxy_instance_id", self.proxy_instance_id),
            ("policy_version", self.policy_version),
        ):
            if value:
                body.setdefault(key, value)
        if self.action_id:
            body.setdefault("action_id", self.action_id)
        try:
            self.journal.append(
                self.engagement_id,
                NETWORK_REQUEST,
                phase=phase,
                session_id=self.session_id,
                action_id=self.action_id,
                tool=self.tool,
                payload=body,
                idempotency_key=f"net:{network_request_id}:{suffix}",
            )
        except Exception as exc:  # noqa: BLE001 - persistence failure is the point
            if required:
                raise AuditUnavailable(str(exc)) from exc
            logger.warning(
                "network audit record %s/%s could not be persisted: %s",
                network_request_id,
                suffix,
                redact_exception_text(exc)["error_message"],
            )

    def attempted(
        self,
        network_request_id: str,
        *,
        host: str,
        port: int,
        addresses: tuple[str, ...] | list[str] = (),
        candidate_address: str = "",
        scheme: str = "",
        protocol: str = "tcp",
        invocation_id: str = "",
        http_exchange_id: str = "",
        enforcement_source: str = "",
        visibility: str = "connection",
        http_method: str = "",
        http_path: str = "",
        required: bool = True,
    ) -> None:
        """Write that a connection was about to be attempted (no verdict yet)."""
        payload = {
            "host": host,
            "port": int(port),
            "destination_known": True,
            "addresses": list(addresses),
            "candidate_address": candidate_address,
            "scheme": scheme,
            "protocol": protocol,
            "invocation_id": invocation_id,
            "http_exchange_id": http_exchange_id,
            "enforcement_source": enforcement_source,
            "visibility": visibility,
        }
        if http_method:
            payload["http_method"] = http_method
        if http_path:
            payload["http_path"] = http_path
        self._append(
            network_request_id,
            "attempted",
            payload,
            suffix="attempt",
            required=required,
        )

    def decision(
        self,
        network_request_id: str,
        *,
        allowed: bool,
        reason: str,
        host: str,
        port: int,
        addresses: tuple[str, ...] | list[str] = (),
        candidate_address: str = "",
        scheme: str = "",
        protocol: str = "tcp",
        invocation_id: str = "",
        http_exchange_id: str = "",
        enforcement_source: str = "",
        visibility: str = "connection",
        scope_rule: str = "",
        http_method: str = "",
        http_path: str = "",
        required: bool = True,
    ) -> None:
        """Write the allow/deny decision. Must precede the effect it decides."""
        payload = {
            "host": host,
            "port": int(port),
            "destination_known": True,
            "decision": "allow" if allowed else "deny",
            "reason": reason,
            "addresses": list(addresses),
            "candidate_address": candidate_address,
            "scheme": scheme,
            "protocol": protocol,
            "invocation_id": invocation_id,
            "http_exchange_id": http_exchange_id,
            "enforcement_source": enforcement_source,
            "visibility": visibility,
            "scope_rule": scope_rule,
        }
        if http_method:
            payload["http_method"] = http_method
        if http_path:
            payload["http_path"] = http_path
        self._append(
            network_request_id,
            "allowed" if allowed else "denied",
            payload,
            suffix="decision",
            required=required,
        )

    def denied_unknown(
        self,
        network_request_id: str,
        *,
        raw_destination: str,
        exc: BaseException | str,
        reason: str = "malformed destination",
        enforcement_source: str = "",
        invocation_id: str = "",
        required: bool = True,
    ) -> None:
        """Durably record a denial for a destination that could not be parsed."""
        self._append(
            network_request_id,
            "denied",
            {
                **unknown_destination(raw_destination, exc),
                "decision": "deny",
                "reason": reason,
                "enforcement_source": enforcement_source,
                "invocation_id": invocation_id,
            },
            suffix="decision",
            required=required,
        )

    def result(
        self,
        network_request_id: str,
        *,
        outcome: str,
        peer_address: str = "",
        status_code: int | None = None,
        bytes_count: int | None = None,
        duration_ms: int | None = None,
        host: str = "",
        port: int = 0,
        http_exchange_id: str = "",
        enforcement_source: str = "",
        visibility: str = "connection",
        error: BaseException | str | None = None,
        required: bool = False,
    ) -> None:
        """Write the observed outcome after the connection or request ended."""
        payload: dict[str, Any] = {
            "host": host,
            "port": int(port),
            "destination_known": bool(host),
            "outcome": outcome,
            "peer_address": peer_address,
            "http_exchange_id": http_exchange_id,
            "enforcement_source": enforcement_source,
            "visibility": visibility,
        }
        if status_code is not None:
            payload["status_code"] = int(status_code)
        if bytes_count is not None:
            payload["bytes"] = int(bytes_count)
        if duration_ms is not None:
            payload["duration_ms"] = int(duration_ms)
        if error is not None:
            payload.update(redact_exception_text(error))
        self._append(
            network_request_id,
            "completed" if outcome in ("connected", "response_received") else "failed",
            payload,
            suffix="result",
            required=required,
        )

    def invocation(
        self,
        invocation_id: str,
        *,
        tool: str,
        target: str,
        allowed: bool,
        reason: str,
        transport_status: str = "",
        enforcement_source: str = "tool_runner",
        required: bool = True,
    ) -> None:
        """Record invocation-level authorization for one tool launch.

        This is not a connection record and never enters the network-request
        lifecycle: an unconfined scanner's actual connections are unknown, so
        the record says only what was validated, under its own invocation
        identity. No network_request_id is fabricated for it.
        """
        safe_target = redact_url(target)
        payload = {
            "invocation_id": invocation_id,
            "tool_name": tool,
            "target": safe_target,
            "decision": "allow" if allowed else "deny",
            "reason": reason,
            "transport_status": transport_status,
        }
        try:
            self.journal.append(
                self.engagement_id,
                TOOL_INVOCATION,
                session_id=self.session_id,
                action_id=self.action_id,
                tool=self.tool or tool,
                payload=payload,
                idempotency_key=f"inv:{invocation_id}:decision",
            )
        except Exception as exc:  # noqa: BLE001 - persistence failure is the point
            if required:
                raise AuditUnavailable(str(exc)) from exc
            logger.warning(
                "invocation audit %s could not be persisted: %s",
                invocation_id,
                redact_exception_text(exc)["error_message"],
            )
