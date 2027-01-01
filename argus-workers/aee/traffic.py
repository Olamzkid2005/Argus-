"""Agent-readable traffic intelligence and safe replay (F-13).

Traffic observations come from the existing continuity journal
(``network_request`` events written by the browser egress proxy and AEE egress
broker). ``traffic_snapshot`` reports the honest per-path enforcement status
from :mod:`runtime.egress_report` plus recent recorded network activity.

``replay_captured_request`` re-issues a captured HTTP GET/HEAD request only
after the same engagement policy gate and target check used by AEE and tool
dispatch allow it. Non-idempotent methods are refused; callers must use the
governed tool path for those.
"""

from __future__ import annotations

import logging
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import Any

from agent.continuity_repository import NETWORK_REQUEST, get_continuity_journal

logger = logging.getLogger(__name__)

_MAX_REQUESTS = 200

#: Engagements with an assessment-run traffic recording active in this process.
_ACTIVE_RECORDINGS: dict[str, dict[str, Any]] = {}
_ACTIVE_LOCK = threading.Lock()


def begin_traffic_recording(engagement_id: str) -> dict[str, Any]:
    """Start automatic traffic recording for an assessment run.

    The recording writes through the authoritative continuity journal; start
    fails loudly when that journal cannot be reached instead of pretending a
    run is being recorded. Idempotent for the same engagement.
    """
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        raise ValueError("engagement_id is required to start traffic recording")
    journal = get_continuity_journal()
    # Touch the journal read path so a missing table fails at start, not at
    # the first request.
    journal.last_sequence(engagement_id)
    with _ACTIVE_LOCK:
        existing = _ACTIVE_RECORDINGS.get(engagement_id)
        if existing is not None:
            existing["active_sessions"] = int(existing.get("active_sessions", 0)) + 1
            return dict(existing)
        record = {
            "engagement_id": engagement_id,
            "started_at": datetime.now(UTC).isoformat(),
            "active_sessions": 1,
        }
        _ACTIVE_RECORDINGS[engagement_id] = record
        return dict(record)


def end_traffic_recording(engagement_id: str) -> dict[str, Any]:
    """Stop the run's traffic recording and return what it recorded."""
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return {"engagement_id": "", "recorded": 0, "requests": []}
    with _ACTIVE_LOCK:
        record = _ACTIVE_RECORDINGS.get(engagement_id)
        if record is not None:
            remaining = int(record.get("active_sessions", 1)) - 1
            if remaining <= 0:
                _ACTIVE_RECORDINGS.pop(engagement_id, None)
            else:
                record["active_sessions"] = remaining
    snapshot = traffic_snapshot(engagement_id, limit=_MAX_REQUESTS)
    return {
        "engagement_id": engagement_id,
        "recorded": int(snapshot["network"]["counts"]["total"]),
        "requests": snapshot["network"]["requests"],
    }


def traffic_recording_active(engagement_id: str) -> bool:
    with _ACTIVE_LOCK:
        return str(engagement_id or "").strip() in _ACTIVE_RECORDINGS


def _readable_traffic_text(
    engagement_id: str, requests: list[dict[str, Any]], counts: dict[str, Any]
) -> str:
    lines = [
        f"Recorded traffic for engagement {engagement_id}: "
        f"{counts.get('total', 0)} request(s) "
        f"({counts.get('allowed', 0)} allowed, {counts.get('denied', 0)} denied, "
        f"{counts.get('completed', 0)} completed)"
    ]
    for item in requests:
        host = str(item.get("host") or "")
        port = item.get("port")
        scheme = str(item.get("scheme") or "http")
        protocol = str(item.get("protocol") or "")
        method = str(item.get("http_method") or "")
        if not method and protocol == "tcp":
            method = "CONNECT"
        method = method or "?"
        path = str(item.get("http_path") or "")
        destination = f"{scheme}://{host}:{port}" if host and port else (host or "?")
        verdict = str(item.get("decision") or "")
        outcome = str(item.get("outcome") or "")
        status = item.get("status_code")
        result = outcome or verdict or "recorded"
        if status not in (None, ""):
            result = f"{result} status={status}"
        kind = " [tunnel: not replayable]" if method == "CONNECT" else ""
        lines.append(
            f"- {item.get('network_request_id', '')}: {method} {destination}{path} "
            f"-> {result}{kind}"
        )
    return "\n".join(lines)


def _journal_events(engagement_id: str) -> list[Any]:
    try:
        return list(
            get_continuity_journal().events(
                engagement_id, event_types=[NETWORK_REQUEST]
            )
        )
    except Exception:  # noqa: BLE001 - no journal means no recorded traffic
        return []


def _collect_requests(events: list[Any]) -> list[dict[str, Any]]:
    requests: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for event in events:
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        request_id = str(payload.get("network_request_id") or "")
        if not request_id:
            continue
        if request_id not in requests:
            requests[request_id] = {"network_request_id": request_id}
            order.append(request_id)
        record = requests[request_id]
        phase = str(getattr(event, "phase", "") or "")
        for key in (
            "host",
            "port",
            "scheme",
            "protocol",
            "decision",
            "reason",
            "outcome",
            "status_code",
            "bytes",
            "duration_ms",
            "visibility",
            "enforcement_source",
            "slot_id",
            "tool",
            "http_method",
            "http_path",
        ):
            value = payload.get(key)
            if value not in (None, ""):
                record[key] = value
        record["phase"] = phase
        record["last_recorded_at"] = getattr(event, "recorded_at", None)
    return [requests[key] for key in order]


def traffic_snapshot(
    engagement_id: str, *, limit: int = 50
) -> dict[str, Any]:
    """Return egress path statuses and recent recorded network requests."""
    from runtime.egress_report import egress_report_dict

    engagement_id = str(engagement_id or "").strip()
    requests = _collect_requests(_journal_events(engagement_id)) if engagement_id else []
    counts = {
        "total": len(requests),
        "allowed": sum(1 for item in requests if item.get("decision") == "allow"),
        "denied": sum(1 for item in requests if item.get("decision") == "deny"),
        "completed": sum(1 for item in requests if item.get("outcome")),
    }
    bounded = max(1, min(int(limit or 50), _MAX_REQUESTS))
    try:
        egress = egress_report_dict()
    except Exception:  # noqa: BLE001 - report must not break the tool
        egress = {}
    visible = requests[-bounded:][::-1]
    for item in visible:
        method = str(item.get("http_method") or "")
        if not method and str(item.get("protocol") or "") == "tcp":
            method = "CONNECT"
            item["replayable"] = False
            item["not_replayable_reason"] = "CONNECT tunnels are not replayable"
        elif str(item.get("decision") or "") == "deny":
            item["replayable"] = False
            item["not_replayable_reason"] = "denied attempts are not replayable"
        else:
            item["replayable"] = method.upper() in ("GET", "HEAD")
            if not item["replayable"]:
                item["not_replayable_reason"] = (
                    f"replay of {method or 'unknown'} is refused: only GET/HEAD"
                )
    return {
        "engagement_id": engagement_id,
        "recording_active": traffic_recording_active(engagement_id),
        "egress": egress,
        "network": {
            "counts": counts,
            "readable": _readable_traffic_text(engagement_id, visible, counts),
            "requests": visible,
        },
    }


def _find_request(engagement_id: str, network_request_id: str) -> dict[str, Any] | None:
    needle = str(network_request_id or "").strip()
    if not needle:
        return None
    for request in _collect_requests(_journal_events(engagement_id)):
        if request.get("network_request_id") == needle:
            return request
    return None


def replay_captured_request(
    engagement_id: str,
    network_request_id: str,
    *,
    path: str = "",
    method: str = "",
    timeout_seconds: int = 10,
) -> dict[str, Any]:
    """Replay one captured HTTP GET/HEAD request under the current policy.

    The browser proxy deliberately journals destinations, not URLs. The caller
    supplies *path* and *method* (GET/HEAD only) when replaying a recorded
    host; without an explicit path the captured HTTP exchange's path is used
    when one exists, otherwise the request is refused.

    Returns a structured result; authorization failure is reported as
    ``{"replayed": False, "error": ...}`` rather than raising.
    """
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return {"replayed": False, "error": "engagement_id is required"}
    request = _find_request(engagement_id, network_request_id)
    if request is None:
        return {
            "replayed": False,
            "error": f"no recorded network request {network_request_id!r} for this engagement",
        }
    if str(request.get("decision") or "") == "deny":
        return {
            "replayed": False,
            "error": "denied attempts are not replayable; only allowed recorded requests can be replayed",
        }
    protocol = str(request.get("protocol") or "").strip().lower()
    recorded_method = str(request.get("http_method") or "").strip().upper()
    if recorded_method == "CONNECT" or (protocol == "tcp" and not request.get("http_path")):
        return {
            "replayed": False,
            "error": "CONNECT tunnels are not replayable; only captured HTTP GET/HEAD requests can be replayed",
        }
    method = (str(method or "").strip() or recorded_method).upper()
    path = str(path or "").strip() or str(request.get("http_path") or "")
    if path and not path.startswith("/"):
        path = "/" + path
    host = str(request.get("host") or "")
    port = int(request.get("port") or 0)
    scheme = str(request.get("scheme") or "http").lower()
    if not host or port <= 0:
        return {
            "replayed": False,
            "error": "this recorded request has no destination host/port",
        }
    if not method:
        method = "GET"
    if not path:
        return {
            "replayed": False,
            "error": (
                "this recorded request has no captured URL path; pass path to "
                "replay an explicit request under the same authorized host"
            ),
        }
    if method not in ("GET", "HEAD"):
        return {
            "replayed": False,
            "error": (
                f"replay of {method} is refused: only idempotent GET/HEAD requests "
                "are replayed; use the governed http_request tool for other methods"
            ),
        }
    try:
        from runtime.engagement_policy import evaluate_execution_gate

        resolved, decision = evaluate_execution_gate(
            engagement_id,
            tool="http_request",
            scope="aee.traffic.replay",
            use_cache=False,
        )
    except Exception as exc:  # noqa: BLE001 - a policy failure must deny
        return {"replayed": False, "error": f"engagement policy failed: {exc}"}
    if not decision.allowed:
        return {"replayed": False, "error": f"engagement policy refused replay: {decision.reason}"}
    try:
        verdict = resolved.check_target(host, port=port, scheme=scheme)
    except Exception as exc:  # noqa: BLE001 - unparseable is a refusal
        return {"replayed": False, "error": f"could not evaluate target: {exc}"}
    if not verdict.allowed:
        return {"replayed": False, "error": f"target refused by policy: {verdict.reason}"}

    url = f"{scheme}://{host}:{port}{path}"
    # The engagement policy can only narrow an already-authorized target. The
    # replay must also pass the same scope authority tool dispatch uses so a
    # stale capture cannot reach a host the current scope no longer permits.
    try:
        from tools.scope_validator import authorize_target

        authorization = authorize_target(url, engagement_id)
    except Exception as exc:  # noqa: BLE001 - an unevaluable scope is a refusal
        return {"replayed": False, "error": f"target scope failed: {exc}"}
    if not authorization.authorized:
        return {
            "replayed": False,
            "error": f"target refused by scope: {authorization.reason}",
        }

    # Auditing the replay is part of the operation: a replay that cannot be
    # journaled is refused before any packet is sent.
    try:
        from runtime.egress_audit import (
            NetworkAuditRecorder,
            new_network_request_id,
        )

        recorder = NetworkAuditRecorder(engagement_id, tool="aee_replay_request")
        replay_request_id = new_network_request_id()
        recorder.attempted(
            replay_request_id,
            host=host,
            port=port,
            scheme=scheme,
            protocol=scheme,
            enforcement_source="aee.replay",
            visibility="http_metadata",
            http_method=method,
            http_path=path,
            required=True,
        )
        recorder.decision(
            replay_request_id,
            allowed=True,
            reason="engagement policy and target scope passed",
            host=host,
            port=port,
            scheme=scheme,
            protocol=scheme,
            enforcement_source="aee.replay",
            visibility="http_metadata",
            http_method=method,
            http_path=path,
            required=True,
        )
    except Exception as exc:  # noqa: BLE001 - unaudited replay must not run
        return {"replayed": False, "error": f"replay could not be journaled: {exc}"}

    def _finish_replay(*, outcome: str, status_code: int | None = None, bytes_count: int | None = None, error: Any = None) -> None:
        try:
            recorder.result(
                replay_request_id,
                outcome=outcome,
                status_code=status_code,
                bytes_count=bytes_count,
                host=host,
                port=port,
                enforcement_source="aee.replay",
                visibility="http_metadata",
                error=error,
                required=False,
            )
        except Exception as audit_exc:  # noqa: BLE001 - surfaced via logger
            logger.warning("Replay outcome could not be journaled: %s", audit_exc)

    req = urllib.request.Request(url, method=method, headers={"User-Agent": "Argus-Replay/1.0"})
    started = time.monotonic()
    try:
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
                return None

        opener = urllib.request.build_opener(_NoRedirect())
        with opener.open(req, timeout=max(1, int(timeout_seconds or 10))) as response:
            status = int(getattr(response, "status", 0) or 0)
            body = response.read(2048)
            duration = int((time.monotonic() - started) * 1000)
            _finish_replay(
                outcome="response_received",
                status_code=status,
                bytes_count=len(body),
            )
            return {
                "replayed": True,
                "url": url,
                "method": method,
                "status_code": status,
                "bytes_read": len(body),
                "duration_ms": duration,
                "network_request_id": replay_request_id,
            }
    except urllib.error.HTTPError as exc:
        duration = int((time.monotonic() - started) * 1000)
        status = int(getattr(exc, "code", 0) or 0)
        _finish_replay(outcome="response_received", status_code=status)
        return {
            "replayed": True,
            "url": url,
            "method": method,
            "status_code": status,
            "duration_ms": duration,
            "network_request_id": replay_request_id,
        }
    except Exception as exc:  # noqa: BLE001 - surfaced as a structured failure
        duration = int((time.monotonic() - started) * 1000)
        _finish_replay(outcome="failed", error=exc)
        return {
            "replayed": False,
            "url": url,
            "method": method,
            "error": f"replay failed: {type(exc).__name__}: {exc}",
            "duration_ms": duration,
            "network_request_id": replay_request_id,
        }


__all__ = [
    "begin_traffic_recording",
    "end_traffic_recording",
    "replay_captured_request",
    "traffic_recording_active",
    "traffic_snapshot",
]
