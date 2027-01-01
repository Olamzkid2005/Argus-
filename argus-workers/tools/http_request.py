"""Single HTTP request probe for access-control boundary investigation.

This is the smallest extension to Argus's existing agent-internal tools: none
of the registered tools accepts an arbitrary method, request header set and body
in one governed call. The probe only performs the one request it is given (no
redirect following, no brute force, no payload iteration), records sanitized
response/TLS observations as evidence, and reports *observations*, never
findings. Execution authority stays with the engagement policy, scope
validator, AEE and approval gates that dispatch it.
"""

from __future__ import annotations

import hashlib
import json
import logging
import socket
import ssl
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from tool_core.base import AbstractTool, ToolContext
from tool_core.result import ToolStatus, UnifiedToolResult
from utils.logging_utils import REDACTED, redact_string

logger = logging.getLogger(__name__)

_MAX_BODY_CHARS = 16000
_SENSITIVE_MARKERS = (
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "secret",
    "password",
    "session",
    "token",
)


def _sanitize_headers(headers: Any) -> dict[str, str]:
    cleaned: dict[str, str] = {}
    if not isinstance(headers, dict):
        return cleaned
    for raw_name, raw_value in list(headers.items())[:80]:
        name = str(raw_name or "").strip()
        if not name:
            continue
        value = "" if raw_value is None else str(raw_value)
        lowered = name.lower().replace("_", "-")
        if lowered in {
            "authorization",
            "proxy-authorization",
            "cookie",
            "set-cookie",
            "x-api-key",
            "x-auth-token",
            "x-csrf-token",
        } or any(marker in lowered for marker in _SENSITIVE_MARKERS):
            value = REDACTED
        else:
            try:
                value = redact_string(value)
            except Exception:  # noqa: BLE001 - redaction must not break the probe
                pass
        cleaned[name] = value[:1000]
    return cleaned


def _parse_headers(raw: Any) -> dict[str, str]:
    if raw in (None, ""):
        return {}
    if isinstance(raw, dict):
        return {str(key): "" if value is None else str(value) for key, value in raw.items()}
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            return {}
        if isinstance(parsed, dict):
            return {str(key): "" if value is None else str(value) for key, value in parsed.items()}
    return {}


def _tls_observations(url: str, timeout: float = 5.0) -> dict[str, Any]:
    parts = urlsplit(url)
    if parts.scheme.lower() != "https" or not parts.hostname:
        return {}
    host = parts.hostname
    port = parts.port or 443
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    observations: dict[str, Any] = {
        "verification_mode": "not_verified",
        "client_certificate": False,
        "client_cert_present": False,
        "mutual_tls": "unknown",
    }
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                observations["protocol"] = tls_sock.version() or ""
                cipher = tls_sock.cipher()
                if cipher:
                    observations["cipher"] = {
                        "name": str(cipher[0]),
                        "protocol": str(cipher[1]),
                        "bits": int(cipher[2] or 0),
                    }
                der = tls_sock.getpeercert(binary_form=True)
                if der:
                    observations["peer_certificate_present"] = True
                    observations["peer_certificate_sha256"] = hashlib.sha256(der).hexdigest()
                    cert = tls_sock.getpeercert()
                    if not cert:
                        cert = _decode_der_certificate(der)
                    if isinstance(cert, dict) and cert:
                        observations["certificate"] = _summarize_certificate(cert)
    except Exception as exc:  # noqa: BLE001 - TLS metadata is best effort evidence
        observations["error"] = str(exc)[:300]
    return observations


def _decode_der_certificate(der: bytes) -> dict[str, Any]:
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=True) as handle:
            handle.write(pem)
            handle.flush()
            decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
            if decoder is None:
                return {}
            decoded = decoder(handle.name)
            return decoded if isinstance(decoded, dict) else {}
    except Exception:  # noqa: BLE001 - decoding is optional metadata
        return {}


def _summarize_certificate(cert: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for key in ("subject", "issuer", "subjectAltName", "notBefore", "notAfter", "serialNumber"):
        value = cert.get(key)
        if value is not None:
            summary[key] = value
    return summary


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Capture a redirect without following it to a possibly out-of-scope host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


class HttpRequestTool(AbstractTool):
    """Perform one bounded HTTP request and return its structured observation."""

    tool_name: str = "http_request"

    def execute(self, ctx: ToolContext) -> UnifiedToolResult:
        started = time.monotonic()
        extra = getattr(ctx, "_extra", None)
        if not isinstance(extra, dict):
            extra = {}
        target = str(ctx.target or "").strip()
        if target and "://" not in target:
            target = "http://" + target
        method = str(
            getattr(ctx, "_method", None) or extra.get("method") or "GET"
        ).strip().upper()
        if not method or not method.replace("-", "").isalpha():
            return self._failure(target, f"invalid HTTP method: {method!r}")
        headers = _parse_headers(getattr(ctx, "_headers", None) or extra.get("headers"))
        body = getattr(ctx, "_body", None)
        if body in (None, ""):
            body = extra.get("body")
        body_text = None if body in (None, "") else str(body)
        request_headers = {
            "User-Agent": "Argus-Access-Control-Probe/1.0",
            "Accept": "application/json, text/plain, */*",
        }
        request_headers.update(headers)
        timeout = min(max(float(getattr(ctx, "timeout", 30) or 30), 1.0), 60.0)

        if not target or urlsplit(target).scheme.lower() not in ("http", "https"):
            return self._failure(target, "target must be an http(s) URL")

        traffic = self._begin_traffic(ctx, extra, target, method)
        tls = _tls_observations(target, timeout=min(timeout, 5.0)) if urlsplit(target).scheme.lower() == "https" else {}
        request = urllib.request.Request(
            target,
            data=body_text.encode("utf-8") if body_text is not None else None,
            headers=request_headers,
            method=method,
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=context),
            _NoRedirectHandler(),
        )
        status = 0
        response_headers: dict[str, str] = {}
        response_body = ""
        error_message = ""
        raw_body = b""
        try:
            try:
                with opener.open(request, timeout=timeout) as response:
                    status = int(getattr(response, "status", 0) or response.getcode() or 0)
                    response_headers = {
                        str(key): str(value)
                        for key, value in (response.headers.items() if response.headers else [])
                    }
                    raw_body = response.read(_MAX_BODY_CHARS * 2)
                    response_body = raw_body.decode("utf-8", errors="replace")
            except urllib.error.HTTPError as exc:
                # Denial, redirect and error responses are observations, not
                # transport failures.
                status = int(exc.code or 0)
                response_headers = {
                    str(key): str(value)
                    for key, value in (exc.headers.items() if exc.headers else [])
                }
                try:
                    raw_body = exc.read(_MAX_BODY_CHARS * 2)
                except Exception:  # noqa: BLE001
                    raw_body = b""
                response_body = raw_body.decode("utf-8", errors="replace")
                error_message = ""
        except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as exc:
            error_message = str(getattr(exc, "reason", exc))[:400]

        duration_ms = int((time.monotonic() - started) * 1000)
        if not status and error_message:
            self._finish_traffic(
                traffic,
                outcome="failed",
                duration_ms=duration_ms,
                error=error_message,
            )
            return self._failure(
                target,
                error_message,
                method=method,
                headers=_sanitize_headers(request_headers),
                duration_ms=duration_ms,
            )
        self._finish_traffic(
            traffic,
            outcome="response_received",
            status_code=status,
            bytes_count=len(raw_body),
            duration_ms=duration_ms,
        )

        redirects = []
        location = ""
        for key, value in response_headers.items():
            if key.lower() == "location":
                location = value
                break
        if 300 <= status < 400 and location:
            redirects.append({"status": status, "location": redact_string(location)[:500]})
        sanitized_body = redact_string(response_body[:_MAX_BODY_CHARS])
        payload: dict[str, Any] = {
            "tool": self.tool_name,
            "url": target,
            "method": method,
            "status": status,
            "response_headers": _sanitize_headers(response_headers),
            "headers": _sanitize_headers(response_headers),
            "response_body": sanitized_body,
            "body": sanitized_body,
            "request": {
                "method": method,
                "url": target,
                "headers": _sanitize_headers(request_headers),
                "body": redact_string(body_text or "")[:2000],
            },
            "request_headers": _sanitize_headers(request_headers),
            "request_body": redact_string(body_text or "")[:2000],
            "tls": tls,
            "redirects": redirects,
            "redirect_followed": False,
            "duration_ms": duration_ms,
        }
        if traffic.get("error"):
            payload["traffic_audit_error"] = traffic["error"]
        result = UnifiedToolResult(
            tool_name=self.tool_name,
            target=target,
            status=ToolStatus.SUCCESS,
            stdout=json.dumps(payload, default=str),
        )
        result.findings_count = 0
        return result

    def _begin_traffic(
        self, ctx: ToolContext, extra: dict[str, Any], target: str, method: str
    ) -> dict[str, Any]:
        engagement_id = str(
            getattr(ctx, "engagement_id", "") or extra.get("engagement_id") or ""
        ).strip()
        if not engagement_id:
            return {"active": False}
        parsed = urlsplit(target)
        host = parsed.hostname or ""
        scheme = parsed.scheme.lower()
        port = int(parsed.port or (443 if scheme == "https" else 80))
        try:
            from runtime.egress_audit import (
                NetworkAuditRecorder,
                new_network_request_id,
            )

            recorder = NetworkAuditRecorder(engagement_id, tool=self.tool_name)
            request_id = new_network_request_id()
            recorder.attempted(
                request_id,
                host=host,
                port=port,
                scheme=scheme,
                protocol=scheme,
                enforcement_source="http_request",
                visibility="http_metadata",
                http_method=method,
                http_path=parsed.path or "/",
                required=False,
            )
            recorder.decision(
                request_id,
                allowed=True,
                reason="authorized by tool dispatch policy",
                host=host,
                port=port,
                scheme=scheme,
                protocol=scheme,
                enforcement_source="http_request",
                visibility="http_metadata",
                http_method=method,
                http_path=parsed.path or "/",
                required=False,
            )
            return {
                "active": True,
                "recorder": recorder,
                "request_id": request_id,
                "host": host,
                "port": port,
            }
        except Exception as exc:  # noqa: BLE001 - report audit failure, do not hide it
            logger.warning("http_request traffic audit could not start: %s", exc)
            return {"active": False, "error": str(exc)}

    def _finish_traffic(
        self,
        traffic: dict[str, Any],
        *,
        outcome: str,
        status_code: int | None = None,
        bytes_count: int | None = None,
        duration_ms: int = 0,
        error: Any = None,
    ) -> None:
        if not traffic.get("active"):
            return
        try:
            traffic["recorder"].result(
                traffic["request_id"],
                outcome=outcome,
                status_code=status_code,
                bytes_count=bytes_count,
                duration_ms=duration_ms,
                host=traffic.get("host", ""),
                port=int(traffic.get("port") or 0),
                enforcement_source="http_request",
                visibility="http_metadata",
                error=error,
                required=False,
            )
        except Exception as exc:  # noqa: BLE001 - surfaced on result payload/log
            logger.warning("http_request traffic audit result could not be recorded: %s", exc)
            traffic["error"] = str(exc)

    def _failure(
        self,
        target: str,
        message: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        duration_ms: int = 0,
    ) -> UnifiedToolResult:
        payload = {
            "tool": self.tool_name,
            "url": target,
            "method": method,
            "error": redact_string(message)[:400],
            "duration_ms": duration_ms,
        }
        return UnifiedToolResult(
            tool_name=self.tool_name,
            target=target,
            status=ToolStatus.ERROR
            if hasattr(ToolStatus, "ERROR")
            else ToolStatus.NONZERO_EXIT,
            stdout=json.dumps(payload, default=str),
            stderr=redact_string(message)[:400],
            error_message=redact_string(message)[:400],
        )
