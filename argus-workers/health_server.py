"""
Health & Metrics HTTP Server for the MCP Worker (blocker 57).

Exposes a lightweight HTTP endpoint so Docker/k8s health probes and
operators can check worker liveness and view runtime metrics without
needing to parse stderr logs.

Endpoints:
  GET /health  — {"status": "ok"|"degraded", "uptime_seconds": N, ...}
  GET /metrics — Detailed JSON with tool stats, pool state, sessions

Uses Python's built-in http.server — no extra dependencies.
Runs on a daemon thread that does not block stdio transport shutdown.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time as _time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

logger = logging.getLogger(__name__)

# Default bind address: localhost only (never expose the metrics port to the network).
# NOTE: kept as raw strings so int("") doesn't crash on import when the env var
# is empty (which is the signal to disable the server). Conversion happens inside
# the start functions where errors are handled gracefully.
_DEFAULT_HOST = os.environ.get("ARGUS_METRICS_HOST", "127.0.0.1")
_DEFAULT_PORT_STR = os.environ.get("ARGUS_METRICS_PORT", "9090")

# Sentinel for server start time — set once when the server thread begins.
_start_time: float = 0.0


def _tool_state_counts(tools: list[dict[str, Any]]) -> dict[str, int]:
    """Summarise registered/disabled/available tool state for the endpoints.

    ``get_tools()`` now publishes deliberately disabled tools as well (the
    planner must know the capability exists), so its length is the registered
    total rather than the enabled total. ``disabled`` is configuration-level
    disablement; ``unavailable`` is a tool that is meant to run but whose
    executable is missing. ``available`` is what remains — the tools that can
    actually be dispatched.
    """
    disabled = sum(1 for tool in tools if tool.get("disabled"))
    unavailable = sum(
        1
        for tool in tools
        if not tool.get("disabled") and tool.get("available") is False
    )
    return {
        "total": len(tools),
        "disabled": disabled,
        "available": len(tools) - disabled - unavailable,
        "unavailable": unavailable,
    }


class _MetricsHandler(BaseHTTPRequestHandler):
    """HTTP request handler for /health and /metrics endpoints.

    Uses the singleton MCPServer (via get_mcp_server()) to collect
    tool execution stats and session counts.
    """

    # Silence per-request log lines — too noisy for a health endpoint.
    # The parent class logs "GET /health HTTP/1.1" 200 - for every request.
    # We override log_message to suppress these in normal operation.
    # Set ARGUS_METRICS_VERBOSE=1 to restore per-request logging.
    def log_message(self, format: str, *args: Any) -> None:
        if os.environ.get("ARGUS_METRICS_VERBOSE", "").lower() in ("1", "true"):
            super().log_message(format, *args)

    @staticmethod
    def _check_llm_available() -> bool:
        """Check if the LLM client is configured and reachable.

        Uses a lazy import inside the method to avoid circular imports
        at module level. Returns False on any error (no LLM configured,
        transient network issue, etc.) — the health endpoint should
        never throw from the LLM check.
        """
        try:
            from llm_client import LLMClient
            return LLMClient().is_available()
        except Exception:
            return False

    def _send_json(self, data: dict, status: int = 200) -> None:
        """Serialize *data* as JSON and write the HTTP response."""
        body = json.dumps(data, indent=2, default=str).encode("utf-8") + b"\n"
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._handle_health()
        elif self.path == "/metrics":
            self._handle_metrics()
        elif self.path == "/shadow-stats":
            self._handle_shadow_stats()
        else:
            self._send_json({"error": "Not found"}, 404)

    # ── Preflight check helper (cached with TTL) ─────────────────────

    _PREFLIGHT_CACHE: dict[str, Any] = {
        "result": None,
        "timestamp": 0.0,
    }
    _PREFLIGHT_TTL: float = 60.0  # Re-check every 60 seconds

    @classmethod
    def _get_preflight(cls) -> dict[str, Any]:
        """Run the startup preflight check and return structured results.

        Results are cached with a TTL (default 60s) to avoid expensive
        DNS lookups and tool subprocess probes on every health check.

        Returns a dict with the same shape as PreflightReport.to_dict().
        Falls back to a default "unavailable" dict on any error.
        """
        now = _time.time()
        cached = cls._PREFLIGHT_CACHE["result"]
        cached_time = cls._PREFLIGHT_CACHE["timestamp"]

        if cached is not None and (now - cached_time) < cls._PREFLIGHT_TTL:
            return cached

        try:
            from runtime.preflight import run_preflight

            preflight = run_preflight()
            result = preflight.to_dict()
            cls._PREFLIGHT_CACHE["result"] = result
            cls._PREFLIGHT_CACHE["timestamp"] = now
            return result
        except Exception as e:
            logger.debug("Preflight check failed: %s", e)
            fallback = {
                "total": 0,
                "ok": 0,
                "warnings": 0,
                "errors": 0,
                "summary": "preflight not available",
                "checks": [],
            }
            # Cache the fallback briefly so we don't spam on every request
            cls._PREFLIGHT_CACHE["result"] = fallback
            cls._PREFLIGHT_CACHE["timestamp"] = now
            return fallback

    # ── /health endpoint ────────────────────────────────────────────

    @staticmethod
    def _check_celery_worker() -> dict[str, Any]:
        """Ping the Celery worker via the health ping task.

        Calls ``ping_task.run()`` directly (not through the broker) to verify
        the worker process can execute tasks. Returns the ping result dict on
        success, or an error dict on failure.
        """
        try:
            from celery_app import ping_task
            return {"alive": True, "result": ping_task.run()}
        except Exception as e:
            return {"alive": False, "error": str(e)}

    def _collect_liveness(self) -> dict[str, Any]:
        """Gather the lightweight liveness snapshot used by /health."""
        from mcp_server import get_mcp_server

        server = get_mcp_server()
        uptime = _time.time() - _start_time if _start_time > 0 else 0.0

        # Count registered, disabled and actually available tools via the
        # public API. Disabled tools are published, so len(get_tools()) is the
        # registered total, not the dispatchable one.
        tools = _tool_state_counts(server.get_tools())

        llm_available = self._check_llm_available()
        celery = self._check_celery_worker()

        # Determine overall status
        status = "ok"
        if tools["available"] == 0:
            status = "degraded"
        if not llm_available:
            status = "degraded"
        if not celery["alive"]:
            status = "degraded"

        return {
            "status": status,
            "uptime_seconds": round(uptime, 1),
            "llm_available": llm_available,
            "celery_worker": celery,
            "tools": tools,
            "sessions": {
                "active": len(server.session_store._sessions),
            },
        }

    def _handle_health(self) -> None:
        data = self._collect_liveness()
        # Include preflight summary in the lightweight health response
        data["preflight"] = self._get_preflight()
        # Recompute status based on preflight errors
        if data["preflight"].get("errors", 0) > 0 and data["status"] == "ok":
            data["status"] = "degraded"
        http_status = 200 if data["status"] == "ok" else 503
        self._send_json(data, http_status)

    # ── /metrics endpoint ────────────────────────────────────────────

    def _collect_metrics(self) -> dict[str, Any]:
        """Gather the detailed metrics snapshot used by /metrics."""
        from mcp_server import get_mcp_server

        server = get_mcp_server()
        uptime = _time.time() - _start_time if _start_time > 0 else 0.0

        # Tool statistics via public API
        tools = _tool_state_counts(server.get_tools())
        stats = server.get_stats()

        # Aggregate totals
        total_calls = sum(s["calls"] for s in stats.values())
        total_successes = sum(s["successes"] for s in stats.values())
        total_failures = sum(s["failures"] for s in stats.values())
        total_duration_ms = sum(s["total_duration_ms"] for s in stats.values())

        # Per-tool breakdown (limit to tools with >0 calls to keep response concise)
        tool_stats = {}
        for name, s in sorted(stats.items()):
            if s["calls"] > 0:
                tool_stats[name] = {
                    "calls": s["calls"],
                    "successes": s["successes"],
                    "failures": s["failures"],
                    "total_duration_ms": s["total_duration_ms"],
                }

        llm_available = self._check_llm_available()

        # Determine overall status
        status = "ok"
        if tools["available"] == 0:
            status = "degraded"
        if not llm_available:
            status = "degraded"
        elif total_calls > 0 and total_failures / total_calls > 0.5:
            status = "degraded"

        # Connection pool metrics (best-effort)
        pool_metrics: dict[str, Any] = {
            "available": False,
        }
        try:
            from database.connection import get_db

            db = get_db()
            pool_metrics = db.get_pool_metrics() if hasattr(db, "get_pool_metrics") else {}
            pool_metrics["available"] = True
        except Exception:
            logger.debug("Failed to collect pool metrics", exc_info=True)

        # System info
        system_info = {
            "python_version": sys.version.split()[0],
            "platform": sys.platform,
        }

        # DegradationAwareness metrics for all active engagements
        degradation_metrics: dict[str, Any] | None = None
        try:
            from runtime.degradation_awareness import (
                get_all_degradation_statuses,
                get_worst_degradation_status,
            )
            all_statuses = get_all_degradation_statuses()
            worst = get_worst_degradation_status()
            if all_statuses:
                degradation_metrics = {
                    "total_engagements": len(all_statuses),
                    "worst_overall": worst,
                    "engagements": all_statuses,
                }
        except Exception:
            logger.debug("Failed to collect degradation metrics", exc_info=True)

        # If any engagement is degraded or critical, reflect in overall status
        if degradation_metrics and degradation_metrics.get("worst_overall"):
            worst_level = degradation_metrics["worst_overall"].get("level", "")
            if worst_level in ("critical", "degraded") and status == "ok":
                status = "degraded"

        return {
            "status": status,
            "uptime_seconds": round(uptime, 1),
            "llm_available": llm_available,
            "tools": tools,
            "tool_stats": tool_stats,
            "totals": {
                "calls": total_calls,
                "successes": total_successes,
                "failures": total_failures,
                "success_rate": round(total_successes / total_calls, 3) if total_calls > 0 else 0.0,
                "total_duration_ms": total_duration_ms,
            },
            "sessions": {
                "active": len(server.session_store._sessions),
            },
            "connection_pool": pool_metrics,
            "system": system_info,
            "degradation": degradation_metrics,
            "preflight": self._get_preflight(),
        }

    def _handle_metrics(self) -> None:
        data = self._collect_metrics()
        http_status = 200 if data["status"] == "ok" else 503
        self._send_json(data, http_status)

    # ── /shadow-stats endpoint ──

    def _handle_shadow_stats(self) -> None:
        """Return shadow-mode convergence statistics."""
        try:
            from runtime.shadow_flipper import CONVERGENCE_THRESHOLD, SHADOW_TO_FLAG_MAP
            from runtime.shadow_mode import get_shadow_stats

            stats = get_shadow_stats()
            result = {
                "convergence_threshold": CONVERGENCE_THRESHOLD,
                "phase_map": SHADOW_TO_FLAG_MAP,
                "phases": stats,
            }
            self._send_json(result)
        except Exception as e:
            self._send_json({"error": str(e)}, 500)


def log_startup_health() -> dict[str, Any]:
    """Run startup health diagnostics and log a structured summary.

    Delegates to the consolidated ``runtime.preflight.log_startup_preflight()``
    but also preserves the original Celery-specific checks for backward compatibility.

    Returns:
        dict with all check results (same shape as /health endpoint).
    """
    from mcp_server import get_mcp_server

    server = get_mcp_server()

    # ── Run consolidated preflight check ──
    try:
        from runtime.preflight import run_preflight

        preflight = run_preflight()
        preflight.log_summary()
    except Exception as e:
        logger.warning("Consolidated preflight check failed (non-fatal): %s", e)
        preflight = None

    # ── Celery check (not part of preflight since it depends on server) ──
    llm_available = _MetricsHandler._check_llm_available()
    celery = _MetricsHandler._check_celery_worker()

    # ── Tool registration check ──
    tools = _tool_state_counts(server.get_tools())

    # ── Determine overall status ──
    status = "ok"
    if tools["available"] == 0:
        status = "degraded"
    if not llm_available:
        status = "degraded"
    if not celery["alive"]:
        status = "degraded"
    if preflight and preflight.has_errors():
        status = "degraded"
    if preflight and preflight.has_warnings():
        # Warnings alone don't degrade status, but errors do
        pass

    # Build preflight summary for the result dict
    preflight_result = preflight.to_dict() if preflight else {
        "total": 0,
        "ok": 0,
        "warnings": 0,
        "errors": 0,
        "summary": "preflight not available",
        "checks": [],
    }

    result = {
        "status": status,
        "llm_available": llm_available,
        "celery_worker": celery,
        "tools": {
            **tools,
            "critical_missing": [
                name for name in server.CRITICAL_TOOLS
                if name not in server._tools
            ],
        },
        "preflight": preflight_result,
    }

    # Log summary line
    logger.info(
        "Startup health: status=%s llm=%s celery=%s tools=%d/%d preflight=%s",
        status,
        llm_available,
        celery["alive"],
        tools["available"],
        tools["total"],
        preflight_result["summary"] if preflight else "N/A",
    )
    if tools["disabled"]:
        disabled = [
            name for name, t in server._tools.items() if t.disabled
        ]
        if disabled:
            logger.info("Disabled tools: %s", ", ".join(sorted(disabled)))

    return result


def start_health_server(
    host: str = _DEFAULT_HOST,
    port: int = 0,  # 0 = use _DEFAULT_PORT_STR
) -> threading.Thread:
    """Start the health/metrics HTTP server on a daemon thread.

    The server listens on *host*:*port* and serves /health and /metrics.
    The thread is a daemon so it does not prevent process shutdown — the
    transport's ``run()`` loop is the primary lifecycle.

    Returns:
        The background thread (``.daemon = True``). The thread is already
        started when this function returns.

    Raises:
        OSError: If the address is already in use or otherwise unavailable.
    """
    global _start_time
    _start_time = _time.time()

    # Resolve port from param or default string
    if port == 0:
        try:
            port = int(_DEFAULT_PORT_STR)
        except (ValueError, TypeError):
            port = 9090
    port = max(1, min(port, 65535))

    # Use ThreadingHTTPServer so concurrent /health and /metrics requests
    # don't queue. For a 30s Docker probe interval this doesn't matter much,
    # but it's a one-line change for peace of mind.
    server = ThreadingHTTPServer((host, port), _MetricsHandler)
    server.timeout = 1.0  # wake every second to check for shutdown

    def _serve() -> None:
        logger.info(
            "Health server listening on http://%s:%d/health",
            host,
            port,
        )
        try:
            server.serve_forever()
        except Exception:
            logger.warning("Health server stopped", exc_info=True)

    t = threading.Thread(target=_serve, daemon=True, name="health-server")
    t.start()
    return t


def start_health_server_from_env() -> threading.Thread | None:
    """Convenience wrapper that reads config from env vars.

    Reads ``ARGUS_METRICS_PORT`` and ``ARGUS_METRICS_HOST`` from the
    environment and starts the health server. If ``ARGUS_METRICS_PORT``
    is set to an empty string or ``0``, the server is **not** started
    (opting out).

    Returns:
        The background thread, or ``None`` if metrics are disabled.
    """
    raw_port = os.environ.get("ARGUS_METRICS_PORT", _DEFAULT_PORT_STR)
    if raw_port == "" or raw_port == "0":
        logger.info("Health server disabled (ARGUS_METRICS_PORT=%r)", raw_port)
        return None

    try:
        port = int(raw_port)
    except (ValueError, TypeError):
        logger.warning(
            "Invalid ARGUS_METRICS_PORT=%r — using default 9090",
            raw_port,
        )
        port = 9090

    # Clamp to valid range
    port = max(1, min(port, 65535))

    host = os.environ.get("ARGUS_METRICS_HOST", _DEFAULT_HOST)
    try:
        return start_health_server(host=host, port=port)
    except OSError as exc:
        logger.warning(
            "Health server failed to bind to %s:%d — metrics unavailable: %s",
            host,
            port,
            exc,
        )
        return None
