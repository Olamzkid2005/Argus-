"""
Per-host rate limiting for tool execution.

Prevents accidentally overwhelming fragile targets by limiting the
rate of requests to any single host. Uses a sliding-window algorithm
per hostname extracted from tool arguments.

Usage at the call site:
    from runtime.rate_limiter import PER_HOST_LIMITER
    PER_HOST_LIMITER.acquire(target_hostname)

Cross-tool coordination (blocker 44):
    The module-level singleton PER_HOST_LIMITER is shared across all tools.
    Additionally, the backpressure system tracks 429/rate-limited responses
    and dynamically reduces the per-host rate limit when backpressure is detected.
"""

import contextlib
import contextvars
import logging
import os
import re
import threading
import time
from collections import defaultdict
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# Pattern to extract hostname from common tool argument patterns
# Handles: -u https://host, --url https://host, https://host, host:port
_HOST_PATTERN = re.compile(
    r"(?:https?://)?([a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*)"
)


def extract_host(text: str) -> str | None:
    """Extract a hostname from a tool argument string."""
    # Try parsing as URL first
    text = text.strip()
    if text.startswith("http://") or text.startswith("https://"):
        try:
            return urlparse(text).hostname
        except ValueError:
            logger.debug("Failed to parse URL: %s, falling back to regex", text[:100])
    # Fall back to regex
    m = _HOST_PATTERN.match(text)
    if m:
        return m.group(1).lower()
    return None


class PerHostRateLimiter:
    """Sliding-window rate limiter keyed by target hostname.

    Supports dynamic backpressure: when a tool reports a 429/rate-limited
    response for a host, the per-host rate is automatically reduced.
    The rate recovers back to the configured level over time.

    This is a module-level singleton (PER_HOST_LIMITER) so all tools
    share the same rate limit state — making it truly cross-tool (blocker 44).
    """

    def __init__(self, requests_per_second: int = 10):
        self.base_rps = requests_per_second
        self._enabled = requests_per_second > 0
        self._host_timestamps: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()
        # Backpressure tracking per host (blocker 44)
        self._host_backpressure: dict[str, dict] = defaultdict(
            lambda: {
                "consecutive_429s": 0,
                # Read the *current* base rate, not the constructor argument:
                # otherwise a host first seen after set_rate() would keep the
                # original rate and a configured limit would not apply at all.
                "current_rps": float(self.base_rps),
                "last_backpressure_time": 0.0,
                "backpressure_window_end": 0.0,  # when backpressure expires
            }
        )

    @property
    def rps(self) -> int:
        """Current effective RPS (may be reduced by backpressure)."""
        # Return the global base rate (per-host RPS varies)
        return self.base_rps

    def _get_host_rps(self, host: str) -> float:
        """Get the effective RPS for a host, accounting for backpressure."""
        bp = self._host_backpressure[host]
        now = time.time()
        # Check if backpressure window has expired
        if bp["backpressure_window_end"] > 0 and now > bp["backpressure_window_end"]:
            # Backpressure window expired — restore full rate
            bp["current_rps"] = float(self.base_rps)
            bp["consecutive_429s"] = 0
            bp["backpressure_window_end"] = 0.0
        return bp["current_rps"]

    def record_backpressure(self, host: str, *, engagement_id: str | None = None) -> None:
        """Record a 429/rate-limited response for a host.

        Each consecutive 429 reduces the effective per-host rate:
        - 1st 429: reduce to 50% (5 req/s for default 10)
        - 2nd 429: reduce to 25% (2.5 req/s)
        - 3rd+ 429: reduce to 10% (1 req/s)

        Backpressure decays after 60 seconds without additional 429s.

        Args:
            host: The hostname that returned a 429.
        """
        with self._lock:
            bp = self._host_backpressure[host]
            bp["consecutive_429s"] += 1
            bp["last_backpressure_time"] = time.time()
            # Extend backpressure window: 60s from now
            bp["backpressure_window_end"] = time.time() + 60.0

            consecutive = bp["consecutive_429s"]
            if consecutive >= 3:
                bp["current_rps"] = max(1.0, float(self.base_rps) * 0.1)
            elif consecutive >= 2:
                bp["current_rps"] = max(1.0, float(self.base_rps) * 0.25)
            else:
                bp["current_rps"] = max(1.0, float(self.base_rps) * 0.5)

            logger.warning(
                "Backpressure applied to host %s: %d consecutive 429s — "
                "reduced rate to %.1f req/s for 60s",
                host,
                consecutive,
                bp["current_rps"],
            )
        eid = str(engagement_id or os.getenv("ARGUS_ENGAGEMENT_ID") or "").strip()
        if eid:
            try:
                from runtime.engagement_rate import shared_engagement_budget

                shared_engagement_budget().record_backpressure(
                    eid, host, float(self.base_rps)
                )
            except Exception:  # noqa: BLE001 - cross-process state is best effort
                pass

    def clear_backpressure(self, host: str, *, engagement_id: str | None = None) -> None:
        """Clear backpressure for a host (called on successful non-429 response)."""
        with self._lock:
            if host in self._host_backpressure:
                bp = self._host_backpressure[host]
                bp["consecutive_429s"] = 0
                bp["current_rps"] = float(self.base_rps)
                bp["backpressure_window_end"] = 0.0
        eid = str(engagement_id or os.getenv("ARGUS_ENGAGEMENT_ID") or "").strip()
        if eid:
            try:
                from runtime.engagement_rate import shared_engagement_budget

                shared_engagement_budget().clear_backpressure(eid, host)
            except Exception:  # noqa: BLE001 - cross-process state is best effort
                pass

    def acquire(self, host: str | None) -> bool:
        """
        Block until a rate slot is available for the given host.

        Uses the per-host effective RPS (which may be reduced by backpressure).
        Uses a 1-second sliding window per hostname.

        Returns True if rate limited, False if no host provided or rate limiting disabled.
        """
        if not self._enabled or not host:
            return False

        with self._lock:
            now = time.time()
            window_start = now - 1.0  # 1-second sliding window

            # Get effective RPS for this host (accounting for backpressure)
            effective_rps = self._get_host_rps(host)

            # Prune timestamps outside the window
            self._host_timestamps[host] = [t for t in self._host_timestamps[host] if t > window_start]

            if len(self._host_timestamps[host]) >= int(effective_rps):
                # Need to wait — calculate sleep time
                sleep_time = self._host_timestamps[host][0] + 1.0 - now
                if sleep_time > 0:
                    logger.debug(
                        "Rate limiting host %s — sleeping %.2fs (%.1f req/s limit)",
                        host, sleep_time, effective_rps,
                    )
                    time.sleep(sleep_time)
                    # After sleeping, update window
                    now = time.time()
                    self._host_timestamps[host] = [t for t in self._host_timestamps[host] if t > now - 1.0]

            self._host_timestamps[host].append(time.time())
            return True

    def set_rate(self, requests_per_second: int):
        """Update the rate limit. 0 disables limiting."""
        self._enabled = requests_per_second > 0
        self.base_rps = max(0, requests_per_second)
        # Reset backpressure states for all hosts
        with self._lock:
            for host in self._host_backpressure:
                bp = self._host_backpressure[host]
                bp["current_rps"] = float(self.base_rps)
                bp["consecutive_429s"] = 0
                bp["backpressure_window_end"] = 0.0

    def get_status(self, host: str | None = None) -> dict:
        """Get the current rate limiter status.

        Args:
            host: Optional hostname to get status for. If None, returns summary.

        Returns:
            Status dict with backpressure and rate info.
        """
        with self._lock:
            if host:
                bp = self._host_backpressure.get(host)
                if bp:
                    return {
                        "host": host,
                        "base_rps": self.base_rps,
                        "effective_rps": bp["current_rps"],
                        "consecutive_429s": bp["consecutive_429s"],
                        "backpressure_active": time.time() < bp["backpressure_window_end"],
                    }
                return {"host": host, "base_rps": self.base_rps, "effective_rps": float(self.base_rps)}
            return {
                "base_rps": self.base_rps,
                "hosts_with_backpressure": [
                    h for h, bp in self._host_backpressure.items()
                    if bp["consecutive_429s"] > 0
                ],
            }


# Module-level singleton — shared across all tools (blocker 44)
PER_HOST_LIMITER = PerHostRateLimiter()


#: True while an outer layer (``ExecutionEngine``) already took this
#: execution's per-host slot. This is not a rate budget: it only stops one
#: execution from taking two slots when the engine and the runner both consult
#: the same limiter.
_ACQUIRED_BY_CALLER: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "argus_rate_limit_acquired_by_caller", default=False
)


@contextlib.contextmanager
def rate_limit_acquired_by_caller():
    """Mark the current execution as already rate-limited by its caller.

    Used by ``ExecutionEngine`` around the dispatch it has just authorized:
    the engine middleware acquired the slot, so the ``ToolRunner`` underneath
    must not acquire a second one. Thread-safe and async-safe because it is a
    ``ContextVar``, and scoped to exactly one execution.
    """
    token = _ACQUIRED_BY_CALLER.set(True)
    try:
        yield
    finally:
        _ACQUIRED_BY_CALLER.reset(token)


def acquire_for_execution(
    host: str | None, *, engagement_id: str | None = None
) -> bool:
    """Acquire a per-host slot unless this execution already has one.

    Every tool-execution layer calls this (never a second limiter), so there is
    one limiter, one budget, and exactly one acquisition per execution. Direct
    ``ToolRunner`` calls — where no engine is in the path — still acquire, so
    the standalone runner keeps its backpressure guarantee.

    When an engagement id is known (argument or ``ARGUS_ENGAGEMENT_ID``), the
    slot comes from the durable per-engagement budget shared by every tool
    process/subagent. Without one, the existing in-process limiter is used.
    """
    if _ACQUIRED_BY_CALLER.get():
        return False
    eid = str(engagement_id or os.getenv("ARGUS_ENGAGEMENT_ID") or "").strip()
    if eid and host:
        try:
            from runtime.engagement_rate import shared_engagement_budget

            return shared_engagement_budget().acquire(
                eid, host, float(PER_HOST_LIMITER.rps)
            )
        except Exception:  # noqa: BLE001 - fall back to in-process on store error
            pass
    return PER_HOST_LIMITER.acquire(host)


def apply_policy_clamp(resolved: Any = None, *, engagement_id: str | None = None) -> float | None:
    """Apply an engagement policy's rate limit to the one existing limiter.

    Reuses ``PER_HOST_LIMITER`` — there is no second counter and no second
    limiter. The policy can only *lower* the rate: the effective value is the
    smaller of the limiter's current rate and the policy's, so two engagements
    cannot raise each other's limits and a stale policy cannot undo a stricter
    one. Returns the applied rate, or None when the policy declares none.

    This is a deliberate process-global *safety floor*, not a per-engagement
    bucket: the limiter is shared by every tool and every engagement in the
    process (blocker 44). Consequently a strict engagement policy in one worker
    also slows other engagements in that same process until the process
    restarts. That direction is fail-safe — a policy can only make dispatches
    slower, never faster, and a looser policy cannot restore the earlier rate —
    but it is a cross-engagement side effect an operator should know about. A
    genuinely per-engagement rate would need the limiter keyed by engagement, a
    redesign this clamp deliberately does not make on its own.
    """
    try:
        if resolved is None:
            if not engagement_id:
                return None
            from runtime.engagement_policy import resolve_engagement_policy

            resolved = resolve_engagement_policy(engagement_id)
        policy_rps = getattr(getattr(resolved, "policy", None), "rate_limits", None)
        if policy_rps is None or policy_rps.requests_per_second is None:
            return None
        declared = float(policy_rps.requests_per_second)
        if declared < 1:
            # Validation refuses sub-1 rates; a document that reached here anyway
            # must not be rounded up into a limit nobody configured.
            return None
        current = float(PER_HOST_LIMITER.rps)
        effective = min(current, declared) if current > 0 else declared
        if effective != current:
            PER_HOST_LIMITER.set_rate(effective)
        return effective
    except Exception:  # noqa: BLE001 - a limiter clamp must never break dispatch
        return None
