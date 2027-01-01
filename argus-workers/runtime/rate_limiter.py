"""
Per-host rate limiting and persistent target backpressure.

Prevents accidentally overwhelming fragile targets by limiting the rate of
requests to any single host, and by reacting to the target's own answers
(HTTP 429 with or without ``Retry-After``) with a shared, persisted state that
every agent and tool respects.

Usage at the call site:
    from runtime.rate_limiter import PER_HOST_LIMITER
    PER_HOST_LIMITER.acquire(target_hostname)

Cross-tool coordination (blocker 44):
    The module-level singleton PER_HOST_LIMITER is shared across all tools.
    Additionally, the backpressure system tracks 429/rate-limited responses
    and dynamically reduces the per-host rate limit *and concurrency* when
    backpressure is detected. The state is persisted so a restarted process or
    a resumed engagement keeps respecting the target's limits until they
    demonstrably recover, and expired pauses never cause a permanent lockout.
"""

import contextlib
import contextvars
import json
import logging
import os
import random
import re
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

#: Pattern to extract hostname from common tool argument patterns
#: Handles: -u https://host, --url https://host, https://host, host:port
_HOST_PATTERN = re.compile(
    r"(?:https?://)?([a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*)"
)

#: Bounded backoff when a 429 carries no Retry-After.
DEFAULT_BACKOFF_BASE_SECONDS = 1.0
MAX_BACKOFF_SECONDS = 60.0
#: A Retry-After is respected, but a hostile/huge value cannot lock a target.
MAX_RETRY_AFTER_SECONDS = 300.0
#: After the pause expires, limits recover gradually instead of snapping back.
RECOVERY_SECONDS = 120.0
MAX_RECENT_EVENTS = 200

_STATUS_CLASSES = {
    429: "rate_limited",
    401: "auth_failure",
    403: "auth_failure",
    404: "not_found",
    410: "not_found",
}
_HTTP_STATUS_RE = re.compile(
    r"(?:HTTP/\d(?:\.\d)?\s+|\"status(?:_code)?\"\s*:\s*|status(?:_code)?[\s=:]+|"
    r"\bcode[\s=:]+)([1-5]\d{2})\b",
    re.IGNORECASE,
)
_RETRY_AFTER_RE = re.compile(r"retry-after\s*[:=]\s*(\d+(?:\.\d+)?)", re.IGNORECASE)
_BARE_429_RE = re.compile(
    r"(?:\b429\b).{0,80}(?:rate|limit|too many)|(?:rate|limit|too many).{0,80}\b429\b",
    re.IGNORECASE,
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


def classify_status(status_code: int | None) -> str:
    """Classify one HTTP status code using the shared vocabulary."""
    if status_code is None:
        return "unknown"
    if status_code == 429:
        return "rate_limited"
    if status_code in _STATUS_CLASSES:
        return _STATUS_CLASSES[status_code]
    if 200 <= status_code < 300:
        return "success"
    if 500 <= status_code < 600:
        return "server_error"
    if 400 <= status_code < 500:
        return "client_error"
    return "unknown"


def classify_tool_output(
    text: str, *, returncode: int | None = None, timed_out: bool = False
) -> dict[str, Any]:
    """Classify a tool's textual output into an HTTP outcome when possible.

    Returns ``{"classification", "status_code", "retry_after"}``. A timeout is
    never treated as proof that an endpoint does not exist, and output with no
    HTTP evidence stays ``unknown``.
    """
    if timed_out:
        return {"classification": "timeout", "status_code": None, "retry_after": None}
    sample = str(text or "")
    retry_after: float | None = None
    match = _RETRY_AFTER_RE.search(sample)
    if match:
        try:
            retry_after = float(match.group(1))
        except ValueError:
            retry_after = None
    status_code: int | None = None
    for status_match in _HTTP_STATUS_RE.finditer(sample):
        try:
            candidate = int(status_match.group(1))
        except ValueError:
            continue
        # Prefer a 429 if one appears anywhere: it changes the strategy.
        if candidate == 429:
            status_code = 429
            break
        if status_code is None:
            status_code = candidate
    if status_code is None and _BARE_429_RE.search(sample):
        status_code = 429
    classification = classify_status(status_code)
    return {
        "classification": classification,
        "status_code": status_code,
        "retry_after": retry_after,
    }


def _default_state_path() -> Path:
    """Where the shared target backpressure state is persisted.

    Uses ``ARGUS_RATE_STATE_FILE`` when set, otherwise the engagement data
    directory (``ARGUS_DATA_DIR``) or ``~/.argus``. Tests that isolate
    ``ARGUS_DATA_DIR`` therefore never read or write the operator's state.
    """
    explicit = os.getenv("ARGUS_RATE_STATE_FILE")
    if explicit:
        return Path(explicit).expanduser()
    data_dir = os.getenv("ARGUS_DATA_DIR")
    base = Path(data_dir).expanduser() if data_dir else Path.home() / ".argus"
    return base / "runtime" / "target_backpressure.json"


class PerHostRateLimiter:
    """Sliding-window rate limiter keyed by target hostname.

    Supports dynamic backpressure: when a tool reports a 429/rate-limited
    response for a host, the per-host rate and the allowed concurrency are
    reduced, the target is paused until the retry window elapses, and that
    state is shared across every agent and tool (and persisted when the
    limiter is created with ``persist=True``).

    This is a module-level singleton (PER_HOST_LIMITER) so all tools
    share the same rate limit state — making it truly cross-tool (blocker 44).
    """

    def __init__(
        self,
        requests_per_second: int = 10,
        *,
        base_concurrency: int = 4,
        persist: bool = False,
        state_path: str | Path | None = None,
        clock: Any = None,
    ):
        self.base_rps = requests_per_second
        self.base_concurrency = max(1, int(base_concurrency))
        self._enabled = requests_per_second > 0
        self._host_timestamps: dict[str, list[float]] = defaultdict(list)
        self._route_timestamps: dict[tuple[str, str], list[float]] = defaultdict(list)
        self._lock = threading.RLock()
        self._persist = bool(persist) and os.getenv("ARGUS_RATE_STATE_DISABLED") != "1"
        self._state_path = (
            Path(state_path) if state_path is not None else _default_state_path()
        )
        self._clock = clock or time.time
        self._events: deque[dict[str, Any]] = deque(maxlen=MAX_RECENT_EVENTS)
        self._route_backpressure: dict[tuple[str, str], dict[str, Any]] = {}
        # Backpressure tracking per host (blocker 44)
        self._host_backpressure: dict[str, dict] = defaultdict(self._new_host_state)
        if self._persist:
            self.load_state()

    def _new_host_state(self) -> dict[str, Any]:
        # Read the *current* base rate, not the constructor argument:
        # otherwise a host first seen after set_rate() would keep the
        # original rate and a configured limit would not apply at all.
        return {
            "consecutive_429s": 0,
            "current_rps": float(self.base_rps),
            "base_rps": float(self.base_rps),
            "concurrency": int(self.base_concurrency),
            "base_concurrency": int(self.base_concurrency),
            "last_backpressure_time": 0.0,
            "backpressure_window_end": 0.0,
            "paused_until": 0.0,
            "retry_after_until": 0.0,
            "last_retry_after": None,
            "last_status": None,
            "successes_since_backpressure": 0,
            "updated_at": 0.0,
        }

    # ── clock ─────────────────────────────────────────────────────────────

    def _now(self, now: float | None = None) -> float:
        return float(now) if now is not None else float(self._clock())

    @property
    def rps(self) -> int:
        """Current effective RPS (may be reduced by backpressure)."""
        # Return the global base rate (per-host RPS varies)
        return self.base_rps

    # ── effective state with gradual recovery ─────────────────────────────

    def _effective(self, host: str, now: float) -> dict[str, Any]:
        bp = self._host_backpressure[host]
        paused_until = float(bp.get("paused_until") or 0.0)
        window_end = float(bp.get("backpressure_window_end") or 0.0)
        if window_end > 0 and now > window_end and now >= paused_until:
            # The pause and its window expired: recover gradually rather than
            # snapping back to full speed (a target may still be fragile).
            elapsed = now - window_end
            fraction = min(elapsed / RECOVERY_SECONDS, 1.0)
            base_rps = float(self.base_rps)
            reduced = float(bp.get("_reduced_rps") or bp.get("current_rps") or base_rps)
            bp["current_rps"] = round(
                min(base_rps, reduced + (base_rps - reduced) * fraction), 4
            )
            reduced_concurrency = int(
                bp.get("_reduced_concurrency") or bp.get("concurrency") or self.base_concurrency
            )
            base_concurrency = int(self.base_concurrency)
            steps = int(fraction * max(base_concurrency - 1, 0))
            bp["concurrency"] = max(
                1, min(base_concurrency, reduced_concurrency + steps)
            )
            if fraction >= 1.0:
                bp["consecutive_429s"] = 0
                bp["backpressure_window_end"] = 0.0
                bp["paused_until"] = 0.0
                bp["retry_after_until"] = 0.0
                bp["last_retry_after"] = None
                bp.pop("_reduced_rps", None)
                bp.pop("_reduced_concurrency", None)
                bp["concurrency"] = base_concurrency
                bp["current_rps"] = base_rps
        return bp

    def _get_host_rps(self, host: str, now: float | None = None) -> float:
        """Get the effective RPS for a host, accounting for backpressure."""
        at = self._now(now)
        with self._lock:
            return float(self._effective(host, at)["current_rps"])

    def concurrency_limit(self, host: str, *, now: float | None = None) -> int:
        """Effective concurrency cap for one host (shared by every agent)."""
        at = self._now(now)
        with self._lock:
            state = self._effective(host, at)
            value = int(state.get("concurrency") or self.base_concurrency)
            return max(1, value)

    def wait_seconds(
        self, host: str | None, *, route: str | None = None, now: float | None = None
    ) -> float:
        """Seconds the target is paused for (0 when it is not paused)."""
        if not host:
            return 0.0
        at = self._now(now)
        with self._lock:
            host_pause = float(
                self._effective(host, at).get("paused_until") or 0.0
            )
            route_pause = 0.0
            if route:
                route_state = self._route_backpressure.get((host, route))
                if route_state:
                    route_pause = float(route_state.get("paused_until") or 0.0)
            return max(0.0, max(host_pause, route_pause) - at)

    # ── recording ─────────────────────────────────────────────────────────

    def _record_event(self, event: str, **fields: Any) -> None:
        payload = {"event": event, "recorded_at": self._clock(), **fields}
        with self._lock:
            self._events.append(payload)

    def recent_events(self, *, clear: bool = False) -> list[dict[str, Any]]:
        """Return recent transport events so callers can emit correlated telemetry."""
        with self._lock:
            events = [dict(item) for item in self._events]
            if clear:
                self._events.clear()
            return events

    def record_backpressure(
        self,
        host: str,
        *,
        retry_after: float | None = None,
        route: str | None = None,
        status: int = 429,
        now: float | None = None,
        jitter: float | None = None,
        engagement_id: str | None = None,
    ) -> dict[str, Any]:
        """Record a rate-limited response for a host (and optionally a route).

        ``Retry-After`` is respected (bounded so a huge value cannot lock the
        target forever). Without it, bounded exponential backoff with jitter is
        used. Returns the resulting host state (including ``defer_seconds``).
        """
        at = self._now(now)
        with self._lock:
            bp = self._host_backpressure[host]
            # Track the lowest reduced ceiling across incidents; recovery
            # raises current_rps gradually towards the base rate.
            bp.setdefault("_reduced_rps", float(bp.get("current_rps") or self.base_rps))
            bp.setdefault(
                "_reduced_concurrency",
                int(bp.get("concurrency") or self.base_concurrency),
            )
            bp["consecutive_429s"] = int(bp["consecutive_429s"]) + 1
            consecutive = int(bp["consecutive_429s"])
            bp["last_backpressure_time"] = at
            bp["last_status"] = int(status or 429)
            bp["successes_since_backpressure"] = 0

            if retry_after is not None:
                try:
                    declared = max(float(retry_after), 0.0)
                except (TypeError, ValueError):
                    declared = 0.0
                delay = min(declared, MAX_RETRY_AFTER_SECONDS)
                bp["last_retry_after"] = delay
                bp["retry_after_until"] = max(
                    float(bp.get("retry_after_until") or 0.0), at + delay
                )
            else:
                backoff = min(
                    DEFAULT_BACKOFF_BASE_SECONDS * (2 ** (consecutive - 1)),
                    MAX_BACKOFF_SECONDS,
                )
                if jitter is None:
                    jitter = random.uniform(0.0, max(backoff * 0.25, 0.0))
                delay = min(backoff + float(jitter), MAX_BACKOFF_SECONDS)
                bp["last_retry_after"] = None
            bp["paused_until"] = max(
                float(bp.get("paused_until") or 0.0), at + delay
            )
            bp["backpressure_window_end"] = max(
                float(bp.get("backpressure_window_end") or 0.0),
                at + delay + 60.0,
            )
            if consecutive >= 3:
                bp["current_rps"] = max(1.0, float(self.base_rps) * 0.1)
            elif consecutive >= 2:
                bp["current_rps"] = max(1.0, float(self.base_rps) * 0.25)
            else:
                bp["current_rps"] = max(1.0, float(self.base_rps) * 0.5)
            bp["_reduced_rps"] = min(
                float(bp["_reduced_rps"]), float(bp["current_rps"])
            )
            bp["concurrency"] = max(
                1, int(bp.get("concurrency") or self.base_concurrency) // 2
            )
            bp["_reduced_concurrency"] = min(
                int(bp["_reduced_concurrency"]), int(bp["concurrency"])
            )
            bp["updated_at"] = at

            if route:
                route_state = self._route_backpressure.setdefault(
                    (host, route), {"consecutive_429s": 0, "paused_until": 0.0}
                )
                route_state["consecutive_429s"] += 1
                route_state["paused_until"] = max(
                    float(route_state.get("paused_until") or 0.0), at + delay
                )
                route_state["last_status"] = int(status or 429)

            snapshot = {
                "host": host,
                "route": route or "",
                "status": int(status or 429),
                "consecutive_429s": consecutive,
                "defer_seconds": round(delay, 3),
                "retry_after": retry_after,
                "paused_until": bp["paused_until"],
                "effective_rps": bp["current_rps"],
                "concurrency": bp["concurrency"],
            }
            self._events.append(
                {
                    "event": "rate_limit_observed",
                    "recorded_at": at,
                    "host": host,
                    "route": route or "",
                    "status": int(status or 429),
                    "retry_after": retry_after,
                    "defer_seconds": round(delay, 3),
                    "backoff": "retry_after" if retry_after is not None else "backoff_jitter",
                }
            )
            logger.warning(
                "Backpressure applied to host %s%s: %d consecutive 429s — "
                "paused %.1fs, rate %.1f req/s, concurrency %d",
                host,
                f" route {route}" if route else "",
                consecutive,
                delay,
                bp["current_rps"],
                bp["concurrency"],
            )
        self.save_state()
        eid = str(engagement_id or os.getenv("ARGUS_ENGAGEMENT_ID") or "").strip()
        if eid:
            try:
                from runtime.engagement_rate import shared_engagement_budget

                shared_engagement_budget().record_backpressure(
                    eid, host, float(self.base_rps)
                )
            except Exception:  # noqa: BLE001 - cross-process state is best effort
                pass
        return snapshot

    def note_success(
        self, host: str, *, route: str | None = None, status: int | None = 200,
        now: float | None = None, engagement_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Record a successful response; recover limits gradually, never instantly."""
        at = self._now(now)
        recovered: dict[str, Any] | None = None
        with self._lock:
            bp = self._host_backpressure.get(host)
            if not bp:
                return None
            if float(bp.get("paused_until") or 0.0) > at:
                # Still inside a respected pause: a single success does not
                # undo the target's own Retry-After.
                return None
            bp["successes_since_backpressure"] = int(
                bp.get("successes_since_backpressure") or 0
            ) + 1
            if int(bp["successes_since_backpressure"]) % 5 == 0:
                base_concurrency = int(self.base_concurrency)
                bp["concurrency"] = min(
                    base_concurrency, int(bp.get("concurrency") or 1) + 1
                )
                bp["current_rps"] = min(
                    float(self.base_rps),
                    max(float(bp.get("current_rps") or 1.0) * 1.25, 1.0),
                )
                bp["updated_at"] = at
                recovered = {"host": host, "concurrency": bp["concurrency"], "rps": bp["current_rps"]}
            if route:
                route_state = self._route_backpressure.get((host, route))
                if route_state and float(route_state.get("paused_until") or 0.0) <= at:
                    route_state["consecutive_429s"] = 0
        if recovered is not None:
            self.save_state()
        eid = str(engagement_id or os.getenv("ARGUS_ENGAGEMENT_ID") or "").strip()
        if eid:
            try:
                from runtime.engagement_rate import shared_engagement_budget

                shared_engagement_budget().clear_backpressure(eid, host)
            except Exception:  # noqa: BLE001 - cross-process state is best effort
                pass
        return recovered

    def clear_backpressure(self, host: str, *, engagement_id: str | None = None) -> None:
        """Clear backpressure for a host (called on successful non-429 response)."""
        with self._lock:
            if host in self._host_backpressure:
                bp = self._host_backpressure[host]
                at = self._now()
                # Respect an active Retry-After pause: a success from another
                # request must not cancel the target's own instruction.
                if float(bp.get("paused_until") or 0.0) > at:
                    return
                bp["consecutive_429s"] = 0
                bp["current_rps"] = float(self.base_rps)
                bp["concurrency"] = int(self.base_concurrency)
                bp["backpressure_window_end"] = 0.0
                bp["paused_until"] = 0.0
                bp["retry_after_until"] = 0.0
                bp["last_retry_after"] = None
                bp["successes_since_backpressure"] = 0
                bp.pop("_reduced_rps", None)
                bp.pop("_reduced_concurrency", None)
        self.save_state()
        eid = str(engagement_id or os.getenv("ARGUS_ENGAGEMENT_ID") or "").strip()
        if eid:
            try:
                from runtime.engagement_rate import shared_engagement_budget

                shared_engagement_budget().clear_backpressure(eid, host)
            except Exception:  # noqa: BLE001 - cross-process state is best effort
                pass

    def classify_response(
        self,
        host: str | None,
        *,
        status_code: int | None = None,
        route: str | None = None,
        retry_after: float | None = None,
        error: str = "",
        timed_out: bool = False,
        now: float | None = None,
        jitter: float | None = None,
        engagement_id: str | None = None,
    ) -> dict[str, Any]:
        """Classify one HTTP outcome and apply the matching shared strategy.

        * 429 → shared backpressure (Retry-After respected, bounded backoff).
        * 401/403 → ``auth_failure`` (an actor context is required).
        * 404/410 → ``not_found`` (a real endpoint problem).
        * 5xx → ``server_error`` (bounded retry/deferral, not invalidation).
        * timeout → ``timeout`` (never proof the endpoint does not exist).
        * 2xx → ``success`` (gradual recovery).
        """
        classification = "timeout" if timed_out else classify_status(status_code)
        if classification == "unknown" and error:
            lowered = str(error).lower()
            if "timed out" in lowered or "timeout" in lowered:
                classification = "timeout"
        result: dict[str, Any] = {
            "host": host or "",
            "route": route or "",
            "status_code": status_code,
            "classification": classification,
            "retry_after": retry_after,
            "defer_seconds": 0.0,
        }
        if not host:
            return result
        if classification == "rate_limited":
            state = self.record_backpressure(
                host,
                retry_after=retry_after,
                route=route,
                status=int(status_code or 429),
                now=now,
                jitter=jitter,
                engagement_id=engagement_id,
            )
            result["defer_seconds"] = state["defer_seconds"]
            result["concurrency"] = state["concurrency"]
            result["effective_rps"] = state["effective_rps"]
        elif classification == "success":
            recovered = self.note_success(
                host,
                route=route,
                status=status_code,
                now=now,
                engagement_id=engagement_id,
            )
            if recovered:
                result["recovered"] = recovered
        with self._lock:
            self._events.append(
                {
                    "event": "response_classified",
                    "recorded_at": self._now(now),
                    "host": host,
                    "route": route or "",
                    "status_code": status_code,
                    "classification": classification,
                }
            )
        return result

    # ── rate limiting ─────────────────────────────────────────────────────

    def acquire(
        self,
        host: str | None,
        *,
        route: str | None = None,
        now: float | None = None,
    ) -> bool:
        """
        Block until a rate slot is available for the given host.

        Uses the per-host effective RPS (which may be reduced by backpressure)
        and honours an active target pause (backpressure/Retry-After).

        Returns True if rate limited, False if no host provided or rate limiting disabled.
        """
        if not self._enabled or not host:
            return False

        # Respect a shared pause first (bounded so no permanent lockout).
        pause = self.wait_seconds(host, now=now)
        if pause > 0:
            logger.debug(
                "Target %s paused by backpressure — waiting %.2fs", host, pause
            )
            time.sleep(min(pause, MAX_RETRY_AFTER_SECONDS))

        with self._lock:
            effective_now = self._now(now)
            window_start = effective_now - 1.0  # 1-second sliding window
            effective_rps = self._get_host_rps(host, effective_now)

            # Prune timestamps outside the window
            self._host_timestamps[host] = [
                t for t in self._host_timestamps[host] if t > window_start
            ]

            if len(self._host_timestamps[host]) >= int(effective_rps):
                # Need to wait — calculate sleep time
                sleep_time = self._host_timestamps[host][0] + 1.0 - effective_now
                if sleep_time > 0:
                    logger.debug(
                        "Rate limiting host %s — sleeping %.2fs (%.1f req/s limit)",
                        host,
                        sleep_time,
                        effective_rps,
                    )
                    time.sleep(sleep_time)
                    # After sleeping, update window
                    effective_now = self._now()
                    self._host_timestamps[host] = [
                        t for t in self._host_timestamps[host] if t > effective_now - 1.0
                    ]

            self._host_timestamps[host].append(self._now())
            if route:
                self._route_timestamps[(host, route)].append(self._now())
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
                bp["paused_until"] = 0.0
                bp["retry_after_until"] = 0.0
                bp["concurrency"] = int(self.base_concurrency)
                bp.pop("_reduced_rps", None)
                bp.pop("_reduced_concurrency", None)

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
                    at = self._now()
                    effective = self._effective(host, at)
                    return {
                        "host": host,
                        "base_rps": self.base_rps,
                        "effective_rps": effective["current_rps"],
                        "concurrency": effective["concurrency"],
                        "consecutive_429s": bp["consecutive_429s"],
                        "backpressure_active": at < float(
                            bp.get("backpressure_window_end") or 0.0
                        ),
                        "paused_until": bp.get("paused_until", 0.0),
                        "wait_seconds": self.wait_seconds(host),
                    }
                return {
                    "host": host,
                    "base_rps": self.base_rps,
                    "effective_rps": float(self.base_rps),
                    "concurrency": int(self.base_concurrency),
                    "consecutive_429s": 0,
                    "backpressure_active": False,
                }
            return {
                "base_rps": self.base_rps,
                "base_concurrency": self.base_concurrency,
                "hosts_with_backpressure": [
                    h for h, bp in self._host_backpressure.items()
                    if bp["consecutive_429s"] > 0
                ],
            }

    # ── persistence ───────────────────────────────────────────────────────

    def _serialisable_state(self) -> dict[str, Any]:
        hosts: dict[str, Any] = {}
        for host, bp in self._host_backpressure.items():
            hosts[host] = {
                key: value
                for key, value in bp.items()
                if not str(key).startswith("_") or key in ("_reduced_rps", "_reduced_concurrency")
            }
        routes = {
            f"{host}|{route}": dict(state)
            for (host, route), state in self._route_backpressure.items()
        }
        return {
            "schema_version": 1,
            "saved_at": self._now(),
            "base_rps": self.base_rps,
            "base_concurrency": self.base_concurrency,
            "hosts": hosts,
            "routes": routes,
        }

    def save_state(self) -> None:
        """Persist the target backpressure state so a restart respects it."""
        if not self._persist:
            return
        try:
            payload = self._serialisable_state()
            path = self._state_path
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(path.suffix + ".tmp")
            tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, path)
        except Exception as exc:  # noqa: BLE001 - persistence is best effort
            logger.debug("Could not persist target backpressure state: %s", exc)

    def load_state(self) -> bool:
        """Load persisted backpressure state, dropping expired pauses."""
        if not self._persist:
            return False
        path = self._state_path
        if not path.exists():
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        if not isinstance(data, dict):
            return False
        now = self._now()
        loaded = False
        with self._lock:
            for host, raw in (data.get("hosts") or {}).items():
                if not isinstance(raw, dict):
                    continue
                state = self._new_host_state()
                state.update(
                    {
                        key: value
                        for key, value in raw.items()
                        if key in state or key in ("_reduced_rps", "_reduced_concurrency")
                    }
                )
                paused_until = float(state.get("paused_until") or 0.0)
                window_end = float(state.get("backpressure_window_end") or 0.0)
                # An expired pause is not a lockout: drop past pauses and keep
                # the reduced ceiling so the target recovers gradually.
                if paused_until and paused_until <= now:
                    state["paused_until"] = 0.0
                if window_end and window_end <= now and paused_until <= now:
                    state["consecutive_429s"] = 0
                    state["backpressure_window_end"] = 0.0
                if not paused_until and not window_end and not state.get("consecutive_429s"):
                    continue
                self._host_backpressure[host] = state
                loaded = True
            for key, raw in (data.get("routes") or {}).items():
                if "|" not in str(key) or not isinstance(raw, dict):
                    continue
                host, route = str(key).split("|", 1)
                state = {
                    "consecutive_429s": int(raw.get("consecutive_429s") or 0),
                    "paused_until": float(raw.get("paused_until") or 0.0),
                    "last_status": raw.get("last_status"),
                }
                if state["paused_until"] and state["paused_until"] <= now:
                    state["paused_until"] = 0.0
                if state["paused_until"] or state["consecutive_429s"]:
                    self._route_backpressure[(host, route)] = state
                    loaded = True
        return loaded

    def reset_state(self, *, clear_persisted: bool = True) -> None:
        """Clear in-memory (and optionally persisted) backpressure state."""
        with self._lock:
            self._host_backpressure.clear()
            self._route_backpressure.clear()
            self._host_timestamps.clear()
            self._route_timestamps.clear()
            self._events.clear()
        if clear_persisted and self._persist:
            try:
                self._state_path.unlink(missing_ok=True)
            except OSError:
                pass


def _configured_per_host_rps(default: int = 10) -> int:
    """Resolve the cross-tool per-host rate from env or YAML config.

    M1: honours ARGUS_CROSS_TOOL_RATE_LIMIT first (same variable as the TS
    executor), then rate_limiting.per_host_requests_per_second from the
    merged argus.config.yaml / argus-workers config. 0 disables limiting.
    """
    raw = os.getenv("ARGUS_CROSS_TOOL_RATE_LIMIT")
    if raw is not None and raw.strip() != "":
        try:
            value = int(raw.strip())
            if value >= 0:
                return value
            logger.warning(
                "ARGUS_CROSS_TOOL_RATE_LIMIT=%r is negative; ignoring", raw
            )
        except ValueError:
            logger.warning(
                "ARGUS_CROSS_TOOL_RATE_LIMIT=%r is not an integer; ignoring", raw
            )
    try:
        from config.config_manager import get_config

        value = get_config().get("rate_limiting.per_host_requests_per_second")
        if value is not None:
            parsed = int(value)
            if parsed >= 0:
                return parsed
            logger.warning(
                "rate_limiting.per_host_requests_per_second=%r is negative; using %d",
                value,
                default,
            )
    except (ImportError, RuntimeError, TypeError, ValueError) as exc:
        logger.warning(
            "Could not read rate_limiting.per_host_requests_per_second: %s; using %d",
            exc,
            default,
        )
    return default


# Module-level singleton — shared across all tools (blocker 44).
# Persistence is on for the singleton so a restarted process keeps respecting
# the target's backpressure until it demonstrably recovers.
PER_HOST_LIMITER = PerHostRateLimiter(_configured_per_host_rps(), persist=True)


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
