"""The last verified browser-egress state for this host and engagement.

This registry is the only thing the capability report may read when it needs
to say whether the browser path is confined. It is written by
:mod:`runtime.browser_egress` *after* its runtime checks pass, never from an
environment variable or a launch argument.

A fresh process starts at the conservative default: ``PARTIAL`` on a host that
offers an OS confinement mechanism (Playwright request routing exists, but no
verified boundary is active), ``UNSUPPORTED`` everywhere else. Nothing can
promote that to ``ENFORCED`` except a completed attestation.
"""

from __future__ import annotations

import platform
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

ENFORCED = "ENFORCED"
PARTIAL = "PARTIAL"
STATIC_ONLY = "STATIC_ONLY"
UNSUPPORTED = "UNSUPPORTED"
FAILED = "FAILED"


@dataclass(frozen=True)
class BrowserEgressState:
    """What was last proven about the browser boundary, and for which run."""

    status: str
    mechanism: str = ""
    reason: str = ""
    engagement_id: str = ""
    run_id: str = ""
    checks: dict[str, bool] = field(default_factory=dict)
    detail: dict[str, Any] = field(default_factory=dict)
    updated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "mechanism": self.mechanism,
            "reason": self.reason,
            "engagement_id": self.engagement_id,
            "run_id": self.run_id,
            "checks": dict(self.checks),
            "detail": dict(self.detail),
            "updated_at": self.updated_at,
        }


def _host_supports_os_boundary() -> bool:
    """Whether this host has any OS network-confinement mechanism at all.

    Only a yes/no capability probe: it does not claim the boundary is active.
    """
    if platform.system() == "Darwin":
        import shutil

        return bool(shutil.which("sandbox-exec"))
    return False


_lock = threading.Lock()
_state = BrowserEgressState(
    status=PARTIAL if _host_supports_os_boundary() else UNSUPPORTED,
    mechanism="",
    reason=(
        "no browser egress boundary has been attested for this process; "
        "Playwright request routing is request interception, not an OS-level boundary"
    ),
)


def current_state() -> BrowserEgressState:
    with _lock:
        return _state


def record_state(state: BrowserEgressState) -> None:
    global _state
    with _lock:
        _state = state


def reset_state() -> None:
    """Forget a previous attestation (tests, or a new engagement)."""
    record_state(
        BrowserEgressState(
            status=PARTIAL if _host_supports_os_boundary() else UNSUPPORTED,
            reason="browser egress boundary has not been attested for this process",
        )
    )


def set_failed(reason: str, *, engagement_id: str = "", detail: dict[str, Any] | None = None) -> None:
    """Record that enforcement was expected and could not be established."""
    record_state(
        BrowserEgressState(
            status=FAILED,
            mechanism="browser_egress",
            reason=reason,
            engagement_id=engagement_id,
            checks={},
            detail=dict(detail or {}),
        )
    )
