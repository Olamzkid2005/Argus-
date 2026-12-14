"""Per-slot browser isolation: capacity, policy binding and lifecycle.

A browser slot is not a label on a shared proxy. Each slot owns:

* one supervisor process context (in the TS driver, one Python supervisor
  process per session; here, one supervisor object per slot);
* one proxy instance with its own token and listener;
* one dedicated profile directory;
* one immutable :class:`SlotPolicy` and its digest;
* one :class:`runtime.egress_authority.EgressAuthority`, so slot A's DNS and
  allowlist state cannot answer for slot B;
* one set of durable evidence records, attributed with ``slot_id``,
  ``proxy_instance_id`` and ``policy_version``.

The manager enforces capacity and isolation, not authorization: every proxy
still asks the one shared ``EgressAuthority``. A slot never inherits another
slot's policy because the policy is passed at allocation and is never mutated.
A changed or expired policy revokes the slots that used the old one; their
proxies stop accepting connections before a new slot is allocated.

Capacity is configurable with ``ARGUS_BROWSER_SLOT_CAPACITY`` (default 100).
The limit is a real concurrency limit: when it is reached, ``queue`` waits for
a slot to close and ``reject`` raises immediately. Both are fail-closed.

Scope of that capacity, stated exactly: this manager bounds the slots inside
**one Python process**. It is not a machine-wide or cluster-wide lease and it
is not shared with the TypeScript :class:`BrowserSlotLimiter`, which bounds the
sessions inside one Argus TUI process. The two are independent guards over
different populations - do not describe either as a global 100-slot limit. The
production engagement path is guarded by the TypeScript limiter; this manager
guards the Python slot API and its tests.
"""

from __future__ import annotations

import logging
import os
import resource
import sys
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from runtime import browser_egress_state as state

logger = logging.getLogger(__name__)

CAPACITY_ENV = "ARGUS_BROWSER_SLOT_CAPACITY"
OVERFLOW_ENV = "ARGUS_BROWSER_SLOT_OVERFLOW"
DEFAULT_CAPACITY = 100
MAX_CAPACITY = 1000


class BrowserSlotError(RuntimeError):
    """Base class for slot lifecycle refusals."""


class BrowserSlotCapacityError(BrowserSlotError):
    """No slot was free before the deadline; the run is refused."""


class BrowserSlotPolicyError(BrowserSlotError):
    """The policy cannot be turned into an isolated authorization context."""


class BrowserSlotRevokedError(BrowserSlotError):
    """The slot's authorization was revoked or expired."""


def _now() -> datetime:
    return datetime.now(UTC)


def _parse_time(value: str) -> datetime | None:
    text = (value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


@dataclass(frozen=True)
class SlotPolicy:
    """One engagement's immutable browser authorization for one slot."""

    engagement_id: str
    allowed_targets: tuple[str, ...] = ()
    blocked_targets: tuple[str, ...] = ()
    mode: str = "allowlist"
    expires_at: str = ""
    issued_at: str = field(default_factory=lambda: _now().isoformat())

    @classmethod
    def build(
        cls,
        engagement_id: str,
        *,
        allowed_targets: list[str] | tuple[str, ...] | None = None,
        blocked_targets: list[str] | tuple[str, ...] | None = None,
        mode: str = "allowlist",
        expires_at: str = "",
    ) -> SlotPolicy:
        allowed = tuple(
            str(item).strip() for item in (allowed_targets or ()) if str(item).strip()
        )
        blocked = tuple(
            str(item).strip() for item in (blocked_targets or ()) if str(item).strip()
        )
        normalized_mode = str(mode or "allowlist").strip().lower() or "allowlist"
        if normalized_mode in ("enforce", "deny_by_default"):
            normalized_mode = "allowlist"
        policy = cls(
            engagement_id=str(engagement_id or "").strip(),
            allowed_targets=allowed,
            blocked_targets=blocked,
            mode=normalized_mode,
            expires_at=str(expires_at or "").strip(),
        )
        policy.validate()
        return policy

    @property
    def version(self) -> str:
        """Stable digest of the exact rules this slot is bound to.

        Delegates to :func:`runtime.browser_egress.policy_identity`, which is
        the one canonical implementation. The supervisor derives the version
        it reports in the launch descriptor, the attestation, the live proxy
        response and the evidence journal from the same function, so a slot
        prepared under one policy cannot be attested under another.
        """
        from runtime.browser_egress import policy_identity

        return policy_identity(
            self.engagement_id,
            self.mode,
            self.allowed_targets,
            self.blocked_targets,
            self.expires_at,
        )

    def validate(self) -> None:
        if not self.engagement_id:
            raise BrowserSlotPolicyError(
                "a browser slot needs an engagement to bind its policy to"
            )
        if self.mode not in ("allowlist", "deny_by_default", "enforce"):
            raise BrowserSlotPolicyError(
                f"unsupported browser slot policy mode {self.mode!r}"
            )
        if self.expires_at and _parse_time(self.expires_at) is None:
            raise BrowserSlotPolicyError(
                f"the browser slot policy expiry {self.expires_at!r} is not an ISO timestamp"
            )
        if self.expired():
            raise BrowserSlotPolicyError(
                "the browser slot policy has already expired; no authorization is inherited"
            )

    def expired(self, now: datetime | None = None) -> bool:
        expires = _parse_time(self.expires_at)
        return bool(expires is not None and expires <= (now or _now()))


SupervisorFactory = Callable[[SlotPolicy, str, str, str], Any]


def _default_supervisor_factory(
    policy: SlotPolicy, run_id: str, slot_id: str, proxy_instance_id: str
) -> Any:
    from runtime.browser_egress import BrowserEgressSupervisor

    return BrowserEgressSupervisor(
        policy.engagement_id,
        allowed_targets=list(policy.allowed_targets),
        blocked_targets=list(policy.blocked_targets),
        mode=policy.mode,
        run_id=run_id,
        slot_id=slot_id,
        proxy_instance_id=proxy_instance_id,
        policy_expires_at=policy.expires_at,
    )


class BrowserSlot:
    """One independently isolated browser session and its authorization."""

    def __init__(
        self,
        *,
        slot_id: str,
        proxy_instance_id: str,
        run_id: str,
        policy: SlotPolicy,
        supervisor: Any,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.slot_id = slot_id
        self.proxy_instance_id = proxy_instance_id
        self.run_id = run_id
        self.policy = policy
        self.supervisor = supervisor
        self._clock = clock or _now
        self._lock = threading.Lock()
        self.created_at = self._clock()
        self.last_used = self.created_at
        self.status = "reserved"
        self.failure_reason = ""
        self.attestation: Any = None

    @property
    def policy_version(self) -> str:
        return self.policy.version

    @property
    def launch(self) -> Any:
        return getattr(self.supervisor, "launch", None)

    def _assert_usable(self) -> None:
        if self.status in ("revoked", "closed", "failed"):
            raise BrowserSlotRevokedError(
                f"browser slot {self.slot_id} is {self.status}: "
                f"{self.failure_reason or 'no authorization remains'}"
            )
        if self.policy.expired(self._clock()):
            self.revoke("the slot policy expired")
            raise BrowserSlotRevokedError(
                f"browser slot {self.slot_id} expired; its authorization is no longer valid"
            )

    def prepare(self) -> Any:
        """Establish this slot's proxy and boundary, or leave no slot behind."""
        with self._lock:
            self._assert_usable()
            try:
                launch = self.supervisor.prepare()
            except BaseException as exc:
                self.status = "failed"
                self.failure_reason = f"{type(exc).__name__}: {exc}"
                raise
            # The launch must prove it used this slot's exact policy. A
            # supervisor that answered for another engagement is a defect,
            # not a usable boundary.
            # Every V2 identity field is mandatory and must match exactly. A
            # missing value is a refusal, never "unknown, accept".
            identity = {
                "engagement": str(getattr(launch, "engagement_id", "") or ""),
                "run": str(getattr(launch, "run_id", "") or ""),
                "slot": str(getattr(launch, "slot_id", "") or ""),
                "proxy": str(getattr(launch, "proxy_instance_id", "") or ""),
                "policy": str(getattr(launch, "policy_version", "") or ""),
                "canary": str(getattr(launch, "canary_nonce", "") or ""),
            }
            expected = {
                "engagement": self.policy.engagement_id,
                "run": self.run_id,
                "slot": self.slot_id,
                "proxy": self.proxy_instance_id,
                "policy": self.policy_version,
            }
            mismatched = [name for name in expected if identity[name] != expected[name]]
            if not identity["canary"]:
                mismatched.append("canary")
            if mismatched:
                self.status = "failed"
                self.failure_reason = (
                    "the supervisor launch does not match the reserved identity: "
                    + ", ".join(mismatched)
                )
                self._close_supervisor()
                raise BrowserSlotPolicyError(self.failure_reason)
            self.status = "prepared"
            self.last_used = self._clock()
            return launch

    def finalize(self) -> Any:
        with self._lock:
            self._assert_usable()
            if self.status != "prepared":
                raise BrowserSlotError(
                    f"browser slot {self.slot_id} is {self.status}, not prepared"
                )
            attestation = self.supervisor.finalize()
            identity = {
                "engagement": str(getattr(attestation, "engagement_id", "") or ""),
                "run": str(getattr(attestation, "run_id", "") or ""),
                "slot": str(getattr(attestation, "slot_id", "") or ""),
                "proxy": str(getattr(attestation, "proxy_instance_id", "") or ""),
                "policy": str(getattr(attestation, "policy_version", "") or ""),
                "canary": str(getattr(attestation, "canary_nonce", "") or ""),
            }
            expected = {
                "engagement": self.policy.engagement_id,
                "run": self.run_id,
                "slot": self.slot_id,
                "proxy": self.proxy_instance_id,
                "policy": self.policy_version,
            }
            mismatched = [name for name in expected if identity[name] != expected[name]]
            if not identity["canary"]:
                mismatched.append("canary")
            if mismatched:
                self._mark(
                    "failed",
                    "the attestation does not match the reserved identity: "
                    + ", ".join(mismatched),
                )
                raise BrowserSlotPolicyError(self.failure_reason)
            self.attestation = attestation
            self.status = "attested"
            self.last_used = self._clock()
            return attestation

    def touch(self) -> None:
        with self._lock:
            self.last_used = self._clock()

    def _mark(self, status: str, reason: str) -> None:
        self.status = status
        self.failure_reason = reason

    def _close_supervisor(self) -> None:
        try:
            closer = getattr(self.supervisor, "close", None)
            if callable(closer):
                closer()
        except Exception as exc:  # noqa: BLE001 - cleanup must not mask the refusal
            logger.warning("browser slot %s cleanup failed: %s", self.slot_id, exc)

    def revoke(self, reason: str = "authorization was revoked") -> None:
        """Close this slot's browser and proxy; never touch another slot."""
        with self._lock:
            if self.status in ("revoked", "closed"):
                return
            self.status = "revoked"
            self.failure_reason = reason
            revoker = getattr(self.supervisor, "revoke", None)
            try:
                if callable(revoker):
                    revoker(reason)
                else:
                    self._close_supervisor()
            except Exception as exc:  # noqa: BLE001 - the slot is closed regardless
                logger.warning("browser slot %s revoke failed: %s", self.slot_id, exc)
                self._close_supervisor()

    def close(self) -> None:
        with self._lock:
            if self.status in ("closed", "revoked"):
                return
            self.status = "closed"
            self._close_supervisor()

    def expired(self) -> bool:
        return self.policy.expired(self._clock())

    def _alive_unlocked(self) -> bool:
        if self.status not in ("prepared", "attested"):
            return False
        proxy = getattr(self.supervisor, "proxy", None)
        return not (
            proxy is not None and not bool(getattr(proxy, "alive", True))
        )

    def alive(self) -> bool:
        with self._lock:
            return self._alive_unlocked()

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "slot_id": self.slot_id,
                "proxy_instance_id": self.proxy_instance_id,
                "run_id": self.run_id,
                "engagement_id": self.policy.engagement_id,
                "policy_version": self.policy_version,
                "policy_expires_at": self.policy.expires_at,
                "status": self.status,
                "created_at": self.created_at.isoformat(),
                "last_used": self.last_used.isoformat(),
                "alive": self._alive_unlocked(),
                "failure_reason": self.failure_reason,
            }


class BrowserSlotManager:
    """A bounded pool of independently authorized browser slots."""

    def __init__(
        self,
        capacity: int | None = None,
        *,
        overflow: str | None = None,
        supervisor_factory: SupervisorFactory | None = None,
        auto_reap: bool = True,
        reap_interval: float = 1.0,
    ) -> None:
        configured = capacity
        if configured is None:
            raw = (os.environ.get(CAPACITY_ENV) or str(DEFAULT_CAPACITY)).strip()
            try:
                configured = int(raw)
            except ValueError as exc:
                raise BrowserSlotPolicyError(
                    f"{CAPACITY_ENV} must be an integer, not {raw!r}"
                ) from exc
        self.capacity = max(1, min(int(configured), MAX_CAPACITY))
        policy = (overflow or os.environ.get(OVERFLOW_ENV) or "queue").strip().lower()
        if policy not in ("queue", "reject"):
            raise BrowserSlotPolicyError(
                f"{OVERFLOW_ENV} must be 'queue' or 'reject', not {policy!r}"
            )
        self.overflow = policy
        self._factory = supervisor_factory or _default_supervisor_factory
        self._condition = threading.Condition()
        self._slots: dict[str, BrowserSlot] = {}
        #: engagement -> the one policy version allowed to have live slots.
        #: A changed policy cannot coexist with stale authorization.
        self._policy_versions: dict[str, str] = {}
        self._closed = False
        self.peak = 0
        self.total_opened = 0
        self.total_rejected = 0
        self.total_revoked = 0
        self.total_failed = 0
        self._reaper_stop = threading.Event()
        self._reaper: threading.Thread | None = None
        self._reap_interval = max(0.1, float(reap_interval))
        if auto_reap:
            self._reaper = threading.Thread(
                target=self._reap_loop, name="argus-browser-slot-reaper", daemon=True
            )
            self._reaper.start()

    # -- allocation --

    def _policy_conflict(self, policy: SlotPolicy) -> list[BrowserSlot]:
        with self._condition:
            return [
                slot
                for slot in self._slots.values()
                if slot.policy.engagement_id == policy.engagement_id
                and slot.policy.version != policy.version
            ]

    def open_slot(
        self, policy: SlotPolicy, *, timeout: float | None = None
    ) -> BrowserSlot:
        """Reserve and prepare one slot, or raise without consuming capacity.

        ``timeout=None`` waits indefinitely under the ``queue`` policy. A
        ``reject`` manager never waits. On any failure the reservation is
        returned to the pool, so one failed slot cannot starve the others.
        """
        policy.validate()
        # A policy change invalidates every slot that used the previous rules.
        for stale in self._policy_conflict(policy):
            stale.revoke(
                "the engagement's browser policy changed; stale authorization was revoked"
            )
            self._remove(stale.slot_id)
            self.total_revoked += 1
        slot = self._reserve(policy, timeout)
        try:
            slot.prepare()
        except BaseException:
            self._remove(slot.slot_id)
            with self._condition:
                self.total_failed += 1
            slot.close()
            raise
        slot.touch()
        return slot

    def _reserve(self, policy: SlotPolicy, timeout: float | None) -> BrowserSlot:
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        with self._condition:
            while True:
                if self._closed:
                    raise BrowserSlotError("the browser slot manager is closed")
                if len(self._slots) < self.capacity:
                    break
                if self.overflow == "reject":
                    self.total_rejected += 1
                    raise BrowserSlotCapacityError(
                        f"all {self.capacity} browser slots are in use; "
                        "the run is refused (overflow policy: reject)"
                    )
                remaining = None
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        self.total_rejected += 1
                        raise BrowserSlotCapacityError(
                            f"no browser slot became free within {timeout}s; "
                            f"capacity is {self.capacity}"
                        )
                self._condition.wait(remaining)
            slot_id = f"slot-{uuid.uuid4().hex}"
            while slot_id in self._slots:
                slot_id = f"slot-{uuid.uuid4().hex}"
            proxy_instance_id = f"proxy-{uuid.uuid4().hex}"
            run_id = str(uuid.uuid4())
            bound = self._policy_versions.get(policy.engagement_id)
            if bound is not None and bound != policy.version:
                raise BrowserSlotPolicyError(
                    "the engagement's browser policy changed while a slot was "
                    "being allocated; stale authorization is refused"
                )
            self._policy_versions[policy.engagement_id] = policy.version
            supervisor = self._factory(
                policy, run_id, slot_id, proxy_instance_id
            )
            slot = BrowserSlot(
                slot_id=slot_id,
                proxy_instance_id=proxy_instance_id,
                run_id=run_id,
                policy=policy,
                supervisor=supervisor,
            )
            self._slots[slot_id] = slot
            self.total_opened += 1
            self.peak = max(self.peak, len(self._slots))
            return slot

    def get(self, slot_id: str) -> BrowserSlot | None:
        with self._condition:
            return self._slots.get(slot_id)

    def slots(self) -> list[BrowserSlot]:
        with self._condition:
            return list(self._slots.values())

    def _remove(self, slot_id: str) -> None:
        with self._condition:
            removed = self._slots.pop(slot_id, None)
            if removed is not None and not any(
                slot.policy.engagement_id == removed.policy.engagement_id
                for slot in self._slots.values()
            ):
                self._policy_versions.pop(removed.policy.engagement_id, None)
            self._condition.notify_all()

    def close_slot(self, slot_id: str) -> None:
        slot = self.get(slot_id)
        if slot is None:
            return
        slot.close()
        self._remove(slot_id)

    def revoke_slot(self, slot_id: str, reason: str = "authorization was revoked") -> None:
        slot = self.get(slot_id)
        if slot is None:
            return
        slot.revoke(reason)
        self._remove(slot_id)
        self.total_revoked += 1

    def revoke_engagement(self, engagement_id: str, reason: str) -> int:
        """Revoke every slot of one engagement, leaving other slots untouched."""
        targets = [
            slot for slot in self.slots() if slot.policy.engagement_id == engagement_id
        ]
        for slot in targets:
            slot.revoke(reason)
            self._remove(slot.slot_id)
            self.total_revoked += 1
        return len(targets)

    def revalidate(self) -> int:
        """Revoke expired slots; a live proxy must not outlive its policy."""
        revoked = 0
        for slot in self.slots():
            if slot.expired():
                slot.revoke("the slot policy expired")
                self._remove(slot.slot_id)
                self.total_revoked += 1
                revoked += 1
        return revoked

    def reap(self, max_idle_seconds: float, *, only_unattested: bool = True) -> int:
        """Close abandoned slots, optionally only those never attested."""
        now = _now()
        reaped = 0
        for slot in self.slots():
            if only_unattested and slot.status == "attested":
                continue
            idle = (now - slot.last_used).total_seconds()
            if idle >= max_idle_seconds:
                slot.close()
                self._remove(slot.slot_id)
                reaped += 1
        return reaped

    def _reap_loop(self) -> None:
        while not self._reaper_stop.wait(self._reap_interval):
            try:
                self.revalidate()
            except Exception as exc:  # noqa: BLE001 - the reaper must survive a bad slot
                logger.warning("browser slot revalidation failed: %s", exc)

    def close_all(self) -> None:
        with self._condition:
            # Refuse new allocations before closing what exists, so a racing
            # open_slot cannot add a slot after teardown began.
            self._closed = True
            self._condition.notify_all()
        pending = self.slots()
        if pending:
            # Close independent proxies concurrently: one slow listener must
            # not make teardown of 100 slots take 100 timeouts.
            from concurrent.futures import ThreadPoolExecutor

            def close_one(slot: BrowserSlot) -> None:
                slot.close()
                self._remove(slot.slot_id)

            with ThreadPoolExecutor(max_workers=min(16, len(pending))) as pool:
                list(pool.map(close_one, pending))
        self._reaper_stop.set()
        if self._reaper is not None:
            self._reaper.join(timeout=2.0)
            self._reaper = None

    def __enter__(self) -> BrowserSlotManager:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close_all()

    # -- observability --

    def stats(self) -> dict[str, Any]:
        with self._condition:
            slots = list(self._slots.values())
            active = len(slots)
        usage = resource.getrusage(resource.RUSAGE_SELF)
        # ru_maxrss is KiB on Linux and bytes on macOS.
        raw_rss = int(getattr(usage, "ru_maxrss", 0))
        rss_kb = raw_rss // 1024 if sys.platform == "darwin" else raw_rss
        return {
            "capacity": self.capacity,
            "overflow": self.overflow,
            "active": active,
            "available": max(0, self.capacity - active),
            "peak": self.peak,
            "total_opened": self.total_opened,
            "total_rejected": self.total_rejected,
            "total_revoked": self.total_revoked,
            "total_failed": self.total_failed,
            "statuses": {
                name: sum(1 for slot in slots if slot.status == name)
                for name in ("reserved", "prepared", "attested", "revoked", "closed", "failed")
            },
            "rss_kb": rss_kb,
        }

    def report(self) -> dict[str, Any]:
        """Manager facts plus the durable registry, for operators and tests."""
        return {
            "manager": self.stats(),
            "slots": [slot.to_dict() for slot in self.slots()],
            "sessions": state.sessions(),
            "capability": state.current_state().to_dict(),
        }


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(
        prog="python -m runtime.browser_slots",
        description="Argus isolated browser slot registry",
    )
    parser.add_argument("command", nargs="?", default="report", choices=("report",))
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args(argv)
    payload = {
        "capacity": int(os.environ.get(CAPACITY_ENV, DEFAULT_CAPACITY)),
        "overflow": os.environ.get(OVERFLOW_ENV, "queue"),
        "sessions": state.sessions(),
        "capability": state.current_state().to_dict(),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        current = payload["capability"]
        print(f"capacity: {payload['capacity']} ({payload['overflow']})")
        print(f"browser boundary: {current['status']} - {current['reason']}")
        for session in payload["sessions"]:
            print(
                f"{session.get('slot_id') or session.get('run_id')}: "
                f"{session.get('status')} {session.get('phase')}"
            )
    return 0


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    raise SystemExit(main())
