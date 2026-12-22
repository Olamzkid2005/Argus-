"""Error hierarchy for the shared-state coordination runtime.

Every failure mode is explicit and typed so callers (agents, the commander,
the supervisor) can distinguish a stale claim from an authorization refusal
from a resource-limit rejection instead of catching a bare string.
"""

from __future__ import annotations


class CoordinationError(RuntimeError):
    """Base class for every coordination-runtime failure."""


class CoordinationValidationError(CoordinationError):
    """Malformed input: bad enum value, invalid reference, unsafe transition."""


class CoordinationScopeError(CoordinationError):
    """A tenant/engagement boundary was crossed or a target escaped scope."""


class CoordinationAuthorizationError(CoordinationError):
    """The acting agent is not authorized for this read or mutation."""


class IdentityError(CoordinationAuthorizationError):
    """An agent tried to act as another identity or as an unregistered agent."""


class ClaimError(CoordinationError):
    """A task claim/lease operation could not be completed."""


class ClaimLostError(ClaimError):
    """The presented fencing token no longer owns the task (stale worker)."""


class LeaseExpiredError(ClaimLostError):
    """The presented claim's lease has expired."""


class DependencyCycleError(CoordinationValidationError):
    """A task dependency edge would create a cycle in the execution DAG."""


class ResourceLimitError(CoordinationError):
    """A configured resource bound would be exceeded."""

    def __init__(self, message: str, *, limit: str = "") -> None:
        super().__init__(message)
        self.limit = limit


class AcceptanceError(CoordinationError):
    """A landed submission cannot be accepted as-is."""


class GovernanceViolation(CoordinationError):
    """An operation was refused by Engagement Policy / scope / AEE authority."""


class TaskNotFoundError(CoordinationError):
    """The referenced task does not exist in this engagement."""


class StorageUnavailable(CoordinationError):
    """The coordination database could not be reached or is not migrated."""


__all__ = [
    "AcceptanceError",
    "ClaimError",
    "ClaimLostError",
    "CoordinationAuthorizationError",
    "CoordinationError",
    "CoordinationScopeError",
    "CoordinationValidationError",
    "DependencyCycleError",
    "GovernanceViolation",
    "IdentityError",
    "LeaseExpiredError",
    "ResourceLimitError",
    "StorageUnavailable",
    "TaskNotFoundError",
]
