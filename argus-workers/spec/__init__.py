"""SPEC — Security Procedure & Experience Cache.

An experience-based learning subsystem: verified technical procedures from
authorized engagements are stored, recalled for similar situations, and
improved only when a new outcome is independently verified.

The public facade is :class:`spec.service.SpecService`. Nothing in this
package authorizes execution: scope validation and the engagement policy gate
remain the only authorization decisions.
"""

from spec.models import (
    EXPERIENCE_STATES,
    RECORD_KIND_DIAGNOSTIC,
    RECORD_KIND_EXPERIENCE,
    EnvironmentProfile,
    ExperienceRecord,
    ProcedureStep,
    ReusabilityProfile,
)
from spec.service import SpecService, get_spec_service, reset_spec_service

__all__ = [
    "EXPERIENCE_STATES",
    "RECORD_KIND_DIAGNOSTIC",
    "RECORD_KIND_EXPERIENCE",
    "EnvironmentProfile",
    "ExperienceRecord",
    "ProcedureStep",
    "ReusabilityProfile",
    "SpecService",
    "get_spec_service",
    "reset_spec_service",
]
