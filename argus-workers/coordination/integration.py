"""Adapters wiring the coordination runtime to existing Argus intelligence.

This module intentionally contains no learning engine of its own. It forwards
coordination callers to the authoritative services that already exist:

* :class:`spec.service.SpecService` for within-tenant procedure recall and for
  learning from authoritative verification outcomes;
* :class:`incremental_intelligence.service.IncrementalIntelligenceService` for
  cross-engagement historical intelligence retrieval;
* :mod:`spec.verification_authority` for proving that a submission cites a real
  persisted verification before it reaches SPEC.

Coordination notes are deliberately *not* a learning input. A published raw
note never becomes durable intelligence directly; ``propose_note_lesson``
always refuses and callers must go through the authoritative verification
boundary via :meth:`CoordinationIntelligence.submit_spec_candidate`.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

logger = logging.getLogger(__name__)

_RAW_NOTE_REFUSAL = (
    "raw coordination notes require authoritative verification before becoming "
    "durable intelligence"
)


def _clamp_limit(value: Any, *, default: int = 3, maximum: int = 20) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = default
    if parsed < 1:
        parsed = default
    return max(1, min(parsed, maximum))


class CoordinationIntelligence:
    """Feature-gated adapter over SPEC and Incremental Intelligence."""

    def __init__(
        self,
        *,
        spec_service: Any | None = None,
        intelligence_service: Any | None = None,
        verification_authority: Any | None = None,
        enabled: bool = True,
        store: Any | None = None,
    ) -> None:
        self.spec_service = spec_service
        self.intelligence_service = intelligence_service
        self.verification_authority = verification_authority
        self.enabled = bool(enabled)
        self._store = store

    # ── feature flags and lazy services ────────────────────────────────

    @staticmethod
    def _spec_feature_enabled() -> bool:
        try:
            from spec import service as spec_service_module

            return bool(spec_service_module.spec_enabled())
        except Exception:  # noqa: BLE001 - a broken flag read is "off"
            return False

    @staticmethod
    def _intelligence_feature_enabled() -> bool:
        try:
            from incremental_intelligence import service as intelligence_module

            return bool(intelligence_module.incremental_intelligence_enabled())
        except Exception:  # noqa: BLE001 - a broken flag read is "off"
            return False

    def _get_spec_service(self) -> Any:
        if self.spec_service is None:
            from spec import service as spec_service_module

            self.spec_service = spec_service_module.get_spec_service()
        return self.spec_service

    def _get_intelligence_service(self) -> Any:
        if self.intelligence_service is None:
            from incremental_intelligence import service as intelligence_module

            self.intelligence_service = intelligence_module.get_incremental_service()
        return self.intelligence_service

    def _get_store(self) -> Any:
        if self._store is None:
            from coordination.store import CoordinationStore

            self._store = CoordinationStore.from_env()
        return self._store

    # ── SPEC recall ────────────────────────────────────────────────────

    def recall_spec(
        self,
        ctx: Any,
        objective: str,
        *,
        category: str = "",
        environment: Any = None,
        available_tools: Any = None,
        limit: int = 3,
    ) -> dict[str, Any]:
        """Recall verified procedure experience for this engagement's tenant."""
        disabled = {"enabled": False, "experiences": [], "count": 0}
        if not self.enabled or not self._spec_feature_enabled():
            return disabled
        try:
            bound = _clamp_limit(limit)
            if isinstance(environment, dict):
                from spec.models import EnvironmentProfile

                environment = EnvironmentProfile.from_dict(environment)
            tools = (
                [str(tool) for tool in available_tools]
                if available_tools is not None
                else None
            )
            service = self._get_spec_service()
            result = service.recall_for_objective(
                str(objective or ""),
                category=str(category or ""),
                environment=environment,
                available_tools=tools,
                engagement_id=ctx.engagement_id,
                tenant_id=ctx.org_id,
                limit=bound,
            )
        except Exception as exc:  # noqa: BLE001 - recall failure never breaks a run
            logger.debug("coordination SPEC recall unavailable: %s", exc)
            return disabled

        experiences: list[dict[str, Any]] = []
        for match in list(getattr(result, "matches", []) or [])[:bound]:
            try:
                to_dict = getattr(match, "to_dict", None)
                if callable(to_dict):
                    experiences.append(dict(to_dict()))
                elif isinstance(match, dict):
                    experiences.append(dict(match))
            except Exception:  # noqa: BLE001 - skip malformed match
                continue
        return {
            "enabled": True,
            "experiences": experiences,
            "count": len(experiences),
        }

    # ── Incremental Intelligence retrieval ─────────────────────────────

    @staticmethod
    def _serialize_evaluation(item: Any, role: str) -> dict[str, Any] | None:
        record = getattr(item, "record", None)
        if record is not None:
            try:
                public = getattr(record, "to_public_dict", None)
                if callable(public):
                    payload = dict(public())
                else:
                    payload = dict(record.to_dict())
            except Exception:  # noqa: BLE001 - skip malformed record
                return None
            payload.update(
                {
                    "role": str(getattr(item, "role", "") or role),
                    "score": float(getattr(item, "score", 0.0) or 0.0),
                    "matched_context": list(
                        getattr(item, "matched_context", []) or []
                    ),
                    "differences": list(getattr(item, "differences", []) or []),
                    "freshness": str(getattr(item, "freshness", "") or ""),
                }
            )
            return payload
        if isinstance(item, dict):
            payload = dict(item)
            payload.setdefault("role", role)
            return payload
        return None

    def retrieve_intelligence(
        self,
        ctx: Any,
        *,
        objective: str = "",
        context: Any = None,
        limit: int = 3,
    ) -> dict[str, Any]:
        """Retrieve historical intelligence visible to this engagement."""
        disabled = {"enabled": False, "records": [], "count": 0}
        if not self.enabled or not self._intelligence_feature_enabled():
            return disabled
        try:
            bound = _clamp_limit(limit)
            service = self._get_intelligence_service()
            result = service.retrieve(
                engagement_id=ctx.engagement_id,
                objective=str(objective or ""),
                context=context,
                limit=bound,
                purpose="coordination",
            )
        except Exception as exc:  # noqa: BLE001 - retrieval failure is non-fatal
            logger.debug("coordination intelligence retrieval unavailable: %s", exc)
            return disabled

        records: list[dict[str, Any]] = []
        for evaluation in list(getattr(result, "recommendations", []) or []):
            serialized = self._serialize_evaluation(evaluation, "recommendation")
            if serialized is not None:
                records.append(serialized)
        for evaluation in list(getattr(result, "avoid", []) or []):
            serialized = self._serialize_evaluation(evaluation, "avoid")
            if serialized is not None:
                records.append(serialized)
        records = records[:bound]
        return {
            "enabled": True,
            "records": records,
            "count": len(records),
            "available": bool(getattr(result, "available", True)),
            "authorized": bool(getattr(result, "authorized", True)),
            "reason": str(getattr(result, "reason", "") or ""),
        }

    # ── SPEC learning from authoritative verification ──────────────────

    @staticmethod
    def _procedure_steps(procedure: Any) -> tuple[list[Any], list[str], str]:
        from spec.models import ProcedureStep

        steps: list[Any] = []
        tool_sequence: list[str] = []
        for entry in procedure or []:
            step = None
            if isinstance(entry, ProcedureStep):
                step = entry
            elif isinstance(entry, dict):
                step = ProcedureStep.from_dict(entry)
            elif hasattr(entry, "to_dict"):
                try:
                    step = ProcedureStep.from_dict(dict(entry.to_dict()))
                except Exception:  # noqa: BLE001 - ignore malformed step
                    step = None
            if step is None:
                continue
            steps.append(step)
            tool = str(getattr(step, "tool", "") or "").strip()
            if tool and tool not in tool_sequence:
                tool_sequence.append(tool)
        primary_tool = tool_sequence[0] if tool_sequence else ""
        return steps, tool_sequence, primary_tool

    @staticmethod
    def _record_timestamp(record: dict[str, Any]) -> str:
        value = record.get("created_at")
        if isinstance(value, datetime):
            return value.isoformat()
        return str(value or "")

    @staticmethod
    def _contract_category(contract_id: str) -> str:
        try:
            from tools.verification.contracts import contract_by_id

            contract = contract_by_id(str(contract_id or ""))
            if contract is not None:
                return str(getattr(contract, "category", "") or "")
        except Exception:  # noqa: BLE001 - category is best-effort metadata
            pass
        return ""

    @staticmethod
    def _record_real_http(record: dict[str, Any]) -> bool:
        package = record.get("evidence")
        if isinstance(package, str) and package.strip():
            try:
                import json

                package = json.loads(package)
            except (TypeError, ValueError):
                package = {}
        return isinstance(package, dict) and package.get("real_http") is True

    def submit_spec_candidate(
        self,
        ctx: Any,
        *,
        verification_result_id: str,
        proof_status: str,
        contract_id: str,
        contract_version: str,
        verifier_id: str,
        verifier_version: str,
        evidence_refs: list[str],
        source_tool: str = "",
        objective: str = "",
        procedure: list | None = None,
        environment: Any = None,
    ) -> dict[str, Any]:
        """Submit a verified outcome to SPEC after authoritative validation."""
        if not self.enabled:
            return {"submitted": False, "reason": "coordination intelligence is disabled"}
        if not self._spec_feature_enabled():
            return {"submitted": False, "reason": "SPEC is disabled"}

        refs = [str(ref) for ref in (evidence_refs or []) if str(ref).strip()]

        try:
            if self.verification_authority is not None:
                authority = self.verification_authority
            else:
                from spec import verification_authority as authority
            loader = getattr(authority, "load_verification_record")
            validator = getattr(authority, "validate_record")
        except Exception as exc:  # noqa: BLE001 - unavailable authority fails closed
            return {
                "submitted": False,
                "reason": f"authoritative verification authority unavailable: {exc}",
            }

        try:
            record = loader(str(verification_result_id or ""))
        except Exception as exc:  # noqa: BLE001 - missing record fails closed
            return {
                "submitted": False,
                "reason": f"no authoritative verification record: {exc}",
            }
        if not isinstance(record, dict):
            return {
                "submitted": False,
                "reason": "the authoritative verification record could not be loaded",
            }

        timestamp = self._record_timestamp(record)
        try:
            validation_error = validator(
                record,
                engagement_id=str(ctx.engagement_id),
                tenant_id=str(ctx.org_id),
                proof_status=str(proof_status or ""),
                contract_id=str(contract_id or ""),
                contract_version=str(contract_version or ""),
                verifier_id=str(verifier_id or ""),
                verifier_version=str(verifier_version or ""),
                evidence_refs=refs,
                verification_timestamp=timestamp,
            )
        except Exception as exc:  # noqa: BLE001 - validator failure fails closed
            return {
                "submitted": False,
                "reason": f"authoritative verification validation failed: {exc}",
            }
        if validation_error:
            return {"submitted": False, "reason": str(validation_error)}

        record_engagement = str(record.get("engagement_id") or "").strip()
        if record_engagement != str(ctx.engagement_id):
            return {
                "submitted": False,
                "reason": (
                    "the verification record belongs to a different engagement "
                    "than the submitting context"
                ),
            }
        try:
            from spec.tenancy import resolve_engagement_tenant

            owner = resolve_engagement_tenant(record_engagement, require=True)
        except Exception as exc:  # noqa: BLE001 - unresolved ownership fails closed
            return {
                "submitted": False,
                "reason": f"the verification record's tenant could not be resolved: {exc}",
            }
        if str(owner) != str(ctx.org_id):
            return {
                "submitted": False,
                "reason": "the verification record belongs to another tenant",
            }
        if not refs:
            return {
                "submitted": False,
                "reason": "the verification captured no evidence reference",
            }

        try:
            from spec.learner import OutcomeSubmission
            from spec.models import EnvironmentProfile

            steps, tool_sequence, primary_tool = self._procedure_steps(procedure)
            if isinstance(environment, dict):
                env = EnvironmentProfile.from_dict(environment)
            elif environment is None:
                env = EnvironmentProfile()
            else:
                env = environment
            tool = str(source_tool or primary_tool or "").strip()
            if tool and tool not in tool_sequence:
                tool_sequence.append(tool)
            submission = OutcomeSubmission(
                engagement_id=str(ctx.engagement_id),
                action_id=f"coordination:{verification_result_id}",
                category=self._contract_category(str(contract_id or "")),
                objective=str(objective or ""),
                tool=tool,
                tool_sequence=tool_sequence,
                steps=steps,
                environment=env,
                proof_status=str(proof_status or ""),
                verification_contract_id=str(contract_id or ""),
                verification_contract_version=str(contract_version or ""),
                verifier_id=str(verifier_id or ""),
                verifier_version=str(verifier_version or ""),
                verification_timestamp=timestamp,
                verification_result_id=str(verification_result_id),
                source_tool=str(source_tool or ""),
                real_http=self._record_real_http(record),
                evidence_refs=refs,
                verification_result=str(proof_status or ""),
                evidence_engagement_id=str(ctx.engagement_id),
                independently_verified=True,
            )
        except Exception as exc:  # noqa: BLE001 - malformed candidate refused
            return {
                "submitted": False,
                "reason": f"could not build the SPEC submission: {exc}",
            }

        try:
            service = self._get_spec_service()
            accepted = bool(
                service.submit_outcome(submission, tenant_id=str(ctx.org_id))
            )
        except Exception as exc:  # noqa: BLE001 - submission failure is reported
            return {
                "submitted": False,
                "reason": f"SPEC submission failed: {exc}",
            }
        if not accepted:
            return {
                "submitted": False,
                "reason": "SPEC refused the learning submission",
            }
        return {
            "submitted": True,
            "reason": "queued for SPEC learning from authoritative verification",
            "verification_result_id": str(verification_result_id),
        }

    def propose_note_lesson(self, ctx: Any, note_id: str) -> dict[str, Any]:
        """Refuse to promote a raw coordination note directly into learning."""
        del ctx, note_id
        return {"submitted": False, "reason": _RAW_NOTE_REFUSAL}

    # ── bounded task-relevant note retrieval ───────────────────────────

    def retrieve_notes_for_task(
        self,
        ctx: Any,
        task_id: str,
        *,
        query: str = "",
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return bounded task-relevant active notes for one engagement."""
        engagement_id = str(getattr(ctx, "engagement_id", "") or "")
        org_id = str(getattr(ctx, "org_id", "") or "")
        if not engagement_id:
            return []
        try:
            store = self._get_store()
            max_notes = int(getattr(getattr(store, "limits", None), "max_context_notes", 20) or 20)
            requested = limit if limit is not None else min(10, max_notes)
            bound = _clamp_limit(requested, default=min(10, max_notes), maximum=max_notes)
        except Exception:  # noqa: BLE001 - unavailable store yields no notes
            return []

        collected: list[dict[str, Any]] = []
        try:
            scoped = store.list_notes(
                engagement_id,
                source_task_id=str(task_id),
                include_superseded=False,
                include_stale=False,
                limit=bound,
            )
            collected.extend(list(scoped or []))
            keyword = str(query or "").strip()
            if not keyword:
                try:
                    task = store.get_task(
                        str(task_id), engagement_id=engagement_id
                    )
                    if task:
                        keyword = str(task.get("title") or "").strip()
                except Exception:  # noqa: BLE001 - task lookup is optional
                    keyword = ""
            if keyword:
                found = store.search_notes(
                    engagement_id, keyword, limit=bound
                )
                for note in list(found or []):
                    if note.get("stale") or note.get("superseded_by"):
                        continue
                    collected.append(note)
        except Exception:  # noqa: BLE001 - retrieval failure yields empty list
            return []

        deduped: dict[str, dict[str, Any]] = {}
        for note in collected:
            if not isinstance(note, dict):
                continue
            if org_id and str(note.get("org_id") or "") != org_id:
                continue
            note_id = str(note.get("note_id") or "")
            if not note_id or note_id in deduped:
                continue
            deduped[note_id] = note

        ordered = sorted(
            deduped.values(),
            key=lambda note: (
                float(note.get("relevance") or 0.0),
                float(note.get("confidence") or 0.0),
                float(note.get("created_at") or 0.0),
            ),
            reverse=True,
        )
        return ordered[:bound]


def build_coordination_intelligence(**kwargs: Any) -> CoordinationIntelligence:
    """Construct the coordination intelligence adapter."""
    return CoordinationIntelligence(**kwargs)


__all__ = ["CoordinationIntelligence", "build_coordination_intelligence"]
