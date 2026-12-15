"""Automatic, structured context compaction for long-running engagements.

The continuity compactor proves journal snapshots are restorable; this module
decides *when* a model context has grown close to the provider's usable window
(``runtime.context_budget``) and produces a compact, recoverable structured
summary that keeps the security-relevant state:

* objective, authorized scope and policy constraints verbatim;
* current task/state, completed and outstanding objectives;
* decisions, verified and unverified findings with their original
  verification fields (unverified never becomes verified);
* evidence references, failed and successful approaches;
* SPEC state, asset graph and investigation graph information;
* outstanding questions/dependencies, and bounded tool-result references.

Large tool output is stored as a reference/digest summary, never copied into the
model context. Snapshots are versioned and written atomically; a failed write
leaves the previous snapshot intact and is reported as an error.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from runtime.context_budget import ContextBudget, estimate_tokens

logger = logging.getLogger(__name__)

CONTEXT_COMPACTION_SCHEMA_VERSION = 1
DEFAULT_TRIGGER_RATIO = 0.75
DEFAULT_MAX_TOOL_RESULT_CHARS = 300
DEFAULT_MAX_FIELD_ITEMS = 100

_STATE_FIELDS = (
    "objective",
    "authorized_scope",
    "policy_constraints",
    "current_task",
    "current_state",
    "completed_objectives",
    "outstanding_objectives",
    "decisions",
    "verified_findings",
    "unverified_findings",
    "evidence_refs",
    "failed_approaches",
    "successful_approaches",
    "spec",
    "asset_graph",
    "investigation_graph",
    "outstanding_questions",
    "dependencies",
    "tool_results",
)


class ContextCompactionError(RuntimeError):
    """Compaction could not be performed or persisted safely."""


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _safe_engagement(value: str) -> str:
    cleaned = "".join(c if c.isalnum() or c in "-_." else "_" for c in str(value))
    return cleaned or "unknown"


def _is_verified_finding(finding: Any) -> bool:
    """Strict verification predicate; missing or failed proof is unverified."""
    if not isinstance(finding, dict):
        return False
    status = str(
        finding.get("verification_status")
        or (finding.get("verification") or {}).get("status")
        or ""
    ).strip().upper()
    proof = str(
        finding.get("proof_status")
        or (finding.get("verification") or {}).get("proof_status")
        or ""
    ).strip().upper()
    verifier = str(
        finding.get("verifier")
        or (finding.get("verification") or {}).get("verifier")
        or ""
    ).strip()
    explicitly = finding.get("confirmed") is True or finding.get("verified") is True
    if not explicitly:
        return False
    if status and status != "CONFIRMED":
        return False
    if proof and proof != "REPRODUCED":
        return False
    if status == "CONFIRMED" or proof == "REPRODUCED":
        return bool(verifier)
    # An explicit confirmed flag without a failing status is kept only when
    # the record has no contradictory verification fields.
    return not status and not proof


def _bounded(value: Any, *, max_items: int = DEFAULT_MAX_FIELD_ITEMS) -> Any:
    """Deep-copy bounded list/dict values so summaries stay compact."""
    value = copy.deepcopy(value)
    if isinstance(value, list):
        if len(value) > max_items:
            return value[:max_items] + [
                {"_truncated": len(value) - max_items}
            ]
        return value
    if isinstance(value, dict):
        if len(value) > max_items:
            kept = dict(list(value.items())[:max_items])
            kept["_truncated"] = len(value) - max_items
            return kept
        return value
    return value


@dataclass
class CompactedContext:
    """Persisted, versioned structured summary of one context compaction."""

    engagement_id: str
    schema_version: int = CONTEXT_COMPACTION_SCHEMA_VERSION
    objective: str = ""
    authorized_scope: dict = field(default_factory=dict)
    policy_constraints: dict = field(default_factory=dict)
    current_task: Any = None
    current_state: str = ""
    completed_objectives: list = field(default_factory=list)
    outstanding_objectives: list = field(default_factory=list)
    decisions: list = field(default_factory=list)
    verified_findings: list = field(default_factory=list)
    unverified_findings: list = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    failed_approaches: list = field(default_factory=list)
    successful_approaches: list = field(default_factory=list)
    spec: dict = field(default_factory=dict)
    asset_graph: dict = field(default_factory=dict)
    investigation_graph: dict = field(default_factory=dict)
    outstanding_questions: list = field(default_factory=list)
    dependencies: list = field(default_factory=list)
    tool_results: list = field(default_factory=list)
    compaction_count: int = 1
    covered_message_count: int = 0
    source_tokens: int = 0
    budget: dict = field(default_factory=dict)
    created_at: str = field(default_factory=_now_iso)
    previous_digest: str = ""

    def to_dict(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "schema_version": self.schema_version,
            **{name: copy.deepcopy(getattr(self, name)) for name in _STATE_FIELDS},
            "compaction_count": self.compaction_count,
            "covered_message_count": self.covered_message_count,
            "source_tokens": self.source_tokens,
            "budget": copy.deepcopy(self.budget),
            "created_at": self.created_at,
            "previous_digest": self.previous_digest,
        }

    @classmethod
    def from_dict(cls, data: dict) -> CompactedContext:
        if not isinstance(data, dict):
            raise ContextCompactionError("compacted context is not an object")
        if data.get("schema_version") != CONTEXT_COMPACTION_SCHEMA_VERSION:
            raise ContextCompactionError(
                "unsupported context compaction schema version: "
                f"{data.get('schema_version')!r}"
            )
        if not data.get("engagement_id"):
            raise ContextCompactionError("compacted context has no engagement_id")
        known = set(cls.__dataclass_fields__)
        values = {k: copy.deepcopy(v) for k, v in data.items() if k in known}
        return cls(**values)

    def digest(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, default=str).encode()
        return hashlib.sha256(canonical).hexdigest()

    def render_summary(self, max_chars: int = 6000) -> str:
        """Render a bounded, structured packet for the next model call."""
        lines = [
            "=== COMPACTED ENGAGEMENT CONTEXT ===",
            f"engagement: {self.engagement_id}",
            f"objective: {self.objective or 'unknown'}",
            f"current_task: {json.dumps(self.current_task, default=str)}",
            f"current_state: {self.current_state or 'unknown'}",
            f"authorized_scope: {json.dumps(self.authorized_scope, sort_keys=True, default=str)}",
            f"policy_constraints: {json.dumps(self.policy_constraints, sort_keys=True, default=str)}",
            f"compaction_count: {self.compaction_count}",
            f"covered_messages: {self.covered_message_count}",
        ]

        def add(label: str, value: Any) -> None:
            if value:
                lines.append(
                    f"{label}: {json.dumps(value, sort_keys=True, default=str)}"
                )

        add("completed_objectives", self.completed_objectives)
        add("outstanding_objectives", self.outstanding_objectives)
        add("outstanding_questions", self.outstanding_questions)
        add("dependencies", self.dependencies)
        add("decisions", self.decisions[-20:])
        add("verified_findings", self.verified_findings[-50:])
        add("unverified_findings", self.unverified_findings[-50:])
        add("evidence_refs", self.evidence_refs[-100:])
        add("failed_approaches", self.failed_approaches[-30:])
        add("successful_approaches", self.successful_approaches[-30:])
        add("spec", self.spec)
        add("asset_graph", self.asset_graph)
        add("investigation_graph", self.investigation_graph)
        slim_results = []
        for item in self.tool_results[-10:]:
            if not isinstance(item, dict):
                continue
            kept = {
                key: item[key]
                for key in (
                    "tool",
                    "tool_name",
                    "status",
                    "success",
                    "output_chars",
                    "content_chars",
                    "output_digest",
                    "content_digest",
                    "truncated",
                    "evidence_refs",
                    "artifact_refs",
                )
                if key in item
            }
            summary_value = item.get("summary") or item.get("output_summary") or item.get("content_summary")
            if summary_value:
                kept["summary"] = str(summary_value)[:160]
            slim_results.append(kept)
        add("tool_results", slim_results)
        lines.append(
            "Note: verified_findings require proof; unverified findings and "
            "hypotheses are not confirmed vulnerabilities. Tool outputs are "
            "summaries/references; original evidence remains in evidence storage."
        )
        text = "\n".join(lines)
        if len(text) > max_chars:
            # Never silently cut mandatory state: fail with a clear error.
            raise ContextCompactionError(
                f"compacted context needs {len(text)} chars but limit is {max_chars}"
            )
        return text


@dataclass
class CompactionOutcome:
    context: CompactedContext
    summary_text: str
    compacted: bool = True
    reason: str = "threshold"

    def to_dict(self) -> dict:
        return {
            "context": self.context.to_dict(),
            "summary_text": self.summary_text,
            "compacted": self.compacted,
            "reason": self.reason,
        }


class ContextCompactionManager:
    """Detect context pressure and persist structured compacted state."""

    def __init__(
        self,
        engagement_id: str,
        *,
        model: str | None = None,
        max_context_tokens: int | None = None,
        output_tokens: int = 0,
        trigger_ratio: float = DEFAULT_TRIGGER_RATIO,
        max_tool_result_chars: int = DEFAULT_MAX_TOOL_RESULT_CHARS,
        store_dir: str | os.PathLike | None = None,
        clock=None,
    ) -> None:
        if not engagement_id:
            raise ContextCompactionError("context compaction needs an engagement")
        if not (0 < trigger_ratio < 1):
            raise ContextCompactionError("trigger_ratio must be between 0 and 1")
        self.engagement_id = str(engagement_id)
        self.model = model
        self.max_context_tokens = max_context_tokens
        self.output_tokens = max(0, int(output_tokens))
        self.trigger_ratio = float(trigger_ratio)
        self.max_tool_result_chars = int(max_tool_result_chars)
        base = store_dir or os.getenv("ARGUS_CONTEXT_COMPACTION_DIR") or os.path.join(
            os.getcwd(), "data", "context_compactions"
        )
        self.store_dir = Path(base)
        self._clock = clock or (lambda: datetime.now(UTC).isoformat())
        self._last_context: CompactedContext | None = None

    # ── limits and thresholds ───────────────────────────────────────

    def budget_for(self, model: str | None = None) -> ContextBudget:
        return ContextBudget.for_model(
            model if model is not None else self.model,
            output_tokens=self.output_tokens,
        )

    def effective_limit(self, model: str | None = None) -> int:
        budget = self.budget_for(model)
        limit = budget.usable
        if self.max_context_tokens is not None:
            limit = min(limit, max(1, int(self.max_context_tokens)))
        return limit

    @staticmethod
    def estimate_entries_tokens(entries: list | str, extra_text: str = "") -> int:
        if isinstance(entries, str):
            text = entries
        else:
            text = "\n".join(
                json.dumps(entry, sort_keys=True, default=str)
                if not isinstance(entry, str)
                else entry
                for entry in entries
            )
        if extra_text:
            text = f"{text}\n{extra_text}" if text else extra_text
        return estimate_tokens(text)

    def should_compact(
        self,
        entries: list | str,
        *,
        model: str | None = None,
        extra_text: str = "",
        force: bool = False,
    ) -> bool:
        if force:
            return True
        tokens = self.estimate_entries_tokens(entries, extra_text)
        limit = self.effective_limit(model)
        return tokens >= int(limit * self.trigger_ratio)

    # ── compaction ──────────────────────────────────────────────────

    def _tool_result_summary(self, result: Any) -> dict:
        if not isinstance(result, dict):
            text = str(result or "")
            return {
                "summary": text[: self.max_tool_result_chars],
                "chars": len(text),
                "digest": hashlib.sha256(text.encode()).hexdigest()[:16],
            }
        copied = copy.deepcopy(result)
        output = copied.pop("output", copied.pop("stdout", ""))
        output_text = str(output or "")
        copied["output_summary"] = output_text[: self.max_tool_result_chars]
        copied["output_chars"] = len(output_text)
        copied["output_digest"] = hashlib.sha256(
            output_text.encode()
        ).hexdigest()[:16]
        truncated = len(output_text) > self.max_tool_result_chars
        content = copied.pop("content", None)
        if content is not None:
            content_text = str(content)
            copied["content_summary"] = content_text[: self.max_tool_result_chars]
            copied["content_chars"] = len(content_text)
            copied["content_digest"] = hashlib.sha256(
                content_text.encode()
            ).hexdigest()[:16]
            truncated = truncated or len(content_text) > self.max_tool_result_chars
        copied["truncated"] = truncated
        for key in ("evidence_refs", "artifact_refs"):
            if key in copied and not isinstance(copied[key], list):
                copied[key] = [copied[key]]
        return copied

    def compact(
        self,
        entries: list | str,
        state: dict[str, Any] | None = None,
        *,
        model: str | None = None,
        force: bool = False,
        reason: str = "threshold",
    ) -> CompactionOutcome:
        if not isinstance(state, (dict, type(None))):
            raise ContextCompactionError("context state must be a mapping")
        state = dict(state or {})
        entries_list = entries if isinstance(entries, list) else [entries]
        source_tokens = self.estimate_entries_tokens(entries)
        previous = self.load()
        previous_digest = previous.digest() if previous is not None else ""

        objective = str(state.get("objective") or "")
        if not objective:
            raise ContextCompactionError(
                "compaction state is missing the original engagement objective"
            )
        authorized_scope = state.get("authorized_scope") or {}
        if not isinstance(authorized_scope, dict):
            raise ContextCompactionError("authorized_scope must be a mapping")
        policy_constraints = state.get("policy_constraints") or {}
        if not isinstance(policy_constraints, dict):
            raise ContextCompactionError("policy_constraints must be a mapping")

        raw_findings = state.get("findings")
        verified: list = []
        unverified: list = []
        if raw_findings is not None:
            if not isinstance(raw_findings, list):
                raise ContextCompactionError("findings must be a list")
            for finding in raw_findings:
                # Preserve the original verification fields verbatim.
                target = verified if _is_verified_finding(finding) else unverified
                target.append(copy.deepcopy(finding))
        else:
            verified = [copy.deepcopy(f) for f in state.get("verified_findings") or []]
            unverified = [
                copy.deepcopy(f) for f in state.get("unverified_findings") or []
            ]
        # Merge explicit buckets without ever promoting an unverified record.
        for finding in state.get("verified_findings") or []:
            if _is_verified_finding(finding) and finding not in verified:
                verified.append(copy.deepcopy(finding))
        for finding in state.get("unverified_findings") or []:
            if finding not in unverified and finding not in verified:
                unverified.append(copy.deepcopy(finding))

        evidence_refs: list[str] = []
        for ref in state.get("evidence_refs") or []:
            if ref and str(ref) not in evidence_refs:
                evidence_refs.append(str(ref))

        tool_results = [
            self._tool_result_summary(item)
            for item in list(state.get("tool_results") or [])
        ]
        # When entries are raw conversation/tool messages and no explicit
        # tool_results list was supplied, keep compact references for them.
        if not tool_results:
            for entry in entries_list:
                if isinstance(entry, dict) and entry.get("role") in (
                    "observation",
                    "tool",
                ):
                    tool_results.append(self._tool_result_summary(entry))

        context = CompactedContext(
            engagement_id=self.engagement_id,
            objective=objective,
            authorized_scope=copy.deepcopy(authorized_scope),
            policy_constraints=copy.deepcopy(policy_constraints),
            current_task=copy.deepcopy(state.get("current_task")),
            current_state=str(state.get("current_state") or ""),
            completed_objectives=_bounded(state.get("completed_objectives") or []),
            outstanding_objectives=_bounded(state.get("outstanding_objectives") or []),
            decisions=_bounded(state.get("decisions") or []),
            verified_findings=_bounded(verified),
            unverified_findings=_bounded(unverified),
            evidence_refs=evidence_refs,
            failed_approaches=_bounded(state.get("failed_approaches") or []),
            successful_approaches=_bounded(state.get("successful_approaches") or []),
            spec=_bounded(state.get("spec") or {}),
            asset_graph=_bounded(state.get("asset_graph") or {}),
            investigation_graph=_bounded(state.get("investigation_graph") or {}),
            outstanding_questions=_bounded(state.get("outstanding_questions") or []),
            dependencies=_bounded(state.get("dependencies") or []),
            tool_results=_bounded(tool_results),
            compaction_count=(previous.compaction_count + 1) if previous else 1,
            covered_message_count=len(entries_list),
            source_tokens=source_tokens,
            budget=self.budget_for(model).to_dict(),
            created_at=str(self._clock()),
            previous_digest=previous_digest,
        )
        summary_text = context.render_summary()
        self._persist(context)
        self._last_context = context
        return CompactionOutcome(
            context=context,
            summary_text=summary_text,
            compacted=True,
            reason=reason,
        )

    def maybe_compact(
        self,
        entries: list | str,
        state: dict[str, Any],
        *,
        model: str | None = None,
        extra_text: str = "",
        force: bool = False,
    ) -> CompactionOutcome | None:
        if not self.should_compact(
            entries, model=model, extra_text=extra_text, force=force
        ):
            return None
        return self.compact(entries, state, model=model, force=force)

    # ── persistence ─────────────────────────────────────────────────

    def _path(self) -> Path:
        return self.store_dir / f"{_safe_engagement(self.engagement_id)}.json"

    def _persist(self, context: CompactedContext) -> None:
        self.store_dir.mkdir(parents=True, exist_ok=True)
        path = self._path()
        payload = json.dumps(context.to_dict(), sort_keys=True, default=str).encode()
        tmp_name = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb", dir=self.store_dir, prefix=".ctx-", suffix=".tmp", delete=False
            ) as tmp:
                tmp_name = tmp.name
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_name, path)
            tmp_name = None
        except Exception as exc:  # noqa: BLE001 - persistence failure is explicit
            if tmp_name:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
            raise ContextCompactionError(
                f"could not persist compacted context for {self.engagement_id}: {exc}"
            ) from exc

    def load(self) -> CompactedContext | None:
        path = self._path()
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            context = CompactedContext.from_dict(data)
        except ContextCompactionError:
            raise
        except Exception as exc:  # noqa: BLE001 - corrupted snapshot is explicit
            raise ContextCompactionError(
                f"could not read compacted context for {self.engagement_id}: {exc}"
            ) from exc
        if context.engagement_id != self.engagement_id:
            raise ContextCompactionError(
                "compacted context belongs to a different engagement"
            )
        return context

    def reconstruct(self) -> str | None:
        """Load the persisted summary for recovery after restart."""
        context = self.load()
        return context.render_summary() if context is not None else None


__all__ = [
    "CONTEXT_COMPACTION_SCHEMA_VERSION",
    "CompactedContext",
    "CompactionOutcome",
    "ContextCompactionError",
    "ContextCompactionManager",
]
