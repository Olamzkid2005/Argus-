"""
Verification Agent — independently reproduces and verifies security findings.

Receives findings from scanners, resolves their versioned contract, attempts a
real authorized reproduction, collects evidence, scores confidence, and promotes
or refuses the finding. It is the *only* path that may write verifier proof:
a scanner's own "verified" flag never reaches it as a verdict.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from tool_core.base import AbstractTool, ToolContext
from tool_core.finding_builder import FindingBuilder
from tool_core.result import ToolStatus, UnifiedToolResult

logger = logging.getLogger(__name__)


class VerificationAgent(AbstractTool):
    """Verifies findings by attempting an independent reproduction."""

    tool_name: str = "verification_agent"

    def execute(self, ctx: ToolContext) -> UnifiedToolResult:
        result = UnifiedToolResult(
            tool_name=self.tool_name,
            target=ctx.target,
        )

        input_findings = getattr(ctx, "_verification_input", None)
        if not input_findings or not isinstance(input_findings, list):
            result.status = ToolStatus.SUCCESS_EMPTY
            result.mark_finished()
            return result

        builder = FindingBuilder(self.tool_name, engagement_id=ctx.engagement_id)
        # Lazy imports keep the tool registry import graph shallow.
        from .verification.confidence_scorer import score_confidence
        from .verification.contracts import resolve_contract
        from .verification.evidence_collector import VerificationEvidenceCollector
        from .verification.finding_promoter import promote_finding
        from .verification.finding_status import canonical_finding_status
        from .verification.proof_status import (
            ProofStatus,
            evidence_with_proof,
            proof_status_for,
        )
        from .verification.reproduction_engine import ReproductionEngine

        engine = ReproductionEngine()
        collector = VerificationEvidenceCollector()

        verified_findings = []
        confirmed = 0
        rejected = 0
        pending = 0
        blocked = 0

        for finding in input_findings:
            contract = resolve_contract(
                finding.get("type") or finding.get("subtype"),
                implementation="python",
            )
            reproduction = engine.reproduce(
                finding,
                ctx.target,
                engagement_id=ctx.engagement_id,
                contract=contract,
            )
            # The proof status is decided once, here, from the verifier's own
            # outcome. The collector and persistence read the same value.
            proof_status = proof_status_for(
                reproduced=reproduction.get("reproduced"),
                completed=reproduction.get("completed", True),
                supported=reproduction.get("supported", True),
                blocked=reproduction.get("blocked", False),
                inconclusive=reproduction.get("inconclusive", False),
            )
            reproduction["proof_status"] = str(proof_status)
            reproduction["verification_timestamp"] = datetime.now(UTC).isoformat()

            # A response a test injected is not a production reproduction. The
            # outcome keeps its own proof status for auditing, but it cannot
            # reach this promoter as a confirmation.
            if engine.uses_injected_client:
                reproduction["completed"] = False
                reproduction["error"] = (
                    "the verification used an injected HTTP client; "
                    "not a real target interaction"
                )

            repo_proof = _source_context(finding, ctx)

            evidence = collector.collect(finding, reproduction)
            # The engine's attestation is persisted with the proof fields, so
            # the row itself records whether the run contacted the target.
            evidence["real_http"] = engine.real_http
            confidence = score_confidence(finding, reproduction, evidence)
            # Error and blocked logs are records of a failed attempt, not
            # captured proof. Only real artifacts may back a confirmation.
            proof_artifacts = [
                artifact["path"]
                for artifact in evidence.get("artifacts", [])
                if artifact.get("type") not in ("error_log", "blocked_log")
                and artifact.get("path")
            ]
            # F-03: persist before promotion and require the authoritative row
            # to exist. A reproduced claim without a persisted, matching
            # verification_results row stays PENDING; promotion never trusts a
            # caller-supplied object on its own.
            verification_result_id = self._persist_result(
                ctx=ctx,
                finding=finding,
                contract=contract,
                reproduction=reproduction,
                proof_status=proof_status,
                evidence=evidence,
                # The same canonical references the promoter gives SPEC:
                # persisting a different set (the reproduction engine's
                # internal refs) left the authoritative row unable to own the
                # artifacts the submission cites.
                evidence_refs=proof_artifacts,
            )
            injected_repo = getattr(ctx, "_verification_repo", None)
            verification_lookup = None
            if injected_repo is not None:
                def verification_lookup(*, verification_result_id: str):
                    loader = getattr(injected_repo, "load_by_id", None)
                    if not callable(loader):
                        return None
                    return loader(verification_result_id)

            promoted = promote_finding(
                finding,
                confidence,
                reproduction.get("reproduced"),
                completed=reproduction.get("completed", True),
                supported=reproduction.get("supported", True),
                blocked=reproduction.get("blocked", False),
                inconclusive=reproduction.get("inconclusive", False),
                evidence_refs=proof_artifacts,
                control_refs=reproduction.get("control_refs") or (),
                error=reproduction.get("error"),
                blocked_reason=reproduction.get("blocked_reason", ""),
                contract=contract,
                verifier_version=reproduction.get("verifier_version", ""),
                repo_proof=repo_proof,
                real_http=engine.real_http,
                verification_result_id=verification_result_id,
                engagement_id=ctx.engagement_id,
                verification_lookup=verification_lookup,
            )

            # Attribution comes from the finding itself when its producer knew
            # it, otherwise from the worker context (a claimed intent carries
            # the goal it serves).
            attribution = {
                key: finding[key]
                for key in ("goal_node_id", "proves_goal_ids")
                if finding.get(key)
            }
            if not attribution.get("goal_node_id"):
                ctx_goal = getattr(ctx, "goal_node_id", "")
                if ctx_goal:
                    attribution["goal_node_id"] = ctx_goal

            promoted_status = canonical_finding_status(promoted.get("status"))
            normalized = {
                "record_kind": "finding",
                "id": (
                    promoted.get("id")
                    or finding.get("id")
                    or finding.get("_saved_id")
                    or finding.get("finding_id")
                ),
                "type": promoted.get("type", finding.get("type", "UNKNOWN")),
                "severity": promoted.get("severity", finding.get("severity", "INFO")),
                "endpoint": promoted.get(
                    "endpoint", finding.get("endpoint", ctx.target)
                ),
                "evidence": evidence_with_proof(
                    promoted,
                    base={
                        **(promoted.get("evidence") or evidence or {}),
                        **attribution,
                        # Scope and authorization context travel with the proof,
                        # so a later reader can tell what the verifier was
                        # allowed to touch when it made this claim.
                        "verification_target": ctx.target,
                        "verification_engagement_id": ctx.engagement_id,
                        "verification_scope_mode": getattr(
                            ctx, "_scope_mode", ""
                        )
                        or "engagement",
                        "verification_authorization": (
                            "authorized" if not reproduction.get("blocked") else "blocked"
                        ),
                        "verification_result_id": verification_result_id,
                    },
                ),
                "verification_result_id": verification_result_id,
                "confidence": promoted.get("confidence", confidence),
                # Keep the producer's source_tool when the verifier was handed
                # an existing finding. The verification evidence carries the
                # complete contract block, so the persistence gate accepts the
                # verdict while the upsert updates the producer's row instead
                # of inserting a detached duplicate row.
                "source_tool": (
                    promoted.get("source_tool")
                    or finding.get("source_tool")
                    or finding.get("tool")
                    or self.tool_name
                ),
                "status": promoted_status,
                "verification_status": promoted_status,
                # A verifier verdict is authoritative even when it is a
                # failure: persistence may replace an older CONFIRMED state.
                "status_authoritative": True,
                "verification_reason": promoted.get("reason", ""),
                "goal_node_id": attribution.get("goal_node_id", ""),
                "proves_goal_ids": attribution.get("proves_goal_ids", []),
            }
            for linkage_key in ("objective_id", "strategy_id", "step_id"):
                value = str(finding.get(linkage_key) or "").strip()
                if value:
                    normalized[linkage_key] = value
                    if isinstance(normalized.get("evidence"), dict):
                        normalized["evidence"].setdefault(linkage_key, value)
            verified_findings.append(normalized)

            status = promoted_status
            if status == "CONFIRMED":
                confirmed += 1
            elif status == "REJECTED":
                rejected += 1
            else:
                pending += 1
            if proof_status is ProofStatus.BLOCKED:
                blocked += 1

        result.findings = verified_findings
        result.findings_count = len(verified_findings)

        summary = builder.info(
            "VERIFICATION_SUMMARY",
            ctx.target,
            {
                "total": len(input_findings),
                "confirmed": confirmed,
                "rejected": rejected,
                "pending": pending,
                "blocked": blocked,
            },
        )
        # D3: the summary is an execution record, not a vulnerability. The
        # explicit kind keeps it in the tool result and evidence artifact while
        # every finding persistence path refuses to insert it.
        summary["record_kind"] = "verification_summary"
        result.findings.extend(builder.findings)

        result.status = ToolStatus.SUCCESS
        result.mark_finished()
        return result

    def _persist_result(
        self,
        *,
        ctx: ToolContext,
        finding: dict,
        contract,
        reproduction: dict,
        proof_status,
        evidence: dict,
        evidence_refs: list[str] | tuple[str, ...] = (),
    ) -> str:
        """Persist one verification result, tolerating an unavailable database.

        ``evidence_refs`` must be the same canonical artifact references the
        promoter passes on to SPEC. The authoritative row has to own them,
        otherwise a genuine production submission reads as foreign evidence.

        Returns the authoritative ``verification_results.id`` so the finding can
        carry it to SPEC, or ``""`` when persistence was unavailable. A SPEC
        proof that does not name this id can never become reusable.
        """
        repo = getattr(ctx, "_verification_repo", None)
        owns_repo = False
        if repo is None:
            try:
                from database.repositories.verification_repository import (
                    VerificationRepository,
                )

                repo = VerificationRepository()
                owns_repo = True
            except Exception as exc:  # pragma: no cover - import/config failure
                logger.debug("Verification persistence unavailable: %s", exc)
                return ""
        try:
            result_id = repo.record(
                engagement_id=ctx.engagement_id,
                finding_id=str(
                    finding.get("id")
                    or finding.get("_saved_id")
                    or finding.get("finding_id")
                    or ""
                ),
                target=ctx.target,
                asset_id=str(finding.get("asset_id") or ""),
                contract=contract,
                proof_status=str(proof_status),
                reproduced=reproduction.get("reproduced"),
                supported=reproduction.get("supported", True),
                completed=reproduction.get("completed", True),
                evidence_refs=evidence_refs,
                control_refs=reproduction.get("control_refs") or (),
                evidence=evidence,
                error=reproduction.get("error"),
                blocked_reason=reproduction.get("blocked_reason", ""),
                scope_context={
                    "engagement_id": ctx.engagement_id,
                    "authorized_scope": getattr(ctx, "authorized_scope", None),
                    "mode": getattr(ctx, "_scope_mode", "engagement"),
                },
                authorization_context={
                    "authorized": not reproduction.get("blocked"),
                    "reason": reproduction.get("blocked_reason", ""),
                },
            )
            return str(result_id or "")
        except Exception as exc:  # never fail a verification over persistence
            logger.warning(
                "Verification result was not persisted for finding %s: %s",
                finding.get("id") or finding.get("_saved_id") or "unknown",
                exc,
            )
            return ""
        finally:
            if owns_repo:
                close = getattr(repo, "close", None)
                if callable(close):
                    close()


#: Finding types whose weakness lives in source code rather than in an HTTP
#: response. Only these get the interaction trace and Git-history investigation:
#: an HTTP finding's reproduction is the evidence, and running a repository walk
#: for it would be unrelated work.
_SOURCE_FINDING_TYPES = frozenset(
    {"CODE_VULNERABILITY", "SAST_FINDING", "STATIC_ANALYSIS_FINDING"}
)


def _source_context(finding: dict, ctx: ToolContext) -> dict | None:
    """Trace a source finding's interactions and history, or record why not.

    Returns ``None`` for non-source findings. For source findings it returns the
    analysis record the promoter consumes: a finding is only confirmed when the
    weakness is traceable in the real call flow and no interacting function
    already enforces the control. When the checkout is unavailable the record
    says the analysis is incomplete instead of claiming a whole-flow review.
    """
    finding_type = str(finding.get("type") or "").upper()
    if finding_type not in _SOURCE_FINDING_TYPES:
        return None

    from tools.source_context import analyze_source_finding

    repo_path = getattr(ctx, "_repo_path", "") or ""
    return analyze_source_finding(
        finding,
        repo_path,
        history_mode=getattr(ctx, "_history_mode", "") or "",
    )
