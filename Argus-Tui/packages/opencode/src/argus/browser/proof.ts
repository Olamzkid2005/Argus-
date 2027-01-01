/**
 * Proof status — the one place a verification outcome becomes a claim.
 *
 * Stage 4.1 item 1. A verification used to be reported as `passed: boolean`
 * plus a confidence score, which conflated three different things: a
 * reproduction we observed, a check that produced nothing, and a check that
 * could not run. Downstream code (confidence promotion, reports) then had no
 * honest input to work from.
 *
 * `ProofStatus` names the five outcomes the plan requires:
 *   - `suspected`        — evidence points at the issue, but no reproduction
 *   - `reproduced`       — the verifier observed the exploit itself
 *   - `not_reproduced`   — the verifier ran and produced a negative
 *   - `inconclusive`     — the verifier could not complete (error preserved)
 *   - `unsupported`      — no real verification exists for this issue type yet
 *
 * Only a verifier that actually observed the exploit may return `reproduced`.
 * `proofStatusFor()` therefore maps a bare `passed: true` to `suspected` and
 * never upgrades it from confidence — confidence describes how strongly the
 * finding is believed, not that it was proven.
 */

import {
  ProofStatus,
  type ControlReference,
  type ProofIdentity,
  type VerificationResult,
  type VerifierErrorDetail,
} from "../shared/types"
import type { VerificationContract } from "./contracts"
import type { VerifierResult } from "./types"

/** What real proof the finding holds, beyond the verifier's own claim. */
export interface ProofArtifacts {
  /** Count of collected artifacts across the finding's evidence packages. */
  evidenceArtifacts?: number
}

/**
 * Whether a stored verification justifies a verified/confirmed confidence.
 *
 * Stage 4.1 item 2. Confidence above HIGH is a proof claim, so it needs proof:
 * an explicit `reproduced` status **and** something to show for it — a control
 * comparison or at least one captured artifact. Everything else is refused:
 *
 *   - `suspected` (including a bare `passed: true`) is not a reproduction;
 *   - `not_reproduced`, `inconclusive` and `unsupported` can never promote, so
 *     repeated promotion calls cannot walk a failed check up to `confirmed`;
 *   - an evidence package with no artifacts is an empty claim, not evidence.
 */
export function proofSupportsVerifiedClaim(
  verification: VerificationResult | undefined,
  artifacts: ProofArtifacts = {},
): boolean {
  if (!verification) return false
  if (verification.proofStatus !== ProofStatus.REPRODUCED) return false
  const controls = verification.controls?.length ?? 0
  const evidenceArtifacts = artifacts.evidenceArtifacts ?? 0
  // Persisted verifier evidence references (for example Blitz proof artifacts)
  // are captured evidence just like an evidence package artifact.
  const evidenceRefs = (verification.evidenceRefs ?? []).filter(
    (ref) => typeof ref === "string" && ref.trim().length > 0,
  ).length
  return controls > 0 || evidenceArtifacts > 0 || evidenceRefs > 0
}

/** The status a verifier result claims, or the honest default for its outcome. */
export function proofStatusFor(
  result: Pick<VerifierResult, "passed" | "proofStatus">,
): ProofStatus {
  if (result.proofStatus) return result.proofStatus
  return result.passed ? ProofStatus.SUSPECTED : ProofStatus.NOT_REPRODUCED
}

/**
 * Aggregate the proof status of a multi-stage (chained) verification.
 *
 * Stage 4.1 item 3. A chain used to report `passed: anyPassed`, so one stage
 * that happened to return true made the whole attack path look verified even
 * when the other stages failed or never ran. A chain is only `reproduced`
 * when **every** stage reproduced; a single unsupported stage makes the chain
 * unsupported, an incomplete stage makes it inconclusive, and a negative stage
 * makes it not reproduced. With no stages at all there is nothing to verify.
 */
export function chainProofStatus(
  stageResults: Array<Pick<VerifierResult, "passed" | "proofStatus">>,
): ProofStatus {
  if (stageResults.length === 0) return ProofStatus.UNSUPPORTED
  const statuses = stageResults.map(proofStatusFor)
  if (statuses.includes(ProofStatus.UNSUPPORTED)) return ProofStatus.UNSUPPORTED
  if (statuses.includes(ProofStatus.INCONCLUSIVE)) return ProofStatus.INCONCLUSIVE
  if (statuses.includes(ProofStatus.NOT_REPRODUCED)) return ProofStatus.NOT_REPRODUCED
  if (statuses.every((status) => status === ProofStatus.REPRODUCED)) {
    return ProofStatus.REPRODUCED
  }
  return ProofStatus.SUSPECTED
}

/**
 * Build the stored `VerificationResult` for a completed verifier run.
 *
 * This is the single conversion from a verifier's result to the artifact that
 * lives on a finding, so every stored result carries a status, its controls and
 * (when the run failed) the verifier's error detail.
 */
export function verificationResultFrom(input: {
  verifier: string
  result: VerifierResult
  /** The versioned contract that actually ran (P6). */
  contract?: VerificationContract
  verifiedAt?: Date
}): VerificationResult {
  const { verifier, result, contract } = input
  const controls: ControlReference[] = result.controls ?? []
  const error: VerifierErrorDetail | undefined = result.error

  return {
    passed: result.passed,
    proofStatus: proofStatusFor(result),
    confidence: result.confidenceScore ?? 0,
    summary: result.summary,
    verifier,
    verifiedAt: (input.verifiedAt ?? new Date()).toISOString(),
    controls,
    ...(contract
      ? {
          contractId: contract.contractId,
          contractVersion: contract.version,
          verifierId: contract.verifierId,
          verifierVersion: contract.verifierVersion,
        }
      : {}),
    ...(result.identity?.length ? { identity: result.identity } : {}),
    ...(error ? { error } : {}),
    ...(result.cleanup ? { cleanup: result.cleanup } : {}),
  }
}

/**
 * Whether a stored result carries the verifier provenance P6 requires.
 *
 * A scanner can write any evidence key it likes; it cannot produce this block
 * because only the verification runner attaches it. A result with
 * `proofStatus: "reproduced"` but no contract/verifier identity is a claim, not
 * a verifier observation.
 */
export function verificationResultIsProven(v: VerificationResult | undefined): boolean {
  if (!v) return false
  if (v.proofStatus !== ProofStatus.REPRODUCED) return false
  if (!v.contractId || !v.contractVersion || !v.verifierId || !v.verifierVersion) return false
  if (!v.verifier) return false
  return (v.controls?.length ?? 0) > 0
}

/** Contract-shaped browser proof submitted to the authoritative Python ledger. */
export interface BrowserProofArtifacts {
  evidenceRefs: string[]
  controlRefs: string[]
  artifacts: Array<{ path: string; type: string; hash?: string }>
}

export interface BrowserProof {
  contractId: string
  contractVersion: string
  verifierId: string
  verifierVersion: string
  findingId: string
  findingType?: string
  engagementId?: string
  target: string
  verifier: string
  identity: ProofIdentity[]
  evidence: BrowserProofArtifacts
  result: VerificationResult
}

export interface BrowserProofInput {
  findingId: string
  findingType?: string
  engagementId?: string
  target: string
  verifier?: string
  result: VerifierResult
  contract?: VerificationContract
  identity?: ProofIdentity[]
  verifiedAt?: Date
}

function normaliseIdentity(identity: ProofIdentity[] | undefined): ProofIdentity[] {
  const out: ProofIdentity[] = []
  for (const entry of identity ?? []) {
    if (!entry || typeof entry !== "object") continue
    const item: ProofIdentity = { role: String(entry.role ?? "").trim() }
    if (!item.role) continue
    for (const key of ["username", "label", "context"] as const) {
      const value = typeof entry[key] === "string" ? entry[key]!.trim() : ""
      if (value) item[key] = value
    }
    out.push(item)
  }
  return out
}

function controlRef(control: ControlReference): string {
  const reference = (control.reference ?? control.description ?? "").trim()
  return reference ? `${control.kind}:${reference}` : control.kind
}

export function browserProofFrom(input: BrowserProofInput): BrowserProof {
  const verifier = input.verifier ?? input.contract?.verifierId ?? "browser"
  const result = verificationResultFrom({
    verifier,
    result: input.result,
    contract: input.contract,
    verifiedAt: input.verifiedAt,
  })
  const artifacts: BrowserProofArtifacts["artifacts"] = []
  const evidencePackages = Array.isArray(input.result.evidence)
    ? input.result.evidence
    : []
  for (const pkg of evidencePackages) {
    for (const artifact of Array.isArray(pkg?.artifacts) ? pkg.artifacts : []) {
      if (!artifact?.path) continue
      artifacts.push({
        path: artifact.path,
        type: artifact.type,
        ...(artifact.hash ? { hash: artifact.hash } : {}),
      })
    }
  }
  const evidenceRefs = Array.from(new Set(artifacts.map((a) => a.path)))
  const controlRefs = (input.result.controls ?? []).map(controlRef)
  const identity = normaliseIdentity(input.identity ?? input.result.identity)

  return {
    contractId: input.contract?.contractId ?? "",
    contractVersion: input.contract?.version ?? "",
    verifierId: input.contract?.verifierId ?? "",
    verifierVersion: input.contract?.verifierVersion ?? "",
    findingId: input.findingId,
    ...(input.findingType ? { findingType: input.findingType } : {}),
    ...(input.engagementId ? { engagementId: input.engagementId } : {}),
    target: input.target,
    verifier,
    identity,
    evidence: { evidenceRefs, controlRefs, artifacts },
    result,
  }
}

/** Serialize a browser proof into the snake_case RPC payload Python expects. */
export function browserProofPayload(proof: BrowserProof): Record<string, unknown> {
  return {
    engagement_id: proof.engagementId ?? "",
    finding_id: proof.findingId,
    finding_type: proof.findingType ?? "",
    target: proof.target,
    contract_id: proof.contractId,
    contract_version: proof.contractVersion,
    verifier_id: proof.verifierId,
    verifier_version: proof.verifierVersion,
    verifier: proof.verifier,
    proof_status: proof.result.proofStatus,
    passed: proof.result.passed,
    real_http: true,
    confidence: proof.result.confidence,
    summary: proof.result.summary,
    verified_at: proof.result.verifiedAt,
    identity: proof.identity,
    evidence: {
      evidence_refs: proof.evidence.evidenceRefs,
      control_refs: proof.evidence.controlRefs,
      artifacts: proof.evidence.artifacts,
    },
    controls: proof.result.controls ?? [],
    error: proof.result.error ?? null,
    cleanup: proof.result.cleanup ?? null,
    blocked_reason: proof.result.blockedReason ?? "",
  }
}
