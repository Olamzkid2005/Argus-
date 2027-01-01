import { ProofStatus, type ControlReference, type VerificationResult } from "../shared/types"

/**
 * Blitz verifier proof fields arrive snake_case from the Python supervisor.
 *
 * The supervisor strips every proof-shaped field at finding acceptance and only
 * attaches these fields after its independent verifier persisted a reproduced
 * result (`agent/blitz/objectives.py::apply_verification_result`). The
 * assessment side must preserve that trusted record, but must never accept a
 * partial, contradictory or free-form claim: missing result/contract ids,
 * a non-reproduced status, an explicit failed status, a non-HTTP proof or
 * malformed references all return `undefined` so the finding stays pending.
 */

const PROOF_ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{3,199}$/

function requiredProofId(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined
  const text = value.trim()
  if (!PROOF_ID.test(text)) return undefined
  return text
}

function optionalText(
  raw: Record<string, unknown>,
  key: string,
): { ok: boolean; value?: string } {
  const value = raw[key]
  if (value === undefined || value === null) return { ok: true }
  if (typeof value !== "string") return { ok: false }
  const text = value.trim()
  return text ? { ok: true, value: text } : { ok: true }
}

function proofRefs(
  raw: Record<string, unknown>,
  key: string,
): { ok: boolean; refs: string[] } {
  const value = raw[key]
  if (value === undefined || value === null) return { ok: true, refs: [] }
  if (!Array.isArray(value)) return { ok: false, refs: [] }
  const refs: string[] = []
  for (const item of value) {
    if (typeof item !== "string") return { ok: false, refs: [] }
    const text = item.trim()
    if (!text || text.length > 500) return { ok: false, refs: [] }
    refs.push(text)
  }
  return { ok: true, refs: Array.from(new Set(refs)) }
}

/** Build the assessment-side verification result from trusted Blitz proof fields. */
export function verificationResultFromBlitzProof(
  raw: Record<string, unknown>,
): VerificationResult | undefined {
  const proofStatus =
    typeof raw.proof_status === "string" ? raw.proof_status.trim().toLowerCase() : ""
  if (proofStatus !== ProofStatus.REPRODUCED) return undefined

  // An explicit contradictory status rejects the record instead of being repaired.
  const declaredStatus = optionalText(raw, "verification_status")
  if (!declaredStatus.ok) return undefined
  if (declaredStatus.value) {
    const status = declaredStatus.value.toLowerCase()
    if (!["confirmed", "verified", "reproduced"].includes(status)) return undefined
  }

  // A proof explicitly recorded as non-HTTP (mock/fixture) is not production proof.
  if (raw.real_http !== undefined && raw.real_http !== null && raw.real_http !== true) {
    return undefined
  }

  const verificationResultId = requiredProofId(raw.verification_result_id)
  const contractId = requiredProofId(raw.verification_contract_id)
  if (!verificationResultId || !contractId) return undefined

  const contractVersion = optionalText(raw, "verification_contract_version")
  const verifierId = optionalText(raw, "verifier_id")
  const verifierVersion = optionalText(raw, "verifier_version")
  const timestamp = optionalText(raw, "verification_timestamp")
  if (!contractVersion.ok || !verifierId.ok || !verifierVersion.ok || !timestamp.ok) {
    return undefined
  }

  let verifiedAt = new Date().toISOString()
  if (timestamp.value) {
    const parsed = Date.parse(timestamp.value)
    if (Number.isNaN(parsed)) return undefined
    verifiedAt = new Date(parsed).toISOString()
  }

  // Only the trusted proof reference keys count. Finding-level `evidence_refs`
  // are Blitz execution ids, not captured evidence artifacts.
  const controlRefs = proofRefs(raw, "proof_control_refs")
  const evidenceRefs = proofRefs(raw, "proof_evidence_refs")
  if (!controlRefs.ok || !evidenceRefs.ok) return undefined
  // A `reproduced` status with nothing to show is not proof. Storing it would
  // leave the finding PENDING (proofSupportsVerifiedClaim needs a control or an
  // artifact) while the report proof ledger counts it as reproduced.
  if (controlRefs.refs.length === 0 && evidenceRefs.refs.length === 0) return undefined

  const controls: ControlReference[] = controlRefs.refs.map((ref) => ({
    kind: "blitz-control",
    description: ref,
    reference: ref,
  }))

  const summary =
    typeof raw.summary === "string" && raw.summary.trim()
      ? raw.summary.trim()
      : `Independently reproduced by the Blitz verifier (${contractId})`

  return {
    passed: true,
    proofStatus: ProofStatus.REPRODUCED,
    confidence: 0.9,
    summary,
    verifier: verifierId.value ?? "blitz-verifier",
    verifiedAt,
    controls,
    contractId,
    ...(contractVersion.value ? { contractVersion: contractVersion.value } : {}),
    ...(verifierId.value ? { verifierId: verifierId.value } : {}),
    ...(verifierVersion.value ? { verifierVersion: verifierVersion.value } : {}),
    ...(evidenceRefs.refs.length ? { evidenceRefs: evidenceRefs.refs } : {}),
    verificationResultId,
  }
}
