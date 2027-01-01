import { describe, expect, test } from "bun:test"
import {
  isAuthoritativeVerification,
  parseVerificationResult,
} from "../../../../src/argus/bridge/verification-contract"

describe("verification result contract (F-10)", () => {
  test("parses the canonical worker envelope", () => {
    // Exact shape emitted by argus-workers/tools/verification/result_contract.py
    // build_result: snake_case keys, including proof_status and success.
    const result = parseVerificationResult(
      {
        contract_version: 1,
        finding_id: "f-1",
        engagement_id: "e-1",
        verifier: "finding_verifier",
        verifier_version: "2.0",
        state: "verified",
        verified: true,
        confidence: "high",
        reason: "reflected payload",
        duration_ms: 12.9,
        evidence_refs: ["evidence/a.json"],
        error: "",
        data: {},
        persisted: true,
        verification_result_id: "vr-1",
        authoritative: true,
        diagnostic: false,
        proof_status: "reproduced",
        success: true,
      },
      { findingId: "f-1", engagementId: "e-1" },
    )
    expect(result.state).toBe("verified")
    expect(result.verified).toBe(true)
    expect(result.findingId).toBe("f-1")
    expect(result.engagementId).toBe("e-1")
    expect(result.verifierVersion).toBe("2.0")
    expect(result.evidenceRefs).toEqual(["evidence/a.json"])
    expect(result.durationMs).toBe(12)
    expect(result.verificationResultId).toBe("vr-1")
    expect(result.proofStatus).toBe("reproduced")
    expect(result.success).toBe(true)
  })

  test("keeps a genuine negative distinct from execution failure", () => {
    const negative = parseVerificationResult(
      { contract_version: 1, state: "negative", verified: false, reason: "not reflected" },
      { findingId: "f-1" },
    )
    expect(negative.state).toBe("negative")
    expect(negative.verified).toBe(false)
    const failed = parseVerificationResult({
      contract_version: 1,
      state: "execution_failed",
      verified: null,
      error: "timeout",
    })
    expect(failed.state).toBe("execution_failed")
    expect(failed.verified).toBeNull()
    expect(failed.error).toBe("timeout")
  })

  test("normalizes verified to null for an execution failure", () => {
    // The producer overwrites verified from state, so an execution failure can
    // never carry a boolean outcome even if the envelope claims one.
    const failed = parseVerificationResult({
      contract_version: 1,
      state: "execution_failed",
      verified: false,
      error: "verifier crashed",
      proof_status: "",
      success: false,
    })
    expect(failed.state).toBe("execution_failed")
    expect(failed.verified).toBeNull()
    expect(failed.error).toBe("verifier crashed")
    expect(failed.success).toBe(false)
  })

  test("rejects contradictory state/verified pairs as malformed", () => {
    const result = parseVerificationResult({
      contract_version: 1,
      state: "verified",
      verified: false,
    })
    expect(result.state).toBe("malformed")
    expect(result.verified).toBeNull()
    expect(result.reason).toContain("contradicts")
  })

  test("rejects a response about a different finding or engagement", () => {
    const wrongFinding = parseVerificationResult(
      { contractVersion: 1, state: "verified", verified: true, findingId: "other" },
      { findingId: "f-1", engagementId: "e-1" },
    )
    expect(wrongFinding.state).toBe("malformed")
    expect(wrongFinding.reason).toContain("finding_id")
    const wrongEngagement = parseVerificationResult(
      { contractVersion: 1, state: "verified", verified: true, engagementId: "other" },
      { findingId: "f-1", engagementId: "e-1" },
    )
    expect(wrongEngagement.state).toBe("malformed")
    expect(wrongEngagement.reason).toContain("engagement_id")
  })

  test("rejects unsupported contract versions and never throws", () => {
    expect(
      parseVerificationResult({ contractVersion: 2, state: "verified", verified: true }).state,
    ).toBe("malformed")
    expect(
      parseVerificationResult({ contract_version: 2, state: "verified", verified: true }).state,
    ).toBe("malformed")
    expect(parseVerificationResult("{not json").state).toBe("malformed")
    expect(parseVerificationResult("").state).toBe("malformed")
    expect(parseVerificationResult(null).state).toBe("malformed")
    expect(parseVerificationResult([1, 2]).state).toBe("malformed")
  })

  test("still accepts the internal camelCase envelope", () => {
    const result = parseVerificationResult({
      contractVersion: 1,
      state: "verified",
      verified: true,
      findingId: "f-1",
      engagementId: "e-1",
      verifierVersion: "3.0",
      durationMs: 5,
      evidenceRefs: ["evidence/b.json"],
      verificationResultId: "vr-2",
      proofStatus: "reproduced",
      success: true,
    })
    expect(result.state).toBe("verified")
    expect(result.findingId).toBe("f-1")
    expect(result.verifierVersion).toBe("3.0")
    expect(result.durationMs).toBe(5)
    expect(result.evidenceRefs).toEqual(["evidence/b.json"])
    expect(result.verificationResultId).toBe("vr-2")
    expect(result.proofStatus).toBe("reproduced")
    expect(result.success).toBe(true)
  })

  test("accepts the legacy envelope only when unambiguous", () => {
    const legacy = parseVerificationResult(
      { success: true, data: { verified: true, confidence: "HIGH", reason: "legacy ok" } },
      { findingId: "f-1", engagementId: "e-1" },
    )
    expect(legacy.state).toBe("verified")
    expect(legacy.reason).toBe("legacy ok")
    expect(legacy.findingId).toBe("f-1")
    const contradictory = parseVerificationResult({
      verified: true,
      data: { verified: false },
    })
    expect(contradictory.state).toBe("malformed")
  })

  test("classifies a legacy error without an explicit success as an execution failure", () => {
    const failed = parseVerificationResult({ verified: false, error: "timeout" })
    expect(failed.state).toBe("execution_failed")
    expect(failed.verified).toBeNull()
    expect(failed.error).toBe("timeout")

    // Nested payload error is the same execution failure.
    const nested = parseVerificationResult({ data: { verified: false, error: "connection reset" } })
    expect(nested.state).toBe("execution_failed")
    expect(nested.verified).toBeNull()

    // A genuine negative without an error stays negative.
    expect(parseVerificationResult({ verified: false, reason: "not reflected" }).state).toBe("negative")
  })

  test("keeps proof_status and success on the legacy envelope", () => {
    const legacy = parseVerificationResult({
      success: false,
      data: {
        verified: true,
        reason: "diagnostic only",
        proof_status: "reproduced",
        proofStatus: "ignored",
      },
    })
    expect(legacy.state).toBe("verified")
    expect(legacy.proofStatus).toBe("reproduced")
    expect(legacy.success).toBe(false)
  })

  test("requires every authority field for an authoritative verification", () => {
    const expected = { findingId: "f-1", engagementId: "e-1" }
    const authoritative = parseVerificationResult(
      {
        contractVersion: 1,
        state: "verified",
        verified: true,
        findingId: "f-1",
        engagementId: "e-1",
        authoritative: true,
        persisted: true,
        verificationResultId: "vr-1",
      },
      expected,
    )
    expect(isAuthoritativeVerification(authoritative, expected)).toBe(true)

    // Legacy responses without authority metadata are diagnostic only.
    const missingIdentity = parseVerificationResult(
      { success: true, data: { verified: true, reason: "legacy" } },
      expected,
    )
    expect(isAuthoritativeVerification(missingIdentity, expected)).toBe(false)

    const missingPersistence = parseVerificationResult(
      {
        contractVersion: 1,
        state: "verified",
        verified: true,
        findingId: "f-1",
        engagementId: "e-1",
        authoritative: true,
      },
      expected,
    )
    expect(isAuthoritativeVerification(missingPersistence, expected)).toBe(false)

    const missingResultId = parseVerificationResult(
      {
        contractVersion: 1,
        state: "verified",
        verified: true,
        findingId: "f-1",
        engagementId: "e-1",
        authoritative: true,
        persisted: true,
        verificationResultId: "",
      },
      expected,
    )
    expect(isAuthoritativeVerification(missingResultId, expected)).toBe(false)

    // An authoritative claim without its own identity is malformed.
    const missingResponseIdentity = parseVerificationResult(
      {
        contractVersion: 1,
        state: "verified",
        verified: true,
        authoritative: true,
        persisted: true,
        verificationResultId: "vr-1",
      },
      expected,
    )
    expect(missingResponseIdentity.state).toBe("malformed")
  })
})
