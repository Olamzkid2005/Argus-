import { describe, expect, test } from "bun:test"
import {
  isVerificationCandidate,
  selectVerificationCandidates,
} from "@argus/engagement/verification-candidates"
import { Confidence, Severity } from "@argus/planner/types"
import { ProofStatus } from "@argus/shared/types"
import type { VerificationResult } from "@argus/shared/types"
import type { NormalizedFinding } from "@argus/planner/types"

function finding(overrides?: Partial<NormalizedFinding>): NormalizedFinding {
  return {
    id: "f-1",
    title: "Reflected XSS in search",
    severity: Severity.HIGH,
    confidence: Confidence.HIGH,
    status: "PENDING",
    description: "payload reflected",
    tool: "nuclei",
    subtype: "xss",
    phase: "scan",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    ...overrides,
  }
}

const proof: VerificationResult = {
  passed: true,
  proofStatus: ProofStatus.REPRODUCED,
  confidence: 0.95,
  summary: "reproduced",
  verifier: "xss-browser",
  verifiedAt: new Date().toISOString(),
  controls: [{ kind: "baseline-request", description: "no payload" }],
}

const noAuth = new Set(["xss", "ssrf"])

describe("verification candidates", () => {
  test("an open HIGH finding is a candidate", () => {
    expect(isVerificationCandidate(finding(), { threshold: 3 })).toBe(true)
  })

  test("a REJECTED finding is never re-verified, with or without proof", () => {
    expect(
      isVerificationCandidate(finding({ status: "REJECTED" }), { threshold: 3 }),
    ).toBe(false)
    expect(
      isVerificationCandidate(finding({ status: "REJECTED", verificationResult: proof }), {
        threshold: 3,
      }),
    ).toBe(false)
  })

  test("a DISMISSED finding is never re-verified, with or without proof", () => {
    expect(
      isVerificationCandidate(finding({ status: "DISMISSED" }), { threshold: 3 }),
    ).toBe(false)
    expect(
      isVerificationCandidate(finding({ status: "DISMISSED", verificationResult: proof }), {
        threshold: 3,
      }),
    ).toBe(false)
  })

  test("an already verified finding is not verified twice", () => {
    expect(
      isVerificationCandidate(finding({ verificationResult: proof }), { threshold: 3 }),
    ).toBe(false)
  })

  test("belows the severity threshold is excluded", () => {
    expect(
      isVerificationCandidate(finding({ severity: Severity.MEDIUM }), { threshold: 3 }),
    ).toBe(false)
  })

  test("an unhandled subtype is excluded when subtypes are declared", () => {
    expect(
      isVerificationCandidate(finding({ subtype: "open_redirect" }), {
        threshold: 3,
        subtypes: new Set(["sqli", "xss"]),
      }),
    ).toBe(false)
  })

  test("without credentials only no-auth subtypes are candidates", () => {
    const options = { threshold: 3, requiresAuth: false, noAuthSubtypes: noAuth }
    expect(isVerificationCandidate(finding({ subtype: "xss" }), options)).toBe(true)
    expect(isVerificationCandidate(finding({ subtype: "bola" }), options)).toBe(false)
  })

  test("a closed finding is excluded before any other rule is considered", () => {
    const selected = selectVerificationCandidates(
      [
        finding({ id: "open" }),
        finding({ id: "rejected", status: "REJECTED" }),
        finding({ id: "dismissed", status: "DISMISSED" }),
      ],
      { threshold: 3 },
    )
    expect(selected.map((f) => f.id)).toEqual(["open"])
  })
})
