import { describe, expect, test } from "bun:test"
import { ConfidenceEngine } from "@argus/engagement/confidence"
import { Confidence, Severity } from "@argus/planner/types"
import { ProofStatus } from "@argus/shared/types"
import type { EvidencePackage, VerificationResult } from "@argus/shared/types"
import type { NormalizedFinding } from "@argus/planner/types"

function makeFinding(overrides?: Partial<NormalizedFinding>): NormalizedFinding {
  return {
    id: "test-1",
    title: "Test Finding",
    severity: Severity.INFO,
    confidence: Confidence.INFORMATIONAL,
    status: "PENDING",
    description: "A test finding",
    tool: "test-tool",
    phase: "test-phase",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    ...overrides,
  }
}

describe("ConfidenceEngine", () => {
  describe("promote", () => {
    test("promotes INFORMATIONAL to LOW unconditionally", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({ confidence: Confidence.INFORMATIONAL }))
      expect(result).toBe(Confidence.LOW)
    })

    test("promotes LOW to MEDIUM when tool exists and severity >= 2", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.LOW,
        severity: Severity.MEDIUM,
      }))
      expect(result).toBe(Confidence.MEDIUM)
    })

    test("keeps LOW when severity < 2", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.LOW,
        severity: Severity.INFO,
      }))
      expect(result).toBe(Confidence.LOW)
    })

    test("promotes MEDIUM to HIGH when owasp is set", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.MEDIUM,
        owasp: "API1:2023",
      }))
      expect(result).toBe(Confidence.HIGH)
    })

    test("promotes MEDIUM to HIGH when cwe is set", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.MEDIUM,
        cwe: "CWE-200",
      }))
      expect(result).toBe(Confidence.HIGH)
    })

    test("keeps MEDIUM when neither owasp nor cwe is set", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.MEDIUM,
        owasp: undefined,
        cwe: undefined,
      }))
      expect(result).toBe(Confidence.MEDIUM)
    })

    // ── Proof-gated promotion (Stage 4.1 item 2) ─────────────────────
    // Confidence above HIGH is a proof claim. It needs an explicit
    // `reproduced` status plus something to audit: a captured artifact or a
    // control comparison. Metadata, an empty evidence package, a verifier's
    // bare `passed: true`, or a failed/inconclusive/unsupported verification
    // must never get there, no matter how many times promote() is called.

    const artifact = { path: "evidence/pkg-1/response.txt", type: "response" as const }

    const proofResult = (
      proofStatus: ProofStatus,
      overrides: Partial<VerificationResult> = {},
    ): VerificationResult => ({
      passed: proofStatus === ProofStatus.REPRODUCED,
      proofStatus,
      controls: [],
      confidence: 0.9,
      summary: "verification",
      verifier: "test",
      verifiedAt: new Date().toISOString(),
      ...overrides,
    })

    const packageWith = (artifacts: Array<{ path: string; type: "response" }>): EvidencePackage => ({
      packageId: "pkg-1",
      findingId: "f-1",
      artifacts,
      packageHash: "abc",
      createdAt: "",
    })

    test("evidence packages alone do not promote to VERIFIED", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.HIGH,
        evidence: [packageWith([])],
      }))
      expect(result).toBe(Confidence.HIGH)
    })

    test("a worker evidence object (Blitz execution ids) does not crash promotion", () => {
      // Blitz findings carry evidence as an object ({execution_ids, tools});
      // treating it as an evidence-package array failed the whole assessment
      // during wrap-up with ".reduce is not a function".
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.HIGH,
        evidence: { execution_ids: ["exec-1"], tools: ["httpx"] } as never,
      }))
      expect(result).toBe(Confidence.HIGH)
    })

    test("a verifier's bare pass (suspected) never reaches VERIFIED", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.HIGH,
        evidence: [packageWith([artifact])],
        verificationResult: proofResult(ProofStatus.SUSPECTED),
      }))
      expect(result).toBe(Confidence.HIGH)
    })

    test("reproduced with a captured artifact reaches VERIFIED", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.HIGH,
        evidence: [packageWith([artifact])],
        verificationResult: proofResult(ProofStatus.REPRODUCED),
      }))
      expect(result).toBe(Confidence.VERIFIED)
    })

    test("reproduced with a control comparison and no artifacts reaches VERIFIED", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.HIGH,
        verificationResult: proofResult(ProofStatus.REPRODUCED, {
          controls: [{ kind: "control-request", description: "same request without payload", outcome: "no execution" }],
        }),
      }))
      expect(result).toBe(Confidence.VERIFIED)
    })

    test("a reproduction with nothing to audit stays HIGH", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.HIGH,
        verificationResult: proofResult(ProofStatus.REPRODUCED),
      }))
      expect(result).toBe(Confidence.HIGH)
    })

    test("a bare passed:true is suspected and cannot reach CONFIRMED", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.VERIFIED,
        evidence: [packageWith([artifact])],
        verificationResult: proofResult(ProofStatus.SUSPECTED),
      }))
      expect(result).toBe(Confidence.VERIFIED)
    })

    test("VERIFIED + reproduced + artifact reaches CONFIRMED", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.VERIFIED,
        evidence: [packageWith([artifact])],
        verificationResult: proofResult(ProofStatus.REPRODUCED),
      }))
      expect(result).toBe(Confidence.CONFIRMED)
    })

    test("a failed verification cannot be promoted by repeated calls", () => {
      const engine = new ConfidenceEngine()
      const finding = makeFinding({
        confidence: Confidence.HIGH,
        evidence: [packageWith([artifact])],
        verificationResult: proofResult(ProofStatus.NOT_REPRODUCED),
      })
      for (let i = 0; i < 5; i++) {
        finding.confidence = engine.promote(finding)
      }
      expect(finding.confidence).toBe(Confidence.HIGH)
    })

    test("inconclusive and unsupported verifications never promote", () => {
      const engine = new ConfidenceEngine()
      for (const status of [ProofStatus.INCONCLUSIVE, ProofStatus.UNSUPPORTED]) {
        const finding = makeFinding({
          confidence: Confidence.HIGH,
          evidence: [packageWith([artifact])],
          verificationResult: proofResult(status, {
            error: status === ProofStatus.INCONCLUSIVE
              ? { step: "execute", name: "Error", message: "navigation blocked" }
              : undefined,
          }),
        })
        for (let i = 0; i < 5; i++) finding.confidence = engine.promote(finding)
        expect(finding.confidence).toBe(Confidence.HIGH)
      }
    })

    test("promotes one tier per call — HIGH→VERIFIED, then VERIFIED→CONFIRMED with real proof", () => {
      const engine = new ConfidenceEngine()
      const finding = makeFinding({
        confidence: Confidence.HIGH,
        verificationResult: proofResult(ProofStatus.REPRODUCED, {
          controls: [{ kind: "second-identity", description: "user B session" }],
        }),
      })
      const first = engine.promote(finding)
      expect(first).toBe(Confidence.VERIFIED)
      finding.confidence = first
      const second = engine.promote(finding)
      expect(second).toBe(Confidence.CONFIRMED)
    })

    test("promotes INFORMATIONAL to LOW (one tier per call)", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.INFORMATIONAL,
        severity: Severity.MEDIUM,
        tool: "nuclei",
      }))
      expect(result).toBe(Confidence.LOW)
    })

    test("promotes LOW to MEDIUM with severity >= 2 (one tier per call)", () => {
      const engine = new ConfidenceEngine()
      const result = engine.promote(makeFinding({
        confidence: Confidence.LOW,
        severity: Severity.HIGH,
        cwe: "CWE-89",
        evidence: [{ packageId: "pkg-1", findingId: "f-1", artifacts: [], packageHash: "abc", createdAt: "" }],
      }))
      expect(result).toBe(Confidence.MEDIUM)
    })
  })

  describe("shouldFinalize", () => {
    test("returns true when status is CONFIRMED", () => {
      const engine = new ConfidenceEngine()
      expect(engine.shouldFinalize(makeFinding({ status: "CONFIRMED" }))).toBe(true)
    })

    test("returns true when confidence >= VERIFIED", () => {
      const engine = new ConfidenceEngine()
      expect(engine.shouldFinalize(makeFinding({ confidence: Confidence.VERIFIED }))).toBe(true)
      expect(engine.shouldFinalize(makeFinding({ confidence: Confidence.CONFIRMED }))).toBe(true)
    })

    test("returns false for low confidence PENDING findings", () => {
      const engine = new ConfidenceEngine()
      expect(engine.shouldFinalize(makeFinding({ confidence: Confidence.LOW, status: "PENDING" }))).toBe(false)
      expect(engine.shouldFinalize(makeFinding({ confidence: Confidence.INFORMATIONAL, status: "PENDING" }))).toBe(false)
    })

    test("returns false for REJECTED findings even if high confidence", () => {
      const engine = new ConfidenceEngine()
      expect(engine.shouldFinalize(makeFinding({ confidence: Confidence.HIGH, status: "REJECTED" }))).toBe(false)
    })

    test("returns false for DISMISSED findings even if high confidence", () => {
      // The gap the review found: only REJECTED was refused, so a dismissed
      // finding at VERIFIED confidence was still finalisable.
      const engine = new ConfidenceEngine()
      expect(engine.shouldFinalize(makeFinding({ confidence: Confidence.VERIFIED, status: "DISMISSED" }))).toBe(false)
      expect(engine.shouldFinalize(makeFinding({ confidence: Confidence.CONFIRMED, status: "DISMISSED" }))).toBe(false)
    })
  })
})

describe("closed findings are not promoted", () => {
  test("a REJECTED finding keeps its confidence even with reproduction proof", () => {
    const engine = new ConfidenceEngine()
    const finding = makeFinding({
      status: "REJECTED",
      confidence: Confidence.HIGH,
      severity: Severity.HIGH,
      verificationResult: {
        passed: true,
        proofStatus: ProofStatus.REPRODUCED,
        confidence: 0.95,
        summary: "reproduced",
        verifier: "xss-browser",
        verifiedAt: new Date().toISOString(),
        controls: [{ kind: "baseline-request", description: "no payload" }],
      } as VerificationResult,
    })
    expect(engine.promote(finding)).toBe(Confidence.HIGH)
  })

  test("a DISMISSED finding keeps its confidence even with reproduction proof", () => {
    const engine = new ConfidenceEngine()
    const finding = makeFinding({
      status: "DISMISSED",
      confidence: Confidence.MEDIUM,
      severity: Severity.HIGH,
      verificationResult: {
        passed: true,
        proofStatus: ProofStatus.REPRODUCED,
        confidence: 0.95,
        summary: "reproduced",
        verifier: "xss-browser",
        verifiedAt: new Date().toISOString(),
        controls: [{ kind: "baseline-request", description: "no payload" }],
      } as VerificationResult,
    })
    expect(engine.promote(finding)).toBe(Confidence.MEDIUM)
  })

  test("a closed finding without verification evidence is also not promoted", () => {
    const engine = new ConfidenceEngine()
    expect(engine.promote(makeFinding({ status: "REJECTED", confidence: Confidence.LOW }))).toBe(Confidence.LOW)
    expect(engine.promote(makeFinding({ status: "DISMISSED", confidence: Confidence.LOW }))).toBe(Confidence.LOW)
  })

  test("an open finding is still promoted normally", () => {
    const engine = new ConfidenceEngine()
    expect(engine.promote(makeFinding({ status: "PENDING", confidence: Confidence.LOW, severity: Severity.MEDIUM }))).toBe(Confidence.MEDIUM)
  })
})
