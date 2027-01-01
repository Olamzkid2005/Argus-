import { describe, expect, test } from "bun:test"
import { normalizeParsedFinding } from "../../../../src/argus/planner/executor"
import { runBlitzPhase, type BlitzPhaseResponse } from "../../../../src/argus/planner/blitz-phase"
import type { PhaseExecutionRequest, NormalizedFinding } from "../../../../src/argus/planner/types"
import { ConfidenceEngine, findingHasProof } from "../../../../src/argus/engagement/confidence"
import { verificationResultFromBlitzProof } from "../../../../src/argus/engagement/blitz-proof"
import {
  goalConclusionForFinding,
  goalLedgerForFindings,
  verificationAccounting,
} from "../../../../src/argus/engagement/goal-conclusion"
import { decideRunOutcome } from "../../../../src/argus/engagement/completion-gate"
import { mergeFinding } from "../../../../src/argus/engagement/finding-identity"
import { Confidence, Severity } from "../../../../src/argus/planner/types"
import { ProofStatus } from "../../../../src/argus/shared/types"
import type { ProgressEvent } from "../../../../src/argus/shared/progress"

/**
 * Shape produced by `agent/blitz/objectives.py::apply_verification_result`
 * after the independent Blitz verifier persisted a reproduced result.
 */
function verifiedBlitzRaw(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "blitz-finding-1",
    title: "SQL injection in order lookup",
    type: "SQLi",
    subtype: "sqli",
    severity: "HIGH",
    confidence: 0.95,
    endpoint: "https://target.test/api/orders?id=1",
    tool: "sqlmap",
    source_agent: "api",
    source_role: "API Analyst",
    evidence_refs: ["e1"],
    evidence: {
      execution_ids: ["e1"],
      tools: ["sqlmap"],
      proof_status: "reproduced",
      verification_result_id: "vr-1111",
      verification_contract_id: "http-sqli",
    },
    claimed_verification_status: "suspected",
    verification_status: "confirmed",
    proof_status: "reproduced",
    verification_result_id: "vr-1111",
    verification_contract_id: "http-sqli",
    verification_contract_version: "1.0.0",
    verifier_id: "http-verifier",
    verifier_version: "2.1.0",
    verification_timestamp: "2026-12-30T10:00:00.000Z",
    real_http: true,
    proof_evidence_refs: ["artifacts/vr-1111/response.json"],
    proof_control_refs: ["control-baseline"],
    ...overrides,
  }
}

function withoutKeys(raw: Record<string, unknown>, ...keys: string[]): Record<string, unknown> {
  const copy = { ...raw }
  for (const key of keys) delete copy[key]
  return copy
}

function promoteAll(finding: NormalizedFinding): NormalizedFinding {
  const engine = new ConfidenceEngine()
  let promoted = engine.promote(finding)
  while (promoted !== finding.confidence) {
    finding.confidence = promoted
    promoted = engine.promote(finding)
  }
  return finding
}

function blitzDeps(findings: Record<string, unknown>[]) {
  const phase = {
    phaseId: "phase-scan",
    name: "scan",
    target: "https://target.test",
    requiredCapabilities: [],
    toolExecution: "sequential",
    config: { engagementId: "ENG-1" },
  } as unknown as PhaseExecutionRequest
  const response: BlitzPhaseResponse = {
    phase: "scan",
    activated: true,
    degraded: false,
    decision: {
      delegate: true,
      reasoning: "two surfaces",
      agents: [{ id: "api", role: "API Analyst", objective: "probe the API" }],
    },
    waves: [{ wave: 0, agents: [{ id: "api", role: "API Analyst" }] }],
    reports: [
      {
        agent_id: "api",
        role: "API Analyst",
        phase: "scan",
        objective: "probe the API",
        status: "completed",
        findings: findings as any[],
        tool_executions: [{ execution_id: "e1", tool: "sqlmap", success: true, findings_count: 1 }],
      },
    ],
    findings: findings as any[],
    synthesis: {
      agents: 1,
      findings_total: findings.length,
      confirmed: findings.length,
      suspected: 0,
      duplicates_removed: 0,
      conflicts: [],
      gaps: [],
    },
  }
  return {
    bridge: {
      blitzPhase: async () => response,
    } as any,
    toolRegistry: { selectBest: () => [{ name: "sqlmap" }] } as any,
    phase,
    remainingMs: 60_000,
    emitProgress: (_event: ProgressEvent) => {},
    observe: (_activity: any) => {},
    shouldCancel: undefined as (() => boolean) | undefined,
  }
}

describe("Blitz verification proof preservation", () => {
  test("normalizeParsedFinding preserves persisted result id, contract and evidence", () => {
    const normalized = normalizeParsedFinding(verifiedBlitzRaw(), "sqlmap", "phase-scan")

    const proof = normalized.verificationResult
    expect(proof).toBeDefined()
    expect(proof!.proofStatus).toBe(ProofStatus.REPRODUCED)
    expect(proof!.verificationResultId).toBe("vr-1111")
    expect(proof!.contractId).toBe("http-sqli")
    expect(proof!.contractVersion).toBe("1.0.0")
    expect(proof!.verifierId).toBe("http-verifier")
    expect(proof!.verifierVersion).toBe("2.1.0")
    expect(proof!.verifiedAt).toBe("2026-12-30T10:00:00.000Z")
    expect(proof!.controls.map((control) => control.reference)).toEqual(["control-baseline"])
    expect(proof!.evidenceRefs).toEqual(["artifacts/vr-1111/response.json"])
    expect(normalized.status).toBe("CONFIRMED")
    expect(normalized.severity).toBe(Severity.HIGH)
    // Parser confidence is capped at HIGH; the proof predicate then promotes it.
    expect(normalized.confidence).toBe(Confidence.HIGH)
  })

  test("findingHasProof, confidence, goal conclusion and completion accounting agree", () => {
    const finding = promoteAll(normalizeParsedFinding(verifiedBlitzRaw(), "sqlmap", "phase-scan"))

    expect(findingHasProof(finding)).toBe(true)
    expect(finding.confidence).toBe(Confidence.CONFIRMED)
    expect(goalConclusionForFinding(finding)).not.toBeNull()
    expect(verificationAccounting([finding])).toEqual({ attempted: 1, confirmed: 1 })

    const ledger = goalLedgerForFindings([finding], { id: "goal-assessment" })
    expect(ledger.findingGoalsCreated).toBe(1)
    expect(ledger.findingGoalsProven).toBe(1)
    expect(ledger.assessmentGoal.state).toBe("proven")

    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "scan", status: "COMPLETED" }],
      findings: [finding],
      verification: verificationAccounting([finding]),
      findingGoalsCreated: ledger.findingGoalsCreated,
      findingGoalsProven: ledger.findingGoalsProven,
      assessmentGoal: ledger.assessmentGoal.state,
    })
    expect(outcome.status).toBe("COMPLETED")
    expect(outcome.gaps).toEqual([])
  })

  test("runBlitzPhase keeps the verified proof through the bridge boundary", async () => {
    const result = await runBlitzPhase(blitzDeps([verifiedBlitzRaw()]))

    expect(result).not.toBeNull()
    expect(result!.findings).toHaveLength(1)
    const finding = result!.findings[0]!
    expect(finding.tool).toBe("blitz:api")
    expect(finding.source).toBe("sqlmap")
    expect(finding.verificationResult?.proofStatus).toBe(ProofStatus.REPRODUCED)
    expect(finding.verificationResult?.verificationResultId).toBe("vr-1111")
    expect(finding.verificationResult?.contractId).toBe("http-sqli")
    expect(finding.verificationResult?.evidenceRefs).toEqual(["artifacts/vr-1111/response.json"])
    expect(finding.status).toBe("CONFIRMED")
    expect(findingHasProof(finding)).toBe(true)
  })

  test("a reproduced status with no proof refs is not a verification result", () => {
    const noRefs = withoutKeys(verifiedBlitzRaw(), "proof_control_refs", "proof_evidence_refs")
    expect(verificationResultFromBlitzProof(noRefs)).toBeUndefined()

    for (const raw of [noRefs, verifiedBlitzRaw({ proof_control_refs: [], proof_evidence_refs: [] })]) {
      const finding = promoteAll(normalizeParsedFinding(raw, "sqlmap", "phase-scan"))
      // The finding stays PENDING so the report proof ledger cannot count it.
      expect(finding.verificationResult).toBeUndefined()
      expect(finding.status).toBe("PENDING")
      expect(findingHasProof(finding)).toBe(false)
      expect(goalConclusionForFinding(finding)).toBeNull()
      expect(verificationAccounting([finding])).toEqual({ attempted: 0, confirmed: 0 })
    }
  })

  test("a single evidence ref or a single control ref still proves the finding", () => {
    const evidenceOnly = verificationResultFromBlitzProof(
      verifiedBlitzRaw({ proof_control_refs: [] }),
    )
    expect(evidenceOnly).toBeDefined()
    expect(evidenceOnly!.proofStatus).toBe(ProofStatus.REPRODUCED)
    expect(evidenceOnly!.controls).toEqual([])
    expect(evidenceOnly!.evidenceRefs).toEqual(["artifacts/vr-1111/response.json"])

    const controlOnly = verificationResultFromBlitzProof(
      withoutKeys(verifiedBlitzRaw(), "proof_evidence_refs"),
    )
    expect(controlOnly).toBeDefined()
    expect(controlOnly!.controls.map((control) => control.reference)).toEqual(["control-baseline"])
    expect(controlOnly!.evidenceRefs).toBeUndefined()

    for (const raw of [
      verifiedBlitzRaw({ proof_control_refs: [] }),
      withoutKeys(verifiedBlitzRaw(), "proof_evidence_refs"),
    ]) {
      const finding = promoteAll(normalizeParsedFinding(raw, "sqlmap", "phase-scan"))
      expect(finding.verificationResult).toBeDefined()
      expect(finding.status).toBe("CONFIRMED")
      expect(findingHasProof(finding)).toBe(true)
    }
  })

  test("missing or malformed result ids do not promote a finding", () => {
    const variants: Array<Record<string, unknown>> = [
      withoutKeys(verifiedBlitzRaw(), "verification_result_id"),
      withoutKeys(verifiedBlitzRaw(), "verification_contract_id"),
      verifiedBlitzRaw({ verification_result_id: "" }),
      verifiedBlitzRaw({ verification_result_id: "vr with spaces" }),
      verifiedBlitzRaw({ verification_result_id: 42 }),
      verifiedBlitzRaw({ verification_contract_id: "x" }),
    ]

    for (const raw of variants) {
      const finding = promoteAll(normalizeParsedFinding(raw, "sqlmap", "phase-scan"))
      expect(finding.verificationResult).toBeUndefined()
      expect(finding.status).toBe("PENDING")
      expect(findingHasProof(finding)).toBe(false)
      expect(finding.confidence).toBe(Confidence.HIGH)
      expect(goalConclusionForFinding(finding)).toBeNull()
      expect(verificationAccounting([finding])).toEqual({ attempted: 0, confirmed: 0 })

      const ledger = goalLedgerForFindings([finding], { id: "goal-assessment" })
      expect(ledger.findingGoalsProven).toBe(0)
      expect(ledger.assessmentGoal.state).toBe("open")
    }

    // A field that merely says confirmed, without any proof record, is ignored.
    const bareClaim = normalizeParsedFinding(
      { title: "Claimed SQLi", severity: "HIGH", subtype: "sqli", status: "CONFIRMED", verification_status: "confirmed" },
      "sqlmap",
      "phase-scan",
    )
    expect(bareClaim.verificationResult).toBeUndefined()
    expect(bareClaim.status).toBe("PENDING")
    expect(findingHasProof(bareClaim)).toBe(false)
  })

  test("a suspected finding stays suspected", () => {
    const raw = withoutKeys(verifiedBlitzRaw({ verification_status: "suspected", claimed_verification_status: "confirmed" }), "proof_status", "verification_result_id", "verification_contract_id", "proof_evidence_refs", "proof_control_refs")
    const finding = promoteAll(normalizeParsedFinding(raw, "sqlmap", "phase-scan"))
    expect(finding.verificationResult).toBeUndefined()
    expect(finding.status).toBe("PENDING")
    expect(finding.confidence).toBe(Confidence.HIGH)
    expect(findingHasProof(finding)).toBe(false)

    // A proof-shaped status of "suspected" is not a reproduction.
    const proofSuspected = normalizeParsedFinding(
      verifiedBlitzRaw({ proof_status: "suspected" }),
      "sqlmap",
      "phase-scan",
    )
    expect(proofSuspected.verificationResult).toBeUndefined()
    expect(proofSuspected.status).toBe("PENDING")
  })

  test("a failed verification is never turned into confirmation", () => {
    for (const status of ["not_reproduced", "inconclusive", "unsupported", "blocked"]) {
      const raw = verifiedBlitzRaw({ proof_status: status, verification_status: "confirmed" })
      const finding = promoteAll(normalizeParsedFinding(raw, "sqlmap", "phase-scan"))
      expect(finding.verificationResult).toBeUndefined()
      expect(finding.status).toBe("PENDING")
      expect(findingHasProof(finding)).toBe(false)
      expect(goalConclusionForFinding(finding)).toBeNull()
    }

    // A record claiming reproduced while explicitly declaring a negative is contradictory.
    const contradictory = verifiedBlitzRaw({ verification_status: "rejected" })
    expect(verificationResultFromBlitzProof(contradictory)).toBeUndefined()
  })

  test("malformed or contradictory proof metadata is rejected", () => {
    const malformed: Array<Record<string, unknown>> = [
      verifiedBlitzRaw({ real_http: false }),
      verifiedBlitzRaw({ real_http: "true" }),
      verifiedBlitzRaw({ proof_evidence_refs: "artifacts/vr-1111/response.json" }),
      verifiedBlitzRaw({ proof_evidence_refs: [123] }),
      verifiedBlitzRaw({ proof_control_refs: [""] }),
      verifiedBlitzRaw({ verification_timestamp: "not-a-timestamp" }),
      verifiedBlitzRaw({ verification_contract_version: { major: 1 } }),
      verifiedBlitzRaw({ verifier_id: 7 }),
      verifiedBlitzRaw({ proof_status: "reproduced", verification_status: "failed" }),
    ]
    for (const raw of malformed) {
      expect(verificationResultFromBlitzProof(raw)).toBeUndefined()
    }
  })

  test("closed dispositions are not reopened by valid proof", () => {
    const rejected = normalizeParsedFinding(
      verifiedBlitzRaw({ status: "REJECTED" }),
      "sqlmap",
      "phase-scan",
    )
    expect(rejected.status).toBe("REJECTED")
    expect(rejected.verificationResult?.verificationResultId).toBe("vr-1111")
    expect(findingHasProof(rejected)).toBe(true)
    expect(goalConclusionForFinding(rejected)).toBeNull()
    expect(verificationAccounting([rejected])).toEqual({ attempted: 1, confirmed: 0 })
    expect(promoteAll(rejected).confidence).toBe(Confidence.HIGH)
  })

  test("non-Blitz findings keep their existing normalization behavior", () => {
    const scannerRaw = {
      title: "Missing CSP header",
      severity: "MEDIUM",
      confidence: 0.95,
      tool: "web_scanner",
      evidence: {
        message: "No Content-Security-Policy header found",
        http_response: {
          url: "https://example.org/",
          status_code: 200,
          headers: { server: "cloudflare" },
          body_bytes: 5,
        },
      },
      // Model-shaped camelCase proof claims are not trusted.
      verificationResult: {
        passed: true,
        proofStatus: "reproduced",
        controls: [{ kind: "x", description: "x" }],
      },
      verification_status: "confirmed",
    }
    const finding = promoteAll(normalizeParsedFinding(scannerRaw, "web_scanner", "phase-recon"))
    expect(finding.verificationResult).toBeUndefined()
    expect(finding.status).toBe("PENDING")
    expect(finding.confidence).toBe(Confidence.HIGH)
    expect(finding.responseEvidence?.url).toBe("https://example.org/")
    expect(finding.responseEvidence?.statusCode).toBe(200)
    expect(finding.evidence as unknown).toEqual(scannerRaw.evidence)
    expect(finding.tool).toBe("web_scanner")

    const rejected = normalizeParsedFinding(
      { title: "False positive", severity: "LOW", status: "REJECTED" },
      "nuclei",
      "phase-scan",
    )
    expect(rejected.status).toBe("REJECTED")
  })

  test("mergeFinding keeps verified proof when a duplicate is already present", () => {
    const pending = normalizeParsedFinding(
      withoutKeys(verifiedBlitzRaw({ id: "pending-1" }), "proof_status", "verification_result_id", "verification_contract_id", "proof_evidence_refs", "proof_control_refs", "verification_status"),
      "sqlmap",
      "phase-recon",
    )
    const verified = promoteAll(normalizeParsedFinding(verifiedBlitzRaw({ id: "verified-1" }), "sqlmap", "phase-scan"))
    const findings = [pending]

    expect(mergeFinding(findings, verified)).toBe(false)
    expect(findings).toHaveLength(1)
    expect(findings[0]!.verificationResult?.verificationResultId).toBe("vr-1111")
    expect(findings[0]!.status).toBe("CONFIRMED")
    expect(findings[0]!.confidence).toBe(Confidence.CONFIRMED)
    expect(findingHasProof(findings[0]!)).toBe(true)

    const closed = normalizeParsedFinding(
      verifiedBlitzRaw({ status: "REJECTED" }),
      "sqlmap",
      "phase-recon",
    )
    const closedList = [closed]
    mergeFinding(closedList, verified)
    expect(closedList[0]!.status).toBe("REJECTED")
  })
})
