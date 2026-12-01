import { describe, expect, test } from "bun:test"
import { reconcileFindings } from "@argus/engagement/reconciliation"
import { Confidence, Severity } from "@argus/planner/types"
import type { EvidencePackage } from "@argus/shared/types"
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
    url: "http://lab.local/search",
    phase: "scan",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    ...overrides,
  }
}

function evidencePackage(): EvidencePackage[] {
  return [
    {
      packageId: "pkg-1",
      findingId: "f-1",
      artifacts: [{ path: "evidence/xss.png", type: "screenshot" as never }],
      packageHash: "hash",
      createdAt: new Date().toISOString(),
    } as EvidencePackage,
  ]
}

describe("audit bundle reconciliation is measured, not asserted", () => {
  test("matching identities on both sides are consistent", () => {
    // Different ids, same finding: identity is what was found, not the id.
    const r = reconcileFindings([finding({ id: "run-1" })], [finding({ id: "db-9" })])
    expect(r.reported).toBe(1)
    expect(r.persisted).toBe(1)
    expect(r.matched).toBe(1)
    expect(r.consistent).toBe(true)
  })

  test("a finding reported but never stored is named, not counted as reconciled", () => {
    const r = reconcileFindings([finding()], [])
    expect(r.consistent).toBe(false)
    expect(r.missingFromDatabase).toHaveLength(1)
    expect(r.missingFromDatabase[0].identity).toContain("Reflected XSS in search")
  })

  test("a stored finding the run never reported is surfaced", () => {
    const r = reconcileFindings([], [finding({ title: "SQL injection in /login" })])
    expect(r.consistent).toBe(false)
    expect(r.unexpectedInDatabase).toHaveLength(1)
  })

  test("a confidence downgrade between run and store is a mismatch", () => {
    const r = reconcileFindings(
      [finding({ confidence: Confidence.CONFIRMED })],
      [finding({ confidence: Confidence.HIGH })],
    )
    expect(r.consistent).toBe(false)
    expect(r.confidenceMismatches).toHaveLength(1)
  })

  test("evidence lost between run and store is a mismatch", () => {
    const r = reconcileFindings([finding({ evidence: evidencePackage() })], [finding()])
    expect(r.consistent).toBe(false)
    expect(r.evidenceMismatches).toHaveLength(1)
  })

  test("duplicate accumulations collapse to one identity before comparing", () => {
    const r = reconcileFindings(
      [finding({ id: "a", severity: Severity.MEDIUM }), finding({ id: "b", severity: Severity.HIGH })],
      [finding({ id: "db" })],
    )
    expect(r.reported).toBe(1)
    expect(r.consistent).toBe(true)
  })

  test("an empty run against an empty store is consistent", () => {
    const r = reconcileFindings([], [])
    expect(r).toMatchObject({ reported: 0, persisted: 0, matched: 0, consistent: true })
  })
})
