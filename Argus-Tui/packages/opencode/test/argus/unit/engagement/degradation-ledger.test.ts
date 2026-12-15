/**
 * Phase 12.3 — durable structured degradation ledger semantics.
 */
import { describe, expect, test } from "bun:test"

import {
  createDegradationEntry,
  dedupeDegradationEntries,
  restoreDegradationLedger,
} from "../../../../src/argus/engagement/degradation-ledger"
import { decideRunOutcome } from "../../../../src/argus/engagement/completion-gate"

const ENG = "ENG-ledger-unit"
const CLEAN_PHASES = [{ name: "scan", status: "COMPLETED" as const }]

describe("degradation ledger restore semantics", () => {
  test("missing checkpoint ledger is an explicit non-critical limitation, not clean", () => {
    const restored = restoreDegradationLedger(ENG, undefined)
    expect(restored).toHaveLength(1)
    expect(restored[0].category).toBe("degradation-ledger-missing")
    expect(restored[0].criticality).toBe("non-critical")
    expect(restored[0].affectsFinalConfidence).toBe(true)
    expect(restored[0].engagementId).toBe(ENG)
    expect(restored[0].reason).toContain("cannot be assumed clean")

    const outcome = decideRunOutcome({
      phaseStatuses: CLEAN_PHASES,
      findings: [],
      degradationLedger: restored,
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps.some((gap) => gap.includes("degradation-ledger-missing"))).toBe(true)
  })

  test("corrupt checkpoint ledger keeps valid entries and adds a limitation", () => {
    const valid = createDegradationEntry({
      engagementId: ENG,
      category: "tool-unavailable",
      reason: "nmap not found",
      createdAt: "2026-12-15T10:00:00.000Z",
    })
    const restored = restoreDegradationLedger(ENG, [
      valid,
      { id: "broken", category: "bogus", reason: "x" },
      null,
    ])
    const retained = restored.find((e) => e.category === "tool-unavailable")
    const issues = restored.filter((e) => e.category === "degradation-ledger-corrupt")
    expect(retained?.reason).toBe("nmap not found")
    expect(issues).toHaveLength(1)
    expect(issues[0].criticality).toBe("non-critical")
    expect(issues[0].reason).toContain("2 invalid entries were ignored")

    const outcome = decideRunOutcome({
      phaseStatuses: CLEAN_PHASES,
      findings: [],
      degradationLedger: restored,
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps.some((gap) => gap.includes("tool-unavailable: nmap not found"))).toBe(true)
    expect(outcome.gaps.some((gap) => gap.includes("degradation-ledger-corrupt"))).toBe(true)
  })

  test("non-array ledger is corrupt and never reads as clean", () => {
    const restored = restoreDegradationLedger(ENG, { unexpected: true })
    expect(restored).toHaveLength(1)
    expect(restored[0].category).toBe("degradation-ledger-corrupt")
    expect(restored[0].criticality).toBe("non-critical")
    const outcome = decideRunOutcome({
      phaseStatuses: CLEAN_PHASES,
      findings: [],
      degradationLedger: restored,
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
  })

  test("dedupe uses stable ids and preserves criticality without downgrade or escalation", () => {
    const capability = createDegradationEntry({
      engagementId: ENG,
      category: "capability-missing",
      reason: "code_analysis (no installed tool for code_analysis)",
      createdAt: "2026-12-15T10:00:00.000Z",
    })
    const duplicate = { ...capability, createdAt: "2026-12-15T11:00:00.000Z" }
    expect(dedupeDegradationEntries([capability, duplicate])).toHaveLength(1)
    expect(dedupeDegradationEntries([capability, duplicate])[0].createdAt).toBe(
      "2026-12-15T10:00:00.000Z",
    )

    // A corrupted stored entry that claims a critical classification must not
    // downgrade or escalate the canonical category; restore keeps canonical
    // classification and records an explicit corrupt-ledger issue.
    const storedCritical = createDegradationEntry({
      engagementId: ENG,
      category: "verification",
      reason: "verifier failed",
      createdAt: "2026-12-15T10:00:00.000Z",
    })
    const forgedDowngrade = { ...storedCritical, criticality: "non-critical" }
    const restoredCritical = restoreDegradationLedger(ENG, [forgedDowngrade])
    const verification = restoredCritical.find((e) => e.category === "verification")
    expect(verification?.criticality).toBe("critical")
    expect(verification?.affectsFinalConfidence).toBe(true)
    expect(restoredCritical.some((e) => e.category === "degradation-ledger-corrupt")).toBe(true)

    const outcomeCritical = decideRunOutcome({
      phaseStatuses: CLEAN_PHASES,
      findings: [],
      degradationLedger: restoredCritical,
    })
    expect(outcomeCritical.status).toBe("DEGRADED")
    expect(outcomeCritical.gaps.some((gap) => gap.includes("verification: verifier failed"))).toBe(true)

    const forgedEscalation = { ...capability, criticality: "critical" }
    const restoredCapability = restoreDegradationLedger(ENG, [forgedEscalation])
    const kept = restoredCapability.find((e) => e.category === "capability-missing")
    expect(kept?.criticality).toBe("non-critical")
    expect(kept?.affectsFinalConfidence).toBe(true)
    expect(
      restoredCapability.some((e) => e.category === "degradation-ledger-corrupt"),
    ).toBe(true)
    const outcomeCapability = decideRunOutcome({
      phaseStatuses: CLEAN_PHASES,
      findings: [],
      degradationLedger: restoredCapability,
    })
    expect(outcomeCapability.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcomeCapability.reasons).toEqual(["explicit limitations recorded"])
  })

  test("restore preserves original reasons and adds new entries without losing old history", () => {
    const verification = createDegradationEntry({
      engagementId: ENG,
      category: "verification",
      reason: "managed browser unavailable: launch failed",
      phase: "scan",
      createdAt: "2026-12-15T10:00:00.000Z",
    })
    const restored = restoreDegradationLedger(ENG, [verification, verification])
    expect(restored).toHaveLength(1)
    expect(restored[0].reason).toBe("managed browser unavailable: launch failed")
    expect(restored[0].phase).toBe("scan")
    expect(restored[0].createdAt).toBe("2026-12-15T10:00:00.000Z")

    const added = createDegradationEntry({
      engagementId: ENG,
      category: "tool-unavailable",
      reason: "nmap not found",
      createdAt: "2026-12-15T10:05:00.000Z",
    })
    const merged = dedupeDegradationEntries([...restored, added])
    expect(merged).toHaveLength(2)
    expect(merged.map((e) => e.category).sort()).toEqual(["tool-unavailable", "verification"])
  })
})
