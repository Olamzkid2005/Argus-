import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { EngagementStore } from "@argus/engagement/store"
import type { PhaseRecord } from "@argus/engagement/types"

let dir: string

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "argus-orch-lifecycle-"))
})
afterAll(() => {
  try { rmSync(dir, { recursive: true, force: true }) } catch { /* best effort */ }
})

function store(name: string): EngagementStore {
  return new EngagementStore(join(dir, `${name}.db`))
}

function phase(engagementId: string, id: string, status: PhaseRecord["status"]): PhaseRecord {
  return {
    id,
    engagementId,
    name: id,
    status,
    capabilities: [],
    executionMode: "sequential",
    replanCycle: false,
  }
}

describe("store-enforced engagement lifecycle (Test 1.1, 1.2, 1.3)", () => {
  test("valid transitions persist and are recorded in the transition history", () => {
    const s = store("valid")
    const eng = s.createEngagement("https://example.com", "assessment")
    s.updateStatus(eng.id, "RUNNING")
    s.updateStatus(eng.id, "PARTIAL")
    s.updateStatus(eng.id, "RUNNING")
    s.updateStatus(eng.id, "COMPLETED")

    expect(s.getEngagement(eng.id)!.status).toBe("COMPLETED")
    const history = s
      .getAuditLog(eng.id)
      .filter((entry) => entry.eventType === "STATUS_TRANSITION")
      .reverse()
    expect(history.map((entry) => entry.message)).toEqual([
      "CREATED -> RUNNING",
      "RUNNING -> PARTIAL",
      "PARTIAL -> RUNNING",
      "RUNNING -> COMPLETED",
    ])
    s.close()
  })

  test("invalid transitions are rejected without changing stored state", () => {
    const s = store("invalid")
    const eng = s.createEngagement("https://example.com", "assessment")
    s.updateStatus(eng.id, "RUNNING")
    s.updateStatus(eng.id, "PAUSED")
    expect(() => s.updateStatus(eng.id, "COMPLETED")).toThrow(/invalid engagement transition PAUSED -> COMPLETED/)
    expect(s.getEngagement(eng.id)!.status).toBe("PAUSED")
    s.close()
  })

  test("terminal engagement rejects new work and status changes", () => {
    const s = store("terminal")
    const eng = s.createEngagement("https://example.com", "assessment")
    s.updateStatus(eng.id, "RUNNING")
    s.updateStatus(eng.id, "COMPLETED")
    expect(() => s.updateStatus(eng.id, "RUNNING")).toThrow(/invalid engagement transition COMPLETED -> RUNNING/)
    expect(() => s.updateStatus(eng.id, "PARTIAL")).toThrow(/invalid engagement transition COMPLETED -> PARTIAL/)
    expect(s.getEngagement(eng.id)!.status).toBe("COMPLETED")
    // A late failure may correct the outcome to FAILED, but FAILED stays closed.
    s.updateStatus(eng.id, "FAILED")
    expect(s.getEngagement(eng.id)!.status).toBe("FAILED")
    expect(() => s.updateStatus(eng.id, "RUNNING")).toThrow(/invalid engagement transition FAILED -> RUNNING/)
    s.close()
  })

  test("concurrent stale writes cannot silently overwrite a newer status", () => {
    const s = store("optimistic")
    const eng = s.createEngagement("https://example.com", "assessment")
    const first = s.getEngagement(eng.id)!
    const second = s.getEngagement(eng.id)!
    s.saveEngagement({ ...first, status: "PAUSED" })
    expect(() => s.saveEngagement({ ...second, status: "FAILED" })).toThrow(/Optimistic lock conflict/)
    s.close()
  })
})

describe("store-enforced phase lifecycle (Test 1.2, 1.4)", () => {
  test("a skipped phase cannot become completed", () => {
    const s = store("phase-skip")
    const eng = s.createEngagement("https://example.com", "assessment")
    s.savePhase(eng.id, phase(eng.id, "p1", "PENDING"))
    s.savePhase(eng.id, phase(eng.id, "p1", "SKIPPED"))
    expect(() => s.savePhase(eng.id, phase(eng.id, "p1", "COMPLETED"))).toThrow(/invalid phase transition SKIPPED -> COMPLETED/)
    expect(s.getPhases(eng.id)[0].status).toBe("SKIPPED")
    s.close()
  })

  test("a failed phase cannot become completed without explicit recovery", () => {
    const s = store("phase-fail")
    const eng = s.createEngagement("https://example.com", "assessment")
    s.savePhase(eng.id, phase(eng.id, "p1", "PENDING"))
    s.savePhase(eng.id, phase(eng.id, "p1", "FAILED"))
    expect(() => s.savePhase(eng.id, phase(eng.id, "p1", "COMPLETED"))).toThrow(/invalid phase transition FAILED -> COMPLETED/)
    s.savePhase(eng.id, phase(eng.id, "p1", "RUNNING"), {
      allowReexecution: true,
      reason: "resume retry after failure",
    })
    s.savePhase(eng.id, phase(eng.id, "p1", "COMPLETED"))
    expect(s.getPhases(eng.id)[0].status).toBe("COMPLETED")
    s.close()
  })

  test("phase completion reflects required work: one incomplete phase keeps the phase set incomplete", () => {
    const s = store("phase-integrity")
    const eng = s.createEngagement("https://example.com", "assessment")
    s.savePhases(eng.id, [
      phase(eng.id, "p1", "PENDING"),
      phase(eng.id, "p2", "PENDING"),
    ])
    s.savePhase(eng.id, phase(eng.id, "p1", "COMPLETED"))
    const phases = s.getPhases(eng.id)
    const incomplete = phases.filter((p) => p.status !== "COMPLETED")
    expect(incomplete.map((p) => p.id)).toEqual(["p2"])
    s.close()
  })
})
