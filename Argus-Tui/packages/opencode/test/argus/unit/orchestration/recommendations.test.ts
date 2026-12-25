import { describe, expect, test } from "bun:test"
import { validateRecommendation, type TaskRecommendation } from "@argus/orchestration/recommendations"
import type { AssessmentTask } from "@argus/orchestration/types"

const context = (overrides: Partial<Parameters<typeof validateRecommendation>[1]> = {}) => ({
  engagementId: "ENG-1",
  engagementTarget: "https://target.example",
  existingTasks: [] as AssessmentTask[],
  validator: { authorizeTarget: () => ({ valid: true }) },
  ...overrides,
})

const rec = (overrides: Partial<TaskRecommendation> = {}): TaskRecommendation => ({
  engagementId: "ENG-1",
  objective: "Investigate discovered /api/orders endpoint",
  source: "discovery",
  capabilities: ["api_scanning"],
  ...overrides,
})

describe("dynamic recommendation intake (Test 3.1 - 3.4)", () => {
  test("valid in-scope discovery recommendation becomes a pending persisted-shape task", () => {
    const result = validateRecommendation(rec({ sourceId: "disc-1" }), context())
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.duplicate).toBe(false)
    expect(result.task.status).toBe("PENDING")
    expect(result.task.engagementId).toBe("ENG-1")
    expect(result.task.source).toBe("discovery")
    expect(result.task.objective).toContain("/api/orders")
    expect(result.task.dedupKey).toBe("discovery:disc-1")
  })

  test("out-of-scope target is rejected before any task exists", () => {
    const result = validateRecommendation(rec({ target: "https://evil.example/api" }), context())
    expect(result.ok).toBe(false)
    if (result.ok) return
    expect(result.code).toBe("out_of_scope")

    const denied = validateRecommendation(rec({ target: "https://target.example/api" }), context({
      validator: { authorizeTarget: () => ({ valid: false, message: "blocked_target" }) },
    }))
    expect(denied.ok).toBe(false)
    if (!denied.ok) expect(denied.code).toBe("out_of_scope")
  })

  test("cross-engagement recommendation is rejected", () => {
    const result = validateRecommendation(rec({ engagementId: "ENG-2" }), context())
    expect(result.ok).toBe(false)
    if (result.ok) return
    expect(result.code).toBe("cross_engagement")
  })

  test("a recommendation cannot carry direct execution instructions", () => {
    for (const field of ["command", "tool", "args", "execute", "approved"]) {
      const payload = { ...rec(), [field]: "nmap -sV" } as unknown as TaskRecommendation
      const result = validateRecommendation(payload, context())
      expect(result.ok).toBe(false)
      if (!result.ok) expect(result.code).toBe("forbidden_field")
    }
    const badSource = validateRecommendation(rec({ source: "llm" }), context())
    expect(badSource.ok).toBe(false)
    if (!badSource.ok) expect(badSource.code).toBe("invalid_source")
  })

  test("duplicate recommendations do not create duplicate tasks", () => {
    const first = validateRecommendation(rec({ sourceId: "disc-1" }), context())
    expect(first.ok).toBe(true)
    if (!first.ok) return
    const second = validateRecommendation(
      rec({ sourceId: "disc-1" }),
      context({ existingTasks: [first.task] }),
    )
    expect(second.ok).toBe(true)
    if (!second.ok) return
    expect(second.duplicate).toBe(true)
    expect(second.task.taskId).toBe(first.task.taskId)
  })

  test("repeated recommendations for the same objective are deduplicated", () => {
    const first = validateRecommendation(rec(), context())
    expect(first.ok).toBe(true)
    if (!first.ok) return
    const repeated = validateRecommendation(
      rec({ objective: "  investigate   DISCOVERED /api/orders endpoint " }),
      context({ existingTasks: [first.task] }),
    )
    expect(repeated.ok).toBe(true)
    if (!repeated.ok) return
    expect(repeated.duplicate).toBe(true)
  })

  test("bounded generation prevents uncontrolled task creation", () => {
    const existing: AssessmentTask[] = Array.from({ length: 5 }, (_, i) => ({
      taskId: `task-${i}`,
      engagementId: "ENG-1",
      objective: `objective ${i}`,
      source: "discovery",
      status: "PENDING",
      dependencies: [],
      priority: 0,
      attemptCount: 0,
      evidenceReferences: [],
      dedupKey: `k-${i}`,
      createdAt: "2026-12-25T10:00:00.000Z",
      updatedAt: "2026-12-25T10:00:00.000Z",
    }))
    const capped = validateRecommendation(
      rec({ objective: "unique new objective", sourceId: "new" }),
      context({ existingTasks: existing, maxTasks: 5 }),
    )
    expect(capped.ok).toBe(false)
    if (!capped.ok) expect(capped.code).toBe("generation_limit")

    const perObjective = validateRecommendation(
      rec({ objective: "objective 0", sourceId: "new" }),
      context({ existingTasks: existing, maxPerObjective: 1 }),
    )
    // The objective matches an existing task, so it is handled as a duplicate.
    expect(perObjective.ok).toBe(true)
    if (perObjective.ok) expect(perObjective.duplicate).toBe(true)
  })

  test("valid target is persisted and an unknown phase association is rejected", () => {
    const accepted = validateRecommendation(rec({ target: "https://target.example/admin" }), context())
    expect(accepted.ok).toBe(true)
    if (accepted.ok) expect(accepted.task.target).toBe("https://target.example/admin")
    const orphan = validateRecommendation(rec({ phaseId: "phase-does-not-exist" }), context())
    expect(orphan.ok).toBe(false)
    if (!orphan.ok) expect(orphan.code).toBe("invalid_phase_association")
  })

  test("unknown dependencies are rejected", () => {
    const result = validateRecommendation(rec({ dependencies: ["task-missing"] }), context())
    expect(result.ok).toBe(false)
    if (!result.ok) expect(result.code).toBe("unknown_dependency")
  })
})
