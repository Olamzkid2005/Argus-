import { describe, expect, test } from "bun:test"
import { selectSchedulableTasks } from "@argus/orchestration/scheduler"
import type { AssessmentTask } from "@argus/orchestration/types"

const base = (overrides: Partial<AssessmentTask> & { taskId: string }): AssessmentTask => ({
  engagementId: "ENG-1",
  objective: overrides.taskId,
  source: "discovery",
  status: "READY",
  dependencies: [],
  priority: 0,
  attemptCount: 0,
  evidenceReferences: [],
  dedupKey: `key:${overrides.taskId}`,
  createdAt: "2026-12-25T10:00:00.000Z",
  updatedAt: "2026-12-25T10:00:00.000Z",
  ...overrides,
})

describe("dependency-aware scheduling (Test 2.1)", () => {
  test("a dependent task cannot run before its dependency completed, independent work stays eligible", () => {
    const a = base({ taskId: "A", status: "PENDING" })
    const b = base({ taskId: "B", status: "PENDING", dependencies: ["A"] })
    const c = base({ taskId: "C", status: "PENDING" })
    const decision = selectSchedulableTasks([a, b, c], { concurrencyLimit: 5 })
    expect(decision.eligible.map((t) => t.taskId)).toEqual(["A", "C"])
    expect(decision.blocked.find((b) => b.taskId === "B")?.reason).toContain("waiting on dependency A")

    const after = selectSchedulableTasks(
      [{ ...a, status: "COMPLETED" }, b, c],
      { concurrencyLimit: 5 },
    )
    expect(after.eligible.map((t) => t.taskId)).toEqual(["B", "C"])
  })

  test("a dependency that failed or was skipped keeps dependants blocked", () => {
    const a = base({ taskId: "A", status: "SKIPPED" })
    const b = base({ taskId: "B", status: "READY", dependencies: ["A"] })
    const decision = selectSchedulableTasks([a, b], { concurrencyLimit: 2 })
    expect(decision.eligible).toEqual([])
    expect(decision.blocked.find((x) => x.taskId === "B")?.reason).toContain("ended SKIPPED")
  })

  test("a missing dependency is never schedulable", () => {
    const b = base({ taskId: "B", status: "PENDING", dependencies: ["ghost"] })
    const decision = selectSchedulableTasks([b], { concurrencyLimit: 2 })
    expect(decision.eligible).toEqual([])
    expect(decision.blocked[0].reason).toContain("missing dependency ghost")
  })
})

describe("concurrency and budget bounds (Test 2.2, 2.4)", () => {
  test("active executions never exceed the configured concurrency limit", () => {
    const tasks = [
      base({ taskId: "T1", createdAt: "2026-12-25T10:00:01.000Z" }),
      base({ taskId: "T2", createdAt: "2026-12-25T10:00:02.000Z" }),
      base({ taskId: "T3", createdAt: "2026-12-25T10:00:03.000Z" }),
    ]
    const decision = selectSchedulableTasks(tasks, { concurrencyLimit: 2, now: Date.parse("2026-12-25T10:00:10.000Z") })
    expect(decision.eligible.map((t) => t.taskId)).toEqual(["T1", "T2"])
    expect(decision.stoppedReason).toContain("concurrency limit")

    // Two already RUNNING leaves no slot at limit 2.
    const busy = selectSchedulableTasks(
      [
        base({ taskId: "R1", status: "RUNNING" }),
        base({ taskId: "R2", status: "RUNNING" }),
        base({ taskId: "T3" }),
      ],
      { concurrencyLimit: 2 },
    )
    expect(busy.eligible).toEqual([])
  })

  test("budget exhaustion refuses additional scheduling", () => {
    const tasks = [
      base({ taskId: "T1", createdAt: "2026-12-25T10:00:01.000Z" }),
      base({ taskId: "T2", createdAt: "2026-12-25T10:00:02.000Z" }),
      base({ taskId: "T3", createdAt: "2026-12-25T10:00:03.000Z" }),
    ]
    const partial = selectSchedulableTasks(tasks, { concurrencyLimit: 5, budgetRemaining: 2 })
    expect(partial.eligible.map((t) => t.taskId)).toEqual(["T1", "T2"])
    const none = selectSchedulableTasks(tasks, { concurrencyLimit: 5, budgetRemaining: 0 })
    expect(none.eligible).toEqual([])
    expect(none.stoppedReason).toContain("budget exhausted")
  })

  test("unavailable capabilities block a task instead of dispatching it", () => {
    const task = base({ taskId: "T1", capabilities: ["sql_injection"] })
    const decision = selectSchedulableTasks([task], {
      concurrencyLimit: 2,
      unavailableCapabilities: ["sql_injection"],
    })
    expect(decision.eligible).toEqual([])
    expect(decision.blocked[0].reason).toContain("capability unavailable")
  })
})

describe("priority and starvation protection", () => {
  test("higher priority runs first and an old low-priority task gets a boost", () => {
    const now = Date.parse("2026-12-25T12:00:00.000Z")
    const old = base({ taskId: "OLD", priority: 0, createdAt: "2026-12-25T10:00:00.000Z" })
    const freshHigh = base({ taskId: "HIGH", priority: 1, createdAt: "2026-12-25T11:59:00.000Z" })
    const boost = selectSchedulableTasks([old, freshHigh], {
      concurrencyLimit: 1,
      starvationAfterMs: 60 * 60 * 1000,
      now,
    })
    // Both effective priority 1; the older task wins the tie.
    expect(boost.eligible.map((t) => t.taskId)).toEqual(["OLD"])

    const noBoost = selectSchedulableTasks([old, freshHigh], { concurrencyLimit: 1, now })
    expect(noBoost.eligible.map((t) => t.taskId)).toEqual(["HIGH"])
  })

  test("completed tasks are never scheduled again", () => {
    const done = base({ taskId: "DONE", status: "COMPLETED" })
    const decision = selectSchedulableTasks([done], { concurrencyLimit: 3 })
    expect(decision.eligible).toEqual([])
  })
})
