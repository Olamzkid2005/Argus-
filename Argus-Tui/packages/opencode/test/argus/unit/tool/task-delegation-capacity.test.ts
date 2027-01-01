/**
 * R1 — local (unbound-session) delegation capacity reclaim.
 *
 * The engagement-bound path is enforced atomically by the Python
 * DelegationAuthority (see tests/test_delegation_capacity_reclaim.py). The
 * unbound local path counts session children in task.ts. Terminal children
 * (cancelled/completed/failed) must not consume a slot, so the guard filters
 * by the child's background job status.
 */
import { describe, expect, test } from "bun:test"
import { isTerminalChildJobStatus } from "../../../../src/tool/task"

describe("R1 local delegation capacity", () => {
  test("terminal child job statuses release a slot", () => {
    expect(isTerminalChildJobStatus("completed")).toBe(true)
    expect(isTerminalChildJobStatus("error")).toBe(true)
    expect(isTerminalChildJobStatus("cancelled")).toBe(true)
    expect(isTerminalChildJobStatus("persistence_failed")).toBe(true)
  })

  test("running and unknown statuses keep the slot (fail-closed)", () => {
    expect(isTerminalChildJobStatus("running")).toBe(false)
    expect(isTerminalChildJobStatus(undefined)).toBe(false)
    expect(isTerminalChildJobStatus("")).toBe(false)
  })

  test("cancelling one of two full-capacity children restores one slot", () => {
    const children = [
      { id: "c1", status: "cancelled" as const },
      { id: "c2", status: "running" as const },
    ]
    const active = children.filter((child) => !isTerminalChildJobStatus(child.status))
    expect(active.map((c) => c.id)).toEqual(["c2"])
  })

  test("cancelling all children restores full capacity", () => {
    const children = [
      { id: "c1", status: "cancelled" as const },
      { id: "c2", status: "completed" as const },
      { id: "c3", status: "error" as const },
    ]
    const active = children.filter((child) => !isTerminalChildJobStatus(child.status))
    expect(active).toHaveLength(0)
  })
})
