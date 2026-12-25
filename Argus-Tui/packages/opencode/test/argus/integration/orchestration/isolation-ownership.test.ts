import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "fs"
import { join, resolve } from "path"
import { tmpdir } from "os"
import { spawn } from "child_process"
import { EngagementStore } from "@argus/engagement/store"
import type { AssessmentTask } from "@argus/orchestration/types"
import { WorkflowRunner } from "@argus/workflow-runner"
import { resumeCommand } from "@argus/commands/resume"
import { buildCheckpoint } from "@argus/engagement/checkpoint"

let dir: string
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "argus-orch-isolation-"))
})
afterAll(() => {
  try { rmSync(dir, { recursive: true, force: true }) } catch { /* best effort */ }
})

function task(engagementId: string, id: string, overrides: Partial<AssessmentTask> = {}): AssessmentTask {
  const now = "2026-12-25T10:00:00.000Z"
  return {
    taskId: id,
    engagementId,
    objective: `objective ${id}`,
    source: "discovery",
    status: "PENDING",
    dependencies: [],
    priority: 0,
    attemptCount: 0,
    evidenceReferences: [],
    dedupKey: `dedup:${id}`,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  }
}

function checkpointFor(eng: { id: string; target: string; workflow: string; workflowVersion: number; createdAt: string }) {
  return buildCheckpoint({
    engagement: {
      id: eng.id,
      target: eng.target,
      workflow: eng.workflow,
      workflowVersion: eng.workflowVersion,
      status: "INTERRUPTED",
      schemaVersion: 1,
      storageVersion: 2,
      version: 1,
      createdAt: eng.createdAt,
      updatedAt: eng.createdAt,
    },
    plan: { workflow: eng.workflow, phases: [], errorRecovery: {}, planCreatedAt: eng.createdAt },
    phases: [],
    scope: [eng.target],
    budgetUsage: {
      llmCalls: 0, llmFailures: 0, inputTokens: 0, outputTokens: 0,
      costUsd: 0, costKnown: true, toolCalls: 0, requestCount: 0,
    },
    startedAt: "2026-12-25T10:00:01.000Z",
  })
}

describe("concurrent engagement isolation (Test 8.1 - 8.4)", () => {
  test("two engagements keep separate tasks, executions and checkpoints", async () => {
    const store = new EngagementStore(join(dir, "iso.db"))
    const a = store.createEngagement("https://a.example", "assessment")
    const b = store.createEngagement("https://b.example", "assessment")
    store.updateStatus(a.id, "RUNNING")
    store.updateStatus(b.id, "RUNNING")

    await Promise.all([
      (async () => {
        store.saveTask(task(a.id, "TA"))
        store.saveCheckpoint(checkpointFor(a))
      })(),
      (async () => {
        store.saveTask(task(b.id, "TB"))
        store.saveCheckpoint(checkpointFor(b))
      })(),
    ])

    expect(store.listTasks(a.id).map((t) => t.taskId)).toEqual(["TA"])
    expect(store.listTasks(b.id).map((t) => t.taskId)).toEqual(["TB"])
    expect(store.getLatestCheckpoint(a.id)!.engagementId).toBe(a.id)
    expect(store.getLatestCheckpoint(b.id)!.engagementId).toBe(b.id)
    expect(store.getTask(b.id, "TA")).toBeNull()
    store.close()
  })

  test("cancelling or failing one engagement's task does not affect the other", async () => {
    const store = new EngagementStore(join(dir, "independent.db"))
    const a = store.createEngagement("https://a.example", "assessment")
    const b = store.createEngagement("https://b.example", "assessment")
    store.saveTask(task(a.id, "TA"))
    store.saveTask(task(b.id, "TB"))

    await Promise.all([
      (async () => {
        store.transitionTask(a.id, "TA", "CANCELLED")
      })(),
      (async () => {
        store.transitionTask(b.id, "TB", "READY")
        store.transitionTask(b.id, "TB", "RUNNING")
        store.transitionTask(b.id, "TB", "COMPLETED")
      })(),
    ])

    expect(store.getTask(a.id, "TA")!.status).toBe("CANCELLED")
    expect(store.getTask(b.id, "TB")!.status).toBe("COMPLETED")
    store.close()
  })
})

describe("execution ownership leases (Test 6.5)", () => {
  test("a competing owner cannot claim an engagement already owned", () => {
    const dbPath = join(dir, "owner.db")
    const first = new EngagementStore(dbPath)
    const second = new EngagementStore(dbPath)
    const eng = first.createEngagement("https://target.example", "assessment")

    const a = first.claimEngagementOwner(eng.id, "owner-a")
    expect(a.acquired).toBe(true)
    const b = second.claimEngagementOwner(eng.id, "owner-b")
    expect(b.acquired).toBe(false)
    expect(b.owner?.ownerId).toBe("owner-a")
    expect(second.getEngagementOwner(eng.id)?.ownerId).toBe("owner-a")

    expect(second.releaseEngagementOwner(eng.id, "owner-b")).toBe(false)
    expect(first.releaseEngagementOwner(eng.id, "owner-a")).toBe(true)
    expect(second.claimEngagementOwner(eng.id, "owner-b").acquired).toBe(true)
    first.close()
    second.close()
  })

  test("lease renewal keeps ownership and a stale fencing token cannot renew after takeover", async () => {
    const store = new EngagementStore(join(dir, "renew.db"))
    const eng = store.createEngagement("https://target.example", "assessment")
    const first = store.claimEngagementOwner(eng.id, "owner-a", 1000)
    expect(first.acquired).toBe(true)
    const token = first.owner!.fencingToken!
    expect(token).toBeGreaterThan(0)
    // Refresh extends the lease beyond its original expiry.
    expect(store.renewEngagementOwner(eng.id, "owner-a", token, 60_000).renewed).toBe(true)
    await new Promise((r) => setTimeout(r, 1100))
    expect(store.getEngagementOwner(eng.id)?.ownerId).toBe("owner-a")
    // Force expiry by short replacement, then a new owner takes over with a higher token.
    expect(store.renewEngagementOwner(eng.id, "owner-a", token + 99, 60_000).renewed).toBe(false)
    store.releaseEngagementOwner(eng.id, "owner-a")
    const second = store.claimEngagementOwner(eng.id, "owner-b", 60_000)
    expect(second.acquired).toBe(true)
    expect(second.owner!.fencingToken!).toBeGreaterThan(token)
    expect(store.renewEngagementOwner(eng.id, "owner-a", token, 60_000).renewed).toBe(false)
    store.close()
  })

  test("an expired lease can be taken over by a new owner", async () => {
    const store = new EngagementStore(join(dir, "lease.db"))
    const eng = store.createEngagement("https://target.example", "assessment")
    expect(store.claimEngagementOwner(eng.id, "owner-a", 1000).acquired).toBe(true)
    expect(store.claimEngagementOwner(eng.id, "owner-b", 1000).acquired).toBe(false)
    await new Promise((r) => setTimeout(r, 1100))
    expect(store.claimEngagementOwner(eng.id, "owner-b", 1000).acquired).toBe(true)
    store.close()
  })

  test("two real processes racing to own one engagement: exactly one wins", async () => {
    const dbPath = join(dir, "race.db")
    const store = new EngagementStore(dbPath)
    const eng = store.createEngagement("https://target.example", "assessment")
    store.close()

    const storePath = resolve(import.meta.dir, "../../../../src/argus/engagement/store.ts")
    const script = `
      import { EngagementStore } from ${JSON.stringify(storePath)}
      const s = new EngagementStore(${JSON.stringify(dbPath)})
      const r = s.claimEngagementOwner(${JSON.stringify(eng.id)}, "child-" + process.pid)
      process.stdout.write("RESULT:" + JSON.stringify({ acquired: r.acquired, owner: r.owner?.ownerId ?? null }) + "\\n")
      s.close()
      // Stay alive briefly so the lease holder is a live process while the
      // other racer checks ownership; a dead pid is reclaimable by design.
      setTimeout(() => process.exit(0), 1500)
    `
    const runChild = () =>
      new Promise<string>((resolvePromise, reject) => {
        const child = spawn(process.execPath, ["-e", script], { stdio: ["ignore", "pipe", "pipe"] })
        let out = ""
        let err = ""
        child.stdout.on("data", (chunk) => { out += chunk.toString() })
        child.stderr.on("data", (chunk) => { err += chunk.toString() })
        child.on("error", reject)
        child.on("exit", (code) => {
          if (code !== 0) reject(new Error(`child exited ${code}: ${err}`))
          else resolvePromise(out)
        })
      })

    const outputs = await Promise.all([runChild(), runChild()])
    const results = outputs
      .flatMap((out) => out.split("\n"))
      .filter((line) => line.startsWith("RESULT:"))
      .map((line) => JSON.parse(line.slice("RESULT:".length)) as { acquired: boolean; owner: string | null })
    expect(results).toHaveLength(2)
    expect(results.filter((r) => r.acquired)).toHaveLength(1)
    expect(results.filter((r) => !r.acquired)).toHaveLength(1)
  })

  test("resume is refused when another owner holds the engagement", async () => {
    const store = new EngagementStore(join(dir, "resume-owner.db"))
    const eng = store.createEngagement("https://target.example", "assessment")
    store.updateStatus(eng.id, "RUNNING")
    store.updateStatus(eng.id, "INTERRUPTED")
    store.saveCheckpoint(checkpointFor(eng))
    expect(store.claimEngagementOwner(eng.id, "other-process").acquired).toBe(true)

    const message = await resumeCommand(eng.id, { storeOverride: store })
    expect(message).toContain("already being executed by other-process")
    expect(store.getEngagement(eng.id)!.status).toBe("INTERRUPTED")
    expect(store.getAuditLog(eng.id).some((entry) => entry.eventType === "RESUME_OWNERSHIP_REFUSED")).toBe(true)
    store.close()
  })
})

describe("WorkflowRunner recommendation intake interface", () => {
  test("accepts valid work, rejects out-of-scope/cross-engagement work, and deduplicates", async () => {
    const store = new EngagementStore(join(dir, "intake.db"))
    const eng = store.createEngagement("https://target.example", "assessment")
    store.updateStatus(eng.id, "RUNNING")
    const runner = new WorkflowRunner({ store })

    const accepted = await runner.submitRecommendation(eng.id, {
      engagementId: eng.id,
      objective: "Investigate discovered /api/orders endpoint",
      source: "discovery",
      sourceId: "disc-1",
      capabilities: ["api_scanning"],
      target: "https://target.example/api/orders",
    })
    expect(accepted.accepted).toBe(true)
    expect(accepted.duplicate).toBe(false)
    expect(store.listTasks(eng.id)).toHaveLength(1)

    const duplicate = await runner.submitRecommendation(eng.id, {
      engagementId: eng.id,
      objective: "Investigate discovered /api/orders endpoint",
      source: "discovery",
      sourceId: "disc-1",
    })
    expect(duplicate.accepted).toBe(true)
    expect(duplicate.duplicate).toBe(true)
    expect(store.listTasks(eng.id)).toHaveLength(1)

    const outOfScope = await runner.submitRecommendation(eng.id, {
      engagementId: eng.id,
      objective: "Scan another host",
      source: "discovery",
      sourceId: "disc-2",
      target: "https://other.example/",
    })
    expect(outOfScope.accepted).toBe(false)
    expect(outOfScope.code).toBe("out_of_scope")

    const wrongEngagement = await runner.submitRecommendation(eng.id, {
      engagementId: "ENG-OTHER",
      objective: "Cross engagement work",
      source: "spec",
    })
    expect(wrongEngagement.accepted).toBe(false)
    expect(wrongEngagement.code).toBe("cross_engagement")
    expect(store.listTasks("ENG-OTHER")).toHaveLength(0)
    expect(store.listTasks(eng.id)).toHaveLength(1)

    store.updateStatus(eng.id, "COMPLETED")
    const terminal = await runner.submitRecommendation(eng.id, {
      engagementId: eng.id,
      objective: "New work after completion",
      source: "operator",
    })
    expect(terminal.accepted).toBe(false)
    expect(terminal.code).toBe("terminal_engagement")
    store.close()
  })

  test("LLM-shaped recommendations with executable fields are rejected", async () => {
    const store = new EngagementStore(join(dir, "intake-forbidden.db"))
    const eng = store.createEngagement("https://target.example", "assessment")
    const runner = new WorkflowRunner({ store })
    const result = await runner.submitRecommendation(eng.id, {
      engagementId: eng.id,
      objective: "Run command",
      source: "discovery",
      command: "curl http://target.example",
    } as never)
    expect(result.accepted).toBe(false)
    expect(result.code).toBe("forbidden_field")
    expect(store.listTasks(eng.id)).toHaveLength(0)
    store.close()
  })
})
