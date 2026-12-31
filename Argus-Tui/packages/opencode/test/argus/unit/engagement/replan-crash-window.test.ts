import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, readFileSync, rmSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { EngagementStore } from "@argus/engagement/store"

process.env.ARGUS_ALLOW_PLAINTEXT_FALLBACK = "1"
import { buildCheckpoint } from "@argus/engagement/checkpoint"
import { scopeEntriesFor } from "@argus/browser/scope-guard"
import { StoragePaths } from "@argus/storage/paths"

/**
 * The crash window is real process death, so these tests really kill a child
 * process (`process.exit` in the fixture) immediately before an inserted replan
 * phase executes — no `finally`, no final checkpoint — then reopen the
 * engagement from storage and resume it.
 *
 * They fail if a replan decision is only durable in memory: the inserted phase
 * is missing from the checkpoint plan, or its consumed cycle is granted again.
 */

const TARGET = "https://example.com"
const FIXTURE = join(import.meta.dir, "fixtures", "replan-crash-child.ts")
const PACKAGE_ROOT = join(import.meta.dir, "../../../..")

/**
 * The post-crash stages run in genuinely new processes (`resume-final`), so this
 * file never mutates its own `process.env`: a value inherited from `.env` or the
 * developer's shell cannot be erased or masked by these tests.
 */

let workRoot: string
const cleanup: string[] = []

beforeAll(() => {
  workRoot = mkdtempSync(join(tmpdir(), "argus-replan-crash-"))
})

afterAll(() => {
  delete process.env.ARGUS_ALLOW_PLAINTEXT_FALLBACK
  for (const path of cleanup) {
    try { rmSync(path, { recursive: true, force: true }) } catch { /* best-effort */ }
  }
  try { rmSync(workRoot, { recursive: true, force: true }) } catch { /* best-effort */ }
})

function freshDbPath(name: string): string {
  return join(workRoot, `${name}.db`)
}

/** Remove the per-engagement database a test created, so runs do not accumulate. */
function forgetEngagement(engagementId: string): void {
  try {
    const path = StoragePaths.engagementDbPath(engagementId)
    cleanup.push(path, `${path}-wal`, `${path}-shm`)
  } catch {
    // Storage location unavailable — nothing to clean up.
  }
}

function runChild(
  mode: "fresh" | "resume" | "resume-final",
  dbPath: string,
  engagementId: string,
  env: Record<string, string>,
  executedOutPath?: string,
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  const args = ["run", FIXTURE, mode, dbPath, engagementId]
  if (executedOutPath) args.push(executedOutPath)
  // Async on purpose: the fixture boots the whole Argus runtime, and a
  // synchronous spawn freezes this process — every other test's timer and the
  // suite's output included — for as long as that boot takes. On a cold CI
  // runner it was measured at 120s, which made an unrelated test report a
  // 123s timeout. Awaiting the child keeps the event loop alive.
  const child = Bun.spawn([process.execPath, ...args], {
    cwd: PACKAGE_ROOT,
    env: {
      ...process.env,
      ARGUS_LLM_MAX_REPLANS: "0",
      ARGUS_SCOPE_MODE: "allowlist",
      ARGUS_ALLOWED_TARGETS: "example.com",
      ...env,
    },
    stdout: "pipe",
    stderr: "pipe",
  })
  let timedOut = false
  const killer = setTimeout(() => {
    timedOut = true
    child.kill("SIGKILL")
  }, 120_000)
  return Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ])
    .then(([stdout, stderr, status]) => {
      if (timedOut) {
        throw new Error(
          `resume fixture ${mode} was killed after 120s\nstdout:\n${stdout}\nstderr:\n${stderr}`,
        )
      }
      return { status, stdout, stderr }
    })
    .finally(() => clearTimeout(killer))
}

function expectCleanExit(child: Awaited<ReturnType<typeof runChild>>): void {
  if (child.status !== 0) {
    throw new Error(
      `resume fixture exited ${child.status}\nstdout:\n${child.stdout}\nstderr:\n${child.stderr}`,
    )
  }
}

/**
 * What the post-crash process actually executed, plus the message resume
 * returned. The message names why a resume ran nothing, which an empty list
 * alone cannot show.
 */
function resumeOutcome(path: string): { executed: string[]; result: string } {
  return JSON.parse(readFileSync(path, "utf8")) as { executed: string[]; result: string }
}

/** Fail with the resume message attached when the expected phases did not run. */
function expectExecuted(outcome: { executed: string[]; result: string }, expected: string[]): void {
  if (JSON.stringify(outcome.executed) !== JSON.stringify(expected)) {
    throw new Error(
      `resume executed ${JSON.stringify(outcome.executed)}, expected ${JSON.stringify(expected)}; ` +
        `message=${JSON.stringify(outcome.result)}`,
    )
  }
}

function expectCrashExit(child: Awaited<ReturnType<typeof runChild>>): void {
  if (child.status !== 0) {
    throw new Error(
      `crash fixture exited ${child.status} instead of dying at the inserted phase\n` +
        `stdout:\n${child.stdout}\nstderr:\n${child.stderr}`,
    )
  }
}

describe("replan crash window (hard process termination)", () => {
  test("a fresh run that dies after replanning keeps the inserted phase and the spent cycle", async () => {
    const dbPath = freshDbPath("fresh")
    const store = new EngagementStore(dbPath)
    const engagement = store.createEngagement(TARGET, "assessment")
    store.updateStatus(engagement.id, "RUNNING")
    store.close()
    forgetEngagement(engagement.id)

    const child = await runChild("fresh", dbPath, engagement.id, { ARGUS_MAX_REPLANS: "1" })
    expectCrashExit(child)

    // Reopened from storage, not from the runner's memory.
    const reopened = new EngagementStore(dbPath)
    try {
      expect(reopened.getEngagement(engagement.id)!.status).toBe("RUNNING")
      const checkpoint = reopened.getLatestCheckpoint(engagement.id)
      expect(checkpoint).not.toBeNull()
      // No finalization checkpoint: this is the state the crash left behind.
      expect(checkpoint!.completedAt).toBeUndefined()

      const inserted = checkpoint!.plan.phases.filter((phase) => phase.replanCycle)
      expect(inserted.map((phase) => phase.phaseId)).toEqual(["replan-1-manual"])
      expect(checkpoint!.replanUsage).toEqual({ rule: 1, llm: 0 })
      expect(checkpoint!.limits).toMatchObject({ maxReplans: 1, llmMaxReplans: 0 })
      expect(checkpoint!.actions.some((action) => action.id === "replan-1-manual")).toBe(true)

      // Killed as the phase started: the record must not claim it completed.
      const storedPhases = reopened.getPhases(engagement.id)
      expect(storedPhases.find((phase) => phase.id === "replan-1-manual")?.status).toBe("RUNNING")

      // A new process resumes with an environment that asks for a much larger
      // budget: the recorded limit is the approval, not the current environment.
      const executedOut = join(workRoot, "fresh-executed.json")
      const resumed = await runChild(
        "resume-final",
        dbPath,
        engagement.id,
        { ARGUS_MAX_REPLANS: "99", ARGUS_LLM_MAX_REPLANS: "99" },
        executedOut,
      )
      expectCleanExit(resumed)
      const outcome = resumeOutcome(executedOut)

      // The inserted phase survived, ran exactly once, and did not reappear.
      expectExecuted(outcome, ["replan-1-manual", "phase-2"])
      expect(
        reopened.getAuditLog(engagement.id).filter((entry) => entry.eventType === "REPLAN_INSERT"),
      ).toHaveLength(1)
      expect(reopened.getEngagement(engagement.id)!.status).toBe("COMPLETED")
      expect(reopened.getLatestCheckpoint(engagement.id)!.replanUsage).toEqual({ rule: 1, llm: 0 })
    } finally {
      reopened.close()
    }
  })

  test("a resumed run that dies after another replan keeps every inserted phase and both counters", async () => {
    const dbPath = freshDbPath("resumed")
    const store = new EngagementStore(dbPath)
    const engagement = store.createEngagement(TARGET, "assessment")
    store.updateStatus(engagement.id, "INTERRUPTED")
    forgetEngagement(engagement.id)

    // The fabricated timeline must sit in the *past*. The child process writes
    // its own crash checkpoint with the real clock, and validateCheckpoint
    // correctly refuses a checkpoint older than the run's start
    // ("checkpointAt precedes startedAt"). Anchoring startedAt one second after
    // creation put the run's start in the future on a fast runner — Linux CI
    // resumed the engagement in well under a second — so the resumed run was
    // rejected and executed nothing, while macOS took over a second to boot the
    // child and passed. Creation time is in the past by construction.
    const startedAt = new Date(Date.parse(engagement.createdAt)).toISOString()
    const plan = {
      workflow: "full_assessment",
      phases: [
        {
          phaseId: "phase-recon", name: "recon", workflowName: "full_assessment", target: TARGET,
          requiredCapabilities: [], config: {}, previousPhaseResults: [],
          toolExecution: "sequential", replanCycle: false,
        },
        {
          phaseId: "phase-sqlmap", name: "sqlmap", workflowName: "full_assessment", target: TARGET,
          requiredCapabilities: [], config: {}, previousPhaseResults: [],
          toolExecution: "sequential", replanCycle: false,
        },
      ],
      errorRecovery: {},
      planCreatedAt: "2026-11-14T10:00:00.000Z",
    }
    const phases = [
      {
        id: "phase-recon", engagementId: engagement.id, name: "recon", status: "COMPLETED" as const,
        capabilities: [], executionMode: "sequential" as const, replanCycle: false,
        startedAt, completedAt: new Date(Date.parse(startedAt) + 1).toISOString(),
      },
      {
        id: "phase-sqlmap", engagementId: engagement.id, name: "sqlmap", status: "PENDING" as const,
        capabilities: [], executionMode: "sequential" as const, replanCycle: false,
      },
    ]
    store.savePhases(engagement.id, phases)
    const findingAt = new Date().toISOString()
    store.saveFindings(engagement.id, [{
      id: "finding-graphql-crash", title: "GraphQL endpoint exposed", severity: "MEDIUM",
      confidence: "MEDIUM", status: "PENDING", description: "GraphQL introspection is enabled",
      subtype: "graphql", tool: "web_scanner", phase: "recon",
      created_at: findingAt, updated_at: findingAt, url: "https://example.com/graphql",
    }] as never)
    store.saveCheckpoint(buildCheckpoint({
      engagement,
      plan: plan as never,
      phases: phases as never,
      scope: scopeEntriesFor(engagement.target),
      limits: { maxReplans: 1, llmMaxReplans: 0 },
      replanUsage: { rule: 0, llm: 0 },
      budgetUsage: {
        llmCalls: 0, llmFailures: 0, inputTokens: 0, outputTokens: 0,
        costUsd: 0, costKnown: true, toolCalls: 1, requestCount: 0,
      },
      startedAt,
      now: new Date(Date.parse(startedAt) + 1),
    }))
    store.close()

    // The child's environment asks for 99 cycles; the checkpoint says 1.
    const child = await runChild("resume", dbPath, engagement.id, { ARGUS_MAX_REPLANS: "99" })
    expectCrashExit(child)

    const reopened = new EngagementStore(dbPath)
    try {
      const checkpoint = reopened.getLatestCheckpoint(engagement.id)
      expect(checkpoint!.completedAt).toBeUndefined()
      const inserted = checkpoint!.plan.phases.filter((phase) => phase.replanCycle)
      expect(inserted).toHaveLength(1)
      expect(inserted[0].phaseId.startsWith("replan-1-")).toBe(true)
      // Both counters and both limits survived the crash exactly as spent.
      expect(checkpoint!.replanUsage).toEqual({ rule: 1, llm: 0 })
      expect(checkpoint!.limits).toMatchObject({ maxReplans: 1, llmMaxReplans: 0 })
      expect(reopened.getPhases(engagement.id).find((phase) => phase.id === "phase-sqlmap")?.status)
        .toBe("COMPLETED")
      // It was killed after the phase started and before it completed: the
      // stored record must say exactly that, not claim work that never ran.
      expect(reopened.getPhases(engagement.id).find((phase) => phase.id === inserted[0].phaseId)?.status)
        .toBe("RUNNING")

      const insertedId = inserted[0].phaseId
      const executedOut = join(workRoot, "resumed-executed.json")
      const resumed = await runChild(
        "resume-final",
        dbPath,
        engagement.id,
        { ARGUS_MAX_REPLANS: "99", ARGUS_LLM_MAX_REPLANS: "99" },
        executedOut,
      )
      expectCleanExit(resumed)
      // Nothing disappeared, and nothing ran twice.
      expectExecuted(resumeOutcome(executedOut), [insertedId])
      expect(
        reopened.getAuditLog(engagement.id).filter((entry) => entry.eventType === "REPLAN_INSERT"),
      ).toHaveLength(1)
      expect(reopened.getLatestCheckpoint(engagement.id)!.plan.phases.filter((phase) => phase.replanCycle))
        .toHaveLength(1)
      expect(reopened.getLatestCheckpoint(engagement.id)!.replanUsage).toEqual({ rule: 1, llm: 0 })
      // Phase 12 completion gate: the seeded PENDING finding stays unverified,
      // so the run is complete with explicit gaps, not a clean COMPLETED.
      expect(reopened.getEngagement(engagement.id)!.status).toBe("COMPLETED_WITH_GAPS")
    } finally {
      reopened.close()
    }
  })
})
