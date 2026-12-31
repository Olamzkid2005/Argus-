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
 * The LLM crash window, with real process death and real persisted storage.
 *
 * The rule-driven crash-window tests cannot prove anything about the LLM
 * allowance: they run with `llmMaxReplans = 0`, so an LLM counter restored as 0
 * looks identical to one restored as spent. Here the cycle is spent by the real
 * `WorkflowPlanner` on an LLM suggestion (the model itself is stubbed at the
 * planner's LLM seam), the process is hard-killed immediately after the replan
 * checkpoint is written, and a new process opens that checkpoint.
 */

const TARGET = "https://example.com"
const FIXTURE = join(import.meta.dir, "fixtures", "replan-crash-child.ts")
const PACKAGE_ROOT = join(import.meta.dir, "../../../..")

let workRoot: string
const cleanup: string[] = []

beforeAll(() => {
  workRoot = mkdtempSync(join(tmpdir(), "argus-replan-llm-crash-"))
})

afterAll(() => {
  delete process.env.ARGUS_ALLOW_PLAINTEXT_FALLBACK
  for (const path of cleanup) {
    try { rmSync(path, { recursive: true, force: true }) } catch { /* best-effort */ }
  }
  try { rmSync(workRoot, { recursive: true, force: true }) } catch { /* best-effort */ }
})

/**
 * The post-crash stages run in genuinely new processes (`resume-final`) with the
 * larger budget in *their* environment, so this file never mutates its own
 * `process.env` and cannot mask or erase a value inherited from `.env`.
 */

function forgetEngagement(engagementId: string): void {
  try {
    const path = StoragePaths.engagementDbPath(engagementId)
    cleanup.push(path, `${path}-wal`, `${path}-shm`)
  } catch {
    // Storage location unavailable — nothing to clean up.
  }
}

function runChild(
  mode: "fresh-llm" | "resume-llm" | "resume-final",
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
      `crash fixture exited ${child.status} instead of dying at the LLM-inserted phase\n` +
        `stdout:\n${child.stdout}\nstderr:\n${child.stderr}`,
    )
  }
}

function llmInsertedPhases(checkpoint: { plan: { phases: Array<{ config: Record<string, unknown> }> } }) {
  return checkpoint.plan.phases.filter(
    (phase) => (phase.config.replan as { source?: string } | undefined)?.source === "replan-llm",
  )
}

describe("replan crash window (LLM allowance, hard process termination)", () => {
  test("a fresh run that dies after an LLM replan keeps that phase and the spent LLM cycle", async () => {
    const dbPath = join(workRoot, "fresh-llm.db")
    const store = new EngagementStore(dbPath)
    const engagement = store.createEngagement(TARGET, "assessment")
    store.updateStatus(engagement.id, "RUNNING")
    store.close()
    forgetEngagement(engagement.id)

    // Rule budget 0: only the LLM can account for the inserted phase.
    const child = await runChild("fresh-llm", dbPath, engagement.id, {
      ARGUS_MAX_REPLANS: "0",
      ARGUS_LLM_MAX_REPLANS: "1",
    })
    expectCrashExit(child)

    const reopened = new EngagementStore(dbPath)
    try {
      const checkpoint = reopened.getLatestCheckpoint(engagement.id)
      expect(checkpoint).not.toBeNull()
      // Killed before finalization: this is the state the crash left behind.
      expect(checkpoint!.completedAt).toBeUndefined()

      const inserted = llmInsertedPhases(checkpoint!)
      expect(inserted).toHaveLength(1)
      const insertedId = (inserted[0] as unknown as { phaseId: string }).phaseId
      // The invocation identity is durable with the phase it produced.
      expect((inserted[0].config.replan as { cycleId?: string }).cycleId).toMatch(/^cycle-/)

      // One LLM cycle spent, recorded before the phase ran.
      expect(checkpoint!.replanUsage).toEqual({ rule: 0, llm: 1 })
      expect(checkpoint!.limits).toMatchObject({ maxReplans: 0, llmMaxReplans: 1 })
      expect(reopened.getPhases(engagement.id).find((phase) => phase.id === insertedId)?.status)
        .toBe("RUNNING")

      // A new process resumes with an environment that asks for far more
      // allowance than was approved.
      const executedOut = join(workRoot, "fresh-llm-executed.json")
      const resumed = await runChild(
        "resume-final",
        dbPath,
        engagement.id,
        { ARGUS_MAX_REPLANS: "99", ARGUS_LLM_MAX_REPLANS: "99" },
        executedOut,
      )
      expectCleanExit(resumed)
      const outcome = resumeOutcome(executedOut)

      // The inserted phase survived the restart and ran exactly once...
      expectExecuted(outcome, [insertedId, "phase-2"])
      // ...no second LLM cycle was granted, so nothing new was inserted...
      expect(llmInsertedPhases(reopened.getLatestCheckpoint(engagement.id)!)).toHaveLength(1)
      expect(
        reopened.getAuditLog(engagement.id).filter((entry) => entry.eventType === "REPLAN_INSERT"),
      ).toHaveLength(1)
      // ...and the approved limits are still the ones on disk.
      const final = reopened.getLatestCheckpoint(engagement.id)!
      expect(final.replanUsage).toEqual({ rule: 0, llm: 1 })
      expect(final.limits).toMatchObject({ maxReplans: 0, llmMaxReplans: 1 })
      // Phase 12 completion gate: unverified PENDING findings make this
      // COMPLETED_WITH_GAPS instead of a clean COMPLETED.
      expect(reopened.getEngagement(engagement.id)!.status).toBe("COMPLETED_WITH_GAPS")
    } finally {
      reopened.close()
    }
  })

  test("a resumed run that dies after an LLM replan keeps that phase and the spent LLM cycle", async () => {
    const dbPath = join(workRoot, "resume-llm.db")
    const store = new EngagementStore(dbPath)
    const engagement = store.createEngagement(TARGET, "assessment")
    store.updateStatus(engagement.id, "INTERRUPTED")
    forgetEngagement(engagement.id)

    // Same past-anchored timeline as the rule-driven resumed case: the child
    // writes its crash checkpoint with the real clock, so a startedAt one second
    // in the future is refused as "checkpointAt precedes startedAt" on a runner
    // fast enough to resume within that second (Linux CI), and the resumed run
    // then executes nothing.
    const startedAt = new Date(Date.parse(engagement.createdAt)).toISOString()
    const plan = {
      workflow: "full_assessment",
      phases: [
        {
          phaseId: "phase-1", name: "recon", workflowName: "full_assessment", target: TARGET,
          requiredCapabilities: [], config: {}, previousPhaseResults: [],
          toolExecution: "sequential", replanCycle: false,
        },
      ],
      errorRecovery: {},
      planCreatedAt: "2026-11-14T10:00:00.000Z",
    }
    const phases = [
      {
        id: "phase-1", engagementId: engagement.id, name: "recon", status: "PENDING" as const,
        capabilities: [], executionMode: "sequential" as const, replanCycle: false,
      },
    ]
    store.savePhases(engagement.id, phases)
    store.saveCheckpoint(buildCheckpoint({
      engagement,
      plan: plan as never,
      phases: phases as never,
      scope: scopeEntriesFor(engagement.target),
      // One LLM cycle approved and none spent yet: the resumed run may spend it.
      limits: { maxReplans: 0, llmMaxReplans: 1 },
      replanUsage: { rule: 0, llm: 0 },
      budgetUsage: {
        llmCalls: 0, llmFailures: 0, inputTokens: 0, outputTokens: 0,
        costUsd: 0, costKnown: true, toolCalls: 0, requestCount: 0,
      },
      startedAt,
      now: new Date(Date.parse(startedAt) + 1),
    }))
    store.close()

    const child = await runChild("resume-llm", dbPath, engagement.id, {
      ARGUS_MAX_REPLANS: "99",
      ARGUS_LLM_MAX_REPLANS: "99",
    })
    expectCrashExit(child)

    const reopened = new EngagementStore(dbPath)
    try {
      const checkpoint = reopened.getLatestCheckpoint(engagement.id)
      expect(checkpoint!.completedAt).toBeUndefined()
      const inserted = llmInsertedPhases(checkpoint!)
      expect(inserted).toHaveLength(1)
      const insertedId = (inserted[0] as unknown as { phaseId: string }).phaseId
      // The environment asked for 99; the approval on disk was 1, and it is spent.
      expect(checkpoint!.replanUsage).toEqual({ rule: 0, llm: 1 })
      expect(checkpoint!.limits).toMatchObject({ maxReplans: 0, llmMaxReplans: 1 })
      expect(reopened.getPhases(engagement.id).find((phase) => phase.id === insertedId)?.status)
        .toBe("RUNNING")

      const executedOut = join(workRoot, "resume-llm-executed.json")
      const resumed = await runChild(
        "resume-final",
        dbPath,
        engagement.id,
        { ARGUS_MAX_REPLANS: "99", ARGUS_LLM_MAX_REPLANS: "99" },
        executedOut,
      )
      expectCleanExit(resumed)
      expectExecuted(resumeOutcome(executedOut), [insertedId])
      expect(llmInsertedPhases(reopened.getLatestCheckpoint(engagement.id)!)).toHaveLength(1)
      expect(reopened.getLatestCheckpoint(engagement.id)!.replanUsage).toEqual({ rule: 0, llm: 1 })
      expect(reopened.getEngagement(engagement.id)!.status).toBe("COMPLETED_WITH_GAPS")
    } finally {
      reopened.close()
    }
  })
})
