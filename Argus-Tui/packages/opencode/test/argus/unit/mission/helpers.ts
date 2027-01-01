import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { MissionRuntime } from "../../../../src/argus/mission/runtime"
import { MissionStore, type MissionClock } from "../../../../src/argus/mission/store"
import { ScriptedMissionIntelligence } from "../../../../src/argus/mission/intelligence"
import type {
  MissionConfig,
  MissionCycleExecutor,
  MissionCycleExecutorInput,
  MissionCycleResult,
  MissionEligibility,
  MissionEvent,
  MissionRecord,
} from "../../../../src/argus/mission/types"

export class FakeClock implements MissionClock {
  current: number
  sleeps: number[] = []
  constructor(start = 1_700_000_000_000) {
    this.current = start
  }
  now(): number {
    return this.current
  }
  async sleep(ms: number): Promise<void> {
    this.sleeps.push(ms)
    this.current += ms
  }
  advance(ms: number): void {
    this.current += ms
  }
}

export function tempStoreDir(): string {
  return mkdtempSync(join(tmpdir(), "argus-mission-test-"))
}

export function cleanupDir(dir: string): void {
  rmSync(dir, { recursive: true, force: true })
}

export interface HarnessOptions {
  dir?: string
  clock?: FakeClock
  intelligence?: ScriptedMissionIntelligence
  executor?: MissionCycleExecutor
  config?: Partial<MissionConfig>
  workerId?: string
  keep?: boolean
}

export interface Harness {
  dir: string
  clock: FakeClock
  intelligence: ScriptedMissionIntelligence
  store: MissionStore
  runtime: MissionRuntime
  prompts: string[]
  events: Array<{ event: MissionEvent; record: MissionRecord }>
  executorCalls: MissionCycleExecutorInput[]
  cleanup(): void
}

export const TEST_CONFIG: Partial<MissionConfig> = {
  durationMs: 60 * 60 * 1000,
  maxCycles: 30,
  toolBudget: 100,
  tokenBudget: 500_000,
  maxConcurrentAssignments: 3,
  maxObjectives: 25,
  maxRetries: 2,
  stagnationThreshold: 2,
  cycleDelayMs: 0,
  heartbeatMs: 1000,
  leaseTtlMs: 60_000,
}

export function makeHarness(options: HarnessOptions = {}): Harness {
  const dir = options.dir ?? tempStoreDir()
  const clock = options.clock ?? new FakeClock()
  const intelligence = options.intelligence ?? new ScriptedMissionIntelligence()
  const store = new MissionStore({ baseDir: dir, clock })
  const prompts: string[] = []
  const events: Array<{ event: MissionEvent; record: MissionRecord }> = []
  const executorCalls: MissionCycleExecutorInput[] = []
  const executor: MissionCycleExecutor =
    options.executor ??
    (async () => {
      return { ok: true }
    })
  const runtime = new MissionRuntime({
    store,
    clock,
    intelligence,
    config: { ...TEST_CONFIG, ...(options.config ?? {}) },
    executor: async (input) => {
      executorCalls.push(input)
      prompts.push(input.prompt)
      return executor(input)
    },
    workerId: options.workerId ?? "worker-test",
    eventSink: (event, record) => events.push({ event, record }),
  })
  return {
    dir,
    clock,
    intelligence,
    store,
    runtime,
    prompts,
    events,
    executorCalls,
    cleanup: () => {
      if (options.keep !== true) cleanupDir(dir)
    },
  }
}

export function eligibleEligibility(sessionId = "ses_freeflow"): MissionEligibility {
  return {
    eligible: true,
    sessionId,
    engagementId: "ENG-abc123-1",
    target: "https://lab.example.test",
  }
}

export async function startMission(
  harness: Harness,
  options: { objective?: string; autoRun?: boolean; sessionId?: string } = {},
): Promise<MissionRecord> {
  return harness.runtime.start({
    sessionId: options.sessionId ?? "ses_freeflow",
    objective: options.objective ?? "Investigate the isolated fixture and produce an evidence-backed report",
    eligibility: eligibleEligibility(options.sessionId),
    autoRun: options.autoRun === true,
  })
}

export function verifiedCycle(
  intelligence: ScriptedMissionIntelligence,
  input: MissionCycleExecutorInput,
  options: { evidenceRef?: string; complete?: boolean; objectiveId?: string } = {},
): MissionCycleResult {
  const ref = options.evidenceRef ?? "evidence-1"
  intelligence.verifiedEvidence.add(ref)
  if (options.complete !== false) {
    intelligence.state.completion = { available: true, complete: true, status: "COMPLETED", gaps: [] }
    intelligence.state.verification = {
      available: true,
      total: 1,
      verified: 1,
      unverified: 0,
      unverifiedFindings: [],
    }
  }
  return {
    ok: true,
    text: `cycle ${input.cycle} completed work`,
    findings: [{ id: "finding-1", title: "Verified fixture relationship", verified: true, evidenceRefs: [ref] }],
    objectiveUpdates: [{ id: options.objectiveId ?? "OBJ-001", status: "COMPLETED", evidenceRefs: [ref] }],
  }
}

export function makeEligibleContext(sessionId: string, metadata: Record<string, unknown>) {
  return {
    sessionID: sessionId,
    readSession: async () => ({ id: sessionId, metadata }),
  }
}

export function freeflowMetadata(engagementId = "ENG-abc123-1", target = "https://lab.example.test", source = "freeform") {
  return {
    "argus.engagement": {
      engagementId,
      target,
      boundAt: 1_700_000_000_000,
      source,
    },
  }
}
