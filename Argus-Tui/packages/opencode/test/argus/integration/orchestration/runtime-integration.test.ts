/**
 * Runtime orchestration integration tests.
 *
 * These tests drive the real WorkflowRunner.run() and resumeCommand() with a
 * real EngagementStore, injected planner/executor/bridge, and prove that the
 * persisted tasks, scheduler, execution ledger and completion contracts are
 * authoritative in the real execution path.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import { EngagementStore } from "../../../../src/argus/engagement/store"
import { buildCheckpoint } from "../../../../src/argus/engagement/checkpoint"
import { scopeEntriesFor } from "../../../../src/argus/browser/scope-guard"
import { phaseTaskId } from "../../../../src/argus/orchestration/runtime"
import { selectSchedulableTasks } from "../../../../src/argus/orchestration/scheduler"
import { forceTaskStatus } from "../../../../src/argus/orchestration/runtime"
import type { AssessmentPlan, PhaseExecutionRequest } from "../../../../src/argus/planner/types"
import type { PhaseRecord } from "../../../../src/argus/engagement/types"
import { LLMPlannerService } from "../../../../src/argus/planner/llm-service"

let dbDir: string
let priorAutoProvision: string | undefined
let priorAutoApprove: string | undefined
const realSuggestReplan = LLMPlannerService.prototype.suggestReplan

beforeAll(() => {
  dbDir = mkdtempSync(join(tmpdir(), "argus-runtime-orchestration-"))
  priorAutoProvision = process.env.ARGUS_AUTO_PROVISION_CREDENTIALS
  priorAutoApprove = process.env.ARGUS_AUTO_APPROVE
  process.env.ARGUS_AUTO_PROVISION_CREDENTIALS = "0"
  process.env.ARGUS_AUTO_APPROVE = "1"
  LLMPlannerService.prototype.suggestReplan = async () => null
})

afterAll(() => {
  LLMPlannerService.prototype.suggestReplan = realSuggestReplan
  if (priorAutoProvision === undefined) delete process.env.ARGUS_AUTO_PROVISION_CREDENTIALS
  else process.env.ARGUS_AUTO_PROVISION_CREDENTIALS = priorAutoProvision
  if (priorAutoApprove === undefined) delete process.env.ARGUS_AUTO_APPROVE
  else process.env.ARGUS_AUTO_APPROVE = priorAutoApprove
  try {
    rmSync(dbDir, { recursive: true, force: true })
  } catch {}
})

function phase(
  phaseId: string,
  name: string,
  overrides: Partial<PhaseExecutionRequest> = {},
): PhaseExecutionRequest {
  return {
    phaseId,
    name,
    workflowName: "test-workflow",
    target: "https://example.com",
    requiredCapabilities: [],
    config: {},
    previousPhaseResults: [],
    toolExecution: "sequential",
    replanCycle: false,
    ...overrides,
  }
}

function makePlan(phases: PhaseExecutionRequest[]): AssessmentPlan {
  return {
    workflow: "test-workflow",
    phases,
    errorRecovery: {},
    planCreatedAt: new Date().toISOString(),
  }
}

function okExecution(phaseId: string) {
  return {
    phaseId,
    status: "completed" as const,
    findings: [],
    artifacts: [],
    errors: [],
    durationMs: 1,
  }
}

function makeBridge() {
  return {
    callTool: async () => ({ success: true, data: [], durationMs: 0 }),
    connect: async () => {},
    disconnect: async () => {},
    isHealthy: async () => true,
    on: () => {},
    llmStatus: () => "AVAILABLE" as const,
    getTools: async () => [],
    detectDrift: async () => ({ missing_from_registry: [], missing_from_mcp: [], capability_gaps: [] }),
    quickDriftCheck: async () => true,
    killChild: () => {},
    restartWorker: async () => {},
    resetCircuitBreaker: () => {},
    setRegistryTools: () => {},
    supervisor: { degraded: false, resetAttempts: () => {}, restartWorker: async () => {} },
    phaseComplete: async () => ({ stop: false, next_capabilities: [], reasoning: "", fallback: false }),
    getAttackGraph: async () => ({ chains: [], chain_plans: [] }),
    acquireEngagementLock: async () => ({ acquired: true }),
  } as any
}

function makeDeps(
  store: any,
  plan: AssessmentPlan,
  execute: (p: PhaseExecutionRequest) => Promise<any>,
) {
  const planner = {
    plan: async () => plan,
    replan: async () => null,
  }
  const executor = {
    execute,
    loadGates: () => {},
    setFeatureFlags: () => {},
    setExecutionOptions: () => {},
    setOnProgress: () => {},
    setToolConfig: () => {},
    setBlitzMode: () => {},
    getToolHealth: () => [],
  }
  const workflowRegistry = {
    loadAll: () => [],
    getWorkflow: () => ({ name: "test-workflow", phases: [], approval_required: false }),
    findByCapabilities: () => null,
    listWorkflows: () => [],
    addWorkflow: () => {},
  }
  const toolRegistry = {
    load: () => {},
    selectBest: () => [],
    getTool: () => undefined,
    getToolsByCapability: () => [],
    getCapabilities: () => [],
    listTools: () => [],
    findBestTools: () => [],
    setConfig: () => {},
    getToolTimeout: () => 10,
    setWorkerToolStatus: () => [],
    getWorkerBlockReason: () => undefined,
    isWorkerBlocked: () => false,
  }
  const credStore = {
    load: () => {},
    getAllCredentials: () => ({}),
    clear: () => {},
    getCredentials: () => null,
    listRoles: () => [],
    getDefaultRole: () => undefined,
    getDefaultCredentials: () => null,
  }
  return {
    store,
    workflowRegistry: workflowRegistry as any,
    toolRegistry: toolRegistry as any,
    planner: planner as any,
    executor: executor as any,
    bridge: makeBridge(),
    credStore: credStore as any,
    openManagedBrowser: (async () => ({ engine: {} as any, stop: async () => {} })) as any,
  }
}

function instrumentStore(store: EngagementStore) {
  const schedulerSelections: string[][] = []
  const proxy = new Proxy(store, {
    get(target, prop, receiver) {
      if (prop === "listTasks") {
        return (engagementId: string) => {
          const tasks = target.listTasks(engagementId)
          const selected = selectSchedulableTasks(tasks, { concurrencyLimit: 1 })
          schedulerSelections.push(selected.eligible.map((task) => task.taskId))
          return tasks
        }
      }
      const value = Reflect.get(target, prop, receiver)
      return typeof value === "function" ? value.bind(target) : value
    },
  })
  return { store: proxy as unknown as EngagementStore, schedulerSelections }
}

describe("WorkflowRunner runtime orchestration integration", () => {
  test("every executed phase was scheduler-selected and has a ledger record", async () => {
    const { WorkflowRunner } = await import("../../../../src/argus/workflow-runner")
    const rawStore = new EngagementStore(join(dbDir, `instrumented-${Date.now()}.db`))
    const { store, schedulerSelections } = instrumentStore(rawStore)
    let engagementId = ""
    const observed: Array<{ phaseId: string; taskId: string; status: string; executionStatus: string }> = []

    const plan = makePlan([phase("phase-recon", "recon"), phase("phase-scan", "scan")])
    const runner = new WorkflowRunner(
      makeDeps(store, plan, async (p) => {
        const taskId = phaseTaskId(engagementId, p.phaseId)
        const task = store.getTask(engagementId, taskId)
        const execution = store
          .getTaskExecutions(engagementId, taskId)
          .find((attempt) => attempt.status === "IN_FLIGHT")
        const scheduled = schedulerSelections.at(-1) ?? []
        expect(scheduled).toContain(taskId)
        expect(task?.status).toBe("RUNNING")
        expect(execution).toBeDefined()
        observed.push({
          phaseId: p.phaseId,
          taskId,
          status: task!.status,
          executionStatus: execution!.status,
        })
        return okExecution(p.phaseId)
      }),
    )

    const result = await runner.run({
      target: "https://example.com",
      onEngagement: (e: { id: string }) => {
        engagementId = e.id
      },
    })

    expect(result.engagementId).toBe(engagementId)
    expect(observed.map((o) => o.phaseId)).toEqual(["phase-recon", "phase-scan"])
    expect(observed.every((o) => o.status === "RUNNING" && o.executionStatus === "IN_FLIGHT")).toBe(true)

    const tasks = rawStore.listTasks(engagementId)
    expect(tasks).toHaveLength(2)
    for (const task of tasks) {
      expect(task.status).toBe("COMPLETED")
      const executions = rawStore.getTaskExecutions(engagementId, task.taskId)
      expect(executions).toHaveLength(1)
      expect(executions[0].status).toBe("COMPLETED")
      expect(executions[0].resultReference).toBe(task.phaseId)
    }
    rawStore.close()
  })

  test("an ineligible task never reaches the executor", async () => {
    const { WorkflowRunner } = await import("../../../../src/argus/workflow-runner")
    const rawStore = new EngagementStore(join(dbDir, `ineligible-${Date.now()}.db`))
    const engagement = rawStore.createEngagement("https://example.com", "test-workflow")
    const plan = makePlan([phase("phase-recon", "recon"), phase("phase-scan", "scan")])
    const scanTaskId = phaseTaskId(engagement.id, "phase-scan")
    rawStore.saveTask({
      taskId: scanTaskId,
      engagementId: engagement.id,
      phaseId: "phase-scan",
      objective: "scan",
      source: "plan",
      status: "PENDING",
      dependencies: ["task-unresolved-dependency"],
      priority: 999,
      attemptCount: 0,
      evidenceReferences: [],
      dedupKey: "plan:phase-scan",
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    })
    const executedPhases: string[] = []
    const runner = new WorkflowRunner(
      makeDeps(rawStore, plan, async (p) => {
        executedPhases.push(p.phaseId)
        return okExecution(p.phaseId)
      }),
    )

    await runner.run({ target: "https://example.com", engagementId: engagement.id })

    expect(executedPhases).toEqual(["phase-recon"])
    const scanTask = rawStore.getTask(engagement.id, scanTaskId)
    expect(scanTask?.status).toBe("BLOCKED")
    expect(rawStore.getTaskExecutions(engagement.id, scanTaskId)).toHaveLength(0)
    const scanPhase = rawStore.getPhases(engagement.id).find((p) => p.id === "phase-scan")
    expect(scanPhase?.status).toBe("FAILED")
    expect(
      rawStore
        .getAuditLog(engagement.id)
        .some((entry) => entry.eventType === "TASK_NOT_ELIGIBLE"),
    ).toBe(true)
    rawStore.close()
  })

  test("missing required evidence blocks task completion and degrades the phase", async () => {
    const { WorkflowRunner } = await import("../../../../src/argus/workflow-runner")
    const rawStore = new EngagementStore(join(dbDir, `contract-${Date.now()}.db`))
    const plan = makePlan([
      phase("phase-scan", "scan", {
        config: { completionContract: { requiredEvidenceCount: 1, verificationRequired: false } } as any,
      }),
    ])
    const runner = new WorkflowRunner(
      makeDeps(rawStore, plan, async (p) => okExecution(p.phaseId)),
    )

    const result = await runner.run({ target: "https://example.com" })
    const engagementId = result.engagementId
    const tasks = rawStore.listTasks(engagementId)
    expect(tasks).toHaveLength(1)
    expect(tasks[0].status).toBe("FAILED")
    const executions = rawStore.getTaskExecutions(engagementId, tasks[0].taskId)
    expect(executions).toHaveLength(1)
    expect(executions[0].status).toBe("FAILED")
    expect(executions[0].failureClass).toBe("verification_failure")
    expect(
      rawStore
        .getAuditLog(engagementId)
        .some((entry) => entry.eventType === "TASK_COMPLETION_BLOCKED"),
    ).toBe(true)

    const scanPhase = rawStore.getPhases(engagementId).find((p) => p.id === "phase-scan")
    expect(scanPhase?.status).toBe("PARTIAL")
    expect(scanPhase?.error).toContain("completion contract not satisfied")
    const status = rawStore.getEngagement(engagementId)!.status
    expect(status).not.toBe("COMPLETED")
    expect(["COMPLETED_WITH_GAPS", "PARTIAL", "DEGRADED"]).toContain(status)
    rawStore.close()
  })

  test("an accepted dynamic recommendation becomes scheduled work and duplicates are prevented", async () => {
    const { WorkflowRunner } = await import("../../../../src/argus/workflow-runner")
    const rawStore = new EngagementStore(join(dbDir, `dynamic-${Date.now()}.db`))
    const plan = makePlan([phase("phase-recon", "recon")])
    let engagementId = ""
    const executed: string[] = []
    let firstResult: any
    let duplicateResult: any
    let runnerRef: any

    const runner = new WorkflowRunner(
      makeDeps(rawStore, plan, async (p) => {
        executed.push(p.phaseId)
        if (p.phaseId === "phase-recon") {
          const recommendation = {
            engagementId,
            objective: "Follow up on exposed admin endpoint",
            source: "discovery" as const,
            sourceId: "disc-admin",
            capabilities: ["api_scanning"] as const,
            target: "https://example.com/admin",
          }
          firstResult = await runnerRef.submitRecommendation(engagementId, recommendation as any)
          duplicateResult = await runnerRef.submitRecommendation(engagementId, recommendation as any)
        }
        return okExecution(p.phaseId)
      }),
    )
    runnerRef = runner

    const result = await runner.run({
      target: "https://example.com",
      onEngagement: (e: { id: string }) => {
        engagementId = e.id
      },
    })

    expect(firstResult.accepted).toBe(true)
    expect(firstResult.duplicate).toBe(false)
    expect(duplicateResult.accepted).toBe(true)
    expect(duplicateResult.duplicate).toBe(true)
    expect(executed).toEqual(["phase-recon", firstResult.taskId])

    const tasks = rawStore.listTasks(engagementId)
    expect(tasks).toHaveLength(2)
    const dynamicTask = tasks.find((task) => task.taskId === firstResult.taskId)
    expect(dynamicTask?.source).toBe("discovery")
    expect(dynamicTask?.status).toBe("COMPLETED")
    expect(dynamicTask?.phaseId).toBe(firstResult.taskId)
    const dynamicExecutions = rawStore.getTaskExecutions(engagementId, firstResult.taskId)
    expect(dynamicExecutions).toHaveLength(1)
    expect(dynamicExecutions[0].status).toBe("COMPLETED")
    expect(rawStore.getPhases(engagementId).some((p) => p.id === firstResult.taskId)).toBe(true)
    expect(result.engagementId).toBe(engagementId)
    rawStore.close()
  })

  test("worker failure leaves a recoverable failed task and failed ledger record", async () => {
    const { WorkflowRunner } = await import("../../../../src/argus/workflow-runner")
    const rawStore = new EngagementStore(join(dbDir, `failure-${Date.now()}.db`))
    const plan = makePlan([phase("phase-scan", "scan")])
    const runner = new WorkflowRunner(
      makeDeps(rawStore, plan, async () => {
        throw new Error("connection reset by peer")
      }),
    )

    const result = await runner.run({ target: "https://example.com" })
    const engagementId = result.engagementId
    const task = rawStore.listTasks(engagementId)[0]
    expect(task?.status).toBe("FAILED")
    const executions = rawStore.getTaskExecutions(engagementId, task.taskId)
    expect(executions).toHaveLength(1)
    expect(executions[0].status).toBe("FAILED")
    expect(executions[0].failureClass).toBeTruthy()
    expect(executions[0].failureDetail).toContain("connection reset by peer")
    const scan = rawStore.getPhases(engagementId).find((p) => p.id === "phase-scan")
    expect(scan?.status).toBe("FAILED")
    rawStore.close()
  })

  test("resume reconciles an interrupted task and does not replay completed work", async () => {
    const { EngagementStore: Store } = await import("../../../../src/argus/engagement/store")
    const rawStore = new Store(join(dbDir, `resume-${Date.now()}.db`))
    const engagement = rawStore.createEngagement("https://example.com", "test-workflow")
    rawStore.updateStatus(engagement.id, "INTERRUPTED")
    const started = new Date(Date.parse(engagement.createdAt) + 1000).toISOString()
    const phases: PhaseRecord[] = [
      {
        id: "phase-recon",
        engagementId: engagement.id,
        name: "recon",
        status: "COMPLETED",
        capabilities: [],
        executionMode: "sequential",
        replanCycle: false,
        startedAt: started,
        completedAt: new Date(Date.parse(started) + 1000).toISOString(),
      },
      {
        id: "phase-scan",
        engagementId: engagement.id,
        name: "scan",
        status: "RUNNING",
        capabilities: [],
        executionMode: "sequential",
        replanCycle: false,
        startedAt: new Date(Date.parse(started) + 2000).toISOString(),
      },
    ]
    rawStore.savePhases(engagement.id, phases)
    const plan = makePlan([phase("phase-recon", "recon"), phase("phase-scan", "scan")])
    rawStore.saveCheckpoint(
      buildCheckpoint({
        engagement,
        plan,
        phases,
        scope: scopeEntriesFor(engagement.target),
        budgetUsage: {
          llmCalls: 1,
          llmFailures: 0,
          inputTokens: 1,
          outputTokens: 1,
          costUsd: 0,
          costKnown: true,
          toolCalls: 1,
          requestCount: 1,
        },
        startedAt: started,
        now: new Date(Date.parse(started) + 3000),
      }),
    )

    // Existing orchestration state: recon completed, scan interrupted in flight.
    const reconTaskId = phaseTaskId(engagement.id, "phase-recon")
    const scanTaskId = phaseTaskId(engagement.id, "phase-scan")
    const baseTask = {
      engagementId: engagement.id,
      source: "plan" as const,
      dependencies: [],
      priority: 1000,
      attemptCount: 0,
      evidenceReferences: [],
      createdAt: started,
      updatedAt: started,
    }
    rawStore.saveTask({
      ...baseTask,
      taskId: reconTaskId,
      phaseId: "phase-recon",
      objective: "recon",
      status: "PENDING",
      dedupKey: "plan:phase-recon",
    })
    forceTaskStatus(rawStore, engagement.id, reconTaskId, "COMPLETED", "historical completion")
    rawStore.recordTaskExecution({
      executionId: "exec-recon-1",
      taskId: reconTaskId,
      engagementId: engagement.id,
      idempotencyKey: "phase:phase-recon",
      attemptNumber: 1,
      status: "COMPLETED",
      evidenceReferences: [],
      resultReference: "phase-recon",
      startedAt: started,
      completedAt: started,
      createdAt: started,
    })
    rawStore.saveTask({
      ...baseTask,
      taskId: scanTaskId,
      phaseId: "phase-scan",
      objective: "scan",
      status: "PENDING",
      dedupKey: "plan:phase-scan",
    })
    forceTaskStatus(rawStore, engagement.id, scanTaskId, "FAILED", "in flight before crash")
    // Simulate the exact crash state: task left RUNNING with an IN_FLIGHT attempt.
    rawStore.saveTask(
      { ...rawStore.getTask(engagement.id, scanTaskId)!, status: "READY", updatedAt: started },
      { allowReexecution: true, reason: "test setup" },
    )
    rawStore.saveTask(
      { ...rawStore.getTask(engagement.id, scanTaskId)!, status: "RUNNING", updatedAt: started },
      { allowReexecution: true, reason: "test setup" },
    )
    rawStore.recordTaskExecution({
      executionId: "exec-scan-inflight",
      taskId: scanTaskId,
      engagementId: engagement.id,
      idempotencyKey: "phase:phase-scan",
      attemptNumber: 1,
      status: "IN_FLIGHT",
      workerIdentity: "crashed-worker",
      evidenceReferences: [],
      startedAt: started,
      createdAt: started,
    })

    const executed: string[] = []
    const { resumeCommand } = await import("../../../../src/argus/commands/resume")
    await resumeCommand(engagement.id, {
      storeOverride: rawStore,
      bridgeOverride: { connect: async () => {}, disconnect: async () => {} } as any,
      executorOverride: {
        loadGates() {},
        setOnProgress() {},
        async execute(p: PhaseExecutionRequest) {
          executed.push(p.phaseId)
          return okExecution(p.phaseId)
        },
      } as any,
    })

    expect(executed).toEqual(["phase-scan"])
    const reconAfter = rawStore.getTask(engagement.id, reconTaskId)
    expect(reconAfter?.status).toBe("COMPLETED")
    const reconAttempts = rawStore.getTaskExecutions(engagement.id, reconTaskId)
    expect(reconAttempts).toHaveLength(1)
    expect(reconAttempts[0].status).toBe("COMPLETED")

    const scanAfter = rawStore.getTask(engagement.id, scanTaskId)
    expect(scanAfter?.status).toBe("COMPLETED")
    const scanAttempts = rawStore
      .getTaskExecutions(engagement.id, scanTaskId)
      .sort((a, b) => a.attemptNumber - b.attemptNumber)
    expect(scanAttempts).toHaveLength(2)
    expect(scanAttempts[0].status).toBe("UNKNOWN_OUTCOME")
    expect(scanAttempts[0].failureClass).toBe("worker_crash")
    expect(scanAttempts[1].status).toBe("COMPLETED")
    expect(scanAttempts[1].attemptNumber).toBe(2)
    const scanPhase = rawStore.getPhases(engagement.id).find((p) => p.id === "phase-scan")
    expect(scanPhase?.status).toBe("COMPLETED")
    rawStore.close()
  })
})
