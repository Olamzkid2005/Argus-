/**
 * Child process for the Phase 12.4 degradation crash-window tests.
 *
 * argv: <mode> <scenario> <dbPath> <engagementId> [outPath]
 *   fresh-crash  real WorkflowRunner: records the scenario degradation, then is
 *                terminated on the RUN_DEGRADED audit line — immediately after
 *                the entry is recorded and durably flushed, and before the next
 *                ordinary phase-boundary checkpoint.
 *   resume-crash real resumeCommand: records a partial-phase degradation and is
 *                terminated the same way, before the phase-boundary checkpoint.
 *   resume       separate process opens the same SQLite DB and resumes.
 *
 * The store is the real SQLite EngagementStore. Only the worker bridge,
 * executor and managed browser are test doubles (no live scanners, LLM provider
 * or browser exist in this environment).
 */
import { writeFileSync } from "fs"
import { EngagementStore } from "../../../../src/argus/engagement/store"
import { WorkflowRunner } from "../../../../src/argus/workflow-runner"
import { resumeCommand } from "../../../../src/argus/commands/resume"
import { goalLedgerForFindings, verificationAccounting } from "../../../../src/argus/engagement/goal-conclusion"

const [mode, scenario, dbPath, engagementId, outPath] = process.argv.slice(2)
const TARGET = "https://example.com"

type Scenario = "llm-after-checkpoint" | "verification-before-checkpoint"

function phase(id: string, name: string) {
  return {
    phaseId: id,
    name,
    workflowName: "test-workflow",
    target: TARGET,
    requiredCapabilities: [],
    config: {},
    previousPhaseResults: [],
    toolExecution: "sequential" as const,
    replanCycle: true,
  }
}

function highFinding() {
  const now = new Date().toISOString()
  return {
    id: "f-crash-window-high",
    title: "Reflected XSS in q parameter",
    description: "payload reflected in response",
    severity: 3,
    confidence: 3,
    status: "PENDING",
    subtype: "xss",
    tool: "dalfox",
    phase: "scan",
    url: `${TARGET}/search?q=test`,
    created_at: now,
    updated_at: now,
  }
}

const completed = (phaseId: string, findings: unknown[] = []) => ({
  phaseId,
  status: "completed",
  findings,
  artifacts: [],
  errors: [],
  durationMs: 1,
})

const registries = {
  loadAll() {},
  load() {},
  getWorkflow() { return null },
  listWorkflows() { return [] },
  findByCapabilities() { return null },
  addWorkflow() {},
  listTools() { return [] },
  getToolsByCapability() { return [] },
  getTool() { return undefined },
  selectBest() { return [] },
  setWorkerToolStatus() { return [] },
  setConfig() {},
  getCapabilities() { return [] },
  getToolTimeout() { return 60 },
  getWorkerBlockReason() { return undefined },
  isWorkerBlocked() { return false },
}

function bridge() {
  return {
    supervisor: { degraded: false },
    connect: async () => {},
    disconnect: async () => {},
    getTools: async () => [],
    acquireEngagementLock: async () => ({ acquired: true }),
    setRegistryTools() {},
    phaseComplete: async () => ({
      stop: false,
      next_capabilities: [],
      reasoning:
        mode === "fresh-crash" && scenario === "llm-after-checkpoint"
          ? "LLM unavailable: provider returned HTTP 403"
          : "ok",
      fallback: mode === "fresh-crash" && scenario === "llm-after-checkpoint",
    }),
    getAttackGraph: async () => ({ chains: [], chain_plans: [] }),
    getAttackGraphSnapshot: async () => ({ nodes: [], edges: [] }),
    budgetStatus: async () => ({
      engagementId, toolCalls: 0, executedTools: [], identities: [], sessions: 0,
    }),
  }
}

/**
 * Real store, with one deterministic termination point: the RUN_DEGRADED audit
 * line written immediately after the degradation entry is recorded. The entry
 * itself has already been flushed by then; nothing else (no phase-boundary
 * checkpoint, no finalization write) has happened. The process dies exactly in
 * the window this phase closes.
 */
function crashAfterDegradationRecorded(store: EngagementStore) {
  const category = scenario === "llm-after-checkpoint" ? "llm" : "verification"
  const realAudit = store.appendAuditLog.bind(store)
  let crashed = false
  store.appendAuditLog = ((engagementId: string, eventType: string, message: string, meta?: unknown) => {
    realAudit(engagementId, eventType, message, meta as never)
    if (!crashed && eventType === "RUN_DEGRADED" && message.startsWith(`${category}:`)) {
      crashed = true
      process.exit(2)
    }
  }) as typeof store.appendAuditLog
}

function summary(store: EngagementStore) {
  const findings = store.getFindings(engagementId)
  const checkpoint = store.getLatestCheckpoint(engagementId) as any
  const ledger = goalLedgerForFindings(findings, {
    id: `goal-${engagementId}`,
    objective: `substantiate assessment of ${TARGET}`,
  })
  return {
    status: store.getEngagement(engagementId)?.status,
    findings: findings.length,
    verification: verificationAccounting(findings),
    ledger: {
      assessmentGoal: ledger.assessmentGoal.state,
      findingGoalsCreated: ledger.findingGoalsCreated,
      findingGoalsProven: ledger.findingGoalsProven,
    },
    checkpointEntries: checkpoint?.degradationLedger ?? null,
    outcomeAudits: store
      .getAuditLog(engagementId)
      .filter((entry) => entry.eventType === "RUN_OUTCOME")
      .map((entry) => entry.message),
  }
}

async function runFresh() {
  const store = new EngagementStore(dbPath)
  if (mode === "fresh-crash") crashAfterDegradationRecorded(store)
  const planValue: any = {
    workflow: "test-workflow",
    phases: [phase("phase-recon", "recon"), phase("phase-scan", "scan"), phase("phase-report", "report")],
    errorRecovery: {},
    planCreatedAt: new Date().toISOString(),
  }
  const runner = new WorkflowRunner({
    store,
    workflowRegistry: registries,
    toolRegistry: registries,
    planner: { plan: () => planValue, replan: () => null },
    executor: {
      loadGates() {},
      setOnProgress() {},
      setToolConfig() {},
      setFeatureFlags() {},
      setExecutionOptions() {},
      getToolHealth() { return [] },
      getApprovalDecisions() { return [] },
      async execute(p: { phaseId: string }) {
        if (p.phaseId === "phase-scan" && scenario === "verification-before-checkpoint") {
          return completed(p.phaseId, [highFinding()]) as never
        }
        return completed(p.phaseId) as never
      },
    },
    bridge: bridge(),
    confidenceEngine: { promote: (f: { confidence?: number }) => f.confidence ?? 0, shouldFinalize: () => false },
    credStore: {
      load() {},
      listRoles: () => [],
      getDefaultCredentials: () => null,
      getAllCredentials: () => ({}),
    },
    // The verification stage is the degradation source in this scenario.
    openManagedBrowser: (async () => {
      throw new Error("managed browser unavailable")
    }) as never,
  } as never)

  await runner.run({ target: TARGET, engagementId, useLLM: true })
  // The termination must have happened inside run(); reaching here means the
  // flush never produced a checkpoint carrying the degradation.
  process.exit(7)
}

async function runResume() {
  const store = new EngagementStore(dbPath)
  // For the resume crash window, die on the RUN_DEGRADED audit line written
  // immediately after the entry is recorded — before the phase-boundary
  // checkpoint. The entry must already be durable at that instant.
  if (mode === "resume-crash") {
    const realAudit = store.appendAuditLog.bind(store)
    let crashed = false
    store.appendAuditLog = ((eid: string, eventType: string, message: string, meta?: unknown) => {
      realAudit(eid, eventType, message, meta as never)
      if (!crashed && eventType === "RUN_DEGRADED" && message.startsWith("phase-partial:")) {
        crashed = true
        process.exit(2)
      }
    }) as typeof store.appendAuditLog
  }
  const message = await resumeCommand(engagementId, {
    storeOverride: store,
    bridgeOverride: {
      connect: async () => {},
      disconnect: async () => {},
      getTools: async () => [],
    } as never,
    plannerOverride: { replan: async () => null } as never,
    executorOverride: {
      loadGates() {},
      setOnProgress() {},
      async execute(p: { phaseId: string }) {
        if (mode === "resume-crash") {
          return { ...completed(p.phaseId), status: "partial", errors: ["scan coverage incomplete"] } as never
        }
        return completed(p.phaseId) as never
      },
    },
    onProgress: () => {},
  })
  if (outPath) {
    writeFileSync(outPath, JSON.stringify({ ...summary(store), message }, null, 2), "utf8")
  }
  process.exit(0)
}

const run = mode === "fresh-crash" ? runFresh() : runResume()
run.catch((err) => {
  console.error(err)
  process.exit(5)
})
