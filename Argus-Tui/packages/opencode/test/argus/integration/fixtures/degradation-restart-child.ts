/**
 * Child process for Phase 12.3 real process-restart degradation tests.
 *
 * argv: <mode> <scenario> <dbPath> <engagementId> [outPath]
 *   fresh-crash  real WorkflowRunner: records the scenario degradation, saves a
 *                phase checkpoint, then dies hard during the next phase.
 *   fresh-clean  same workflow without the crash; writes its outcome summary.
 *   resume       separate process opens the same SQLite DB and resumes.
 *
 * The store is the real SQLite EngagementStore. Only the worker/worker bridge,
 * executor and managed browser are test doubles (no live scanners/LLM/browser
 * are available in this environment).
 */
import { writeFileSync } from "fs"
import { EngagementStore } from "../../../../src/argus/engagement/store"
import { WorkflowRunner } from "../../../../src/argus/workflow-runner"
import { resumeCommand } from "../../../../src/argus/commands/resume"
import { goalLedgerForFindings, verificationAccounting } from "../../../../src/argus/engagement/goal-conclusion"

const [mode, scenario, dbPath, engagementId, outPath] = process.argv.slice(2)
const TARGET = "https://example.com"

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
    id: "f-degradation-high",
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

const bridge = {
  supervisor: { degraded: false },
  connect: async () => {},
  disconnect: async () => {},
  getTools: async () => [],
  acquireEngagementLock: async () => ({ acquired: true }),
  setRegistryTools() {},
  phaseComplete: async () => ({
    stop: false,
    next_capabilities: [],
    reasoning: scenario === "llm" ? "LLM unavailable: provider returned HTTP 403" : "ok",
    fallback: scenario === "llm",
  }),
  getAttackGraph: async () => ({ chains: [], chain_plans: [] }),
  getAttackGraphSnapshot: async () => ({ nodes: [], edges: [] }),
  budgetStatus: async () => ({
    engagementId, toolCalls: 0, executedTools: [], identities: [], sessions: 0,
  }),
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
      goalsCreated: ledger.goalsCreated,
      goalsProven: ledger.goalsProven,
    },
    checkpointEntries: checkpoint?.degradationLedger ?? null,
    outcomeAudits: store
      .getAuditLog(engagementId)
      .filter((entry) => entry.eventType === "RUN_OUTCOME")
      .map((entry) => entry.message),
  }
}

function writeSummary(store: EngagementStore) {
  if (outPath) writeFileSync(outPath, JSON.stringify(summary(store)), "utf8")
}

async function runFresh() {
  const store = new EngagementStore(dbPath)
  const phases = [phase("phase-scan", "scan"), phase("phase-report", "report")]
  const planValue: any = {
    workflow: "test-workflow",
    phases,
    errorRecovery: {},
    planCreatedAt: new Date().toISOString(),
  }
  if (scenario === "capability") {
    planValue.degradations = ["code_analysis (no installed tool for code_analysis)"]
  }
  const runner = new WorkflowRunner({
    store,
    workflowRegistry: registries,
    toolRegistry: registries,
    planner: {
      plan: () => planValue,
      replan: () => null,
    },
    executor: {
      loadGates() {},
      setOnProgress() {},
      setToolConfig() {},
      setFeatureFlags() {},
      setExecutionOptions() {},
      getToolHealth() { return [] },
      getApprovalDecisions() { return [] },
      async execute(p: { phaseId: string }) {
        if (p.phaseId === "phase-scan") {
          return completed(p.phaseId, scenario === "verification" ? [highFinding()] : []) as never
        }
        if (mode === "fresh-crash") process.exit(0)
        return completed(p.phaseId) as never
      },
    },
    bridge,
    confidenceEngine: { promote: (f: { confidence?: number }) => f.confidence ?? 0, shouldFinalize: () => false },
    credStore: {
      load() {},
      listRoles: () => [],
      getDefaultCredentials: () => null,
      getAllCredentials: () => ({}),
    },
    openManagedBrowser: (async () => {
      throw new Error("managed browser unavailable")
    }) as never,
  } as never)

  await runner.run({ target: TARGET, engagementId, useLLM: true })
  if (mode === "fresh-clean") writeSummary(store)
  process.exit(mode === "fresh-crash" ? 2 : 0)
}

async function runResume() {
  const store = new EngagementStore(dbPath)
  const result = await resumeCommand(engagementId, {
    storeOverride: store,
    bridgeOverride: { connect: async () => {}, disconnect: async () => {}, getTools: async () => [] } as never,
    plannerOverride: { replan: async () => null } as never,
    executorOverride: {
      loadGates() {},
      setOnProgress() {},
      async execute(p: { phaseId: string }) {
        return completed(p.phaseId) as never
      },
    },
    onProgress: () => {},
  })
  if (outPath) {
    writeFileSync(outPath, JSON.stringify({ ...summary(store), result }, null, 2), "utf8")
  }
  process.exit(0)
}

const run = mode === "resume" ? runResume() : runFresh()
run.catch((err) => {
  console.error(err)
  process.exit(5)
})
