/**
 * Child process for the real-restart evidence test (Phase 12.2).
 *
 * argv: <mode> <dbPath> <engagementId> [outPath]
 *   fresh-crash  real WorkflowRunner: verifies one HIGH finding, persists it at
 *                the phase boundary, then dies hard during the next phase.
 *   fresh-clean  the same workflow uninterrupted; writes its outcome summary.
 *   resume       new process resumes the crashed engagement to completion and
 *                writes its reconstructed evidence/outcome summary.
 *
 * The store is the real SQLite EngagementStore. Only the worker/executor are
 * test doubles because no live scanner is available on this host.
 */
import { writeFileSync } from "fs"
import { EngagementStore } from "../../../../src/argus/engagement/store"
import { WorkflowRunner } from "../../../../src/argus/workflow-runner"
import { resumeCommand } from "../../../../src/argus/commands/resume"
import {
  goalLedgerForFindings,
  verificationAccounting,
} from "../../../../src/argus/engagement/goal-conclusion"

const [mode, dbPath, engagementId, outPath] = process.argv.slice(2)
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

function verifiedFinding() {
  const now = new Date().toISOString()
  return {
    id: "f-restart-high",
    title: "SQL injection in id parameter",
    description: "reproduced with a control",
    severity: 3,
    confidence: 5,
    status: "CONFIRMED",
    subtype: "sqli",
    tool: "sqlmap",
    phase: "scan",
    created_at: now,
    updated_at: now,
    verificationResult: {
      passed: true,
      proofStatus: "reproduced",
      confidence: 0.95,
      summary: "payload reproduced",
      verifier: "restart-fixture",
      verifiedAt: now,
      controls: [
        { kind: "baseline-request", description: "same request without payload", outcome: "no execution" },
      ],
    },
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
  phaseComplete: async () => ({ stop: false, next_capabilities: [], reasoning: "", fallback: false }),
  getAttackGraph: async () => ({ chains: [], chain_plans: [] }),
  getAttackGraphSnapshot: async () => ({ nodes: [], edges: [] }),
  budgetStatus: async () => ({
    engagementId, toolCalls: 0, executedTools: [], identities: [], sessions: 0,
  }),
}

function summary(store: EngagementStore) {
  const findings = store.getFindings(engagementId)
  const ledger = goalLedgerForFindings(findings, {
    id: `goal-${engagementId}`,
    objective: `substantiate assessment of ${TARGET}`,
  })
  return {
    status: store.getEngagement(engagementId)?.status,
    findings: findings.length,
    findingIds: findings.map((f) => f.id),
    proofStatuses: findings.map((f) => f.verificationResult?.proofStatus ?? null),
    findingStatuses: findings.map((f) => f.status),
    verification: verificationAccounting(findings),
    ledger: {
      assessmentGoal: ledger.assessmentGoal.state,
      findingGoalsCreated: ledger.findingGoalsCreated,
      findingGoalsProven: ledger.findingGoalsProven,
      goalsCreated: ledger.goalsCreated,
      goalsProven: ledger.goalsProven,
    },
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
  const runner = new WorkflowRunner({
    store,
    workflowRegistry: registries,
    toolRegistry: registries,
    planner: {
      plan: () => ({
        workflow: "test-workflow",
        phases: [phase("phase-scan", "scan"), phase("phase-report", "report")],
        errorRecovery: {},
        planCreatedAt: new Date().toISOString(),
      }),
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
          return completed(p.phaseId, [verifiedFinding()]) as never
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
  } as never)

  await runner.run({ target: TARGET, engagementId, useLLM: false })
  writeSummary(store)
  process.exit(mode === "fresh-crash" ? 2 : 0)
}

async function runResume() {
  const store = new EngagementStore(dbPath)
  await resumeCommand(engagementId, {
    storeOverride: store,
    bridgeOverride: { connect: async () => {}, disconnect: async () => {} } as never,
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
  writeSummary(store)
  process.exit(0)
}

const run = mode === "resume" ? runResume() : runFresh()
run.catch((err) => {
  console.error(err)
  process.exit(5)
})
