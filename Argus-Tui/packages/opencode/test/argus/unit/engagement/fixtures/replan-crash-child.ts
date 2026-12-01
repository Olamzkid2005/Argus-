/**
 * Child process for the replan crash-window tests.
 *
 * The only faithful way to test "the process died here" is to actually die:
 * `process.exit(0)` skips the runner's `finally`, so the last checkpoint on
 * disk is the one written while the inserted phase was still unexecuted.
 * The parent test then reopens the engagement from storage.
 *
 * argv: <mode> <rootDbPath> <engagementId>
 *   0 = died at the crash point, as intended.
 *   2 = reached the end without dying (the replan never inserted).
 *   5 = threw before the crash point.
 */
import { EngagementStore } from "../../../../../src/argus/engagement/store"
import { WorkflowRunner } from "../../../../../src/argus/workflow-runner"
import { resumeCommand } from "../../../../../src/argus/commands/resume"

const [mode, dbPath, engagementId] = process.argv.slice(2)
const TARGET = "https://example.com"
const INSERTED_ID = "replan-1-manual"

function completed(phaseId: string) {
  return { phaseId, status: "completed", findings: [], artifacts: [], errors: [], durationMs: 1 }
}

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

async function runFresh() {
  const store = new EngagementStore(dbPath)
  const runner = new WorkflowRunner({
    store,
    workflowRegistry: registries,
    toolRegistry: registries,
    planner: {
      plan: () => ({
        workflow: "test-workflow",
        phases: [
          {
            phaseId: "phase-1", name: "recon", workflowName: "test-workflow", target: TARGET,
            requiredCapabilities: [], config: {}, previousPhaseResults: [],
            toolExecution: "sequential", replanCycle: false,
          },
          {
            phaseId: "phase-2", name: "verify", workflowName: "test-workflow", target: TARGET,
            requiredCapabilities: [], config: {}, previousPhaseResults: [],
            toolExecution: "sequential", replanCycle: false,
          },
        ],
        errorRecovery: {},
        planCreatedAt: new Date().toISOString(),
      }),
      // Mirrors the real planner's contract: one invocation identity plus a
      // source on every phase it inserts, so recovery counts the invocation
      // once instead of counting its phases.
      replan: (ctx: { replanCount?: number }) => {
        ctx.replanCount = (ctx.replanCount ?? 0) + 1
        return [{
          phaseId: INSERTED_ID, name: "replan-manual", workflowName: "replan", target: TARGET,
          requiredCapabilities: [],
          config: { replan: { source: "replan-rule", cycleId: "cycle-crash-window", reason: "crash-window fixture", by: "fixture" } },
          previousPhaseResults: [],
          toolExecution: "sequential", replanCycle: true,
        }]
      },
    },
    executor: {
      loadGates() {},
      setOnProgress() {},
      setToolConfig() {},
      setFeatureFlags() {},
      setExecutionOptions() {},
      getToolHealth() { return [] },
      getApprovalDecisions() { return [] },
      async execute(phase: { phaseId: string }) {
        if (phase.phaseId === INSERTED_ID) process.exit(0)
        return completed(phase.phaseId) as never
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

  await runner.run({ target: TARGET, engagementId })
  process.exit(2)
}

async function runResume() {
  const store = new EngagementStore(dbPath)
  await resumeCommand(engagementId, {
    storeOverride: store,
    bridgeOverride: { connect: async () => {}, disconnect: async () => {} } as never,
    executorOverride: {
      loadGates() {},
      setOnProgress() {},
      async execute(phase: { phaseId: string }) {
        if (phase.phaseId.startsWith("replan-")) process.exit(0)
        return completed(phase.phaseId) as never
      },
    } as never,
    onProgress: () => {},
  })
  process.exit(2)
}

const run = mode === "fresh" ? runFresh() : mode === "resume" ? runResume() : Promise.reject(new Error(`unknown mode ${mode}`))
run.catch((err) => {
  console.error(err)
  process.exit(5)
})
