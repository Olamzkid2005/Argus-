/**
 * Child process for the replan crash-window tests.
 *
 * The only faithful way to test "the process died here" is to actually die:
 * `process.exit(0)` skips the runner's `finally`, so the last checkpoint on
 * disk is the one written while the inserted phase was still unexecuted.
 * The parent test then reopens the engagement from storage.
 *
 * argv: <mode> <rootDbPath> <engagementId> [executedOutPath]
 *   0 = died at the crash point, as intended.
 *   2 = reached the end without dying (the replan never inserted).
 *   5 = threw before the crash point.
 *
 * Modes:
 *   fresh         rule-driven replan (stub planner) then die at the inserted phase
 *   resume        resume a rule-driven plan, die at the inserted phase
 *   fresh-llm     LLM-driven replan through the *real* planner, die at its phase
 *   resume-llm    resume and let the real planner spend one LLM cycle, die at it
 *   resume-final  resume to the end in a *new process*, writing the executed
 *                 phase ids to <executedOutPath>. Used as the post-crash stage
 *                 so the parent test never mutates its own environment.
 */
import { writeFileSync } from "fs"
process.env.ARGUS_ALLOW_PLAINTEXT_FALLBACK = "1"
import { EngagementStore } from "../../../../../src/argus/engagement/store"
import { WorkflowRunner } from "../../../../../src/argus/workflow-runner"
import { resumeCommand } from "../../../../../src/argus/commands/resume"
import { WorkflowPlanner } from "../../../../../src/argus/planner/planner"

const [mode, dbPath, engagementId, executedOutPath] = process.argv.slice(2)
const TARGET = "https://example.com"
const INSERTED_ID = "replan-1-manual"

/**
 * Stands in for a configured model at the planner's LLM seam. It is the real
 * `WorkflowPlanner` that counts the cycle: this stub only answers the call.
 */
const llmStub = {
  suggestPhases: async () => ({ targetAnalysis: "", suggestedPhases: [] }),
  suggestReplan: async () => ({
    reasoning: "GraphQL introspection is exposed; assess it",
    nextCapabilities: ["graphql_assessment"],
    nextTools: [],
    stopAssessment: false,
  }),
  getModelId: () => "crash-window-stub",
}

function realPlanner() {
  return new WorkflowPlanner({} as never, {} as never, { llm: llmStub } as never)
}

/** Killed only by a phase the LLM cycle produced, never by rule work. */
function isLlmInserted(phase: { phaseId: string; config?: Record<string, unknown> }) {
  const replan = phase.config?.replan as { source?: string } | undefined
  return replan?.source === "replan-llm"
}

function completed(phaseId: string) {
  return { phaseId, status: "completed", findings: [], artifacts: [], errors: [], durationMs: 1 }
}

/** The finding that makes the planner's LLM replan path eligible. */
function llmFinding() {
  const at = new Date().toISOString()
  return {
    id: "finding-graphql-llm-crash",
    title: "GraphQL endpoint exposed",
    severity: "MEDIUM",
    confidence: "MEDIUM",
    status: "PENDING",
    description: "GraphQL introspection is enabled",
    subtype: "graphql",
    negative: false,
    tool: "web_scanner",
    phase: "phase-1",
    created_at: at,
    updated_at: at,
    url: "https://example.com/graphql",
  }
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

const run = mode === "fresh"
  ? runFresh()
  : mode === "resume"
    ? runResume()
    : mode === "fresh-llm"
      ? runFreshLlm()
      : mode === "resume-llm"
        ? runResumeLlm()
        : mode === "resume-final"
          ? runResumeFinal()
          : Promise.reject(new Error(`unknown mode ${mode}`))

/**
 * The post-crash stage: a genuinely new process opens the persisted checkpoint
 * and resumes it to the end, recording exactly which phases ran. The parent
 * reads that list instead of resuming in-process, so the parent's own
 * environment is never mutated and cannot leak into another test.
 */
async function runResumeFinal() {
  if (!executedOutPath) throw new Error("resume-final needs an output path")
  const store = new EngagementStore(dbPath)
  const executed: string[] = []
  const result = await resumeCommand(engagementId, {
    storeOverride: store,
    bridgeOverride: { connect: async () => {}, disconnect: async () => {} } as never,
    executorOverride: {
      loadGates() {},
      setOnProgress() {},
      async execute(phase: { phaseId: string }) {
        executed.push(phase.phaseId)
        return completed(phase.phaseId) as never
      },
    } as never,
    onProgress: () => {},
  })
  // The returned message names the reason a resume ran nothing (an early
  // return for a rejected checkpoint, a pause, or an all-completed plan), so a
  // failing test can report it instead of only showing an empty list.
  writeFileSync(
    executedOutPath,
    JSON.stringify({ executed, result: String(result ?? "").slice(0, 500) }),
    "utf8",
  )
  process.exit(0)
}

/**
 * Fresh run whose cycle is spent by the real planner on an LLM suggestion.
 * The rule budget is zero, so nothing else can account for the inserted phase.
 */
async function runFreshLlm() {
  const store = new EngagementStore(dbPath)
  const planner = realPlanner()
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
      replan: (ctx: never) => planner.replan(ctx),
    },
    executor: {
      loadGates() {},
      setOnProgress() {},
      setToolConfig() {},
      setFeatureFlags() {},
      setExecutionOptions() {},
      getToolHealth() { return [] },
      getApprovalDecisions() { return [] },
      async execute(phase: { phaseId: string; config?: Record<string, unknown> }) {
        if (isLlmInserted(phase)) process.exit(0)
        return { ...completed(phase.phaseId), findings: [llmFinding()] } as never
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

/**
 * Resumed run: the real planner spends one LLM cycle and the process dies at
 * the inserted phase, immediately after the replan checkpoint was written.
 */
async function runResumeLlm() {
  const store = new EngagementStore(dbPath)
  const planner = realPlanner()
  await resumeCommand(engagementId, {
    storeOverride: store,
    bridgeOverride: { connect: async () => {}, disconnect: async () => {} } as never,
    plannerOverride: { replan: (ctx: never) => planner.replan(ctx) } as never,
    executorOverride: {
      loadGates() {},
      setOnProgress() {},
      async execute(phase: { phaseId: string; config?: Record<string, unknown> }) {
        if (isLlmInserted(phase)) process.exit(0)
        return { ...completed(phase.phaseId), findings: [llmFinding()] } as never
      },
    } as never,
    onProgress: () => {},
  })
  process.exit(2)
}
run.catch((err) => {
  console.error(err)
  process.exit(5)
})
