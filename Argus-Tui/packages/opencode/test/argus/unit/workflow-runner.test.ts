import { afterEach, beforeEach, describe, expect, test, mock } from "bun:test"
import { ConfidenceEngine } from "@argus/engagement/confidence"
import { ProofStatus } from "@argus/shared/types"
import { resetTargetValidator } from "../../../src/argus/shared/target-validator"

// F-01: scope fails closed by default. Most workflow tests exercise the run
// pipeline against https://example.com, so authorize exactly that host in this
// suite; scope-specific tests still override or clear these variables.
const ORIGINAL_ALLOWED_TARGETS = process.env["ARGUS_ALLOWED_TARGETS"]
const ORIGINAL_SCOPE_MODE = process.env["ARGUS_SCOPE_MODE"]
const ORIGINAL_AUTO_PROVISION = process.env["ARGUS_AUTO_PROVISION_CREDENTIALS"]
beforeEach(() => {
  process.env["ARGUS_SCOPE_MODE"] = "allowlist"
  process.env["ARGUS_ALLOWED_TARGETS"] = "example.com"
  // Keep the unit suite offline: auto-provisioning probes the target over HTTP.
  process.env["ARGUS_AUTO_PROVISION_CREDENTIALS"] = "0"
  resetTargetValidator()
})
afterEach(() => {
  resetTargetValidator()
  if (ORIGINAL_ALLOWED_TARGETS === undefined) delete process.env["ARGUS_ALLOWED_TARGETS"]
  else process.env["ARGUS_ALLOWED_TARGETS"] = ORIGINAL_ALLOWED_TARGETS
  if (ORIGINAL_SCOPE_MODE === undefined) delete process.env["ARGUS_SCOPE_MODE"]
  else process.env["ARGUS_SCOPE_MODE"] = ORIGINAL_SCOPE_MODE
  if (ORIGINAL_AUTO_PROVISION === undefined) process.env.ARGUS_AUTO_PROVISION_CREDENTIALS = "0"
  else process.env["ARGUS_AUTO_PROVISION_CREDENTIALS"] = ORIGINAL_AUTO_PROVISION
})

// ── Pure function tests ──

describe("formatFindingsSummary", () => {
  test("returns formatted string with all zeros when no findings", async () => {
    const { formatFindingsSummary } =
      await import("../../../src/argus/workflow-runner")
    const result = formatFindingsSummary([], "ENG-000", "https://example.com")

    expect(result).toContain("Assessment Complete: https://example.com")
    expect(result).toContain("ENG-000")
    expect(result).toContain("Critical: 0")
    expect(result).toContain("High:     0")
    expect(result).toContain("Medium:   0")
    expect(result).toContain("Low:      0")
    expect(result).not.toContain("Top Findings")
    expect(result).toContain("/report ENG-000")
  })

  test("returns correct critical/high/medium/low counts", async () => {
    const { formatFindingsSummary } =
      await import("../../../src/argus/workflow-runner")
    const ts = new Date().toISOString()
    const findings = [
      { id: "f1", title: "XSS", severity: 4, confidence: 3, tool: "scanner", phase: "recon", status: "PENDING" as const, description: "xss", created_at: ts, updated_at: ts },
      { id: "f2", title: "SQLi", severity: 3, confidence: 2, tool: "scanner", phase: "recon", status: "PENDING" as const, description: "sqli", created_at: ts, updated_at: ts },
      { id: "f3", title: "Info Leak", severity: 1, confidence: 1, tool: "scanner", phase: "recon", status: "PENDING" as const, description: "info", created_at: ts, updated_at: ts },
      { id: "f4", title: "Cookie", severity: 2, confidence: 2, tool: "scanner", phase: "recon", status: "PENDING" as const, description: "cookie", created_at: ts, updated_at: ts },
      { id: "f5", title: "Low Issue", severity: 1, confidence: 0, tool: "scanner", phase: "recon", status: "PENDING" as const, description: "low", created_at: ts, updated_at: ts },
    ]
    const result = formatFindingsSummary(findings, "ENG-001", "https://target.test")

    expect(result).toContain("Critical: 1")
    expect(result).toContain("High:     1")
    expect(result).toContain("Medium:   1")
    expect(result).toContain("Low:      2")
  })

  test("includes top 5 findings ordered by severity", async () => {
    const { formatFindingsSummary } =
      await import("../../../src/argus/workflow-runner")
    const ts = new Date().toISOString()
    const findings = [
      { id: "f1", title: "Critical A", severity: 4, confidence: 3, tool: "t1", phase: "p1", status: "PENDING" as const, description: "crit", created_at: ts, updated_at: ts },
      { id: "f2", title: "High A", severity: 3, confidence: 2, tool: "t2", phase: "p2", status: "PENDING" as const, description: "high", created_at: ts, updated_at: ts },
      { id: "f3", title: "High B", severity: 3, confidence: 2, tool: "t2", phase: "p2", status: "PENDING" as const, description: "high", created_at: ts, updated_at: ts },
      { id: "f4", title: "Medium A", severity: 2, confidence: 2, tool: "t3", phase: "p3", status: "PENDING" as const, description: "med", created_at: ts, updated_at: ts },
      { id: "f5", title: "Medium B", severity: 2, confidence: 1, tool: "t3", phase: "p3", status: "PENDING" as const, description: "med", created_at: ts, updated_at: ts },
      { id: "f6", title: "Low A", severity: 1, confidence: 1, tool: "t4", phase: "p4", status: "PENDING" as const, description: "low", created_at: ts, updated_at: ts },
    ]
    const result = formatFindingsSummary(findings, "ENG-002", "https://target.test")

    expect(result).toContain("Top Findings")
    expect(result).toContain("[CRITICAL] Critical A")
    expect(result).toContain("[HIGH] High A")
    expect(result).toContain("[HIGH] High B")
    expect(result).toContain("[MEDIUM] Medium A")
    expect(result).toContain("[MEDIUM] Medium B")
    expect(result).not.toContain("Low A")
  })

  test("includes engagement ID and target in output", async () => {
    const { formatFindingsSummary } =
      await import("../../../src/argus/workflow-runner")
    const result = formatFindingsSummary([], "ENG-CUSTOM-123", "https://myapp.test")

    expect(result).toContain("ENG-CUSTOM-123")
    expect(result).toContain("https://myapp.test")
  })
})

// ── WorkflowRunner.run() tests ──  const FORMAT_RESULT = { engagementId: "ENG-test-001", findings: 0, critical: 0, high: 0, medium: 0, low: 0, durationMs: 0, error: undefined, allFindings: [], toolsExecuted: new Set(), replanCount: 0 }

  describe("WorkflowRunner", () => {
    function makeDeps() {
    const mockEngagementStore = {
      createEngagement: mock(() => ({ id: "ENG-test-001" })),
      getEngagement: mock(() => ({ id: "ENG-test-001" })),
      updateStatus: mock(() => {}),
      savePhases: mock(() => {}),
      savePhase: mock(() => {}),
      saveFindings: mock(() => {}),
      appendAuditLog: mock(() => {}),
      registerExitHandler: mock(() => {}),
      listEngagements: mock(() => []),
      getFindings: mock(() => []),
      getPhases: mock(() => []),
      getAuditLog: mock(() => []),
      getEvidencePackages: mock(() => []),
      getArtifacts: mock(() => []),
      saveEvidencePackage: mock(() => {}),
      saveArtifact: mock(() => {}),
      saveFindingAnalysis: mock(() => {}),
      getFindingAnalysis: mock(() => null),
      deleteFindingAnalysis: mock(() => {}),
      getValidAnalysis: mock(() => null),
      saveWorkflowSnapshot: mock(() => {}),
      getWorkflowSnapshots: mock(() => []),
      getEvidenceByEngagement: mock(() => []),
      getFinding: mock(() => null),
    }

    const mockWorkflowRegistry = {
      loadAll: mock(() => []),
      getWorkflow: mock(() => ({ name: "test-workflow", phases: [], approval_required: false })),
      findByCapabilities: mock(() => null),
      listWorkflows: mock(() => []),
      addWorkflow: mock(() => {}),
    }

    const mockToolRegistry = {
      load: mock(() => {}),
      selectBest: mock(() => []),
      getTool: mock(() => undefined),
      getToolsByCapability: mock(() => []),
      getCapabilities: mock(() => []),
      listTools: mock(() => []),
      findBestTools: mock(() => []),
      setConfig: mock(() => {}),
      getToolTimeout: mock(() => 120),
      setWorkerToolStatus: mock(() => []),
      getWorkerBlockReason: mock(() => undefined),
      isWorkerBlocked: mock(() => false),
    }

    const mockPlanner = {
      plan: mock(() => ({
        workflow: "test-workflow",
        phases: [
          {
            phaseId: "phase-0-recon",
            name: "recon",
            workflowName: "test-workflow",
            target: "https://example.com",
            requiredCapabilities: ["recon"],
            config: {},
            previousPhaseResults: [],
          },
        ],
        errorRecovery: { "phase-0-recon": "skip_and_continue" },
        planCreatedAt: new Date().toISOString(),
      })),
      replan: mock(() => null),
    }

    const mockExecutor = {
      execute: mock(() => ({
        phaseId: "phase-0-recon",
        status: "completed",
        findings: [],
        artifacts: [],
        errors: [],
        durationMs: 42,
      })),
      loadGates: mock(() => {}),
      setFeatureFlags: mock(() => {}),
      setExecutionOptions: mock(() => {}),
      setOnProgress: mock(() => {}),
      setToolConfig: mock(() => {}),
      setBlitzMode: mock(() => {}),
      getToolHealth: mock(() => []),
    }

    const mockBridge = {
      connect: mock(() => Promise.resolve()),
      disconnect: mock(() => Promise.resolve()),
      isHealthy: mock(() => Promise.resolve(true)),
      killChild: mock(() => {}),
      restartWorker: mock(() => Promise.resolve()),
      setRegistryTools: mock(() => {}),
      supervisor: { degraded: false },
      callTool: mock(async (_tool: string, _args: unknown, _timeout?: number) => ({
        success: true,
        data: { verified: true, confidence: "HIGH", reason: "Mock MCP verification passed" },
      })),
      phaseComplete: mock(() => Promise.resolve({
        stop: false,
        next_capabilities: [],
        reasoning: "",
        fallback: false,
      })),
      getAttackGraph: mock(() => Promise.resolve({
        chains: [],
        chain_plans: [],
      })),
      acquireEngagementLock: mock(() => Promise.resolve({ acquired: true })),
      resetCircuitBreaker: mock(() => {}),
    }

    const mockConfidenceEngine = {
      promote: mock((finding: any) => finding.confidence ?? 0),
      shouldFinalize: mock(() => false),
    }

    const mockCredStore = {
      load: mock(() => {}),
      getAllCredentials: mock(() => ({})),
      clear: mock(() => {}),
      getCredentials: mock(() => null),
      listRoles: mock(() => []),
      getDefaultRole: mock(() => undefined),
      getDefaultCredentials: mock(() => null),
    }

    return {
      mockEngagementStore,
      mockWorkflowRegistry,
      mockToolRegistry,
      mockPlanner,
      mockExecutor,
      mockBridge,
      mockConfidenceEngine,
      mockCredStore,
      deps: {
        store: mockEngagementStore as any,
        workflowRegistry: mockWorkflowRegistry as any,
        toolRegistry: mockToolRegistry as any,
        planner: mockPlanner as any,
        executor: mockExecutor as any,
        bridge: mockBridge as any,
        confidenceEngine: mockConfidenceEngine as any,
        credStore: mockCredStore as any,
        // Verification plans in this suite fail before any browser method is
        // used. The seam keeps the tests browser-free while production still
        // requires a confined managed browser.
        openManagedBrowser: (async () => ({
          engine: {} as any,
          stop: async () => {},
        })) as any,
      },
    }
  }

  test("creates new engagement and runs workflow successfully", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { mockEngagementStore, mockWorkflowRegistry, mockToolRegistry, mockPlanner, mockExecutor, mockBridge, deps } = makeDeps()

    const runner = new WorkflowRunner(deps)
    const result = await runner.run({ target: "https://example.com" })

    expect(mockEngagementStore.createEngagement).toHaveBeenCalledWith("https://example.com", "assessment")
    expect(mockEngagementStore.updateStatus).toHaveBeenCalledWith("ENG-test-001", "RUNNING")
    expect(mockBridge.connect).toHaveBeenCalled()
    expect(mockWorkflowRegistry.loadAll).toHaveBeenCalled()
    expect(mockToolRegistry.load).toHaveBeenCalled()
    expect(mockPlanner.plan).toHaveBeenCalledWith("https://example.com", undefined, expect.objectContaining({ useLLM: false }))
    // replan is only called when phases produce findings (empty findings phases skip replan)
    expect(mockBridge.connect).toHaveBeenCalled()
    expect(mockExecutor.loadGates).toHaveBeenCalledWith("test-workflow")
    expect(mockExecutor.execute).toHaveBeenCalledTimes(1)
    expect(mockEngagementStore.updateStatus).toHaveBeenCalledWith("ENG-test-001", "COMPLETED")
    expect(mockEngagementStore.saveFindings).toHaveBeenCalled()
    expect(mockBridge.disconnect).toHaveBeenCalled()

    expect(result.engagementId).toBe("ENG-test-001")
  })

  test("surfaces Blitz fallbacks in the run's degradations", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { mockExecutor, deps } = makeDeps()
    deps.executor.execute = mock(() => ({
      phaseId: "phase-0-recon",
      status: "completed",
      findings: [],
      artifacts: [],
      errors: [],
      durationMs: 10,
      // The executor attaches Blitz fallbacks to the phase result.
      degradations: ["LLM planning unavailable: provider down"],
      usage: { max_total_tokens: 1000, tokens_used: 1200, remaining: 0, exhausted: true },
    }))

    const runner = new WorkflowRunner(deps)
    const result = await runner.run({ target: "https://example.com", blitz: true })

    expect(result.degradations?.join(" ")).toContain("provider down")
    // The shared token allowance and its exhaustion are visible on the result.
    expect(result.blitzUsage?.exhausted).toBe(true)
    expect(result.blitzUsage?.tokens_used).toBe(1200)
  })

  test("checkpoints reconcile auth identities and the worker execution ledger", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { mockEngagementStore, mockExecutor, mockBridge, deps } = makeDeps()
    deps.store.saveCheckpoint = mock(() => {})
    deps.credStore.listRoles = mock(() => ["attacker"])
    deps.executor.execute = mock(() => ({
      phaseId: "phase-0-recon",
      status: "completed",
      findings: [],
      artifacts: [],
      errors: [],
      durationMs: 42,
      actionRecords: [{
        tool: "nuclei",
        capability: "web_recon",
        outcome: "succeeded-with-findings",
        reasoning: "engine chose nuclei",
        identity: "attacker",
        source: "llm",
      }],
    }))
    deps.bridge.budgetStatus = mock(async () => ({
      engagementId: "ENG-test-001",
      toolCalls: 1,
      executedTools: ["nuclei"],
      identities: ["attacker"],
      sessions: 1,
    }))

    const runner = new WorkflowRunner(deps)
    await runner.run({ target: "https://example.com" })

    expect(deps.store.saveCheckpoint).toHaveBeenCalled()
    const saved = (deps.store.saveCheckpoint as any).mock.calls.at(-1)[0]
    expect(saved.actions[0]).toMatchObject({
      source: "plan",
      by: "local-operator",
    })
    expect(saved.actions[0].provenance.actions).toEqual([expect.objectContaining({
      tool: "nuclei",
      identity: "attacker",
      source: "llm",
    })])
    expect(saved.authIdentities).toEqual(["credential:attacker", "worker:attacker"])
    expect(saved.workerBudget).toMatchObject({
      toolCalls: 1,
      executedTools: ["nuclei"],
      identities: ["attacker"],
      sessions: 1,
    })
  })

  // ── Post-replan durability (crash window) ──
  // A hard termination between replanning and the next phase boundary used to
  // leave the previous checkpoint on disk: stale counters, no inserted phases.
  function depsWithReplanInsert() {
    const made = makeDeps()
    const saved: any[] = []
    made.deps.store.saveCheckpoint = mock((checkpoint: any) => {
      saved.push(JSON.parse(JSON.stringify(checkpoint)))
    })
    made.deps.planner.plan = mock(() => ({
      workflow: "test-workflow",
      phases: [
        {
          phaseId: "phase-1", name: "recon", workflowName: "test-workflow", target: "https://example.com",
          requiredCapabilities: [], config: {}, previousPhaseResults: [], toolExecution: "sequential", replanCycle: false,
        },
        {
          phaseId: "phase-2", name: "verify", workflowName: "test-workflow", target: "https://example.com",
          requiredCapabilities: [], config: {}, previousPhaseResults: [], toolExecution: "sequential", replanCycle: false,
        },
      ],
      errorRecovery: {},
      planCreatedAt: new Date().toISOString(),
    }))
    let cycles = 0
    made.deps.planner.replan = mock((ctx: any) => {
      if (cycles++ > 0) return null
      ctx.replanCount = (ctx.replanCount ?? 0) + 1
      return [{
        phaseId: "replan-1-manual", name: "replan-manual", workflowName: "replan", target: "https://example.com",
        requiredCapabilities: [], config: {}, previousPhaseResults: [], toolExecution: "sequential", replanCycle: true,
      }]
    })
    return { ...made, saved }
  }

  test("writes the post-replan checkpoint before the inserted phase executes", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { deps, saved } = depsWithReplanInsert()

    let checkpointAtInsertedPhase: any
    deps.executor.execute = mock((phase: any) => {
      if (phase.phaseId === "replan-1-manual") checkpointAtInsertedPhase = saved.at(-1)
      return {
        phaseId: phase.phaseId, status: "completed", findings: [], artifacts: [], errors: [], durationMs: 1,
      }
    })

    process.env.ARGUS_MAX_REPLANS = "1"
    process.env.ARGUS_LLM_MAX_REPLANS = "0"
    try {
      const runner = new WorkflowRunner(deps)
      await runner.run({ target: "https://example.com" })
    } finally {
      delete process.env.ARGUS_MAX_REPLANS
      delete process.env.ARGUS_LLM_MAX_REPLANS
    }

    expect(checkpointAtInsertedPhase).toBeDefined()
    expect(checkpointAtInsertedPhase.completedAt).toBeUndefined()
    expect(checkpointAtInsertedPhase.plan.phases.map((p: any) => p.phaseId)).toContain("replan-1-manual")
    expect(checkpointAtInsertedPhase.actions.some((a: any) => a.id === "replan-1-manual")).toBe(true)
    expect(checkpointAtInsertedPhase.replanUsage).toEqual({ rule: 1, llm: 0 })
    // Limit provenance: the run recorded the numbers that actually bound it,
    // not `null` with a plan to re-read the environment after a restart.
    expect(checkpointAtInsertedPhase.limits).toMatchObject({ maxReplans: 1, llmMaxReplans: 0 })
  })

  test("does not wait on the worker ledger before committing the post-replan checkpoint", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { deps, saved } = depsWithReplanInsert()

    const snapshot = { toolCalls: 3, executedTools: ["nuclei"], identities: ["attacker"], sessions: 1 }
    let budgetCalls = 0
    deps.bridge.budgetStatus = mock(() => {
      budgetCalls++
      if (budgetCalls === 1) {
        return Promise.resolve({ engagementId: "ENG-test-001", ...snapshot })
      }
      // Any further RPC never answers. If the post-replan checkpoint awaited
      // it, the inserted phase would never run and this test would time out.
      return new Promise(() => {})
    })

    let insertedPhaseRan!: () => void
    const ran = new Promise<void>((resolve) => { insertedPhaseRan = resolve })
    deps.executor.execute = mock((phase: any) => {
      if (phase.phaseId === "replan-1-manual") insertedPhaseRan()
      return {
        phaseId: phase.phaseId, status: "completed", findings: [], artifacts: [], errors: [], durationMs: 1,
      }
    })

    const runner = new WorkflowRunner(deps)
    // Isolate the test from network-dependent credential auto-provisioning,
    // which otherwise delays phase start past the timer below on a slow or
    // offline machine. The assertion is unchanged: the inserted phase must
    // run even though the worker ledger RPC never answers.
    const previousAutoProvision = process.env.ARGUS_AUTO_PROVISION_CREDENTIALS
    process.env.ARGUS_AUTO_PROVISION_CREDENTIALS = "0"
    // Deterministic synchronization: resolve on the explicit phase-start event
    // for the inserted phase (or its executor call), not after a wall-clock
    // delay. The timer below is only a deadlock guard for the failing case.
    void runner.run({
      target: "https://example.com",
      onProgress: (event) => {
        if (
          typeof event !== "string" &&
          event.type === "phase_start" &&
          (event as { phaseId?: string }).phaseId === "replan-1-manual"
        ) {
          insertedPhaseRan()
        }
      },
    })
    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      await Promise.race([
        ran,
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error("inserted phase never ran: the checkpoint waited on the worker ledger")), 15_000)
        }),
      ])
    } finally {
      if (timer) clearTimeout(timer)
      if (previousAutoProvision === undefined) delete process.env.ARGUS_AUTO_PROVISION_CREDENTIALS
      else process.env.ARGUS_AUTO_PROVISION_CREDENTIALS = previousAutoProvision
    }

    // The durable record reuses the last ledger snapshot instead of an RPC.
    expect(saved.at(-1).workerBudget).toEqual(snapshot)
    expect(saved.at(-1).plan.phases.map((p: any) => p.phaseId)).toContain("replan-1-manual")
  })

  test("a cooperative stop skips remaining phases and reports stopped", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { mockEngagementStore, mockExecutor, deps } = makeDeps()

    const runner = new WorkflowRunner(deps)
    const result = await runner.run({ target: "https://example.com", shouldStop: () => true })

    expect(mockExecutor.execute).not.toHaveBeenCalled()
    expect(result.stopped).toBe(true)
    expect(result.success).toBe(false)
    // Stage 6.2: a cooperative stop is an explicit INTERRUPTED state (resumable),
    // not PAUSED and certainly not COMPLETED.
    expect(mockEngagementStore.updateStatus).toHaveBeenCalledWith("ENG-test-001", "INTERRUPTED")
    expect(mockEngagementStore.savePhase).toHaveBeenCalledWith(
      "ENG-test-001",
      expect.objectContaining({ status: "SKIPPED" }),
    )
  })

  // Step 2 acceptance: an autonomous run refused by the scope guard must fail
  // before any phase executes, and must not leave the engagement reading RUNNING.
  test("autonomous scope refusal marks the engagement FAILED and runs no phase", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { resetTargetValidator } = await import("../../../src/argus/shared/target-validator")
    const { setConfigPaths } = await import("../../../src/argus/config/paths")
    const { mockEngagementStore, mockExecutor, deps } = makeDeps()
    const { mkdtempSync, rmSync, writeFileSync } = await import("fs")
    const { tmpdir } = await import("os")
    const { join } = await import("path")

    const dir = mkdtempSync(join(tmpdir(), "argus-autonomous-refusal-"))
    writeFileSync(join(dir, "argus.config.yaml"), "security:\n  scope:\n    mode: warn\n    allowed_targets:\n      - example.com\n", "utf-8")
    setConfigPaths({ project: join(dir, "argus.config.yaml"), user: join(dir, "no-user.yaml") })
    const prevCwd = process.cwd()
    const prevAutonomous = process.env.ARGUS_AUTONOMOUS
    const prevMode = process.env.ARGUS_SCOPE_MODE
    const prevTargets = process.env.ARGUS_ALLOWED_TARGETS
    process.env.ARGUS_AUTONOMOUS = "1"
    // Let the config file decide the mode so the legacy warn refusal is tested.
    delete process.env.ARGUS_SCOPE_MODE
    delete process.env.ARGUS_ALLOWED_TARGETS
    process.chdir(dir)
    resetTargetValidator()
    try {
      const runner = new WorkflowRunner(deps)
      await expect(runner.run({ target: "https://example.com" })).rejects.toThrow(
        "must be explicitly set to 'allowlist'",
      )
      expect(mockEngagementStore.updateStatus).toHaveBeenCalledWith("ENG-test-001", "FAILED")
      expect(mockExecutor.execute).not.toHaveBeenCalled()
      expect(mockEngagementStore.saveFindings).not.toHaveBeenCalled()
    } finally {
      process.chdir(prevCwd)
      setConfigPaths({})
      resetTargetValidator()
      if (prevAutonomous === undefined) delete process.env.ARGUS_AUTONOMOUS
      else process.env.ARGUS_AUTONOMOUS = prevAutonomous
      if (prevMode === undefined) process.env.ARGUS_SCOPE_MODE = "allowlist"
      else process.env.ARGUS_SCOPE_MODE = prevMode
      if (prevTargets === undefined) process.env.ARGUS_ALLOWED_TARGETS = "example.com"
      else process.env.ARGUS_ALLOWED_TARGETS = prevTargets
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("uses existing engagementId when provided", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { mockEngagementStore, deps } = makeDeps()

    const runner = new WorkflowRunner(deps)
    const result = await runner.run({
      target: "https://example.com",
      engagementId: "ENG-EXISTING-1",
    })

    expect(mockEngagementStore.getEngagement).toHaveBeenCalledWith("ENG-EXISTING-1")
    expect(mockEngagementStore.createEngagement).not.toHaveBeenCalled()
    expect(mockEngagementStore.updateStatus).toHaveBeenCalledWith("ENG-EXISTING-1", "RUNNING")
  })

  test("throws error when engagementId not found in store", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { deps } = makeDeps()
    deps.store.getEngagement = mock(() => null)

    const runner = new WorkflowRunner(deps)

    await expect(
      runner.run({ target: "https://example.com", engagementId: "ENG-MISSING" }),
    ).rejects.toThrow("Engagement ENG-MISSING not found in store")
  })

  test("calls onProgress callbacks during execution", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { deps } = makeDeps()
    const runner = new WorkflowRunner(deps)
    const onProgress = mock(() => {})

    await runner.run({ target: "https://example.com", onProgress })

    expect(onProgress).toHaveBeenCalled()
    const calls = onProgress.mock.calls.map((c: any[]) => String(c[0]))
    expect(calls.some((s: string) => s.includes("Target validated"))).toBe(true)
    expect(calls.some((s: string) => s.includes("Engagement created"))).toBe(true)
    expect(calls.some((s: string) => s.includes("Planning assessment"))).toBe(true)
    expect(calls.some((s: string) => s.includes("MCP workers connected"))).toBe(true)
  })

  test("handles execution error gracefully", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { deps } = makeDeps()
    deps.executor.execute = mock(() => { throw new Error("Phase crashed") })

    const runner = new WorkflowRunner(deps)
    const onProgress = mock(() => {})

    const result = await runner.run({ target: "https://example.com", onProgress })

    // Status set to FAILED
    expect(deps.store.updateStatus).toHaveBeenCalledWith("ENG-test-001", "FAILED")
    // Audit log appended
    expect(deps.store.appendAuditLog).toHaveBeenCalledWith(
      "ENG-test-001",
      "RUNNER_ERROR",
      expect.stringContaining("Phase crashed"),
    )
    // Result still returned
    expect(result.engagementId).toBe("ENG-test-001")
    // Progress reported error
    const calls = onProgress.mock.calls.map((c: any[]) => String(c[0]))
    expect(calls.some((s: string) => s.includes("Error"))).toBe(true)
    expect(calls.some((s: string) => s.includes("failed"))).toBe(true)
  })

  // Regression: a storage failure during teardown must not skip
  // bridge.disconnect(). The MCP worker is a child process whose pipes keep the
  // event loop alive, so a skipped disconnect hangs the CLI after
  // "Assessment complete" (seen in the 2026-09-30 autonomous run, where the
  // master-key cache TTL expired mid-run and saveFindings threw).
  test("still disconnects the bridge when persisting findings throws", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { mockBridge, deps } = makeDeps()
    deps.store.saveFindings = mock(() => { throw new Error("master key not loaded") })

    const runner = new WorkflowRunner(deps)
    const onProgress = mock(() => {})

    const result = await runner.run({ target: "https://example.com", onProgress })

    // Teardown must complete even though persistence failed
    expect(mockBridge.disconnect).toHaveBeenCalled()
    // ...and the run must not be reported as a success over an empty database
    expect(result.success).toBe(false)
    expect(String(result.error)).toContain("master key not loaded")
    const calls = onProgress.mock.calls.map((c: any[]) => String(c[0]))
    expect(calls.some((s: string) => s.includes("Failed to persist results"))).toBe(true)
  })

  test("saves findings even when execution has error", async () => {
    const partialFindings = [
      {
        id: "find-1",
        title: "Found before crash",
        severity: 3,
        confidence: 2,
        status: "PENDING" as const,
        description: "test",
        tool: "scanner",
        phase: "phase-0-recon",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      },
    ]

    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { deps } = makeDeps()
    deps.executor.execute = mock(() => ({
      phaseId: "phase-0-recon",
      status: "completed",
      findings: partialFindings,
      artifacts: [],
      errors: [],
      durationMs: 10,
    }))

    const runner = new WorkflowRunner(deps)
    const result = await runner.run({ target: "https://example.com" })

    expect(deps.store.saveFindings).toHaveBeenCalled()
  })

  test("calls replan after phase execution and appends new phases", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { deps } = makeDeps()
    const replanPhase = {
      phaseId: "replan-1-JWT_ANALYSIS",
      name: "replan-jwt_analysis",
      workflowName: "replan",
      target: "https://example.com",
      requiredCapabilities: ["jwt_analysis"],
      config: {},
      previousPhaseResults: [],
      toolExecution: "sequential",
      replanCycle: true,
    }
    deps.planner.replan = mock(() => [replanPhase])
    deps.executor.execute = mock(() => ({
      phaseId: "phase-0-recon",
      status: "completed",
      findings: [],
      artifacts: [],
      errors: [],
      durationMs: 10,
    }))

    const runner = new WorkflowRunner(deps)
    const result = await runner.run({ target: "https://example.com" })

    expect(deps.planner.replan).toHaveBeenCalled()
    // Initial phases, the replan insert, and the finalization save that
    // reconciles the phase rows with the persisted checkpoint/findings.
    expect(deps.store.savePhases).toHaveBeenCalledTimes(3)
    expect(deps.store.appendAuditLog).toHaveBeenCalledWith(
      "ENG-test-001", "REPLAN_INSERT", expect.stringContaining("1 replan phase(s)")
    )
    expect(result.engagementId).toBe("ENG-test-001")
  })

  test("executes appended replan phases in same run", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { deps } = makeDeps()
    const replanPhase = {
      phaseId: "replan-1-JWT_ANALYSIS",
      name: "replan-jwt_analysis",
      workflowName: "replan",
      target: "https://example.com",
      requiredCapabilities: ["jwt_analysis"],
      config: {},
      previousPhaseResults: [],
      toolExecution: "sequential",
      replanCycle: true,
    }
    let replanCallCount = 0
    deps.planner.replan = mock(() => {
      if (replanCallCount++ === 0) return [replanPhase]
      return null
    })
    let executeCallCount = 0
    deps.executor.execute = mock(() => ({
      phaseId: executeCallCount++ === 0 ? "phase-0-recon" : "replan-1-JWT_ANALYSIS",
      status: "completed",
      findings: [],
      artifacts: [],
      errors: [],
      durationMs: 10,
    }))

    const runner = new WorkflowRunner(deps)
    const result = await runner.run({ target: "https://example.com" })

    expect(deps.executor.execute).toHaveBeenCalledTimes(2)
    expect(result.engagementId).toBe("ENG-test-001")
  })

  test("tracks replanCount progression across calls", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { deps } = makeDeps()
    const capturedCounts: number[] = []
    deps.planner.replan = mock((ctx: any) => {
      capturedCounts.push(ctx.replanCount)
      ctx.replanCount++
      return null
    })
    deps.executor.execute = mock(() => ({
      phaseId: "phase-0-recon",
      status: "completed",
      findings: [{ id: "f1", title: "Test", severity: 2, confidence: 2, status: "PENDING" as const, description: "", tool: "scanner", phase: "phase", created_at: new Date().toISOString(), updated_at: new Date().toISOString() }],
      artifacts: [],
      errors: [],
      durationMs: 10,
    }))

    const runner = new WorkflowRunner(deps)
    await runner.run({ target: "https://example.com" })

    expect(capturedCounts.length).toBeGreaterThanOrEqual(1)
    expect(capturedCounts[0]).toBe(0)
  })

  test("does not call replan after replan phases", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { deps } = makeDeps()
    const replanPhase = {
      phaseId: "replan-1-JWT_ANALYSIS",
      name: "replan-jwt_analysis",
      workflowName: "replan",
      target: "https://example.com",
      requiredCapabilities: ["jwt_analysis"],
      config: {},
      previousPhaseResults: [],
      toolExecution: "sequential",
      replanCycle: true,
    }
    let replanCallCount = 0
    deps.planner.replan = mock(() => {
      replanCallCount++
      if (replanCallCount === 1) return [replanPhase]
      return null
    })
    let executeCallCount = 0
    deps.executor.execute = mock(() => ({
      phaseId: executeCallCount++ === 0 ? "phase-0-recon" : "replan-1-JWT_ANALYSIS",
      status: "completed",
      findings: [],
      artifacts: [],
      errors: [],
      durationMs: 10,
    }))

    const runner = new WorkflowRunner(deps)
    await runner.run({ target: "https://example.com" })

    expect(replanCallCount).toBe(1)  // replan called once
    expect(executeCallCount).toBe(2)  // original + replan phase
  })

  test("supports multiple replan cycles across original phases", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const { deps } = makeDeps()
    let replanCallIdx = 0
    deps.planner.plan = mock(() => ({
      workflow: "test-workflow",
      phases: [
        {
          phaseId: "phase-0-recon",
          name: "recon",
          workflowName: "test-workflow",
          target: "https://example.com",
          requiredCapabilities: ["web_recon"],
          config: {},
          previousPhaseResults: [],
        },
        {
          phaseId: "phase-1-scan",
          name: "scan",
          workflowName: "test-workflow",
          target: "https://example.com",
          requiredCapabilities: ["vulnerability_scanning"],
          config: {},
          previousPhaseResults: [],
        },
      ],
      errorRecovery: { "phase-0-recon": "skip_and_continue", "phase-1-scan": "skip_and_continue" },
      planCreatedAt: new Date().toISOString(),
    }))
    const replanPhase1 = {
      phaseId: "replan-1-JWT_ANALYSIS",
      name: "replan-jwt_analysis",
      workflowName: "replan",
      target: "https://example.com",
      requiredCapabilities: ["jwt_analysis"],
      config: {},
      previousPhaseResults: [],
      toolExecution: "sequential",
      replanCycle: true,
    }
    const replanPhase2 = {
      phaseId: "replan-2-SQLI",
      name: "replan-sqli_detection",
      workflowName: "replan",
      target: "https://example.com",
      requiredCapabilities: ["sqli_detection"],
      config: {},
      previousPhaseResults: [],
      toolExecution: "sequential",
      replanCycle: true,
    }
    deps.planner.replan = mock(() => {
      const result = replanCallIdx === 0 ? [replanPhase1] : replanCallIdx === 1 ? [replanPhase2] : null
      replanCallIdx++
      return result
    })
    let executeCallCount = 0
    deps.executor.execute = mock(() => ({
      phaseId: [
        "phase-0-recon",
        "replan-1-JWT_ANALYSIS",
        "phase-1-scan",
        "replan-2-SQLI",
      ][executeCallCount] ?? "phase-0-recon",
      status: "completed",
      findings: [],
      artifacts: [],
      errors: [],
      durationMs: 10,
    }))

    const runner = new WorkflowRunner(deps)
    const result = await runner.run({ target: "https://example.com" })

    expect(deps.planner.replan).toHaveBeenCalledTimes(2)
    expect(deps.executor.execute).toHaveBeenCalledTimes(4)
    expect(result.engagementId).toBe("ENG-test-001")
  })

  describe("autonomous-mode scope guard (blocker 36)", () => {
    test("throws when ARGUS_AUTONOMOUS=1 and config is missing or malformed", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      const runner = new WorkflowRunner(deps)

      process.env.ARGUS_AUTONOMOUS = "1"
      try {
        await expect(
          runner.run({ target: "https://example.com" }),
        ).rejects.toThrow("config file 'argus.config.yaml' is missing or malformed")
      } finally {
        delete process.env.ARGUS_AUTONOMOUS
      }
    })

    test("does not throw in non-autonomous mode when config is missing", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      const runner = new WorkflowRunner(deps)

      // In non-autonomous mode, missing config should not throw
      // (it falls back to defaults with a warning)
      const result = await runner.run({ target: "https://example.com" })
      expect(result.engagementId).toBe("ENG-test-001")
    })

    test("ARGUS_AUTONOMOUS='true' also triggers guard", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      const runner = new WorkflowRunner(deps)

      process.env.ARGUS_AUTONOMOUS = "true"
      try {
        await expect(
          runner.run({ target: "https://example.com" }),
        ).rejects.toThrow("config file 'argus.config.yaml' is missing or malformed")
      } finally {
        delete process.env.ARGUS_AUTONOMOUS
      }
    })

    test("non-autonomous mode proceeds even when ARGUS_AUTONOMOUS is not set", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      const runner = new WorkflowRunner(deps)

      delete process.env.ARGUS_AUTONOMOUS
      const result = await runner.run({ target: "https://example.com" })
      expect(result.engagementId).toBe("ENG-test-001")
      expect(result.success).toBe(true)
    })
  })

  // ── MCP verification (mcpVerifyFindings) ──
  describe("MCP verification (mcpVerifyFindings)", () => {
    test("calls MCP verification for SQLi findings during run()", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()

      const callToolMock = mock(async (_tool: string, _args: any, _timeout?: number) => ({
        success: true,
        data: { verified: true, confidence: "HIGH", reason: "Payload reflected in response" },
      }))
      deps.bridge.callTool = callToolMock

      const sqliFinding = {
        id: "find-sqli-1",
        title: "SQL Injection in login",
        severity: 3,
        confidence: 2,
        status: "PENDING" as const,
        description: "SQLi in /login?user=admin' OR '1'='1",
        subtype: "sqli",
        tool: "scanner",
        phase: "scan",
        url: "https://example.com/login",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      deps.executor.execute = mock(() => ({
        phaseId: "phase-0-recon",
        status: "completed",
        findings: [sqliFinding],
        artifacts: [],
        errors: [],
        durationMs: 10,
      }))

      const runner = new WorkflowRunner(deps)
      await runner.run({ target: "https://example.com" })

      expect(callToolMock).toHaveBeenCalledWith(
        "finding_verifier",
        expect.objectContaining({ finding_type: "sqli" }),
        expect.any(Number),
        undefined,
        expect.any(String),
      )
    })

    test("skips MCP verification for non-verifiable subtypes (bola)", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()

      const callToolMock = mock(() => {})
      deps.bridge.callTool = callToolMock

      const bolaFinding = {
        id: "find-bola-1",
        title: "BOLA in profile endpoint",
        severity: 3,
        confidence: 2,
        status: "PENDING" as const,
        description: "BOLA in /api/profile",
        subtype: "bola",
        tool: "scanner",
        phase: "scan",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      deps.executor.execute = mock(() => ({
        phaseId: "phase-0-recon",
        status: "completed",
        findings: [bolaFinding],
        artifacts: [],
        errors: [],
        durationMs: 10,
      }))

      const runner = new WorkflowRunner(deps)
      await runner.run({ target: "https://example.com" })

      expect(callToolMock).not.toHaveBeenCalled()
    })

    test("skips MCP verification for already-verified findings", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()

      const callToolMock = mock(() => {})
      deps.bridge.callTool = callToolMock

      const alreadyVerified = {
        id: "find-sqli-2",
        title: "SQL Injection already verified",
        severity: 3,
        confidence: 4,
        status: "PENDING" as const,
        description: "SQLi in /search",
        subtype: "sqli",
        tool: "scanner",
        phase: "scan",
        verificationResult: { passed: true, summary: "Already verified", verifier: "browser", verifiedAt: new Date().toISOString() },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      deps.executor.execute = mock(() => ({
        phaseId: "phase-0-recon",
        status: "completed",
        findings: [alreadyVerified],
        artifacts: [],
        errors: [],
        durationMs: 10,
      }))

      const runner = new WorkflowRunner(deps)
      await runner.run({ target: "https://example.com" })

      expect(callToolMock).not.toHaveBeenCalled()
    })

    test("emits warning when bridge is null (executorBridge not set)", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      // Create runner without deps — executorBridge starts as null
      const runner = new WorkflowRunner()

      const onProgress = mock((_msg: string) => {})
      const emit = (event: any) => {
        if (typeof event === "string") onProgress(event)
      }

      const sqlFinding = {
        id: "find-sqli-null",
        title: "SQLi with null bridge",
        severity: 3,
        confidence: 2,
        status: "PENDING" as const,
        description: "SQLi in /login",
        subtype: "sqli",
        tool: "scanner",
        phase: "scan",
        url: "https://example.com/login",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      // Access private method via any cast
      await (runner as any).mcpVerifyFindings(
        [sqlFinding],
        "https://example.com",
        "ENG-NULL-BRIDGE",
        emit,
      )

      expect(onProgress).toHaveBeenCalledWith(
        expect.stringContaining("bridge not available"),
      )
    })

    test("emits warning when bridge.callTool throws", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()

      const callToolMock = mock(async () => {
        throw new Error("Connection refused")
      })
      deps.bridge.callTool = callToolMock

      const sqliFinding = {
        id: "find-sqli-throw",
        title: "SQLi that triggers bridge error",
        severity: 3,
        confidence: 2,
        status: "PENDING" as const,
        description: "SQLi in /search",
        subtype: "sqli",
        tool: "scanner",
        phase: "scan",
        url: "https://example.com/search",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      deps.executor.execute = mock(() => ({
        phaseId: "phase-0-recon",
        status: "completed",
        findings: [sqliFinding],
        artifacts: [],
        errors: [],
        durationMs: 10,
      }))

      const onProgress = mock(() => {})
      const runner = new WorkflowRunner(deps)
      await runner.run({ target: "https://example.com", onProgress })

      const calls = onProgress.mock.calls.map((c: any[]) => String(c[0]))
      expect(calls.some((s: string) => s.includes("MCP bridge call failed"))).toBe(true)
      expect(calls.some((s: string) => s.includes("Connection refused"))).toBe(true)
    })

    test("does not verify when callTool returns unverified", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()

      const callToolMock = mock(async (_tool: string, _args: any, _timeout?: number) => ({
        success: true,
        data: { verified: false, confidence: "LOW", reason: "Payload not reflected" },
      }))
      deps.bridge.callTool = callToolMock

      const sqliFinding = {
        id: "find-sqli-unver",
        title: "SQLi not confirmed",
        severity: 3,
        confidence: 2,
        status: "PENDING" as const,
        description: "SQLi in /login",
        subtype: "sqli",
        tool: "scanner",
        phase: "scan",
        url: "https://example.com/login",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      deps.executor.execute = mock(() => ({
        phaseId: "phase-0-recon",
        status: "completed",
        findings: [sqliFinding],
        artifacts: [],
        errors: [],
        durationMs: 10,
      }))

      const runner = new WorkflowRunner(deps)
      const result = await runner.run({ target: "https://example.com" })

      // Finding should still be in results, but no verificationResult set
      expect(result.allFindings).toHaveLength(1)
      expect(result.allFindings[0].id).toBe("find-sqli-unver")
      expect(result.allFindings[0].verificationResult).toBeUndefined()
    })

    test("verifies XSS via MCP when subtype matches", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()

      const callToolMock = mock(async (_tool: string, _args: any, _timeout?: number) => ({
        success: true,
        data: { verified: true, confidence: "HIGH", reason: "XSS payload reflected" },
      }))
      deps.bridge.callTool = callToolMock

      const xssFinding = {
        id: "find-xss-1",
        title: "Reflected XSS in search",
        severity: 3,
        confidence: 2,
        status: "PENDING" as const,
        description: "XSS in /search?q=<script>alert(1)</script>",
        subtype: "xss",
        tool: "scanner",
        phase: "scan",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      // Call mcpVerifyFindings directly to avoid browser verification
      // (XSS is now in noAuthSubtypes, so it would trigger Playwright
      // browser verification via runner.run(), which requires a real browser).
      const runner = new WorkflowRunner(deps)
      ;(runner as any).executorBridge = deps.bridge
      const onProgress = mock((_msg: string) => {})
      const emit = (event: any) => {
        if (typeof event === "string") onProgress(event)
      }
      await (runner as any).mcpVerifyFindings(
        [xssFinding],
        "https://example.com",
        "ENG-test-001",
        emit,
      )

      expect(callToolMock).toHaveBeenCalledWith(
        "finding_verifier",
        expect.objectContaining({ finding_type: "xss" }),
        expect.any(Number),
        undefined,
        "ENG-test-001",
      )
    })

    test("an HTTP probe result is suspected and cannot be promoted past HIGH", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      deps.bridge.callTool = mock(async () => ({
        success: true,
        data: {},
        structured: [{
          contract_version: 1,
          finding_id: "find-sqli-1",
          engagement_id: "ENG-test-002",
          state: "verified",
          verified: true,
          authoritative: true,
          persisted: true,
          verification_result_id: "vr-probe-1",
          reason: "endpoint returned 200",
          confidence: "HIGH",
        }],
      }))

      const probeFinding: any = {
        id: "find-sqli-1",
        title: "Possible SQL injection",
        severity: 3,
        confidence: 2,
        status: "PENDING" as const,
        description: "Login form returns a SQL error page",
        subtype: "sqli",
        tool: "scanner",
        phase: "scan",
        cwe: "CWE-918",
        evidence: [{ packageId: "pkg-1", findingId: "f-1", artifacts: [], packageHash: "abc", createdAt: new Date().toISOString() }],
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      const runner = new WorkflowRunner(deps)
      ;(runner as any).executorBridge = deps.bridge
      const emit = (_event: any) => {}
      await (runner as any).mcpVerifyFindings([probeFinding], "https://example.com", "ENG-test-002", emit)

      // The probe answered — that is reachability, not a reproduction.
      expect(probeFinding.verificationResult?.proofStatus).toBe(ProofStatus.SUSPECTED)
      expect(probeFinding.verificationResult?.controls).toEqual([])

      const engine = new ConfidenceEngine()
      const asFinding = probeFinding
      let promoted = engine.promote(asFinding)
      while (promoted !== asFinding.confidence) {
        asFinding.confidence = promoted
        promoted = engine.promote(asFinding)
      }
      expect(asFinding.confidence).toBe(3) // HIGH, never VERIFIED/CONFIRMED
    })

    test("rejects legacy verification envelopes without authority metadata", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()

      const cases: Array<{ label: string; data: Record<string, unknown> }> = [
        { label: "missing identity", data: { verified: true, reason: "legacy" } },
        {
          label: "missing persistence metadata",
          data: {
            verified: true,
            finding_id: "find-sqli-legacy",
            engagement_id: "ENG-test-legacy",
            authoritative: true,
            reason: "legacy",
          },
        },
        {
          label: "missing verification result id",
          data: {
            contract_version: 1,
            state: "verified",
            verified: true,
            finding_id: "find-sqli-legacy",
            engagement_id: "ENG-test-legacy",
            authoritative: true,
            persisted: true,
            verification_result_id: "",
            reason: "legacy",
          },
        },
      ]

      for (const item of cases) {
        deps.bridge.callTool = mock(async () => ({
          success: true,
          data: item.data,
        }))
        const finding: any = {
          id: "find-sqli-legacy",
          title: "Legacy SQL injection",
          severity: 3,
          confidence: 2,
          status: "PENDING" as const,
          description: "Login form returns a SQL error page",
          subtype: "sqli",
          tool: "scanner",
          phase: "scan",
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        }
        const runner = new WorkflowRunner(deps)
        ;(runner as any).executorBridge = deps.bridge
        const messages: string[] = []
        const emit = (event: any) => {
          if (typeof event === "string") messages.push(event)
        }
        await (runner as any).mcpVerifyFindings(
          [finding],
          "https://example.com",
          "ENG-test-legacy",
          emit,
        )
        expect(finding.verificationResult, item.label).toBeUndefined()
        expect(messages.some((m) => m.includes("MCP verification passed")), item.label).toBe(false)
      }
    })
  })

  // ── BOLA identity rule (Stage 4.2 item 1) ──
  describe("object-access identity rule", () => {
    function bolaFinding(overrides: Record<string, unknown> = {}) {
      return {
        id: "find-bola-1",
        title: "IDOR on invoice",
        severity: 4,
        confidence: 3,
        status: "PENDING" as const,
        description: "Invoice 42 belongs to another user",
        subtype: "idor",
        tool: "scanner",
        phase: "scan",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
        ...overrides,
      }
    }

    test("a finding with no discovered endpoint is unsupported, not guessed", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      const runner = new WorkflowRunner(deps)
      const finding = bolaFinding()

      const updated = await (runner as any).verifyFindings(
        [finding],
        "https://example.com",
        { username: "alice", password: "alice-real-pass" },
        "ENG-bola-1",
        () => {},
        {
          credentialRoles: {
            victim: { username: "alice", password: "alice-real-pass" },
            attacker: { username: "mallory", password: "mallory-real-pass" },
          },
        },
      )

      expect(updated[0].verificationResult?.proofStatus).toBe(ProofStatus.UNSUPPORTED)
      expect(updated[0].verificationResult?.summary).toContain("no discovered endpoint")
      expect(updated[0].verificationResult?.error?.name).toBe("ObjectAccessPlanError")
    })

    test("an unsupported object-access proof is still submitted to the Python ledger", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      const proofCalls: any[] = []
      ;(deps.bridge as any).recordVerification = mock(async (proof: any) => {
        proofCalls.push(proof)
        return { persisted: true, verification_result_id: "vr-unsupported", error: "" }
      })
      const runner = new WorkflowRunner(deps)
      const finding = bolaFinding()

      const updated = await (runner as any).verifyFindings(
        [finding],
        "https://example.com",
        { username: "alice", password: "alice-real-pass" },
        "ENG-bola-ledger",
        () => {},
        {
          credentialRoles: {
            victim: { username: "alice", password: "alice-real-pass" },
            attacker: { username: "mallory", password: "mallory-real-pass" },
          },
        },
      )

      expect(proofCalls).toHaveLength(1)
      expect(proofCalls[0].result.proofStatus).toBe(ProofStatus.UNSUPPORTED)
      expect(proofCalls[0].contractId).toBe("bola-object-access")
      expect(proofCalls[0].verifierId).toBe("bola.BOLAVerifier")
      expect(proofCalls[0].findingId).toBe("find-bola-1")
      expect(updated[0].verificationResult?.verificationResultId).toBe("vr-unsupported")
    })

    test("a single supplied identity is unsupported — no fabricated second user", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      const runner = new WorkflowRunner(deps)
      const finding = bolaFinding({ url: "https://example.com/api/invoices/42" })

      const updated = await (runner as any).verifyFindings(
        [finding],
        "https://example.com",
        { username: "alice", password: "alice-real-pass" },
        "ENG-bola-2",
        () => {},
        {
          credentialRoles: {
            victim: { username: "alice", password: "alice-real-pass" },
          },
        },
      )

      expect(updated[0].verificationResult?.proofStatus).toBe(ProofStatus.UNSUPPORTED)
      expect(updated[0].verificationResult?.summary).toContain('role "attacker" is not in the credential file')
    })
  })

  // ── XSS execution proof (Stage 4.3 item 1) ──
  describe("XSS execution proof", () => {
    test("a configured payload that cannot report the run's nonce is unsupported, not verified", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      const runner = new WorkflowRunner(deps)
      const finding = {
        id: "find-xss-nonce",
        title: "Reflected XSS in search",
        severity: 3,
        confidence: 2,
        status: "PENDING" as const,
        description: "XSS in /search?q=test",
        url: "https://example.com/search?q=test",
        subtype: "xss",
        tool: "scanner",
        phase: "scan",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      const updated = await (runner as any).verifyFindings(
        [finding],
        "https://example.com",
        {},
        "ENG-xss-1",
        () => {},
        { xssDefaultPayload: "<script>alert('xss')</script>" },
      )

      expect(updated[0].verificationResult?.passed).toBe(false)
      expect(updated[0].verificationResult?.proofStatus).toBe(ProofStatus.UNSUPPORTED)
      expect(updated[0].verificationResult?.summary).toContain("XSS verification unsupported")
      expect(updated[0].verificationResult?.error?.name).toBe("XssProbeError")
    })

    test("a finding with no discovered endpoint is unsupported, not tested against a guessed page", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      const runner = new WorkflowRunner(deps)
      const finding = {
        id: "find-xss-guess",
        title: "XSS somewhere",
        severity: 3,
        confidence: 2,
        status: "PENDING" as const,
        description: "XSS in /contact form",
        subtype: "xss_stored",
        tool: "scanner",
        phase: "scan",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      const updated = await (runner as any).verifyFindings(
        [finding],
        "https://example.com",
        {},
        "ENG-xss-guess",
        () => {},
        {},
      )

      expect(updated[0].verificationResult?.passed).toBe(false)
      expect(updated[0].verificationResult?.proofStatus).toBe(ProofStatus.UNSUPPORTED)
      expect(updated[0].verificationResult?.summary).toContain("requires a discovered endpoint")
      expect(updated[0].verificationResult?.error?.name).toBe("XssPlanError")
    })

    test("a discovered endpoint with no injectable parameter is unsupported", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      const runner = new WorkflowRunner(deps)
      const finding = {
        id: "find-xss-noparam",
        title: "XSS on a page",
        severity: 3,
        confidence: 2,
        status: "PENDING" as const,
        description: "XSS on the search page",
        url: "https://example.com/search",
        subtype: "xss_reflected",
        tool: "scanner",
        phase: "scan",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      const updated = await (runner as any).verifyFindings(
        [finding],
        "https://example.com",
        {},
        "ENG-xss-noparam",
        () => {},
        {},
      )

      expect(updated[0].verificationResult?.proofStatus).toBe(ProofStatus.UNSUPPORTED)
      expect(updated[0].verificationResult?.summary).toContain("no query parameter")
      expect(updated[0].verificationResult?.error?.name).toBe("XssPlanError")
    })
  })

  // ── Confidence cascade while loop ──
  describe("Confidence cascade while loop", () => {
    function makeCascadeDeps() {
      const base = makeDeps()
      const realEngine = new ConfidenceEngine()
      base.deps.confidenceEngine = realEngine
      return base
    }

    test("promotes MEDIUM→HIGH→VERIFIED→CONFIRMED when browser verification reproduces the issue", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeCascadeDeps()

      const verifiedFinding = {
        id: "find-xss-2",
        title: "Stored XSS in comments",
        severity: 3,
        confidence: 2,
        status: "PENDING" as const,
        description: "XSS in /comments",
        subtype: "xss",
        tool: "scanner",
        phase: "scan",
        cwe: "CWE-79",
        evidence: [{ packageId: "pkg-1", findingId: "f-1", artifacts: [{ path: "evidence/pkg-1/har.har", type: "har" }], packageHash: "abc", createdAt: new Date().toISOString() }],
        verificationResult: { passed: true, proofStatus: ProofStatus.REPRODUCED, controls: [{ kind: "control-request", description: "same request without payload" }], confidence: 0.9, summary: "XSS reproduced", verifier: "browser", verifiedAt: new Date().toISOString() },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      deps.executor.execute = mock(() => ({
        phaseId: "phase-0-recon",
        status: "completed",
        findings: [verifiedFinding],
        artifacts: [],
        errors: [],
        durationMs: 10,
      }))

      const runner = new WorkflowRunner(deps)
      const result = await runner.run({ target: "https://example.com" })

      expect(result.allFindings).toHaveLength(1)
      expect(result.allFindings[0].confidence).toBe(5)
    })

    test("promotes HIGH→VERIFIED→CONFIRMED when starting from HIGH with reproduced proof", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeCascadeDeps()

      const highFinding = {
        id: "find-rce-1",
        title: "Command Injection",
        severity: 4,
        confidence: 3,
        status: "PENDING" as const,
        description: "RCE in /exec",
        subtype: "command_injection",
        tool: "scanner",
        phase: "scan",
        evidence: [{ packageId: "pkg-1", findingId: "f-1", artifacts: [{ path: "evidence/pkg-1/har.har", type: "har" }], packageHash: "abc", createdAt: new Date().toISOString() }],
        verificationResult: { passed: true, proofStatus: ProofStatus.REPRODUCED, controls: [{ kind: "command-output", description: "id output from injected command" }], confidence: 0.9, summary: "RCE reproduced", verifier: "browser", verifiedAt: new Date().toISOString() },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      deps.executor.execute = mock(() => ({
        phaseId: "phase-0-recon",
        status: "completed",
        findings: [highFinding],
        artifacts: [],
        errors: [],
        durationMs: 10,
      }))

      const runner = new WorkflowRunner(deps)
      const result = await runner.run({ target: "https://example.com" })

      expect(result.allFindings).toHaveLength(1)
      expect(result.allFindings[0].confidence).toBe(5)
    })

    test("a verifier's bare pass (suspected) stops at HIGH, never CONFIRMED", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeCascadeDeps()

      const probeOnlyFinding = {
        id: "find-xss-3",
        title: "Reflected XSS in search",
        severity: 3,
        confidence: 2,
        status: "PENDING" as const,
        description: "XSS in /search",
        subtype: "xss",
        tool: "scanner",
        phase: "scan",
        cwe: "CWE-79",
        evidence: [{ packageId: "pkg-1", findingId: "f-1", artifacts: [{ path: "evidence/pkg-1/har.har", type: "har" }], packageHash: "abc", createdAt: new Date().toISOString() }],
        verificationResult: { passed: true, proofStatus: ProofStatus.SUSPECTED, controls: [], confidence: 0.9, summary: "HTTP probe returned 200", verifier: "browser", verifiedAt: new Date().toISOString() },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      deps.executor.execute = mock(() => ({
        phaseId: "phase-0-recon",
        status: "completed",
        findings: [probeOnlyFinding],
        artifacts: [],
        errors: [],
        durationMs: 10,
      }))

      const runner = new WorkflowRunner(deps)
      const result = await runner.run({ target: "https://example.com" })

      expect(result.allFindings).toHaveLength(1)
      // Metadata (cwe) and the evidence package carry it to HIGH and no further:
      // a reachability probe is not a reproduction.
      expect(result.allFindings[0].confidence).toBe(3)
    })

    test("does not promote beyond available metadata", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeCascadeDeps()

      const lowFinding = {
        id: "find-info-1",
        title: "Info leak in header",
        severity: 1,
        confidence: 0,
        status: "PENDING" as const,
        description: "Server: Apache/2.4.41",
        subtype: "info_leak",
        tool: "scanner",
        phase: "scan",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      deps.executor.execute = mock(() => ({
        phaseId: "phase-0-recon",
        status: "completed",
        findings: [lowFinding],
        artifacts: [],
        errors: [],
        durationMs: 10,
      }))

      const runner = new WorkflowRunner(deps)
      const result = await runner.run({ target: "https://example.com" })

      expect(result.allFindings).toHaveLength(1)
      expect(result.allFindings[0].confidence).toBe(1)
    })

    test("preserves existing VERIFIED confidence when verification failed", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeCascadeDeps()

      const finding = {
        id: "find-ssrf-1",
        title: "SSRF in fetchUrl",
        severity: 3,
        confidence: 4,
        status: "PENDING" as const,
        description: "SSRF in /fetch?url=",
        subtype: "ssrf",
        tool: "scanner",
        phase: "scan",
        evidence: [{ packageId: "pkg-1", findingId: "f-1", artifacts: [{ path: "evidence/pkg-1/har.har", type: "har" }], packageHash: "abc", createdAt: new Date().toISOString() }],
        verificationResult: { passed: false, summary: "SSRF not confirmed", verifier: "browser", verifiedAt: new Date().toISOString() },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }

      deps.executor.execute = mock(() => ({
        phaseId: "phase-0-recon",
        status: "completed",
        findings: [finding],
        artifacts: [],
        errors: [],
        durationMs: 10,
      }))

      const runner = new WorkflowRunner(deps)
      const result = await runner.run({ target: "https://example.com" })

      expect(result.allFindings).toHaveLength(1)
      expect(result.allFindings[0].confidence).toBe(4)
    })
  })

  // ── ARGUS_LLM_MAX_REPLANS env var fallback ──
  describe("ARGUS_LLM_MAX_REPLANS env var fallback", () => {
    test("sets llmMaxReplans in replan context when env var is set", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      let capturedLlmmax: number | undefined
      deps.planner.replan = mock((ctx: any) => {
        capturedLlmmax = ctx.llmMaxReplans
        return null
      })

      process.env.ARGUS_LLM_MAX_REPLANS = "5"
      try {
        const runner = new WorkflowRunner(deps)
        await runner.run({ target: "https://example.com" })

        expect(capturedLlmmax).toBe(5)
      } finally {
        delete process.env.ARGUS_LLM_MAX_REPLANS
      }
    })

    test("falls back to the planner's effective default when the env var is not set", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { LLM_MAX_REPLANS } = await import("../../../src/argus/planner/planner")
      const { deps } = makeDeps()
      let capturedLlmmax: number | undefined = -999  // sentinel
      deps.planner.replan = mock((ctx: any) => {
        capturedLlmmax = ctx.llmMaxReplans
        return null
      })

      delete process.env.ARGUS_LLM_MAX_REPLANS
      const runner = new WorkflowRunner(deps)
      await runner.run({ target: "https://example.com" })

      // The planner used to receive `undefined` and resolve its own default,
      // which the checkpoint could not record (so a restart re-read the
      // environment). It now receives — and the checkpoint records — the
      // number that actually applies.
      expect(capturedLlmmax).toBe(LLM_MAX_REPLANS)
    })

    test("non-numeric ARGUS_LLM_MAX_REPLANS falls back to the effective default", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { LLM_MAX_REPLANS } = await import("../../../src/argus/planner/planner")
      const { deps } = makeDeps()
      let capturedLlmmax: number | undefined
      deps.planner.replan = mock((ctx: any) => {
        capturedLlmmax = ctx.llmMaxReplans
        return null
      })

      process.env.ARGUS_LLM_MAX_REPLANS = "abc"
      try {
        const runner = new WorkflowRunner(deps)
        await runner.run({ target: "https://example.com" })

        expect(capturedLlmmax).toBe(LLM_MAX_REPLANS)
      } finally {
        delete process.env.ARGUS_LLM_MAX_REPLANS
      }
    })

    test("negative ARGUS_LLM_MAX_REPLANS falls back to the effective default", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { LLM_MAX_REPLANS } = await import("../../../src/argus/planner/planner")
      const { deps } = makeDeps()
      let capturedLlmmax: number | undefined
      deps.planner.replan = mock((ctx: any) => {
        capturedLlmmax = ctx.llmMaxReplans
        return null
      })

      process.env.ARGUS_LLM_MAX_REPLANS = "-5"
      try {
        const runner = new WorkflowRunner(deps)
        await runner.run({ target: "https://example.com" })

        expect(capturedLlmmax).toBe(LLM_MAX_REPLANS)
      } finally {
        delete process.env.ARGUS_LLM_MAX_REPLANS
      }
    })

    test("ARGUS_LLM_MAX_REPLANS=0 passes through as 0", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      let capturedLlmmax: number | undefined
      deps.planner.replan = mock((ctx: any) => {
        capturedLlmmax = ctx.llmMaxReplans
        return null
      })

      process.env.ARGUS_LLM_MAX_REPLANS = "0"
      try {
        const runner = new WorkflowRunner(deps)
        await runner.run({ target: "https://example.com" })

        expect(capturedLlmmax).toBe(0)
      } finally {
        delete process.env.ARGUS_LLM_MAX_REPLANS
      }
    })
  })

  // ── disconnect in finally block ──
  describe("disconnect in finally block", () => {
    test("disconnects bridge in finally block despite error", async () => {
      const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
      const { deps } = makeDeps()
      let disconnectCalled = false
      deps.bridge.disconnect = mock(() => {
        disconnectCalled = true
        return Promise.resolve()
      })
      deps.executor.execute = mock(() => { throw new Error("Crash") })

      const runner = new WorkflowRunner(deps)

      await runner.run({ target: "https://example.com" })

      expect(disconnectCalled).toBe(true)
      expect(deps.bridge.disconnect).toHaveBeenCalledTimes(1)
    })
  })
})

// ── validateAutonomousScopeMode (pure function extracted from WorkflowRunner) ──
// Tests the real exported function directly, no mock dependencies needed.
describe("validateAutonomousScopeMode", () => {
  test("does nothing when not autonomous regardless of mode", async () => {
    const { validateAutonomousScopeMode } =
      await import("../../../src/argus/workflow-runner")
    // Should not throw for any mode when isAutonomous is false
    validateAutonomousScopeMode(false, "warn")
    validateAutonomousScopeMode(false, "open")
    validateAutonomousScopeMode(false, "allowlist")
    validateAutonomousScopeMode(false, undefined)
  })

  test("accepts allowlist with authorized targets in autonomous mode", async () => {
    const { validateAutonomousScopeMode } =
      await import("../../../src/argus/workflow-runner")
    validateAutonomousScopeMode(true, "allowlist", ["127.0.0.1"])
  })

  // An empty allowlist is not a configured scope: the TS validator treats it as
  // "no restriction" while the Python workers reject every target, so an
  // autonomous run would start and then scan nothing.
  test("rejects allowlist with no authorized targets in autonomous mode", async () => {
    const { validateAutonomousScopeMode } =
      await import("../../../src/argus/workflow-runner")
    expect(() => validateAutonomousScopeMode(true, "allowlist", [])).toThrow(
      "no authorized targets are configured"
    )
    expect(() => validateAutonomousScopeMode(true, "allowlist", undefined)).toThrow(
      "no authorized targets are configured"
    )
  })

  test("rejects warn in autonomous mode", async () => {
    const { validateAutonomousScopeMode } =
      await import("../../../src/argus/workflow-runner")
    expect(() => validateAutonomousScopeMode(true, "warn")).toThrow(
      "must be explicitly set to 'allowlist'"
    )
  })

  test("rejects open in autonomous mode", async () => {
    const { validateAutonomousScopeMode } =
      await import("../../../src/argus/workflow-runner")
    expect(() => validateAutonomousScopeMode(true, "open")).toThrow(
      "must be explicitly set to 'allowlist'"
    )
  })

  test("rejects undefined (defaults fail-closed) in autonomous mode", async () => {
    const { validateAutonomousScopeMode } =
      await import("../../../src/argus/workflow-runner")
    expect(() => validateAutonomousScopeMode(true, undefined)).toThrow(
      "no authorized targets are configured"
    )
  })

  test("error message contains current mode value", async () => {
    const { validateAutonomousScopeMode } =
      await import("../../../src/argus/workflow-runner")
    expect(() => validateAutonomousScopeMode(true, "open")).toThrow(
      "Current mode is 'open'"
    )
  })
})


