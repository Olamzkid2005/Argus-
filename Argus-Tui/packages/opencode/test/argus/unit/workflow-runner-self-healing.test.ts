import { afterAll, beforeAll, describe, expect, mock, test } from "bun:test"
import { mkdtempSync, rmSync, writeFileSync } from "fs"
import { readFile } from "fs/promises"
import { tmpdir } from "os"
import { join } from "path"
import { Global } from "@opencode-ai/core/global"
import * as Log from "@opencode-ai/core/util/log"
import { resetTargetValidator } from "../../../src/argus/shared/target-validator"

let dir: string
let prevCwd: string

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "argus-heal-"))
  writeFileSync(
    join(dir, "argus.config.yaml"),
    'security:\n  scope:\n    mode: allowlist\n    allowed_targets:\n      - example.com\n',
    "utf-8",
  )
  prevCwd = process.cwd()
  process.chdir(dir)
  process.env.ARGUS_AUTONOMOUS = "1"
  process.env.ARGUS_AUTO_APPROVE = "1"
  process.env.ARGUS_SCOPE_MODE = "allowlist"
  process.env.ARGUS_ALLOWED_TARGETS = "example.com"
  // The scope policy is a process-wide singleton that caches the config it read
  // from the first cwd it saw. Drop any instance an earlier test file in this
  // process already loaded, so this suite starts from its own config.
  resetTargetValidator()
})

afterAll(() => {
  process.chdir(prevCwd)
  delete process.env.ARGUS_AUTONOMOUS
  delete process.env.ARGUS_AUTO_APPROVE
  delete process.env.ARGUS_SCOPE_MODE
  delete process.env.ARGUS_ALLOWED_TARGETS
  // Restore the shared validator to the state the next test file expects. The
  // cached instance still holds this suite's allowlist otherwise, and the git
  // host check in the planner then rejects hosts every other test may use.
  resetTargetValidator()
  rmSync(dir, { recursive: true, force: true })
})

function makeDeps(opts: { toolsFor: (caps: string[]) => unknown[]; execute: any }) {
  const store = {
    createEngagement: mock(() => ({ id: "ENG-heal" })),
    getEngagement: mock(() => ({ id: "ENG-heal" })),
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
    getEvidenceByEngagement: mock(() => []),
    getFinding: mock(() => null),
    getFindingAnalysis: mock(() => null),
    getValidAnalysis: mock(() => null),
  }
  const phase = (id: string, caps: string[]) => ({
    phaseId: id,
    name: id,
    workflowName: "w",
    target: "https://example.com",
    requiredCapabilities: caps,
    config: {},
    previousPhaseResults: [],
  })
  const planner = {
    plan: mock(() => ({
      workflow: "test-workflow",
      phases: [phase("recon", ["web_recon"]), phase("scan", ["vulnerability_scanning"])],
      errorRecovery: { recon: "skip_and_continue" },
      planCreatedAt: new Date().toISOString(),
    })),
    replan: mock(() => null),
  }
  const executor = {
    execute: opts.execute,
    loadGates: mock(() => {}),
    setFeatureFlags: mock(() => {}),
    setExecutionOptions: mock(() => {}),
    setOnProgress: mock(() => {}),
    setToolConfig: mock(() => {}),
    getToolHealth: mock(() => []),
  }
  const bridge = {
    connect: mock(() => Promise.resolve()),
    disconnect: mock(() => Promise.resolve()),
    isHealthy: mock(() => Promise.resolve(true)),
    killChild: mock(() => {}),
    restartWorker: mock(() => Promise.resolve()),
    setRegistryTools: mock(() => {}),
    supervisor: { degraded: false },
    callTool: mock(async () => ({ success: true, data: {} })),
    phaseComplete: mock(() => Promise.resolve({ stop: false, next_capabilities: [], reasoning: "", fallback: false })),
    getAttackGraph: mock(() => Promise.resolve({ chains: [], chain_plans: [] })),
    acquireEngagementLock: mock(() => Promise.resolve({ acquired: true })),
    resetCircuitBreaker: mock(() => {}),
  }
  return {
    store,
    deps: {
      store: store as any,
      workflowRegistry: { loadAll: mock(() => []), getWorkflow: mock(() => null), findByCapabilities: mock(() => null), listWorkflows: mock(() => []), addWorkflow: mock(() => {}) } as any,
      toolRegistry: {
        load: mock(() => {}),
        selectBest: mock((caps: string[]) => opts.toolsFor(caps)),
        getTool: mock(() => undefined),
        getToolsByCapability: mock(() => []),
        getCapabilities: mock(() => []),
        // A real registry always lists its definitions; an empty one means the
        // definitions failed to load, which is not evidence of a coverage gap.
        listTools: mock(() => [{ name: "t" }]),
        findBestTools: mock(() => []),
        setConfig: mock(() => {}),
        getToolTimeout: mock(() => 120),
        setWorkerToolStatus: mock(() => []),
        getWorkerBlockReason: mock(() => undefined),
        isWorkerBlocked: mock(() => false),
      } as any,
      planner: planner as any,
      executor: executor as any,
      bridge: bridge as any,
      confidenceEngine: { promote: mock((f: any) => f.confidence ?? 0), shouldFinalize: mock(() => false) } as any,
      credStore: {
        load: mock(() => {}),
        getAllCredentials: mock(() => ({})),
        clear: mock(() => {}),
        getCredentials: mock(() => null),
        listRoles: mock(() => []),
        getDefaultRole: mock(() => undefined),
        getDefaultCredentials: mock(() => null),
      } as any,
    },
  }
}

const okResult = (id: string) => ({ phaseId: id, status: "completed", findings: [], artifacts: [], errors: [], durationMs: 1 })

function verifiedFinding(id = "f-high", status: string = "CONFIRMED") {
  const now = new Date().toISOString()
  return {
    id,
    title: "SQL injection in id parameter",
    description: "reproduced with a control",
    severity: 3,
    confidence: 5,
    status,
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
      verifier: "test",
      verifiedAt: now,
      controls: [
        { kind: "baseline-request", description: "same request without payload", outcome: "no execution" },
      ],
    },
  }
}

const statusesOf = (store: any): string[] =>
  store.updateStatus.mock.calls.map((call: any[]) => call[1])

describe("self-healing autonomous loop", () => {
  test("retries a throwing phase, then continues to the remaining phases", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    let reconAttempts = 0
    const execute = mock(async (phase: any) => {
      if (phase.phaseId === "recon") {
        reconAttempts++
        if (reconAttempts === 1) throw new Error("scanner exploded")
        return okResult(phase.phaseId)
      }
      return okResult(phase.phaseId)
    })
    const { deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })

    expect(reconAttempts).toBe(2)                       // retried once
    expect(execute.mock.calls.map((c: any[]) => c[0].phaseId)).toEqual(["recon", "recon", "scan"])
    expect(result.success).toBe(true)
    expect(result.degradations).toBeUndefined()         // retry succeeded → nothing degraded
  })

  test("skips a phase whose capability has no installed tool and keeps going", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => okResult(phase.phaseId))
    const { store, deps } = makeDeps({
      toolsFor: (caps) => (caps.includes("web_recon") ? [] : [{ name: "t" }]),
      execute,
    })
    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })

    expect(execute.mock.calls.map((c: any[]) => c[0].phaseId)).toEqual(["scan"])
    expect(result.success).toBe(true)
    // A capability no tool can perform is a clean skip that names the
    // capability, not degraded coverage — otherwise a run missing one optional
    // tool reports Partial even though every runnable phase completed.
    expect(result.degradations ?? []).not.toContainEqual(expect.stringContaining("capability-missing"))
    expect(store.savePhase).toHaveBeenCalledWith("ENG-heal", expect.objectContaining({
      id: "recon",
      status: "SKIPPED",
      error: expect.stringContaining("web_recon"),
    }))
  })

  test("skips a phase that keeps throwing and reports the failure", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => {
      if (phase.phaseId === "recon") throw new Error("scanner exploded")
      return okResult(phase.phaseId)
    })
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })

    expect(result.success).toBe(true)
    expect(result.degradations?.some((d) => d.includes("phase-failed") && d.includes("scanner exploded"))).toBe(true)
    expect(store.savePhase).toHaveBeenCalledWith("ENG-heal", expect.objectContaining({ id: "recon", status: "FAILED" }))
    expect(execute.mock.calls.map((c: any[]) => c[0].phaseId)).toEqual(["recon", "recon", "scan"])
  })

  // Phase 12.1 / DEF-016: a real bridge fallback must reach the completion
  // gate. Supplying an "llm:" string to the gate directly proved nothing.
  test("a real phaseComplete fallback marks the run DEGRADED", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => okResult(phase.phaseId))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    deps.bridge = {
      ...deps.bridge,
      phaseComplete: mock(() => Promise.resolve({
        stop: false,
        next_capabilities: [],
        reasoning: "provider returned 403 — placeholder analysis used",
        fallback: true,
      })),
    } as any

    const result = await new WorkflowRunner(deps).run({ target: "https://example.com", useLLM: true })

    const statuses = store.updateStatus.mock.calls.map((c: any[]) => c[1])
    expect(statuses[statuses.length - 1]).toBe("DEGRADED")
    expect(store.appendAuditLog).toHaveBeenCalledWith(
      "ENG-heal",
      "RUN_OUTCOME",
      expect.stringContaining("DEGRADED"),
    )
    expect(store.appendAuditLog).toHaveBeenCalledWith(
      "ENG-heal",
      "RUN_DEGRADED",
      expect.stringContaining("llm:"),
    )
    expect(result.degradations?.some((d) => d.startsWith("llm:"))).toBe(true)
  })

  test("deterministic mode does not create a false LLM degradation", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => okResult(phase.phaseId))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    const phaseComplete = mock(() => Promise.resolve({ stop: false, next_capabilities: [], reasoning: "", fallback: true }))
    deps.bridge = { ...deps.bridge, phaseComplete } as any

    await new WorkflowRunner(deps).run({ target: "https://example.com", useLLM: false })

    expect(phaseComplete).not.toHaveBeenCalled()
    const statuses = store.updateStatus.mock.calls.map((c: any[]) => c[1])
    expect(statuses[statuses.length - 1]).toBe("COMPLETED")
  })

  // ── Phase 12.2: planner-dropped phases ──
  test("a planner-dropped required phase is a coverage gap with its exact reason", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => okResult(phase.phaseId))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    const phase = (id: string, caps: string[]) => ({
      phaseId: id,
      name: id,
      workflowName: "w",
      target: "https://example.com",
      requiredCapabilities: caps,
      config: {},
      previousPhaseResults: [],
    })
    deps.planner = {
      plan: mock(() => ({
        workflow: "test-workflow",
        phases: [phase("scan", ["vulnerability_scanning"])],
        errorRecovery: { scan: "skip_and_continue" },
        planCreatedAt: new Date().toISOString(),
        degradations: ["recon (no installed tool for web_recon)"],
      })),
      replan: mock(() => null),
    } as any

    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })

    expect(result.degradations).toContain("capability-missing: recon (no installed tool for web_recon)")
    expect(statusesOf(store)[statusesOf(store).length - 1]).toBe("COMPLETED_WITH_GAPS")
    expect(store.appendAuditLog).toHaveBeenCalledWith(
      "ENG-heal",
      "PHASE_SKIPPED",
      "recon (no installed tool for web_recon)",
    )
    expect(store.appendAuditLog).toHaveBeenCalledWith(
      "ENG-heal",
      "RUN_DEGRADED",
      "capability-missing: recon (no installed tool for web_recon)",
    )
    expect(store.appendAuditLog).toHaveBeenCalledWith(
      "ENG-heal",
      "RUN_OUTCOME",
      expect.stringContaining("capability-missing: recon (no installed tool for web_recon)"),
    )
  })

  test("a clean plan with no dropped phases stays eligible for COMPLETED", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => okResult(phase.phaseId))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })
    expect(result.degradations).toBeUndefined()
    expect(statusesOf(store)[statusesOf(store).length - 1]).toBe("COMPLETED")
  })

  // ── Phase 12.2: production goal accounting ──
  test("a fully verified finding reaches COMPLETED through the real runner accounting", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => ({
      ...okResult(phase.phaseId),
      findings: phase.phaseId === "recon" ? [verifiedFinding()] : [],
    }))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })

    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })

    expect(statusesOf(store)[statusesOf(store).length - 1]).toBe("COMPLETED")
    expect(result.intel?.goalsCreated).toBe(2)
    expect(result.intel?.goalsProven).toBe(2)
    expect(result.goals?.find((g: any) => g.id === "goal-ENG-heal")?.state).toBe("proven")
    expect(result.goals?.find((g: any) => g.id === "goal-f-high")?.state).toBe("proven")
  })

  test("no findings concludes the assessment goal with no finding-level goals", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => okResult(phase.phaseId))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })
    expect(statusesOf(store)[statusesOf(store).length - 1]).toBe("COMPLETED")
    expect(result.intel?.goalsCreated).toBe(1)
    expect(result.intel?.goalsProven).toBe(1)
    expect(result.goals).toHaveLength(1)
  })

  test("an unresolved HIGH candidate leaves the assessment goal open", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const pending = { ...verifiedFinding("f-pending", "PENDING"), confidence: 2 }
    delete (pending as any).verificationResult
    const execute = mock(async (phase: any) => ({
      ...okResult(phase.phaseId),
      findings: phase.phaseId === "recon" ? [pending] : [],
    }))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })
    expect(statusesOf(store)[statusesOf(store).length - 1]).toBe("COMPLETED_WITH_GAPS")
    expect(result.intel?.goalsCreated).toBe(2)
    expect(result.intel?.goalsProven).toBe(0)
    expect(result.goals?.find((g: any) => g.id === "goal-ENG-heal")?.state).toBe("open")
  })

  test("rejected and dismissed findings close without creating unproven goals", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const rejected = verifiedFinding("f-rejected", "REJECTED")
    const dismissed = verifiedFinding("f-dismissed", "DISMISSED")
    const execute = mock(async (phase: any) => ({
      ...okResult(phase.phaseId),
      findings: phase.phaseId === "recon" ? [rejected, dismissed] : [],
    }))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })
    expect(statusesOf(store)[statusesOf(store).length - 1]).toBe("COMPLETED")
    expect(result.intel?.goalsCreated).toBe(1)
    expect(result.intel?.goalsProven).toBe(1)
  })

  // ── Phase 12.2: teardown failures ──
  test("a successful run disconnects exactly once", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => okResult(phase.phaseId))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })
    expect(deps.bridge.disconnect).toHaveBeenCalledTimes(1)
    expect(result.success).toBe(true)
    expect(statusesOf(store)[statusesOf(store).length - 1]).toBe("COMPLETED")
  })

  test("a disconnect failure is persisted as FAILED, not left COMPLETED", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => okResult(phase.phaseId))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    deps.bridge.disconnect = mock(() => Promise.reject(new Error("worker still alive")))
    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })

    expect(deps.bridge.disconnect).toHaveBeenCalledTimes(1)
    expect(statusesOf(store)[statusesOf(store).length - 1]).toBe("FAILED")
    expect(result.success).toBe(false)
    expect(String(result.error)).toContain("worker still alive")
    expect(store.appendAuditLog).toHaveBeenCalledWith(
      "ENG-heal",
      "RUN_OUTCOME",
      expect.stringContaining("worker still alive"),
    )
  })

  test("a completion audit failure is persisted as FAILED and still disconnects once", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => okResult(phase.phaseId))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    const storeAny = store as any
    const realAudit = storeAny.appendAuditLog.getMockImplementation()
    let outcomeCalls = 0
    storeAny.appendAuditLog = mock((id: string, event: string, msg: string, meta?: any) => {
      if (event === "RUN_OUTCOME") {
        outcomeCalls++
        if (outcomeCalls === 1) throw new Error("completion audit failed")
      }
      return realAudit?.(id, event, msg, meta)
    })

    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })
    expect(deps.bridge.disconnect).toHaveBeenCalledTimes(1)
    expect(statusesOf(store)[statusesOf(store).length - 1]).toBe("FAILED")
    expect(result.success).toBe(false)
    expect(store.appendAuditLog).toHaveBeenCalledWith(
      "ENG-heal",
      "RUN_OUTCOME",
      expect.stringContaining("completion audit failed"),
    )
  })

  test("a failed final status write is corrected to FAILED and still disconnects once", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => okResult(phase.phaseId))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    let failedOnce = false
    ;(store as any).updateStatus = mock((id: string, status: string) => {
      if (status !== "RUNNING" && !failedOnce) {
        failedOnce = true
        throw new Error("status write failed")
      }
    })

    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })
    expect(deps.bridge.disconnect).toHaveBeenCalledTimes(1)
    expect(statusesOf(store)[statusesOf(store).length - 1]).toBe("FAILED")
    expect(result.success).toBe(false)
  })

  test("a findings write failure persists FAILED and still disconnects once", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => okResult(phase.phaseId))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    store.saveFindings = mock(() => { throw new Error("findings write broke") })

    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })
    expect(deps.bridge.disconnect).toHaveBeenCalledTimes(1)
    expect(statusesOf(store)[statusesOf(store).length - 1]).toBe("FAILED")
    expect(result.success).toBe(false)
    expect(String(result.error)).toContain("findings write broke")
  })

  test("multiple finalization failures still disconnect once and never keep COMPLETED", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => okResult(phase.phaseId))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    store.saveFindings = mock(() => { throw new Error("findings failed") })
    ;(store as any).updateStatus = mock((id: string, status: string) => {
      if (status !== "RUNNING") throw new Error("status failed")
    })
    ;(store as any).appendAuditLog = mock((id: string, event: string) => {
      if (event === "RUN_OUTCOME" || event === "PERSISTENCE_FAILED") throw new Error("audit failed")
    })

    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })
    expect(deps.bridge.disconnect).toHaveBeenCalledTimes(1)
    expect((store as any).updateStatus.mock.calls.every((c: any[]) => c[1] !== "COMPLETED")).toBe(true)
    expect(result.success).toBe(false)
  })

  test("execution failure plus disconnect failure keeps the original error", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async () => { throw new Error("Phase exploded") })
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    deps.bridge.disconnect = mock(() => Promise.reject(new Error("disconnect dead")))
    const previous = process.env.ARGUS_AUTONOMOUS
    delete process.env.ARGUS_AUTONOMOUS
    try {
      const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })
      expect(deps.bridge.disconnect).toHaveBeenCalledTimes(1)
      expect(statusesOf(store)[statusesOf(store).length - 1]).toBe("FAILED")
      expect(String(result.error)).toContain("Phase exploded")
      expect(result.success).toBe(false)
    } finally {
      if (previous !== undefined) process.env.ARGUS_AUTONOMOUS = previous
    }
  })

  test("persistence failure plus disconnect failure reports both and disconnects once", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => okResult(phase.phaseId))
    const { store, deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    store.saveFindings = mock(() => { throw new Error("findings broke") })
    deps.bridge.disconnect = mock(() => Promise.reject(new Error("disconnect broke")))

    const result = await new WorkflowRunner(deps).run({ target: "https://example.com" })
    expect(deps.bridge.disconnect).toHaveBeenCalledTimes(1)
    expect(statusesOf(store)[statusesOf(store).length - 1]).toBe("FAILED")
    expect(result.success).toBe(false)
    expect(String(result.error)).toContain("findings broke")
    expect(store.appendAuditLog).toHaveBeenCalledWith(
      "ENG-heal",
      "RUN_OUTCOME",
      expect.stringContaining("disconnect broke"),
    )
  })

  test("logs a terminal event with the reason for every failed attempt", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const execute = mock(async (phase: any) => {
      if (phase.phaseId === "recon") throw new Error("scanner exploded")
      return okResult(phase.phaseId)
    })
    const { deps } = makeDeps({ toolsFor: () => [{ name: "t" }], execute })
    const previous = Global.Path.log
    const runID = process.env.OPENCODE_RUN_ID
    const initialized = process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    const logDir = mkdtempSync(join(tmpdir(), "argus-heal-log-"))
    Global.Path.log = logDir
    process.env.OPENCODE_RUN_ID = `heal-${Math.random()}`
    delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    await Log.init({ print: false, dev: true, level: "DEBUG" })
    try {
      await new WorkflowRunner(deps).run({ target: "https://example.com" })
      await Log.flush()
    } finally {
      Global.Path.log = previous
      if (runID === undefined) delete process.env.OPENCODE_RUN_ID
      else process.env.OPENCODE_RUN_ID = runID
      if (initialized === undefined) delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
      else process.env.OPENCODE_LOG_INITIALIZED_RUN_ID = initialized
    }

    const text = await readFile(join(logDir, "dev.log"), "utf8")
    expect(text).toContain("phase failed")
    expect(text).toContain("scanner exploded")
    expect(text).toContain("phase skipped")
    // The skip names why and how many attempts it took, so a "started" line
    // without a phase never has to be guessed at.
    expect(text).toContain("attempts=2")
  })
})
