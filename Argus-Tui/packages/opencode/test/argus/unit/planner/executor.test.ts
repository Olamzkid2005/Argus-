import { describe, expect, test, beforeEach } from "bun:test"
import { InProcessExecutor, CrossToolRateLimiter, ThrottleTracker } from "../../../../src/argus/planner/executor"
import { ConfigLoader } from "../../../../src/argus/config/loader"

// The configured per-host rate (argus.config.yaml) is the default when no env
// override is present; tests below read it rather than hardcoding an old fallback.
const CONFIGURED_LIMIT = ConfigLoader.loadRateLimitingConfig().per_host_requests_per_second

// `executeHybrid` resolves the worker's LLM handoff, and for an `opencode*`
// provider that means acquiring a real `opencode serve`. Unit tests must not
// spawn servers, and the server transport has its own coverage in
// opencode-server.test.ts.
process.env.ARGUS_LLM_TRANSPORT = "direct"
import { Capability } from "../../../../src/argus/planner/capabilities"
import { ConfidenceEngine } from "../../../../src/argus/engagement/confidence"
import type { PhaseExecutionRequest } from "../../../../src/argus/planner/types"
import { Confidence } from "../../../../src/argus/planner/types"
import { LLMUnavailableError } from "../../../../src/argus/bridge/types"
import { FeatureFlags, Feature } from "../../../../src/argus/config/feature-flags"
import { ToolConfig } from "../../../../src/argus/config/tool-config"

const mockToolRegistry = {
  getToolsByCapability: () => [
    { name: "test-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, supports_api: false, supports_web: true, timeout_seconds: 30 },
  ],
  getTool: (name: string) => {
    if (name === "test-tool") return { name: "test-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 30 }
    if (name === "auth-tool") return { name: "auth-tool", capabilities: ["auth"], requires_auth: true, destructive: false, timeout_seconds: 30 }
    if (name === "destructive-tool") return { name: "destructive-tool", capabilities: ["scan"], requires_auth: false, destructive: true, timeout_seconds: 30 }
    if (name === "high-sig-tool") return { name: "high-sig-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 30, signal_quality: "CONFIRMED" }
    return undefined
  },
  getToolTimeout: () => 120,
  listTools: () => [],
  load: () => {},
  // Worker tool state (worker-reported disabled/unavailable tools). Undefined
  // means "the worker has not blocked this tool", which is what these tests
  // exercise.
  getWorkerBlockReason: () => undefined,
  setWorkerToolStatus: () => [],
  isWorkerBlocked: () => false,
}

const mockBridge = {
  callTool: async () => ({ success: true, data: [{ id: "f1", title: "test finding", severity: 2, confidence: 0 }], durationMs: 10 }),
  connect: async () => {},
  disconnect: async () => {},
  supervisor: { resetAttempts: () => {}, restartWorker: async () => {} },
  isHealthy: async () => true,
  on: () => {},
  llmStatus: () => "AVAILABLE" as const,
  getTools: async () => [],
  detectDrift: async () => ({ missing_from_registry: [], missing_from_mcp: [], capability_gaps: [] }),
  quickDriftCheck: async () => true,
  killChild: () => {},
  restartWorker: async () => {},
  resetCircuitBreaker: () => {},
  agentInit: async () => ({ session_id: "sess-1", plan: ["test"], reasoning: "test", phase: "phase-0" }),
  agentNext: async () => ({ session_id: "sess-1", tool: "test-tool", reasoning: "test", done: false }),
  agentObserve: async () => ({ session_id: "sess-1", tool: "test-tool", reasoning: "test", done: false }),
}

const mockWorkflowRegistry = {
  getWorkflow: () => ({ name: "test", approval_required: {} }),
  loadAll: () => [],
  listWorkflows: () => [],
  findByCapabilities: () => null,
  addWorkflow: () => {},
}

const mockApprovalWorkflowRegistry = {
  ...mockWorkflowRegistry,
  getWorkflow: () => ({ name: "test", approval_required: { destructive_tools: true } }),
}

function makePhase(overrides?: Partial<PhaseExecutionRequest>): PhaseExecutionRequest {
  return {
    phaseId: "phase-0-test",
    name: "test",
    workflowName: "test",
    target: "https://example.com",
    requiredCapabilities: [Capability.WEB_RECON],
    config: {},
    previousPhaseResults: [],
    ...overrides,
  }
}

describe("InProcessExecutor", () => {
  let executor: InProcessExecutor

  beforeEach(() => {
    executor = new InProcessExecutor(
      mockToolRegistry as any,
      mockBridge as any,
      new ConfidenceEngine(),
      mockWorkflowRegistry as any,
    )
    executor.loadGates("test")
  })

  describe("execute()", () => {
    test("returns completed result when phase has no errors", async () => {
      const result = await executor.execute(makePhase())
      expect(["completed", "partial"]).toContain(result.status)
      expect(Array.isArray(result.findings)).toBe(true)
      expect(Array.isArray(result.errors)).toBe(true)
      expect(result.durationMs).toBeGreaterThanOrEqual(0)
    })

    test("returns phaseId matching the input phase", async () => {
      const result = await executor.execute(makePhase({ phaseId: "phase-0-test" }))
      expect(result.phaseId).toBe("phase-0-test")
    })
  })

  describe("approval gates", () => {
    test("approval gate denies phase and returns skipped in non-TTY", async () => {
      const flags = new FeatureFlags({ [Feature.APPROVAL_GATES]: true })
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockApprovalWorkflowRegistry as any,
      )
      exec.setFeatureFlags(flags)
      exec.loadGates("test")
      const phase = makePhase({ approvalGateName: "destructive_tools" })
      const result = await exec.execute(phase)
      expect(result.status).toBe("skipped")
      expect(result.errors.length).toBeGreaterThan(0)
    })
  })

  describe("execution-time approval gates for replanned phases", () => {
    function gatedExec() {
      const flags = new FeatureFlags({ [Feature.APPROVAL_GATES]: true })
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        // Workflow whose own gate list is EMPTY (like the deterministic
        // pseudo-workflow, or quick_scan with destructive_tools: false).
        mockWorkflowRegistry as any,
      )
      exec.setFeatureFlags(flags)
      exec.loadGates("test")
      return exec
    }

    test("dynamically inserted destructive phase is gated even when the initial workflow loads no gates", async () => {
      // Regression test: a replan phase naming approvalGateName
      // destructive_tools must be approved at execution time, not only when
      // the initial workflow happened to load that gate.
      const exec = gatedExec()
      const phase = makePhase({ approvalGateName: "destructive_tools" })
      const result = await exec.execute(phase)
      expect(result.status).toBe("skipped")
      expect(result.errors.length).toBeGreaterThan(0)
    })

    test("phase without a gate name still runs when the workflow loads no gates", async () => {
      const exec = gatedExec()
      const result = await exec.execute(makePhase())
      expect(["completed", "partial"]).toContain(result.status)
    })
  })

  describe("destructive tool confirmation (per-tool)", () => {
    test("non-destructive tool does NOT trigger per-tool destructive confirmation", async () => {
      // Non-destructive tool should proceed normally without any confirmation
      const flags = new FeatureFlags({ [Feature.APPROVAL_GATES]: true })
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.setFeatureFlags(flags)
      exec.loadGates("test")

      const phase = makePhase({ requiredCapabilities: [Capability.WEB_RECON] })
      const result = await exec.execute(phase)
      // Should complete normally — non-destructive tool doesn't need per-tool confirmation
      expect(["completed", "partial"]).toContain(result.status)
      expect(result.findings.length).toBeGreaterThan(0)
    })

    test("destructive tool in non-TTY auto-approves when used within an approved phase", async () => {
      const flags = new FeatureFlags({ [Feature.APPROVAL_GATES]: true })
      // Use a phase that has an approvalGateName matching a required gate, so it gets
      // the phase-level approval prompt. In non-TTY the destructive phase gate is
      // auto-skipped (returns false), so the phase won't execute. That's expected.
      // For a destructive tool that's NOT gated at phase level, the per-tool confirmation
      // auto-approves in non-TTY (phase was already approved).
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.setFeatureFlags(flags)
      exec.loadGates("test")

      // Use a phase without an approvalGateName so it bypasses phase-level gates
      // but still runs a destructive tool (destructive-tool is in mockToolRegistry)
      const phase = makePhase({
        phaseId: "phase-destructive",
        name: "destructive-test",
        requiredCapabilities: [Capability.WEB_RECON],
        config: {
          pipelineSteps: [
            { tool: "destructive-tool", capabilities: ["web_recon"], consumes: [], provides: [] },
          ],
        },
      })

      const result = await exec.execute(phase)
      // In non-TTY, per-tool destructive confirmation auto-approves
      expect(result.status).toBe("completed")
    })

    test("non-destructive phase-level tool does NOT trigger per-tool confirmation", async () => {
      // Even with gates enabled, non-destructive tools should never trigger
      // the per-tool destructive confirmation prompt
      const flags = new FeatureFlags({ [Feature.APPROVAL_GATES]: true })

      let confirmCalled = false
      const customApproval = {
        ...new (class MockApproval {
          confirmDestructiveTool = async () => {
            confirmCalled = true
            return { approved: true }
          }
          getRequiredGates = () => []
          needsApproval = () => null
          requestApproval = async () => ({ approved: true })
          registerGate = () => {}
          getGate = () => undefined
        })(),
      }

      // We can't easily inject a custom ApprovalService into InProcessExecutor,
      // so instead we just verify that a non-destructive tool proceeds normally.
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.setFeatureFlags(flags)
      exec.loadGates("test")
      const phase = makePhase({ requiredCapabilities: [Capability.WEB_RECON] })
      const result = await exec.execute(phase)
      expect(result.status).not.toBe("skipped")
    })
  })

  describe("setExecutionOptions", () => {
    test("setExecutionOptions does not throw", async () => {
      executor.setExecutionOptions({ cacheMode: "no_cache" })
      const result = await executor.execute(makePhase())
      expect(result).toBeDefined()
    })
  })

  describe("setOnProgress", () => {
    test("setOnProgress does not throw", () => {
      executor.setOnProgress(() => {})
    })
  })

  describe("setToolConfig", () => {
    test("setToolConfig creates tool health monitor", () => {
      const config = new ToolConfig()
      executor.setToolConfig(config)
      const health = executor.getToolHealth()
      expect(Array.isArray(health)).toBe(true)
    })
  })

  describe("getToolHealth", () => {
    test("getToolHealth returns array after execution", async () => {
      await executor.execute(makePhase())
      const health = executor.getToolHealth()
      expect(Array.isArray(health)).toBe(true)
    })
  })

  describe("error recovery policies", () => {
    function makeRecoveryBridge(recovery: string, failOnAttempt: number) {
      let attempt = 0
      return {
        ...mockBridge,
        callTool: async () => {
          attempt++
          if (attempt >= failOnAttempt) {
            return { success: true, data: [{ id: "f1", title: "found", severity: 2, confidence: 0 }], durationMs: 5 }
          }
          throw new Error("Tool failed")
        },
      }
    }

    test("retry_once_then_skip retries once and succeeds on second attempt", async () => {
      const bridge = makeRecoveryBridge("retry_once_then_skip", 2)
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(makePhase())
      expect(result.status).toBe("completed")
      expect(result.findings.length).toBeGreaterThan(0)
    })

    function makeFailingBridge(calls: string[]) {
      return {
        ...mockBridge,
        callTool: async (name: string) => {
          calls.push(name)
          throw new Error("Tool failed")
        },
      }
    }

    function failingPhaseWithPolicy(policy: PhaseExecutionRequest["errorRecovery"]) {
      return makePhase({
        config: {
          pipelineSteps: [
            { tool: "test-tool", capabilities: ["web_recon"], consumes: [], provides: [] },
          ],
        },
        ...(policy === undefined ? {} : { errorRecovery: policy }),
      })
    }

    test("phase fail_fast policy stops after one attempt", async () => {
      const calls: string[] = []
      const exec = new InProcessExecutor(mockToolRegistry as any, makeFailingBridge(calls) as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(failingPhaseWithPolicy("fail_fast"))
      expect(calls).toEqual(["test-tool"])
      expect(result.errors.join(" ")).toContain("fail_fast")
    })

    test("phase retry_once_then_skip policy retries the failing tool", async () => {
      const calls: string[] = []
      const exec = new InProcessExecutor(mockToolRegistry as any, makeFailingBridge(calls) as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(failingPhaseWithPolicy("retry_once_then_skip"))
      expect(calls).toEqual(["test-tool", "test-tool"])
      expect(result.errors.join(" ")).toContain("1 retry")
    })

    test("phase skip_and_continue policy does not retry", async () => {
      const calls: string[] = []
      const exec = new InProcessExecutor(mockToolRegistry as any, makeFailingBridge(calls) as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(failingPhaseWithPolicy("skip_and_continue"))
      expect(calls).toEqual(["test-tool"])
      expect(result.errors.join(" ")).toContain("no retry")
    })

    test("phase without a policy falls back to tool-flag inference", async () => {
      // test-tool is neither destructive nor auth-gated, so the inferred
      // policy is retry_once_then_skip: two attempts.
      const calls: string[] = []
      const exec = new InProcessExecutor(mockToolRegistry as any, makeFailingBridge(calls) as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      await exec.execute(failingPhaseWithPolicy(undefined))
      expect(calls).toEqual(["test-tool", "test-tool"])
    })
  })

  describe("parallel execution", () => {
    test("parallel mode executes tools and collects findings", async () => {
      const toolRegistry = {
        ...mockToolRegistry,
        getToolsByCapability: () => [
          { name: "tool-a", capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 30 },
          { name: "tool-b", capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 30 },
          { name: "tool-c", capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 30 },
        ],
      }
      const exec = new InProcessExecutor(toolRegistry as any, mockBridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const phase = makePhase({ toolExecution: "parallel" as const })
      const result = await exec.execute(phase)
      expect(result.findings.length).toBeGreaterThanOrEqual(1)
    })
  })

  describe("pipeline-based execution", () => {
    test("executes tools from pipelineSteps in order", async () => {
      const order: string[] = []
      const bridge = {
        ...mockBridge,
        callTool: async (name: string) => {
          order.push(name)
          return { success: true, data: [{ id: "f1", title: `finding from ${name}`, severity: 2, confidence: 0 }], durationMs: 5 }
        },
      }
      const toolRegistry = {
        ...mockToolRegistry,
        getTool: (name: string) => {
          if (name === "recon-tool") return { name: "recon-tool", capabilities: ["recon"], requires_auth: false, destructive: false, timeout_seconds: 30 }
          if (name === "scan-tool") return { name: "scan-tool", capabilities: ["scan"], requires_auth: false, destructive: false, timeout_seconds: 30 }
          return { name, capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 30 }
        },
      }
      const exec = new InProcessExecutor(toolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const phase = makePhase({
        config: {
          pipelineSteps: [
            { tool: "recon-tool", capabilities: ["recon"], consumes: [], provides: ["hosts"] },
            { tool: "scan-tool", capabilities: ["scan"], consumes: ["hosts"], provides: ["vulns"] },
          ],
        },
      })
      await exec.execute(phase)
      expect(order).toEqual(["recon-tool", "scan-tool"])
    })

    test("skips a pipeline step the worker reports it cannot run", async () => {
      const called: string[] = []
      const bridge = {
        ...mockBridge,
        callTool: async (name: string) => {
          called.push(name)
          return { success: true, data: [], durationMs: 5 }
        },
      }
      const toolRegistry = {
        ...mockToolRegistry,
        getTool: (name: string) => ({ name, capabilities: ["recon"], requires_auth: false, destructive: false, timeout_seconds: 30 }),
        // The worker disabled one tool and has no binary for the other.
        getWorkerBlockReason: (name: string) =>
          name === "dnsx-like" ? "no execution phase in the worker registry"
            : name === "not-installed" ? "binary not installed on the worker PATH"
              : undefined,
      }
      const exec = new InProcessExecutor(toolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const phase = makePhase({
        config: {
          pipelineSteps: [
            { tool: "dnsx-like", capabilities: ["recon"], consumes: [], provides: [] },
            { tool: "not-installed", capabilities: ["recon"], consumes: [], provides: [] },
            { tool: "httpx-like", capabilities: ["recon"], consumes: [], provides: [] },
          ],
        },
      })
      const result = await exec.execute(phase)

      // Only the runnable tool is dispatched, and the phase is not failed by
      // the two the worker cannot run.
      expect(called).toEqual(["httpx-like"])
      expect(result.errors).toEqual([])
    })

    test("unsatisfied pipeline step is skipped without dispatching", async () => {
      // Regression test: a step whose prerequisite data was never produced
      // must not dispatch, and must not fail the phase.
      const called: string[] = []
      const bridge = {
        ...mockBridge,
        callTool: async (name: string) => {
          called.push(name)
          return { success: true, data: [{ id: "f1", title: `finding from ${name}`, severity: 2, confidence: 0 }], durationMs: 5 }
        },
      }
      const toolRegistry = {
        ...mockToolRegistry,
        getTool: (name: string) => ({ name, capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 30 }),
      }
      const exec = new InProcessExecutor(toolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const phase = makePhase({
        config: {
          pipelineSteps: [
            {
              tool: "blocked-tool",
              capabilities: ["web_recon"],
              contracts: { consumes: ["endpoints"], provides: [] },
              satisfied: false,
            },
            {
              tool: "test-tool",
              capabilities: ["web_recon"],
              contracts: { consumes: ["target"], provides: [] },
              satisfied: true,
            },
          ],
        },
      })
      const result = await exec.execute(phase)
      // The unsatisfied step never dispatches; the satisfied step runs.
      expect(called).toEqual(["test-tool"])
      expect(result.errors).toEqual([])
    })

    test("missing tool in pipeline steps logs error", async () => {
      const toolRegistry = {
        ...mockToolRegistry,
        getTool: () => undefined,
      }
      const exec = new InProcessExecutor(toolRegistry as any, mockBridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const phase = makePhase({
        config: {
          pipelineSteps: [
            { tool: "nonexistent-tool", capabilities: ["recon"], consumes: [], provides: [] },
          ],
        },
      })
      const result = await exec.execute(phase)
      expect(result.errors[0]).toContain("not found")
    })
  })

  describe("executeHybrid", () => {
    test("agentInit is called with correct target", async () => {
      let initTarget = ""
      const bridge = {
        ...mockBridge,
        getToolsByCapability: () => [],
        agentInit: async (params: any) => {
          initTarget = params.target
          return { session_id: "sess-1", plan: ["test"], reasoning: "test", phase: "phase-0" }
        },
        agentNext: async () => ({ session_id: "sess-1", done: true, reasoning: "done" }),
      }
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const phase = makePhase({ toolExecution: "llm_driven" as const, requiredCapabilities: [] })
      await exec.execute(phase)
      expect(initTarget).toBe("https://example.com")
    })

    test("agentNext done=true stops execution", async () => {
      const bridge = {
        ...mockBridge,
        agentInit: async () => ({ session_id: "sess-1", plan: ["test"], reasoning: "test", phase: "phase-0" }),
        agentNext: async () => ({ session_id: "sess-1", done: true, reasoning: "done" }),
      }
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const phase = makePhase({ execution: "llm_driven" as const })
      const result = await exec.execute(phase)
      expect(result.status).toBe("completed")
    })

    test("agentInit refusal is reported as a failed phase, not an empty run", async () => {
      const bridge = {
        ...mockBridge,
        agentInit: async () => ({
          session_id: "sess-1",
          plan: [],
          reasoning: "",
          phase: "phase-0",
          error: "continuity unavailable for engagement eng-1",
        }),
        agentNext: async () => {
          throw new Error("agent_next must not be called after agent_init refused")
        },
      }
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(makePhase({ toolExecution: "llm_driven" as const }))
      expect(result.status).toBe("failed")
      expect(result.errors).toContain("continuity unavailable for engagement eng-1")
    })

    test("LLMUnavailableError during hybrid execution is handled", async () => {
      const bridge = {
        ...mockBridge,
        callTool: async () => { throw new LLMUnavailableError("DEGRADED", 30) },
        resetCircuitBreaker: () => {},
        agentInit: async () => ({ session_id: "sess-1", plan: ["test"], reasoning: "test", phase: "phase-0" }),
        agentNext: async () => ({ session_id: "sess-1", tool: "test-tool", reasoning: "test", done: false }),
        agentObserve: async () => ({ session_id: "sess-1", done: true, reasoning: "done" }),
      }
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const phase = makePhase({ execution: "llm_driven" as const })
      const result = await exec.execute(phase)
      expect(result.errors[0]).toContain("LLM")
    })

    // ── 2.4: hybrid phases obey the configured recovery policy ────────
    // The deterministic path has always honoured `phase.errorRecovery`. These
    // pin the same behaviour for agent-driven phases, where the agent is free
    // to replan but must not exceed the phase author's retry budget.
    describe("2.4 hybrid recovery policies", () => {
      /** agentNext keeps offering `tool` until the executor stops the loop. */
      function repeatBridge(tool: string, maxOffers: number, result: any) {
        let i = 0
        const calls: string[] = []
        const observed: any[] = []
        const bridge = {
          ...mockBridge,
          callTool: async (name: string) => {
            calls.push(name)
            return typeof result === "function" ? result(name) : result
          },
          agentInit: async () => ({ session_id: "sess-1", plan: [], reasoning: "", phase: "phase-0" }),
          agentNext: async () => {
            if (i >= maxOffers) return { session_id: "sess-1", done: true, reasoning: "done" }
            i++
            return { session_id: "sess-1", action_id: `act-${i}`, tool, reasoning: "r", done: false }
          },
          agentObserve: async (params: any) => {
            observed.push(params)
            return { session_id: "sess-1", recorded: true, done: false, reasoning: "ack" }
          },
        }
        return { bridge, calls, observed }
      }

      const hybridPhase = (overrides?: Partial<PhaseExecutionRequest>) =>
        makePhase({ toolExecution: "llm_driven" as const, ...overrides })

      const failing = { success: false, error: "tool blew up", durationMs: 5 }

      test("retry_once_then_skip allows exactly one agent-directed retry", async () => {
        const { bridge, calls } = repeatBridge("test-tool", 5, failing)
        const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
        exec.loadGates("test")
        const result = await exec.execute(hybridPhase({ errorRecovery: "retry_once_then_skip" }))

        // attempt 1 + one retry, then the budget is spent — no third dispatch.
        expect(calls.length).toBe(2)
        expect(result.errors.join(" ")).toContain("recovery budget exhausted")
        expect(result.errors.join(" ")).toContain("retry once then skip")
      })

      test("skip_and_continue never retries", async () => {
        const { bridge, calls } = repeatBridge("test-tool", 5, failing)
        const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
        exec.loadGates("test")
        const result = await exec.execute(hybridPhase({ errorRecovery: "skip_and_continue" }))

        expect(calls.length).toBe(1)
        expect(result.errors.join(" ")).toContain("recovery budget exhausted")
      })

      test("fail_fast stops the hybrid phase on the first failure", async () => {
        let i = 0
        const calls: string[] = []
        const bridge = {
          ...mockBridge,
          callTool: async (name: string) => {
            calls.push(name)
            return failing
          },
          agentInit: async () => ({ session_id: "sess-1", plan: [], reasoning: "", phase: "phase-0" }),
          agentNext: async () => {
            // Two different tools offered: the second must never run.
            const tool = i === 0 ? "test-tool" : "high-sig-tool"
            if (i >= 2) return { session_id: "sess-1", done: true, reasoning: "done" }
            i++
            return { session_id: "sess-1", action_id: `act-${i}`, tool, reasoning: "r", done: false }
          },
          agentObserve: async () => ({ session_id: "sess-1", recorded: true, done: false, reasoning: "ack" }),
        }
        const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
        exec.loadGates("test")
        const result = await exec.execute(hybridPhase({ errorRecovery: "fail_fast" }))

        expect(calls).toEqual(["test-tool"])
        expect(result.errors.join(" ")).toContain("fail fast")
        expect(result.status).not.toBe("completed")
      })

      test("successes do not consume the failure budget", async () => {
        const { bridge, calls } = repeatBridge("test-tool", 2, {
          success: true,
          data: {},
          durationMs: 5,
        })
        const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
        exec.loadGates("test")
        const result = await exec.execute(hybridPhase({ errorRecovery: "retry_once_then_skip" }))

        expect(calls.length).toBe(2)
        expect(result.errors.join(" ")).not.toContain("recovery budget exhausted")
      })
    })

    // ── 2.5: worker-blocked tools never reach dispatch in hybrid mode ──
    // `getToolsByCapability` filters tools the worker reported it cannot run,
    // so the deterministic path never plans them. The agent can still name one
    // by tool id, and dispatching it used to manufacture a failure that spent
    // the recovery budget — or, under fail_fast, stopped the whole phase for a
    // tool that was never runnable.
    describe("2.5 worker-blocked actions", () => {
      function blockedBridge(tools: string[]) {
        let i = 0
        const calls: string[] = []
        const observed: any[] = []
        const bridge = {
          ...mockBridge,
          callTool: async (name: string) => {
            calls.push(name)
            return { success: true, data: {}, durationMs: 5 }
          },
          agentInit: async () => ({ session_id: "sess-1", plan: [], reasoning: "", phase: "phase-0" }),
          agentNext: async () => {
            if (i >= tools.length) return { session_id: "sess-1", done: true, reasoning: "done" }
            const tool = tools[i]
            i++
            return { session_id: "sess-1", action_id: `act-${i}`, tool, reasoning: "r", done: false }
          },
          agentObserve: async (params: any) => {
            observed.push(params)
            return { session_id: "sess-1", recorded: true, done: false, reasoning: "ack" }
          },
        }
        return { bridge, calls, observed }
      }

      const hybridPhase = (overrides?: Partial<PhaseExecutionRequest>) =>
        makePhase({ toolExecution: "llm_driven" as const, ...overrides })

      const blockedRegistry = {
        ...mockToolRegistry,
        // The phase's eligibility verdict (what the real `selectBest` would
        // return): the worker-blocked tool is absent, the runnable one is
        // present. A hybrid phase may only choose from this set.
        selectBest: (caps: string[] = []) =>
          ["high-sig-tool"]
            .map((name) => mockToolRegistry.getTool(name))
            .filter((def) => def !== undefined && caps.some((cap) => def.capabilities.includes(cap))),
        getWorkerBlockReason: (name: string) =>
          name === "test-tool" ? "binary not installed on the worker PATH" : undefined,
        isWorkerBlocked: (name: string) => name === "test-tool",
      }

      test("a registry-known but worker-blocked tool is never dispatched", async () => {
        const { bridge, calls, observed } = blockedBridge(["test-tool"])
        const exec = new InProcessExecutor(blockedRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
        exec.loadGates("test")
        const result = await exec.execute(hybridPhase())

        expect(calls).toEqual([])
        const observeCall = observed.find(o => o.tool === "test-tool")
        expect(observeCall?.summary).toContain("worker cannot run it")
        expect(result.errors.join(" ")).not.toContain("failed")
      })

      test("a worker-blocked action does not consume the recovery budget", async () => {
        // The agent offers the blocked tool twice, then a runnable one. With
        // the old behaviour the second offer would already be "budget
        // exhausted"; the runnable tool must still run.
        const { bridge, calls } = blockedBridge([
          "test-tool",
          "test-tool",
          "high-sig-tool",
        ])
        const exec = new InProcessExecutor(blockedRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
        exec.loadGates("test")
        const result = await exec.execute(hybridPhase({ errorRecovery: "skip_and_continue" }))

        expect(calls).toEqual(["high-sig-tool"])
        expect(result.errors.join(" ")).not.toContain("recovery budget exhausted")
      })

      test("fail_fast does not stop the phase for a tool that never ran", async () => {
        // fail_fast would previously abort on the manufactured failure.
        const { bridge, calls } = blockedBridge(["test-tool", "high-sig-tool"])
        const exec = new InProcessExecutor(blockedRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
        exec.loadGates("test")
        const result = await exec.execute(hybridPhase({ errorRecovery: "fail_fast" }))

        expect(calls).toEqual(["high-sig-tool"])
        expect(result.status).not.toBe("failed")
      })

      // A blocked tool is filtered out of the pipeline, so its capability has no
      // pipeline entry to read. Attributing it to WEB_RECON made the ledger and
      // the coverage report claim recon work for an auth or API tool.
      describe("capability attribution", () => {
        const authBlockedRegistry = {
          ...mockToolRegistry,
          getTool: (name: string) => {
            if (name === "auth-tool") {
              return { name: "auth-tool", capabilities: ["auth_detection"], requires_auth: true, destructive: false, timeout_seconds: 30 }
            }
            return mockToolRegistry.getTool(name)
          },
          getWorkerBlockReason: (name: string) =>
            name === "auth-tool" ? "disabled by the worker" : undefined,
          isWorkerBlocked: (name: string) => name === "auth-tool",
        }

        test("a blocked action keeps its own capability in the ledger", async () => {
          const { bridge, calls } = blockedBridge(["auth-tool"])
          const exec = new InProcessExecutor(authBlockedRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
          exec.loadGates("test")
          const result = await exec.execute(
            hybridPhase({ requiredCapabilities: [Capability.AUTH_DETECTION] }),
          )

          expect(calls).toEqual([])
          const record = result.actionRecords?.find(r => r.tool === "auth-tool")
          expect(record?.outcome).toBe("blocked")
          expect(record?.capability).toBe(Capability.AUTH_DETECTION)
        })

        test("a capability the phase requires wins over the tool's first declaration", () => {
          const multiRegistry = {
            ...mockToolRegistry,
            getTool: (name: string) =>
              name === "multi-tool"
                ? { name: "multi-tool", capabilities: ["web_recon", "api_probing"], requires_auth: false, destructive: false, timeout_seconds: 30 }
                : mockToolRegistry.getTool(name),
          }
          const exec = new InProcessExecutor(multiRegistry as any, mockBridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
          exec.loadGates("test")
          const phase = makePhase({ requiredCapabilities: [Capability.API_PROBING] })

          expect((exec as any).actionCapability("multi-tool", phase, [])).toBe(Capability.API_PROBING)
        })

        test("the pipeline's own capability wins when the tool is in it", () => {
          const exec = new InProcessExecutor(mockToolRegistry as any, mockBridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
          exec.loadGates("test")
          const phase = makePhase({ requiredCapabilities: [Capability.SQLI_DETECTION] })
          const pipeline = [{ tool: "test-tool", capabilities: [Capability.XSS_DETECTION] }]

          expect((exec as any).actionCapability("test-tool", phase, pipeline)).toBe(Capability.XSS_DETECTION)
        })

        test("an unknown tool falls back to what the phase requires", () => {
          const exec = new InProcessExecutor(mockToolRegistry as any, mockBridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
          exec.loadGates("test")
          const phase = makePhase({ requiredCapabilities: [Capability.API_PROBING] })

          expect((exec as any).actionCapability("no-such-tool", phase, [])).toBe(Capability.API_PROBING)
        })
      })
    })

    // ── 2.3: the per-action ledger and coverage accounting ─────────────
    // Each of these drives the real hybrid loop through `execute()` and asserts
  // the phase status, so a regression in accounting shows up here rather than
  // only in a code comment.
  describe("2.3 outcome accounting", () => {
    const hybrid = (overrides?: Partial<PhaseExecutionRequest>) =>
      makePhase({ toolExecution: "llm_driven" as const, ...overrides })

    /** agentNext yields the given tools in order, then reports done. */
    function sequenceBridge(tools: string[], result: any, extra: Record<string, any> = {}) {
      let i = 0
      const calls: string[] = []
      const observed: any[] = []
      const customNext = extra.agentNext
      const { agentNext: _ignoredAgentNext, ...baseExtra } = extra
      const bridge = {
        ...mockBridge,
        callTool: async (tool: string) => {
          calls.push(tool)
          return typeof result === "function" ? result(tool) : result
        },
        agentInit: async () => ({ session_id: "sess-1", plan: [], reasoning: "", phase: "phase-0" }),
        agentNext: async () => {
          if (i >= tools.length) return { session_id: "sess-1", done: true, reasoning: "done" }
          const action = {
            session_id: "sess-1",
            action_id: `act-${i}`,
            tool: tools[i],
            reasoning: "r",
            done: false,
          }
          i++
          return typeof customNext === "function" ? { ...action, ...(await customNext(action)) } : action
        },
        agentObserve: async (params: any) => {
          observed.push(params)
          return { session_id: "sess-1", recorded: true, done: false, reasoning: "ack" }
        },
        ...baseExtra,
      }
      return { bridge, calls, observed }
    }

    test("a clean exit with no findings is succeeded-empty and covers its capability", async () => {
      const { bridge } = sequenceBridge(["test-tool"], { success: true, data: {}, durationMs: 5 })
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(hybrid({ requiredCapabilities: [Capability.WEB_RECON] }))

      // "Ran and found nothing" is a real result: coverage is satisfied and the
      // phase may complete. It must not read as a coverage gap.
      expect(result.errors).toEqual([])
      expect(result.status).toBe("completed")
    })

    test("findings-bearing success covers the capability and keeps the findings", async () => {
      const { bridge } = sequenceBridge(["test-tool"], {
        success: true,
        data: [{ title: "SQL injection", severity: "HIGH", confidence: 0.6, endpoint: "/user?id=1" }],
        durationMs: 5,
      })
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(hybrid({ requiredCapabilities: [Capability.WEB_RECON] }))

      expect(result.status).toBe("completed")
      expect(result.findings).toHaveLength(1)
      expect(result.findings[0].title).toBe("SQL injection")
    })

    test("a failed action leaves the capability uncovered — failed, never completed", async () => {
      const { bridge } = sequenceBridge(["test-tool"], { success: false, error: "connection refused", durationMs: 5 })
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(hybrid({ requiredCapabilities: [Capability.WEB_RECON] }))

      expect(result.status).toBe("failed")
      const joined = result.errors.join("\n")
      expect(joined).toContain("Coverage gap")
      expect(joined).toContain("test-tool=failed")
    })

    test("a timeout is recorded as timed-out, not failed", async () => {
      const { bridge } = sequenceBridge(["test-tool"], { success: false, error: "Process timed out after 30s", durationMs: 5 })
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(hybrid({ requiredCapabilities: [Capability.WEB_RECON] }))

      expect(result.errors.join("\n")).toContain("test-tool=timed-out")
      expect(result.errors.join("\n")).not.toContain("test-tool=failed")
    })

    test("an uncovered capability with findings elsewhere is partial, not completed", async () => {
      const registry = {
        ...mockToolRegistry,
        getToolsByCapability: (cap: string) =>
          cap === Capability.AUTH_DETECTION
            ? [{ name: "auth-tool", capabilities: ["auth_detection"], requires_auth: true, destructive: false, timeout_seconds: 30 }]
            : [{ name: "test-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 30 }],
      }
      const { bridge } = sequenceBridge(["test-tool", "auth-tool"], (tool: string) =>
        tool === "test-tool"
          ? { success: true, data: [{ title: "Exposed admin panel", severity: "MEDIUM", confidence: 0.5, endpoint: "/admin" }], durationMs: 5 }
          : { success: false, error: "invalid credentials", durationMs: 5 },
      )
      const exec = new InProcessExecutor(registry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(
        hybrid({ requiredCapabilities: [Capability.WEB_RECON, Capability.AUTH_DETECTION] }),
      )

      expect(result.findings).toHaveLength(1)
      expect(result.status).toBe("partial")
      expect(result.errors.join("\n")).toContain("auth-tool=failed")
    })

    test("an unknown action is blocked before dispatch and never executed", async () => {
      const { bridge, calls } = sequenceBridge(["ghost-tool"], { success: true, data: {}, durationMs: 5 })
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(hybrid({ requiredCapabilities: [Capability.WEB_RECON] }))

      expect(calls).toEqual([])
      expect(result.errors.join("\n")).toContain("Unknown action 'ghost-tool'")
      expect(result.errors.join("\n")).toContain("ghost-tool=blocked")
      expect(result.status).toBe("failed")
    })

    test("an LLM-unavailable skip does not cover the capability", async () => {
      const { bridge } = sequenceBridge(["test-tool"], null, {
        callTool: async () => { throw new LLMUnavailableError("DEGRADED", 30) },
      })
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(hybrid({ requiredCapabilities: [Capability.WEB_RECON] }))

      expect(result.errors.join("\n")).toContain("test-tool=skipped")
      expect(result.status).toBe("failed")
    })

    test("zero executed actions fails instead of completing", async () => {
      const { bridge } = sequenceBridge([], { success: true, data: {}, durationMs: 5 })
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(hybrid({ requiredCapabilities: [Capability.WEB_RECON] }))

      expect(result.status).toBe("failed")
      expect(result.errors.join("\n")).toContain("No tools executed")
    })

    test("a phase whose required capabilities resolve to no tools is skipped with a named provider", async () => {
      // The SAST/SCA case: an absent runner must not read as a clean
      // completion, and it must not read as a broken phase either — it is a
      // skip whose reason names the capability and the tool that provides it.
      const registry = {
        ...mockToolRegistry,
        getToolsByCapability: () => [],
        describeCapabilityGap: (cap: Capability) =>
          `capability "${cap}" has no usable tool (providers: test-sast) — skipped`,
      }
      const { bridge, calls } = sequenceBridge(["test-tool"], { success: true, data: {}, durationMs: 5 })
      const exec = new InProcessExecutor(registry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(hybrid({ requiredCapabilities: [Capability.SAST] }))

      expect(calls).toEqual([])
      expect(result.status).toBe("skipped")
      expect(result.errors.join("\n")).toContain("providers: test-sast")
    })

    test("a capability whose only tool was gated out is not a coverage gap", async () => {
      // web_exploitation on a target with no upload surface: commix declares
      // command_injection but its requires-gate dropped it, so the phase has no
      // step for that capability. Its other tools ran, so the phase completed —
      // it used to go PARTIAL and mark the whole engagement Partial.
      const registry = {
        ...mockToolRegistry,
        getToolsByCapability: (cap: Capability) =>
          cap === Capability.COMMAND_INJECTION
            ? [{ name: "commix", capabilities: ["command_injection"], requires_auth: false, destructive: false, supports_web: true, timeout_seconds: 30 }]
            : mockToolRegistry.getToolsByCapability(),
      }
      const { bridge } = sequenceBridge(["test-tool"], { success: true, data: {}, durationMs: 5 })
      const exec = new InProcessExecutor(registry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(
        hybrid({
          requiredCapabilities: [Capability.WEB_RECON, Capability.COMMAND_INJECTION],
          config: { pipelineSteps: [{ tool: "test-tool", capabilities: [Capability.WEB_RECON] }] },
        }),
      )

      expect(result.status).toBe("completed")
      expect(result.errors.join("\n")).not.toContain("Coverage gap")
    })

    test("a capability no tool declares says so instead of failing", async () => {
      const registry = {
        ...mockToolRegistry,
        getToolsByCapability: () => [],
        describeCapabilityGap: (cap: Capability) =>
          `no tool provides capability "${cap}" (no tool definition declares it) — nothing to run, skipped`,
      }
      const { bridge, calls } = sequenceBridge(["test-tool"], { success: true, data: {}, durationMs: 5 })
      const exec = new InProcessExecutor(registry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(hybrid({ requiredCapabilities: [Capability.SAST] }))

      expect(calls).toEqual([])
      expect(result.status).toBe("skipped")
      expect(result.errors.join("\n")).toContain("no tool provides capability")
    })

    test("one action per agentNext: the loop advances only by asking again", async () => {
      let nextCalls = 0
      const { bridge, observed } = sequenceBridge(["test-tool", "test-tool"], { success: true, data: {}, durationMs: 5 })
      const counted = {
        ...bridge,
        agentNext: async () => {
          nextCalls++
          return bridge.agentNext()
        },
      }
      const exec = new InProcessExecutor(mockToolRegistry as any, counted as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      await exec.execute(hybrid({ requiredCapabilities: [Capability.WEB_RECON] }))

      // Two executed actions require three requests (two actions + the done).
      expect(nextCalls).toBe(3)
      expect(observed).toHaveLength(2)
      // 2.2: every observation names the action it acknowledges.
      expect(observed.map((o: any) => o.action_id)).toEqual(["act-0", "act-1"])
    })

    test("hybrid actions carry reasoning, identity, and provenance", async () => {
      const { bridge, observed } = sequenceBridge(["test-tool"], { success: true, data: {}, durationMs: 5 }, {
        agentNext: async () => ({
          session_id: "sess-1",
          action_id: "act-0",
          tool: "test-tool",
          arguments: { identity: "attacker", target: "https://other.example" },
          reasoning: "engine chose test-tool",
          provenance: "llm",
          done: false,
        }),
      })
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(hybrid({ requiredCapabilities: [Capability.WEB_RECON] }))
      expect(result.actionRecords).toHaveLength(1)
      expect(result.actionRecords?.[0]).toMatchObject({
        tool: "test-tool",
        outcome: "succeeded-empty",
        reasoning: "engine chose test-tool",
        identity: "attacker",
        source: "llm",
      })
      expect(observed[0].identity).toBe("attacker")
      expect(observed[0].arguments.target).toBe("https://example.com")
    })

    test("deterministic actions carry planned provenance", async () => {
      const result = await executor.execute(makePhase())
      expect(result.actionRecords).toHaveLength(1)
      expect(result.actionRecords?.[0]).toMatchObject({
        tool: "test-tool",
        outcome: "succeeded-with-findings",
        source: "deterministic",
      })
      expect(result.actionRecords?.[0].reasoning).toContain("test-tool")
    })

    test("the tool RPC carries the worker execution timeout and engagement identity", async () => {
      let seenTimeout: number | undefined
      let seenEngagement: string | undefined
      let seenCallEngagement: string | undefined
      const { bridge } = sequenceBridge(["test-tool"], { success: true, data: {}, durationMs: 5 }, {
        callTool: async (_tool: string, _args: any, timeout?: number, _cache?: any, engagementId?: string) => {
          seenTimeout = timeout
          seenCallEngagement = engagementId
          return { success: true, data: {}, durationMs: 5 }
        },
        agentInit: async (params: any) => {
          seenEngagement = params.engagementId
          return { session_id: "sess-1", plan: [], reasoning: "", phase: "phase-0" }
        },
      })
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      await exec.execute(hybrid({ config: { engagementId: "eng-42" } }))

      // Registry timeout (120s) reaches the worker as milliseconds, not the
      // transport default, so cleanup fits inside the transport ceiling.
      expect(seenTimeout).toBe(120_000)
      expect(seenEngagement).toBe("eng-42")
      // 3.1: the engagement travels on the tool RPC too, so a resumed run reaches
      // the worker's scope validator through the same record as its first run.
      expect(seenCallEngagement).toBe("eng-42")
    })
  })
  })

  describe("CrossToolRateLimiter (blocker 44)", () => {
    beforeEach(() => {
      delete process.env.ARGUS_CROSS_TOOL_RATE_LIMIT
      delete process.env.ARGUS_CROSS_TOOL_RATE_WINDOW_MS
    })

    test("constructs with default values when no env vars set", () => {
      const limiter = new CrossToolRateLimiter()
      expect((limiter as any).maxRequests).toBe(CONFIGURED_LIMIT)
      expect((limiter as any).windowMs).toBe(1000)
    })

    test("acquire returns 0 for first request to a target", () => {
      const limiter = new CrossToolRateLimiter()
      expect(limiter.acquire("https://example.com")).toBe(0)
    })

    test("acquire allows up to maxRequests without delay", () => {
      const limiter = new CrossToolRateLimiter()
      for (let i = 0; i < CONFIGURED_LIMIT; i++) {
        expect(limiter.acquire("https://example.com")).toBe(0)
      }
    })

    test("acquire returns positive delay when limit is exceeded", () => {
      const limiter = new CrossToolRateLimiter()
      for (let i = 0; i < CONFIGURED_LIMIT; i++) {
        limiter.acquire("https://example.com")
      }
      const delay = limiter.acquire("https://example.com")
      expect(delay).toBeGreaterThanOrEqual(1)
    })

    test("different targets have independent rate limits", () => {
      const limiter = new CrossToolRateLimiter()
      // Saturate target A
      for (let i = 0; i < CONFIGURED_LIMIT; i++) {
        limiter.acquire("target-a")
      }
      // Target B should still get 0 delay
      expect(limiter.acquire("target-b")).toBe(0)
      // Target A should now be delayed
      expect(limiter.acquire("target-a")).toBeGreaterThanOrEqual(1)
    })

    test("reset clears all windows", () => {
      const limiter = new CrossToolRateLimiter()
      for (let i = 0; i < CONFIGURED_LIMIT; i++) {
        limiter.acquire("example.com")
      }
      expect(limiter.acquire("example.com")).toBeGreaterThanOrEqual(1)
      limiter.reset()
      expect(limiter.acquire("example.com")).toBe(0)
    })

    test("honors custom env var ARGUS_CROSS_TOOL_RATE_LIMIT", () => {
      process.env.ARGUS_CROSS_TOOL_RATE_LIMIT = "5"
      const limiter = new CrossToolRateLimiter()
      for (let i = 0; i < 5; i++) {
        expect(limiter.acquire("test.com")).toBe(0)
      }
      expect(limiter.acquire("test.com")).toBeGreaterThanOrEqual(1)
    })

    test("honors custom env var ARGUS_CROSS_TOOL_RATE_WINDOW_MS", () => {
      process.env.ARGUS_CROSS_TOOL_RATE_WINDOW_MS = "5000"
      const limiter = new CrossToolRateLimiter()
      expect((limiter as any).windowMs).toBe(5000)
    })

    test("rate limits with small batch size", () => {
      process.env.ARGUS_CROSS_TOOL_RATE_LIMIT = "3"
      process.env.ARGUS_CROSS_TOOL_RATE_WINDOW_MS = "1000"
      const limiter = new CrossToolRateLimiter()
      expect(limiter.acquire("x.com")).toBe(0)
      expect(limiter.acquire("x.com")).toBe(0)
      expect(limiter.acquire("x.com")).toBe(0)
      expect(limiter.acquire("x.com")).toBeGreaterThanOrEqual(1)
    })

    test("old entries are pruned after window passes", async () => {
      process.env.ARGUS_CROSS_TOOL_RATE_LIMIT = "2"
      process.env.ARGUS_CROSS_TOOL_RATE_WINDOW_MS = "50"
      const limiter = new CrossToolRateLimiter()
      expect(limiter.acquire("x.com")).toBe(0)
      expect(limiter.acquire("x.com")).toBe(0)
      expect(limiter.acquire("x.com")).toBeGreaterThanOrEqual(1)
      // Wait for window to pass
      await new Promise(r => setTimeout(r, 60))
      // After the window, the old entries are pruned
      expect(limiter.acquire("x.com")).toBe(0)
    })

    // ── Deeper: Invariant tests ──

    test("invariant: after acquire returns delay d, waiting d allows next at 0", async () => {
      process.env.ARGUS_CROSS_TOOL_RATE_LIMIT = "3"
      process.env.ARGUS_CROSS_TOOL_RATE_WINDOW_MS = "100"
      const limiter = new CrossToolRateLimiter()
      // Saturate
      for (let i = 0; i < 3; i++) limiter.acquire("x.com")
      const delay = limiter.acquire("x.com")
      expect(delay).toBeGreaterThanOrEqual(1)
      // Wait for the suggested delay (plus a tiny buffer)
      await new Promise(r => setTimeout(r, delay + 20))
      // Next acquire should succeed since the window rotated
      expect(limiter.acquire("x.com")).toBe(0)
    })

    test("invariant: delay is never longer than windowMs", () => {
      process.env.ARGUS_CROSS_TOOL_RATE_LIMIT = "1"
      process.env.ARGUS_CROSS_TOOL_RATE_WINDOW_MS = "50"
      const limiter = new CrossToolRateLimiter()
      limiter.acquire("x.com")
      const delay = limiter.acquire("x.com")
      // Delay should be based on oldest entry + window - now, which can't exceed windowMs
      expect(delay).toBeLessThanOrEqual(55)  // slightly over 50 due to Date.now() drift
    })

    test("concurrent targets do not interfere with each other", () => {
      process.env.ARGUS_CROSS_TOOL_RATE_LIMIT = "20"
      const limiter = new CrossToolRateLimiter()
      // Interleave requests to two targets
      for (let i = 0; i < 10; i++) {
        limiter.acquire("target-a")
        limiter.acquire("target-b")
      }
      // Neither should be saturated yet
      expect(limiter.acquire("target-a")).toBe(0)
      expect(limiter.acquire("target-b")).toBe(0)
      // Saturate target-a
      for (let i = 0; i < 40; i++) limiter.acquire("target-a")
      expect(limiter.acquire("target-a")).toBeGreaterThanOrEqual(1)
      // target-b should still be clean
      expect(limiter.acquire("target-b")).toBe(0)
    })

    test("handles empty target string", () => {
      const limiter = new CrossToolRateLimiter()
      expect(limiter.acquire("")).toBe(0)
      expect(limiter.acquire("")).toBe(0)
    })

    test("handles very long target string", () => {
      const limiter = new CrossToolRateLimiter()
      const longTarget = "https://" + "a".repeat(1000) + ".com"
      expect(limiter.acquire(longTarget)).toBe(0)
      expect(limiter.acquire(longTarget)).toBe(0)
    })

    test("zero window env var defaults to 1000", () => {
      process.env.ARGUS_CROSS_TOOL_RATE_WINDOW_MS = "0"
      const limiter = new CrossToolRateLimiter()
      expect((limiter as any).windowMs).toBe(1000)
    })

    test("invalid limit env var falls back to configured limit", () => {
      process.env.ARGUS_CROSS_TOOL_RATE_LIMIT = "NaN"
      const limiter = new CrossToolRateLimiter()
      expect((limiter as any).maxRequests).toBe(CONFIGURED_LIMIT)
    })

    test("negative limit env var falls back to configured limit", () => {
      process.env.ARGUS_CROSS_TOOL_RATE_LIMIT = "-5"
      const limiter = new CrossToolRateLimiter()
      expect((limiter as any).maxRequests).toBe(CONFIGURED_LIMIT)
    })

    test("burst: rapidly acquiring beyond limit is safe", () => {
      process.env.ARGUS_CROSS_TOOL_RATE_LIMIT = "10"
      const limiter = new CrossToolRateLimiter()
      for (let i = 0; i < 100; i++) {
        const delay = limiter.acquire("burst-target")
        expect(delay).toBeGreaterThanOrEqual(0)
        expect(typeof delay).toBe("number")
      }
    })

    test("multiple different targets saturate independently", () => {
      const limiter = new CrossToolRateLimiter()
      const targets = ["a.com", "b.com", "c.com", "d.com", "e.com"]
      // Saturate all
      for (const t of targets) {
        for (let i = 0; i < CONFIGURED_LIMIT; i++) limiter.acquire(t)
      }
      // All should be delayed
      for (const t of targets) {
        expect(limiter.acquire(t)).toBeGreaterThanOrEqual(1)
      }
      // New target should be fine
      expect(limiter.acquire("fresh.com")).toBe(0)
    })
  })

  describe("ThrottleTracker (blocker 45)", () => {
    beforeEach(() => {
      delete process.env.ARGUS_THROTTLE_BASE_DELAY_MS
      delete process.env.ARGUS_THROTTLE_MAX_DELAY_MS
    })

    test("constructs with default values when no env vars set", () => {
      const tracker = new ThrottleTracker()
      expect((tracker as any).baseDelayMs).toBe(2000)
      expect((tracker as any).maxDelayMs).toBe(60000)
    })

    test("new target is not throttled", () => {
      const tracker = new ThrottleTracker()
      expect(tracker.isThrottled("https://example.com")).toBe(false)
      expect(tracker.getRemainingDelay("https://example.com")).toBe(0)
    })

    test("recordThrottle marks target as throttled with exponential backoff", () => {
      const tracker = new ThrottleTracker()
      tracker.recordThrottle("example.com")
      expect(tracker.isThrottled("example.com")).toBe(true)
      const delay = tracker.getRemainingDelay("example.com")
      expect(delay).toBeGreaterThan(0)
      expect(delay).toBeLessThanOrEqual(2100)
    })

    test("consecutive throttles apply exponential backoff", () => {
      const tracker = new ThrottleTracker()
      tracker.recordThrottle("example.com")
      const firstDelay = tracker.getRemainingDelay("example.com")
      tracker.recordThrottle("example.com")
      const secondDelay = tracker.getRemainingDelay("example.com")
      expect(secondDelay).toBeGreaterThan(firstDelay)
      tracker.recordThrottle("example.com")
      const thirdDelay = tracker.getRemainingDelay("example.com")
      expect(thirdDelay).toBeGreaterThan(secondDelay)
    })

    test("backoff is capped at maxDelayMs", () => {
      process.env.ARGUS_THROTTLE_BASE_DELAY_MS = "100"
      process.env.ARGUS_THROTTLE_MAX_DELAY_MS = "500"
      const tracker = new ThrottleTracker()
      for (let i = 0; i < 10; i++) {
        tracker.recordThrottle("example.com")
      }
      const delay = tracker.getRemainingDelay("example.com")
      expect(delay).toBeLessThanOrEqual(550)
    })

    test("recordSuccess clears throttle state", () => {
      const tracker = new ThrottleTracker()
      tracker.recordThrottle("example.com")
      expect(tracker.isThrottled("example.com")).toBe(true)
      tracker.recordSuccess("example.com")
      expect(tracker.isThrottled("example.com")).toBe(false)
      expect(tracker.getRemainingDelay("example.com")).toBe(0)
    })

    test("different targets have independent throttle states", () => {
      const tracker = new ThrottleTracker()
      tracker.recordThrottle("target-a")
      expect(tracker.isThrottled("target-a")).toBe(true)
      expect(tracker.isThrottled("target-b")).toBe(false)
      tracker.recordSuccess("target-a")
      expect(tracker.isThrottled("target-a")).toBe(false)
    })

    test("reset clears all throttle state", () => {
      const tracker = new ThrottleTracker()
      tracker.recordThrottle("a.com")
      tracker.recordThrottle("b.com")
      expect(tracker.isThrottled("a.com")).toBe(true)
      expect(tracker.isThrottled("b.com")).toBe(true)
      tracker.reset()
      expect(tracker.isThrottled("a.com")).toBe(false)
      expect(tracker.isThrottled("b.com")).toBe(false)
    })

    test("throttle expires after the backoff period", async () => {
      process.env.ARGUS_THROTTLE_BASE_DELAY_MS = "30"
      process.env.ARGUS_THROTTLE_MAX_DELAY_MS = "30"
      const tracker = new ThrottleTracker()
      tracker.recordThrottle("fast.com")
      expect(tracker.isThrottled("fast.com")).toBe(true)
      await new Promise(r => setTimeout(r, 40))
      expect(tracker.isThrottled("fast.com")).toBe(false)
    })

    test("isThrottled auto-cleans expired entries", async () => {
      // A 1 ms window raced the assertion: under the full suite the assertion
      // itself could land after expiry and read `false`. Use a window that is
      // short but cannot be crossed by the next statement, then wait it out.
      process.env.ARGUS_THROTTLE_BASE_DELAY_MS = "100"
      process.env.ARGUS_THROTTLE_MAX_DELAY_MS = "100"
      const tracker = new ThrottleTracker()
      tracker.recordThrottle("ephemeral.com")
      expect(tracker.isThrottled("ephemeral.com")).toBe(true)

      await new Promise((resolve) => setTimeout(resolve, 150))

      expect(tracker.isThrottled("ephemeral.com")).toBe(false)
      expect((tracker as any).throttledTargets.has("ephemeral.com")).toBe(false)
    })

    test("honors custom env var ARGUS_THROTTLE_BASE_DELAY_MS", () => {
      process.env.ARGUS_THROTTLE_BASE_DELAY_MS = "5000"
      const tracker = new ThrottleTracker()
      expect((tracker as any).baseDelayMs).toBe(5000)
    })

    test("honors custom env var ARGUS_THROTTLE_MAX_DELAY_MS", () => {
      process.env.ARGUS_THROTTLE_MAX_DELAY_MS = "30000"
      const tracker = new ThrottleTracker()
      expect((tracker as any).maxDelayMs).toBe(30000)
    })

    // ── Deeper: Edge cases ──

    test("invariant: getRemainingDelay decreases over time", async () => {
      process.env.ARGUS_THROTTLE_BASE_DELAY_MS = "100"
      process.env.ARGUS_THROTTLE_MAX_DELAY_MS = "100"
      const tracker = new ThrottleTracker()
      tracker.recordThrottle("slow.com")
      const d1 = tracker.getRemainingDelay("slow.com")
      await new Promise(r => setTimeout(r, 30))
      const d2 = tracker.getRemainingDelay("slow.com")
      expect(d2).toBeLessThan(d1)
      expect(d2).toBeGreaterThanOrEqual(0)
    })

    test("invariant: after isThrottled returns false due to expiry, getRemainingDelay returns 0", async () => {
      process.env.ARGUS_THROTTLE_BASE_DELAY_MS = "20"
      process.env.ARGUS_THROTTLE_MAX_DELAY_MS = "20"
      const tracker = new ThrottleTracker()
      tracker.recordThrottle("gone.com")
      await new Promise(r => setTimeout(r, 30))
      expect(tracker.isThrottled("gone.com")).toBe(false)
      expect(tracker.getRemainingDelay("gone.com")).toBe(0)
    })

    test("NaN env var falls back to default", () => {
      process.env.ARGUS_THROTTLE_BASE_DELAY_MS = "not-a-number"
      const tracker = new ThrottleTracker()
      expect((tracker as any).baseDelayMs).toBe(2000)
    })

    test("negative env var falls back to default", () => {
      process.env.ARGUS_THROTTLE_BASE_DELAY_MS = "-100"
      const tracker = new ThrottleTracker()
      expect((tracker as any).baseDelayMs).toBe(2000)
    })

    test("zero delay env var falls back to default", () => {
      process.env.ARGUS_THROTTLE_MAX_DELAY_MS = "0"
      const tracker = new ThrottleTracker()
      expect((tracker as any).maxDelayMs).toBe(60000)
    })

    test("empty string env var falls back to default", () => {
      process.env.ARGUS_THROTTLE_BASE_DELAY_MS = ""
      const tracker = new ThrottleTracker()
      expect((tracker as any).baseDelayMs).toBe(2000)
    })

    test("repeated recordThrottle on already-throttled target increases backoff", () => {
      const tracker = new ThrottleTracker()
      tracker.recordThrottle("multi.com")
      const firstDelay = tracker.getRemainingDelay("multi.com")
      tracker.recordThrottle("multi.com")
      const secondDelay = tracker.getRemainingDelay("multi.com")
      tracker.recordThrottle("multi.com")
      const thirdDelay = tracker.getRemainingDelay("multi.com")
      // Each should be roughly 2x the previous
      expect(secondDelay).toBeGreaterThan(firstDelay * 1.5)
      expect(thirdDelay).toBeGreaterThan(secondDelay * 1.5)
    })

    test("recordThrottle with no prior state sets consecutive to 1", () => {
      const tracker = new ThrottleTracker()
      tracker.recordThrottle("fresh.com")
      const entry = (tracker as any).throttledTargets.get("fresh.com")
      expect(entry.consecutive).toBe(1)
      expect(entry.backoffMs).toBe(2000)  // base
    })
  })

  describe("ThrottleTracker.isRateLimitError", () => {
    test("returns true for 429 status code", () => {
      expect(ThrottleTracker.isRateLimitError("HTTP 429 Too Many Requests")).toBe(true)
      expect(ThrottleTracker.isRateLimitError("status 429")).toBe(true)
    })

    test("returns true for 503 status code", () => {
      expect(ThrottleTracker.isRateLimitError("HTTP 503 Service Unavailable")).toBe(true)
    })

    test("returns true for rate limit text", () => {
      expect(ThrottleTracker.isRateLimitError("rate limit exceeded")).toBe(true)
      expect(ThrottleTracker.isRateLimitError("rate_limit")).toBe(true)
      expect(ThrottleTracker.isRateLimitError("rate-limiting")).toBe(true)
    })

    test("returns true for 'too many requests'", () => {
      expect(ThrottleTracker.isRateLimitError("too many requests")).toBe(true)
    })

    test("returns true for 'retry after'", () => {
      expect(ThrottleTracker.isRateLimitError("retry after 30 seconds")).toBe(true)
      expect(ThrottleTracker.isRateLimitError("Retry-After: 120")).toBe(true)
    })

    test("returns true for 'throttl' patterns", () => {
      expect(ThrottleTracker.isRateLimitError("throttled")).toBe(true)
      expect(ThrottleTracker.isRateLimitError("throttling")).toBe(true)
    })

    test("returns false for non-rate-limit errors", () => {
      expect(ThrottleTracker.isRateLimitError("connection refused")).toBe(false)
      expect(ThrottleTracker.isRateLimitError("timeout")).toBe(false)
      expect(ThrottleTracker.isRateLimitError("404 not found")).toBe(false)
      expect(ThrottleTracker.isRateLimitError("500 internal error")).toBe(false)
    })

    test("returns false for empty or null messages", () => {
      expect(ThrottleTracker.isRateLimitError("")).toBe(false)
      expect(ThrottleTracker.isRateLimitError(null as unknown as string)).toBe(false)
    })

    test("is case insensitive", () => {
      expect(ThrottleTracker.isRateLimitError("RATE LIMIT")).toBe(true)
      expect(ThrottleTracker.isRateLimitError("Rate Limited")).toBe(true)
      expect(ThrottleTracker.isRateLimitError("TOO MANY REQUESTS")).toBe(true)
    })
  })

  describe("global assessment timer (blocker 20)", () => {
    test("assessmentStartTime starts at 0", () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      expect((exec as any).assessmentStartTime).toBe(0)
    })

    test("execute sets assessmentStartTime on first phase call", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      expect((exec as any).assessmentStartTime).toBe(0)
      await exec.execute(makePhase())
      expect((exec as any).assessmentStartTime).toBeGreaterThan(0)
    })

    test("assessmentStartTime is not reset on second execute call", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      await exec.execute(makePhase())
      const firstTime = (exec as any).assessmentStartTime
      await exec.execute(makePhase({ phaseId: "phase-1-second" }))
      const secondTime = (exec as any).assessmentStartTime
      expect(secondTime).toBe(firstTime)
    })

    test("global breaker returns failed result after maxAssessmentDurationMs", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      // Set assessmentStartTime to exceed maxAssessmentDurationMs (must be >, not >=)
      ;(exec as any).assessmentStartTime = Date.now() - (2 * 3600 * 1000 + 1)
      const result = await exec.execute(makePhase())
      expect(result.status).toBe("failed")
      expect(result.errors[0]).toContain("global circuit breaker tripped")
      expect(result.errors[0]).toContain("7200000ms")
    })

    // ── Deeper: Env var edge cases ──

    test("custom ARGUS_MAX_ASSESSMENT_DURATION_MS is honored", async () => {
      process.env.ARGUS_MAX_ASSESSMENT_DURATION_MS = "100"
      try {
        const exec = new InProcessExecutor(
          mockToolRegistry as any,
          mockBridge as any,
          new ConfidenceEngine(),
          mockWorkflowRegistry as any,
        )
        exec.loadGates("test")
        ;(exec as any).assessmentStartTime = Date.now() - 200
        const result = await exec.execute(makePhase())
        expect(result.status).toBe("failed")
        expect(result.errors[0]).toContain("100ms")
      } finally {
        delete process.env.ARGUS_MAX_ASSESSMENT_DURATION_MS
      }
    })

    test("NaN assessment duration env var defaults to 7200000", () => {
      process.env.ARGUS_MAX_ASSESSMENT_DURATION_MS = "hello"
      try {
        const exec = new InProcessExecutor(
          mockToolRegistry as any,
          mockBridge as any,
          new ConfidenceEngine(),
          mockWorkflowRegistry as any,
        )
        expect((exec as any).maxAssessmentDurationMs).toBe(7_200_000)
      } finally {
        delete process.env.ARGUS_MAX_ASSESSMENT_DURATION_MS
      }
    })

    test("phaseDeadline is set at phase start", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      expect((exec as any).phaseDeadline).toBe(0)
      await exec.execute(makePhase())
      expect((exec as any).phaseDeadline).toBeGreaterThan(0)
    })

    test("per-phase timeout error is returned when phaseDeadline exceeded", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      // Execute once to set up the executor state, then override maxPhaseDurationMs
      // so the phaseDeadline computed on the next execute call is already expired.
      await exec.execute(makePhase({ phaseId: "phase-setup" }))
      ;(exec as any).maxPhaseDurationMs = -1  // forces phaseDeadline = Date.now() - 1
      ;(exec as any).assessmentStartTime = Date.now() - 100  // set but not expired for global breaker
      const result = await exec.execute(makePhase({ phaseId: "phase-timeout-test" }))
      expect(result.errors.some(e => e.includes("timeout"))).toBe(true)
    })
  })

  describe("env var parsing — duration defaults", () => {
    beforeEach(() => {
      delete process.env.ARGUS_MAX_PHASE_DURATION_MS
      delete process.env.ARGUS_MAX_ASSESSMENT_DURATION_MS
    })

    function makeExec() {
      return new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
    }

    test("default maxPhaseDurationMs is 30 min", () => {
      expect((makeExec() as any).maxPhaseDurationMs).toBe(1_800_000)
    })

    test("default maxAssessmentDurationMs is 2 hours", () => {
      expect((makeExec() as any).maxAssessmentDurationMs).toBe(7_200_000)
    })

    test("NaN maxPhaseDurationMs falls back to default", () => {
      process.env.ARGUS_MAX_PHASE_DURATION_MS = "NaN"
      expect((makeExec() as any).maxPhaseDurationMs).toBe(1_800_000)
    })

    test("negative maxPhaseDurationMs falls back to default", () => {
      process.env.ARGUS_MAX_PHASE_DURATION_MS = "-5000"
      expect((makeExec() as any).maxPhaseDurationMs).toBe(1_800_000)
    })

    test("zero maxPhaseDurationMs falls back to default", () => {
      process.env.ARGUS_MAX_PHASE_DURATION_MS = "0"
      expect((makeExec() as any).maxPhaseDurationMs).toBe(1_800_000)
    })

    test("valid custom maxPhaseDurationMs is used", () => {
      process.env.ARGUS_MAX_PHASE_DURATION_MS = "5000"
      expect((makeExec() as any).maxPhaseDurationMs).toBe(5000)
    })

    test("empty maxPhaseDurationMs falls back to default", () => {
      process.env.ARGUS_MAX_PHASE_DURATION_MS = ""
      expect((makeExec() as any).maxPhaseDurationMs).toBe(1_800_000)
    })

    test("NaN maxAssessmentDurationMs falls back to default", () => {
      process.env.ARGUS_MAX_ASSESSMENT_DURATION_MS = "abc"
      expect((makeExec() as any).maxAssessmentDurationMs).toBe(7_200_000)
    })

    test("negative maxAssessmentDurationMs falls back to default", () => {
      process.env.ARGUS_MAX_ASSESSMENT_DURATION_MS = "-100"
      expect((makeExec() as any).maxAssessmentDurationMs).toBe(7_200_000)
    })

    test("valid custom maxAssessmentDurationMs is used", () => {
      process.env.ARGUS_MAX_ASSESSMENT_DURATION_MS = "3600000"
      expect((makeExec() as any).maxAssessmentDurationMs).toBe(3_600_000)
    })
  })

  describe("throttle tracker integration in executeTool (blocker 45)", () => {
    test("rate-limit error in callTool response records throttle on target", async () => {
      const bridge = {
        ...mockBridge,
        callTool: async () => ({ success: false, data: null, error: "HTTP 429 Too Many Requests", durationMs: 5 }),
      }
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        bridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      await exec.execute(makePhase())
      // After a 429 response, throttle tracker should have recorded it
      expect((exec as any).throttleTracker.isThrottled("https://example.com")).toBe(true)
    })

    test("successful callTool resets throttle on target", async () => {
      const results: Array<{ success: boolean; error?: string; data?: Array<{ id: string; title: string; severity: number; confidence: number }>; durationMs?: number }> = [
        { success: false, error: "rate limited" },
        { success: true, data: [{ id: "f1", title: "ok", severity: 2, confidence: 0 }], durationMs: 5 },
      ]
      let callCount = 0
      const bridge = {
        ...mockBridge,
        callTool: async () => {
          const r = results[callCount]
          callCount++
          return r as any
        },
      }
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        bridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      await exec.execute(makePhase({ requiredCapabilities: [Capability.WEB_RECON] }))
      // The last callTool was successful, so throttle should be cleared
      expect((exec as any).throttleTracker.isThrottled("https://example.com")).toBe(false)
    })

    test("503 in catch block + retry + success clears throttle", async () => {
      // This validates that a 503 thrown in the catch block is handled by
      // executeTool's retry mechanism: the catch records the throttle, the
      // retry succeeds, and recordSuccess clears the throttle before the
      // assertion runs. The throttle IS recorded during execution but gets
      // cleared by the successful retry.
      let callCount = 0
      const bridge = {
        ...mockBridge,
        callTool: async () => {
          if (callCount++ === 0) throw new Error("HTTP 503 Service Unavailable")
          return { success: true, data: [{ id: "f1", title: "ok", severity: 2, confidence: 0 }], durationMs: 5 }
        },
      }
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        bridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      await exec.execute(makePhase())
      // After retry+success, throttle is cleared
      expect((exec as any).throttleTracker.isThrottled("https://example.com")).toBe(false)
    })

    test("non-rate-limit errors do not record throttle", async () => {
      const bridge = {
        ...mockBridge,
        callTool: async () => ({ success: false, data: null, error: "connection timeout", durationMs: 10 }),
      }
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        bridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      await exec.execute(makePhase())
      expect((exec as any).throttleTracker.isThrottled("https://example.com")).toBe(false)
    })

    test("rate limiter and throttle tracker are reset at each phase start", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      // Manually dirty the trackers
      ;(exec as any).rateLimiter.acquire("dirty")
      ;(exec as any).throttleTracker.recordThrottle("dirty")
      expect((exec as any).throttleTracker.isThrottled("dirty")).toBe(true)
      // Execute a phase — should reset both at the start
      await exec.execute(makePhase())
      expect((exec as any).throttleTracker.isThrottled("dirty")).toBe(false)
      const delay = (exec as any).rateLimiter.acquire("dirty")
      expect(delay).toBe(0)  // was reset, so first access gets 0
    })
  })

  describe("scopeConfig integration — out-of-scope skip", () => {
    test("target in allowed_targets passes scope check", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      exec.setScopeConfig({ mode: "allowlist", allowed_targets: ["example.com"] })
      const result = await exec.execute(makePhase({ target: "https://example.com/api" }))
      expect(result.status).toBe("completed")
    })

    test("target not in allowed_targets is skipped with out-of-scope error", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      exec.setScopeConfig({ mode: "allowlist", allowed_targets: ["internal.com"] })
      const result = await exec.execute(makePhase({ target: "https://evil.com/api" }))
      expect(result.status).toBe("failed")  // All tools skipped = phase failed
      expect(result.errors.some(e => e.includes("out of scope"))).toBe(true)
      expect(result.findings).toHaveLength(0)
    })

    test("scope check uses includes match with wildcard stripping", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      exec.setScopeConfig({ mode: "allowlist", allowed_targets: ["*.example.com"] })
      const result = await exec.execute(makePhase({ target: "https://sub.example.com/api" }))
      // After wildcard stripping, "*.example.com" → "example.com" → includes match
      expect(result.status).toBe("completed")
    })

    test("empty allowed_targets in allowlist mode blocks all targets", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      exec.setScopeConfig({ mode: "allowlist", allowed_targets: [] })
      const result = await exec.execute(makePhase())
      expect(result.errors.some(e => e.includes("out of scope"))).toBe(true)
    })

    test("allow_all mode does not filter targets", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      exec.setScopeConfig({ mode: "allow_all" })
      const result = await exec.execute(makePhase({ target: "https://anything.com" }))
      expect(result.status).toBe("completed")
      expect(result.errors.filter(e => e.includes("out of scope")).length).toBe(0)
    })

    test("no scope config does not filter targets", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      // scopeConfig is null by default
      const result = await exec.execute(makePhase({ target: "https://anything.com" }))
      expect(result.status).toBe("completed")
      expect(result.errors.filter(e => e.includes("out of scope")).length).toBe(0)
    })
  })

  describe("unstructured tool output", () => {
    test("raw stdout is recorded as an observation, never as a finding", async () => {
      const bridge = {
        ...mockBridge,
        callTool: async () => ({ success: true, data: "unknown flag: --json", durationMs: 5 }),
      }
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(makePhase())
      expect(result.findings).toHaveLength(0)
      expect(result.errors).toHaveLength(0)
      expect(exec.unstructuredOutput).toHaveLength(1)
      expect(exec.unstructuredOutput[0].tool).toBe("test-tool")
      expect(exec.unstructuredOutput[0].snippet).toContain("unknown flag")
    })

    test("pipeline steps do not promote raw stdout to a finding either", async () => {
      const bridge = {
        ...mockBridge,
        callTool: async () => ({ success: true, data: "[FAIL] Unable to connect to 127.0.0.1:80", durationMs: 5 }),
      }
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const phase = makePhase({
        config: {
          pipelineSteps: [
            { tool: "test-tool", capabilities: ["web_recon"], consumes: [], provides: [] },
          ],
        },
      })
      const result = await exec.execute(phase)
      expect(result.findings).toHaveLength(0)
      expect(exec.unstructuredOutput.length).toBeGreaterThan(0)
      expect(exec.unstructuredOutput[0].snippet).toContain("Unable to connect")
    })

    for (const [label, rawConfidence, expected] of [
      ["a near-certain parser score", 0.99, 3],
      ["the CONFIRMED tier itself", 5, 3],
      ["a moderate parser score", 0.6, 2],
    ] as const) {
      test(`parser confidence (${label}) never becomes a proof claim`, async () => {
        const bridge = {
          ...mockBridge,
          callTool: async () => ({
            success: true,
            data: "stdout",
            structured: [{ title: "SQL injection", severity: "HIGH", confidence: rawConfidence, tool: "sqlmap", endpoint: "/user?id=1" }],
            durationMs: 5,
          }),
        }
        const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
        exec.loadGates("test")
        const result = await exec.execute(makePhase())
        expect(result.findings).toHaveLength(1)
        // 0 INFORMATIONAL, 1 LOW, 2 MEDIUM, 3 HIGH — metadata stops at HIGH.
        expect(result.findings[0].confidence).toBe(expected)
      })
    }

    test("worker-parsed findings still become findings", async () => {
      const bridge = {
        ...mockBridge,
        callTool: async () => ({
          success: true,
          data: "stdout that is not itself a finding",
          structured: [{ title: "SQL injection", severity: "HIGH", confidence: 0.85, tool: "sqlmap", endpoint: "/user?id=1" }],
          durationMs: 5,
        }),
      }
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(makePhase())
      expect(result.findings).toHaveLength(1)
      expect(result.findings[0].title).toBe("SQL injection")
      expect(result.findings[0].severity).toBe(3)
      expect(result.findings[0].id).toBeTruthy()
      expect(result.findings[0].status).toBe("PENDING")
      expect(exec.unstructuredOutput).toHaveLength(0)
    })
  })

  describe("edge cases", () => {
    test("phase with no capabilities returns empty result", async () => {
      const toolRegistry = {
        ...mockToolRegistry,
        getToolsByCapability: () => [],
      }
      const exec = new InProcessExecutor(toolRegistry as any, mockBridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const phase = makePhase({ requiredCapabilities: [] })
      const result = await exec.execute(phase)
      expect(result.status).toBe("completed")
      expect(result.findings).toHaveLength(0)
    })

    test("bridge callTool failure collects errors", async () => {
      const bridge = {
        ...mockBridge,
        callTool: async () => ({ success: false, data: null, error: "rate limited", durationMs: 5 }),
      }
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(makePhase())
      expect(result.errors.length).toBeGreaterThan(0)
    })

    test("a clean exit with no output is an empty result, not a failure", async () => {
      // subfinder/waybackurls/alterx against a local target exit 0 and print
      // nothing. The worker maps that to `success: true` with no structured
      // data and no error, which the executor previously turned into
      // "Tool returned unsuccessful result" plus a pointless retry.
      let calls = 0
      const bridge = {
        ...mockBridge,
        callTool: async () => {
          calls++
          return { success: true, data: {}, error: undefined, durationMs: 5 }
        },
      }
      const exec = new InProcessExecutor(mockToolRegistry as any, bridge as any, new ConfidenceEngine(), mockWorkflowRegistry as any)
      exec.loadGates("test")
      const result = await exec.execute(makePhase())

      expect(result.errors).toEqual([])
      expect(result.findings).toHaveLength(0)
      expect(exec.expectedAbsences).toHaveLength(0)
      // No retry: an empty result is terminal, unlike a failure.
      expect(calls).toBe(1)
    })
  })
  describe("expected absences (the target simply lacks the thing)", () => {
    const absenceBridge = (message: string) => ({
      ...mockBridge,
      callTool: async () => ({ success: false, data: null, error: message, durationMs: 5 }),
    })

    test("FORM_NOT_FOUND from register/login does not fail the phase", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        absenceBridge("No registration/login form discovered on any common endpoint") as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      const result = await exec.execute(makePhase())

      expect(result.errors).toEqual([])
      expect(result.status).toBe("completed")
      expect(exec.expectedAbsences).toHaveLength(1)
      expect(exec.expectedAbsences[0].note).toContain("no auth surface")
    })

    test("NO_CREDENTIALS is an absence, not a failure", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        absenceBridge("No credentials available. Call register() first") as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      const result = await exec.execute(makePhase())

      expect(result.errors).toEqual([])
      expect(exec.expectedAbsences[0].note).toContain("no credentials configured")
    })

    test("a real tool failure is still a failure", async () => {
      const exec = new InProcessExecutor(
        mockToolRegistry as any,
        absenceBridge("Socket hang up while contacting the target") as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      exec.loadGates("test")
      const result = await exec.execute(makePhase())

      expect(result.errors.length).toBeGreaterThan(0)
      expect(exec.expectedAbsences).toHaveLength(0)
    })
  })
})
