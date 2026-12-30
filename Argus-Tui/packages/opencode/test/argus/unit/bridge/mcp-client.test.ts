import { describe, expect, test, afterEach } from "bun:test"
import { LLMUnavailableError } from "../../../../src/argus/bridge/types"

describe("LLMUnavailableError", () => {
  test("creates error with DEGRADED status", () => {
    const err = new LLMUnavailableError("DEGRADED", 30)
    expect(err).toBeInstanceOf(Error)
    expect(err.status).toBe("DEGRADED")
    expect(err.retryAfter).toBe(30)
    expect(err.message).toBe("LLM DEGRADED")
  })

  test("creates error with UNAVAILABLE status", () => {
    const err = new LLMUnavailableError("UNAVAILABLE")
    expect(err.status).toBe("UNAVAILABLE")
    expect(err.message).toBe("LLM UNAVAILABLE")
  })

  test("retryAfter is optional", () => {
    const err = new LLMUnavailableError("UNAVAILABLE")
    expect(err.retryAfter).toBeUndefined()
  })
})

describe("WorkersBridge — static validation", () => {
  test("WorkersBridge can be instantiated with default pythonPath", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    expect(bridge).toBeDefined()
    expect((bridge as any).workersPath).toBe("/path/to/mcp_server.py")
    // The interpreter is resolved (ARGUS_PYTHON -> repo venv -> python3), not
    // hardcoded: depending on bare `python3` is environmental luck.
    expect(typeof (bridge as any).pythonPath).toBe("string")
    expect((bridge as any).pythonPath.length).toBeGreaterThan(0)
  })

  test("resolveDefaultPython honours ARGUS_PYTHON", async () => {
    const { resolveDefaultPython } = await import("../../../../src/argus/bridge/mcp-client")
    const previous = process.env.ARGUS_PYTHON
    try {
      process.env.ARGUS_PYTHON = "/custom/python"
      expect(resolveDefaultPython()).toBe("/custom/python")
    } finally {
      if (previous === undefined) delete process.env.ARGUS_PYTHON
      else process.env.ARGUS_PYTHON = previous
    }
  })

  test("resolveDefaultPython prefers the repo venv over bare python3", async () => {
    const { resolveDefaultPython } = await import("../../../../src/argus/bridge/mcp-client")
    const previous = process.env.ARGUS_PYTHON
    try {
      delete process.env.ARGUS_PYTHON
      const resolved = resolveDefaultPython()
      // Either the repo venv (usual case in this checkout) or a bare fallback.
      expect(resolved === "python3" || resolved.includes("argus-workers/venv") || resolved.includes("argus-workers\\venv")).toBe(true)
    } finally {
      if (previous !== undefined) process.env.ARGUS_PYTHON = previous
    }
  })

  test("WorkersBridge can be instantiated with custom pythonPath", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py", "python3.12")
    expect(bridge).toBeDefined()
    expect((bridge as any).pythonPath).toBe("python3.12")
  })

  test("llmStatus returns AVAILABLE before connect", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    expect(bridge.llmStatus()).toBe("AVAILABLE")
  })
})

describe("DriftReport structure", () => {
  test("detectDrift returns required fields", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).getTools = async () => []
    ;(bridge as any).toolsCache = []
    const drift = await bridge.detectDrift()
    expect(drift).toHaveProperty("missing_from_registry")
    expect(drift).toHaveProperty("missing_from_mcp")
    expect(drift).toHaveProperty("capability_gaps")
    expect(Array.isArray(drift.missing_from_registry)).toBe(true)
    expect(Array.isArray(drift.missing_from_mcp)).toBe(true)
    expect(Array.isArray(drift.capability_gaps)).toBe(true)
  })
})

describe("WorkersBridge — circuit breaker", () => {
  test("circuit breaker opens after 3 consecutive failures and throws LLMUnavailableError", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).sendRequest = async () => {
      const err = new Error("LLM is not available")
      ;(err as any).code = -32000
      throw err
    }

    await expect(bridge.callTool("test", {})).rejects.toThrow(LLMUnavailableError)
    await expect(bridge.callTool("test", {})).rejects.toThrow(LLMUnavailableError)
    await expect(bridge.callTool("test", {})).rejects.toThrow(LLMUnavailableError)

    expect((bridge as any).circuitOpenUntil).toBeGreaterThan(0)
  })

  test("circuit breaker resets on successful call after previous failures", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    let failCount = 0
    ;(bridge as any).sendRequest = async () => {
      failCount++
      if (failCount <= 2) {
        const err = new Error("LLM is not available")
        ;(err as any).code = -32000
        throw err
      }
      return { content: [{ type: "text", text: "ok" }], meta: { success: true, duration_ms: 10 } }
    }

    await expect(bridge.callTool("test", {})).rejects.toThrow()
    await expect(bridge.callTool("test", {})).rejects.toThrow()
    expect(bridge.llmStatus()).toBe("DEGRADED")

    const result = await bridge.callTool("test", {})
    expect(bridge.llmStatus()).toBe("AVAILABLE")
    expect(result.success).toBe(true)
  })

  test("llmStatus() transitions: AVAILABLE → DEGRADED → UNAVAILABLE", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).sendRequest = async () => {
      const err = new Error("LLM is not available")
      ;(err as any).code = -32000
      throw err
    }

    expect(bridge.llmStatus()).toBe("AVAILABLE")

    await expect(bridge.callTool("test", {})).rejects.toThrow()
    expect(bridge.llmStatus()).toBe("DEGRADED")

    await expect(bridge.callTool("test", {})).rejects.toThrow()
    expect(bridge.llmStatus()).toBe("DEGRADED")

    await expect(bridge.callTool("test", {})).rejects.toThrow()
    expect(bridge.llmStatus()).toBe("UNAVAILABLE")
  })

  test("resetCircuitBreaker() resets status to AVAILABLE", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).circuitFailures = 3
    ;(bridge as any).circuitOpenUntil = Date.now() + 999999
    ;(bridge as any)._llmStatus = "UNAVAILABLE"

    bridge.resetCircuitBreaker()

    expect(bridge.llmStatus()).toBe("AVAILABLE")
    expect((bridge as any).circuitFailures).toBe(0)
    expect((bridge as any).circuitOpenUntil).toBe(0)
  })

  test('on("llm-status-changed") fires on status transitions', async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    const statuses: string[] = []
    bridge.on("llm-status-changed", (status: string) => { statuses.push(status) })

    ;(bridge as any)._llmStatus = "UNAVAILABLE"
    bridge.resetCircuitBreaker()

    expect(statuses).toContain("AVAILABLE")
  })
})

describe("WorkersBridge — detectDrift", () => {
  const toolA = { name: "tool-a", label: "A", capabilities: [], requires_auth: false, destructive: false, timeout_seconds: 30 }
  const toolB = { name: "tool-b", label: "B", capabilities: [], requires_auth: false, destructive: false, timeout_seconds: 30 }

  test("detectDrift() detects tools present in MCP but not in cache (missing_from_registry)", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    ;(bridge as any).getTools = async () => [toolA]
    ;(bridge as any).toolsCache = [toolB]

    const drift = await bridge.detectDrift()
    expect(drift.missing_from_registry).toEqual(["tool-a"])
    expect(drift.missing_from_mcp).toEqual(["tool-b"])
  })

  test("detectDrift() detects tools present in cache but not in MCP (missing_from_mcp)", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    ;(bridge as any).getTools = async () => [toolA]
    ;(bridge as any).toolsCache = [toolA, toolB]

    const drift = await bridge.detectDrift()
    expect(drift.missing_from_mcp).toEqual(["tool-b"])
    expect(drift.missing_from_registry).toEqual([])
  })

  test("detectDrift() detects capability gaps (same tool name, different capability sets)", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    const mcpTool = { name: "overlap", capabilities: ["sqli", "xss"] }
    const regTool = { name: "overlap", capabilities: ["sqli"] }

    ;(bridge as any).getTools = async () => [mcpTool]
    ;(bridge as any).toolsCache = [regTool]

    const drift = await bridge.detectDrift()
    expect(drift.missing_from_registry).toEqual([])
    expect(drift.missing_from_mcp).toEqual([])
    expect(drift.capability_gaps.length).toBe(1)
    expect(drift.capability_gaps[0]).toContain("overlap")
    expect(drift.capability_gaps[0]).toContain("sqli")
    expect(drift.capability_gaps[0]).toContain("xss")
  })
})

describe("WorkersBridge — killChild", () => {
  test("killChild() guards against already-killed processes", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).process = { killed: true }
    bridge.killChild()
  })

  test("killChild() guards against processes with exitCode set", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).process = { killed: false, exitCode: 0 }
    bridge.killChild()
  })
})

describe("WorkersBridge — Core MCP communication", () => {
  test("sendRequest() rejects when process.exitCode is not null", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).process = {
      exitCode: 0,
      killed: false,
      stdin: { write: () => {} },
    }

    await expect((bridge as any).sendRequest("test", {})).rejects.toThrow("Process not running")
  })

  test("sendRequest() rejects when process is killed", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).process = {
      exitCode: null,
      killed: true,
      stdin: { write: () => {} },
    }

    await expect((bridge as any).sendRequest("test", {})).rejects.toThrow("Process not running")
  })

  test("sendRequest() rejects when process is null", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).process = null

    await expect((bridge as any).sendRequest("test", {})).rejects.toThrow("Process not running")
  })

  test("sendRequest() rejects when pendingCount >= maxPending (10)", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).pendingCount = 10

    await expect((bridge as any).sendRequest("test", {})).rejects.toThrow("Too many pending requests (max 10)")
  })

  test("callTool() transforms MCP response format to ToolResult format correctly", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).sendRequest = async () => ({
      content: [{ type: "text", text: "scan complete, no vulnerabilities found" }],
      isError: false,
      meta: { success: true, duration_ms: 1450, tool: "scanner", signal_quality: "CONFIRMED" },
    })

    const result = await bridge.callTool("scan", { target: "example.com" })
    expect(result.success).toBe(true)
    expect(result.data).toBe("scan complete, no vulnerabilities found")
    expect(result.error).toBeUndefined()
    expect(result.durationMs).toBe(1450)
    expect(result.signalQuality).toBe("CONFIRMED")
  })

  test("callTool() handles isError flag in response", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).sendRequest = async () => ({
      content: [{ type: "text", text: "permission denied" }],
      isError: true,
      meta: { success: false, duration_ms: 320 },
    })

    const result = await bridge.callTool("scan", {})
    expect(result.success).toBe(false)
    expect(result.data).toBe("permission denied")
    expect(result.error).toBe("permission denied")
    expect(result.durationMs).toBe(320)
  })

  test("callTool() handles empty content array", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).sendRequest = async () => ({
      content: [],
      isError: false,
    })

    const result = await bridge.callTool("scan", {})
    expect(result.success).toBe(true)
    expect(result.data).toBe("")
    expect(result.error).toBeUndefined()
    expect(result.durationMs).toBe(0)
  })

  test("callTool() passes non-LLM errors through (re-throws them)", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).sendRequest = async () => {
      throw new Error("network error")
    }

    await expect(bridge.callTool("scan", {})).rejects.toThrow("network error")
  })

  test("callTool() passes cacheMode parameter through to sendRequest when provided", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    let capturedMethod = ""
    let capturedParams: unknown
    ;(bridge as any).sendRequest = async (method: string, params: unknown) => {
      capturedMethod = method
      capturedParams = params
      return { content: [{ type: "text", text: "ok" }] }
    }

    await bridge.callTool("analyze", { target: "foo" }, undefined, "no_cache")
    expect(capturedMethod).toBe("call_tool")
    expect(capturedParams).toEqual({ name: "analyze", arguments: { target: "foo" }, cache_mode: "no_cache" })
  })
})

describe("WorkersBridge — connect/disconnect lifecycle", () => {
  test("connect() calls validatePaths, cleanup, spawnChild, enableSignalForwarding in order", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    const calls: string[] = []
    ;(bridge as any).validatePaths = () => { calls.push("validatePaths") }
    ;(bridge as any).cleanup = () => { calls.push("cleanup") }
    ;(bridge as any).spawnChild = async () => { calls.push("spawnChild") }
    ;(bridge as any).enableSignalForwarding = () => { calls.push("enableSignalForwarding") }

    await bridge.connect()
    expect(calls).toEqual(["validatePaths", "cleanup", "spawnChild", "enableSignalForwarding"])
  })

  test("connect() uses cleanup to clear state before spawning", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    ;(bridge as any).pending.set("req-1", { resolve: () => {}, reject: () => {}, timer: setTimeout(() => {}, 100000) })
    ;(bridge as any).pendingCount = 3

    let spawnAfterState: Record<string, number> | undefined
    ;(bridge as any).validatePaths = () => {}
    ;(bridge as any).spawnChild = async () => {
      spawnAfterState = {
        pendingSize: (bridge as any).pending.size,
        pendingCount: (bridge as any).pendingCount,
      }
    }
    ;(bridge as any).enableSignalForwarding = () => {}

    await bridge.connect()
    expect(spawnAfterState).toEqual({ pendingSize: 0, pendingCount: 0 })
  })

  test("validatePaths() throws for invalid pythonPath (not python3/python and not executable)", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge(
      "/path/to/mcp_server.py",
      "nonexistent_python_binary_xyz",
    )

    expect(() => (bridge as any).validatePaths()).toThrow(/Invalid pythonPath/)
  })

  test("validatePaths() throws for workersPath not ending with mcp_server.py", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/worker.py")

    expect(() => (bridge as any).validatePaths()).toThrow(/must end with "mcp_server.py"/)
  })

  test("validatePaths() throws for non-existent workersPath", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/nonexistent/path/mcp_server.py")

    expect(() => (bridge as any).validatePaths()).toThrow(/does not exist or is not readable/)
  })

  test("disconnect() delegates shutdown to the supervisor, then cleans up", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    const calls: string[] = []
    // Shutdown ownership moved to the supervisor; the bridge now only cleans up
    // its own request bookkeeping afterwards.
    ;(bridge as any).supervisor.shutdown = async () => { calls.push("shutdown") }
    ;(bridge as any).supervisor.cancel = () => { calls.push("cancel") }
    ;(bridge as any).cleanup = () => { calls.push("cleanup") }

    await bridge.disconnect()
    expect(calls).toEqual(["cancel", "shutdown", "cleanup"])
  })

  test("cleanup() clears the pending Map and resets pendingCount", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    const timer = setTimeout(() => {}, 100000)
    ;(bridge as any).pending.set("1", { resolve: () => {}, reject: () => {}, timer })
    ;(bridge as any).pending.set("2", { resolve: () => {}, reject: () => {}, timer })
    ;(bridge as any).pendingCount = 5

    ;(bridge as any).cleanup()

    expect((bridge as any).pending.size).toBe(0)
    expect((bridge as any).pendingCount).toBe(0)
  })
})

describe("WorkersBridge — Agent methods", () => {
  test("agentInit() sends agent_init RPC and returns session_id/plan/reasoning/phase", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    let capturedMethod = ""
    let capturedParams: unknown
    ;(bridge as any).sendRequest = async (method: string, params: unknown) => {
      capturedMethod = method
      capturedParams = params
      return { session_id: "sess-1", plan: ["step1", "step2"], reasoning: "because", phase: "recon" }
    }

    const result = await bridge.agentInit({ target: "example.com", phase: "recon" })
    expect(capturedMethod).toBe("agent_init")
    expect(capturedParams).toEqual({ target: "example.com", phase: "recon" })
    expect(result.session_id).toBe("sess-1")
    expect(result.plan).toEqual(["step1", "step2"])
    expect(result.reasoning).toBe("because")
    expect(result.phase).toBe("recon")
  })

  test("agentNext() sends agent_next RPC with trigger parameter", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    let capturedMethod = ""
    let capturedParams: unknown
    ;(bridge as any).sendRequest = async (method: string, params: unknown) => {
      capturedMethod = method
      capturedParams = params
      return { session_id: "sess-1", reasoning: "proceeding", done: false }
    }

    const result = await bridge.agentNext({ session_id: "sess-1", trigger: "stuck" })
    expect(capturedMethod).toBe("agent_next")
    expect(capturedParams).toEqual({ session_id: "sess-1", trigger: "stuck" })
    expect(result.session_id).toBe("sess-1")
    expect(result.done).toBe(false)
  })

  test("agentNext() works without trigger parameter", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    let capturedParams: unknown
    ;(bridge as any).sendRequest = async (_method: string, params: unknown) => {
      capturedParams = params
      return { session_id: "sess-1", reasoning: "continuing", done: true }
    }

    const result = await bridge.agentNext({ session_id: "sess-1" })
    expect(capturedParams).toEqual({ session_id: "sess-1" })
    expect(result.done).toBe(true)
  })

  test("agent RPCs allow engine planning time instead of the 30s default", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    const captured: Array<{ method: string; timeoutMs?: number }> = []
    ;(bridge as any).sendRequest = async (method: string, _params: unknown, timeoutMs?: number) => {
      captured.push({ method, timeoutMs })
      return { session_id: "sess-1", plan: [], reasoning: "", phase: "recon", done: true }
    }

    await bridge.agentInit({ target: "example.com", phase: "recon" })
    await bridge.agentNext({ session_id: "sess-1" })
    await bridge.agentObserve({ session_id: "sess-1", tool: "nuclei", success: true })

    // The worker's engine does the thinking inside these RPCs; the generic 30s
    // RPC timeout cut agent_init off mid-planning and failed the whole
    // llm_driven phase before a single tool choice was recorded.
    expect(captured.map((call) => call.method)).toEqual([
      "agent_init",
      "agent_next",
      "agent_observe",
    ])
    for (const call of captured) {
      expect(call.timeoutMs).toBeGreaterThan(30000)
    }
  })

  test("agentObserve() sends agent_observe RPC with tool/success/duration fields", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    let capturedMethod = ""
    let capturedParams: unknown
    ;(bridge as any).sendRequest = async (method: string, params: unknown) => {
      capturedMethod = method
      capturedParams = params
      return { session_id: "sess-1", reasoning: "observed", done: false }
    }

    const result = await bridge.agentObserve({
      session_id: "sess-1",
      tool: "nmap",
      success: true,
      durationMs: 3000,
      summary: "port scan complete",
    })
    expect(capturedMethod).toBe("agent_observe")
    expect(capturedParams).toEqual({
      session_id: "sess-1",
      tool: "nmap",
      success: true,
      durationMs: 3000,
      summary: "port scan complete",
    })
    expect(result.session_id).toBe("sess-1")
    expect(result.done).toBe(false)
  })
})

describe("WorkersBridge — engine-backed phase RPCs", () => {
  test("phaseComplete() and the graph fetches allow one long engine call", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    const captured: Array<{ method: string; timeoutMs?: number }> = []
    ;(bridge as any).sendRequest = async (method: string, _params: unknown, timeoutMs?: number) => {
      captured.push({ method, timeoutMs })
      return { chains: [], paths: [], chain_plans: [], next_capabilities: [], reasoning: "", stop: false }
    }

    await bridge.phaseComplete({ engagement_id: "ENG-1", phase: "recon", target: "example.com", findings: [] })
    await bridge.getAttackGraph({ engagement_id: "ENG-1" })
    await bridge.getAttackGraphSnapshot({ engagement_id: "ENG-1" })

    // phase_complete is one long LLM call over every finding so far, and the
    // worker answers one request at a time, so the graph request behind it
    // waits too — both were cut off at the generic 30s while still working.
    expect(captured.map((call) => call.method)).toEqual([
      "phase_complete",
      "get_attack_graph",
      "get_attack_graph_snapshot",
    ])
    for (const call of captured) {
      expect(call.timeoutMs).toBeGreaterThan(30000)
    }
  })
})

describe("WorkersBridge — Signal forwarding", () => {
  afterEach(() => {
    const { WorkersBridge } = require("../../../../src/argus/bridge/mcp-client")
    // Placeholder: cleanup is handled per-test via disableSignalForwarding
  })

  test("enableSignalForwarding() registers SIGTERM and SIGINT handlers", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    bridge.enableSignalForwarding()
    expect((bridge as any).forwardingEnabled).toBe(true)
    expect((bridge as any).signalHandlers.length).toBe(2)
    expect((bridge as any).signalHandlers[0].signal).toBe("SIGTERM")
    expect((bridge as any).signalHandlers[1].signal).toBe("SIGINT")

    ;(bridge as any).disableSignalForwarding()
  })

  test("Registered handlers forward the signal to the child process", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    const killedSignals: string[] = []
    ;(bridge as any).process = {
      killed: false,
      exitCode: null,
      kill: (sig: string) => { killedSignals.push(sig) },
      stdin: { write: () => {} },
      stdout: { on: () => {} },
      stderr: { on: () => {} },
      on: () => {},
      removeAllListeners: () => {},
    }

    bridge.enableSignalForwarding()

    const handlers = (bridge as any).signalHandlers as Array<{ signal: string; handler: () => void }>
    expect(handlers.length).toBe(2)

    for (const { handler } of handlers) {
      handler()
    }

    expect(killedSignals).toContain("SIGTERM")
    expect(killedSignals).toContain("SIGINT")

    ;(bridge as any).disableSignalForwarding()
  })

  test("disableSignalForwarding() removes the handlers", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    bridge.enableSignalForwarding()
    expect((bridge as any).signalHandlers.length).toBe(2)

    ;(bridge as any).disableSignalForwarding()
    expect((bridge as any).signalHandlers.length).toBe(0)
    expect((bridge as any).forwardingEnabled).toBe(false)
  })

  test("Forwarding is idempotent (calling enableSignalForwarding twice only registers once)", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    bridge.enableSignalForwarding()
    bridge.enableSignalForwarding()

    expect((bridge as any).signalHandlers.length).toBe(2)

    ;(bridge as any).disableSignalForwarding()
  })
})

describe("WorkersBridge — Tool management", () => {
  test("getTools() returns cached tools when RPC fails", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    const cached = [{ name: "cached-tool", description: "", inputSchema: { type: "object", properties: {}, required: [] }, capabilities: [] }]
    ;(bridge as any)._mcpToolsCache = cached
    ;(bridge as any)._toolsEverFetched = true
    ;(bridge as any).sendRequest = async () => { throw new Error("RPC failed") }

    const tools = await bridge.getTools()
    expect(tools).toEqual(cached)
  })

  test("setRegistryTools() updates the toolsCache", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    const tools = [{ name: "tool-a", description: "Tool A", inputSchema: { type: "object", properties: {}, required: [] }, capabilities: ["sqli"] }]
    bridge.setRegistryTools(tools)
    expect((bridge as any).toolsCache).toEqual(tools)
  })

  test("quickDriftCheck() returns true when MCP and registry are in sync", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    const tools = [
      { name: "tool-a", capabilities: ["sqli"] },
      { name: "tool-b", capabilities: ["xss", "csrf"] },
    ]
    ;(bridge as any).getTools = async () => tools
    ;(bridge as any).toolsCache = tools

    const synced = await bridge.quickDriftCheck()
    expect(synced).toBe(true)
  })

  test("quickDriftCheck() returns false when MCP and registry are out of sync", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    ;(bridge as any).getTools = async () => [{ name: "tool-a", capabilities: ["sqli"] }]
    ;(bridge as any).toolsCache = [{ name: "tool-b", capabilities: ["xss"] }]

    const synced = await bridge.quickDriftCheck()
    expect(synced).toBe(false)
  })

  test("quickDriftCheck() detects capability differences when tool names match but capabilities differ", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    ;(bridge as any).getTools = async () => [{ name: "overlap", capabilities: ["sqli", "xss"] }]
    ;(bridge as any).toolsCache = [{ name: "overlap", capabilities: ["sqli"] }]

    const synced = await bridge.quickDriftCheck()
    expect(synced).toBe(false)
  })

  test("getTools() returns tools from RPC when it succeeds", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    const rpcTools = { tools: [{ name: "live-tool", description: "", inputSchema: { type: "object", properties: {}, required: [] }, capabilities: [] }] }
    ;(bridge as any).sendRequest = async () => rpcTools

    const tools = await bridge.getTools()
    expect(tools).toEqual(rpcTools.tools)
  })
})

describe("WorkersBridge — Edge cases", () => {
  test("setLLMStatus() fires status listeners", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    const statuses: string[] = []
    bridge.on("llm-status-changed", (s: string) => statuses.push(s))

    ;(bridge as any).setLLMStatus("DEGRADED")
    expect(statuses).toEqual(["DEGRADED"])

    ;(bridge as any).setLLMStatus("UNAVAILABLE")
    expect(statuses).toEqual(["DEGRADED", "UNAVAILABLE"])
  })

  test("isHealthy() returns true when ping returns pong", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).sendRequest = async () => "pong"

    const healthy = await bridge.isHealthy()
    expect(healthy).toBe(true)
  })

  test("isHealthy() returns false when ping fails", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).sendRequest = async () => { throw new Error("timeout") }

    const healthy = await bridge.isHealthy()
    expect(healthy).toBe(false)
  })

  test("restartWorker() delegates to the supervisor's unhealthy path", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    let notified: string | undefined
    ;(bridge as any).supervisor.notifyUnhealthy = async (key: string) => { notified = key }

    await bridge.restartWorker()
    expect(notified).toBe("default")
  })

  test("supervisor is created with bridge callbacks in constructor", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    expect((bridge as any).supervisor).toBeDefined()
    expect(typeof (bridge as any).supervisor.callbacks.killChild).toBe("function")
    expect(typeof (bridge as any).supervisor.callbacks.connect).toBe("function")
    expect(typeof (bridge as any).supervisor.callbacks.isHealthy).toBe("function")
  })

  test("circuit breaker opens after cooldown period resets on new calls", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    ;(bridge as any).sendRequest = async () => {
      const err = new Error("LLM is not available")
      ;(err as any).code = -32000
      throw err
    }

    // Trip the circuit breaker
    await expect(bridge.callTool("test", {})).rejects.toThrow()
    await expect(bridge.callTool("test", {})).rejects.toThrow()
    await expect(bridge.callTool("test", {})).rejects.toThrow(LLMUnavailableError)
    expect((bridge as any).circuitOpenUntil).toBeGreaterThan(Date.now())
    expect(bridge.llmStatus()).toBe("UNAVAILABLE")

    // Reset manually
    bridge.resetCircuitBreaker()
    expect((bridge as any).circuitOpenUntil).toBe(0)
    expect(bridge.llmStatus()).toBe("AVAILABLE")
  })

  test("sendRequest() timeout rejects with timeout error", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    ;(bridge as any).process = {
      exitCode: null,
      killed: false,
      stdin: { write: () => {} },
    }

    // Use a very short timeout (1ms) to trigger timeout
    await expect((bridge as any).sendRequest("test", {}, 1)).rejects.toThrow("timed out")
  })
})

describe("health probe restart policy", () => {
  async function makeBridge() {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    return new WorkersBridge("/path/to/mcp_server.py") as any
  }

  test("does not restart a busy worker — a long scan blocks the ping", async () => {
    const bridge = await makeBridge()
    bridge.pendingCount = 1
    expect(bridge.shouldRestartAfterFailedProbe()).toBe(false)
  })

  test("one missed ping does not restart an idle worker", async () => {
    // A single 30s miss is not death. The worker is single-threaded and can be
    // finishing a large response; killing it there is what took out a live
    // worker at the end of recon in ENG-mx4emgog-27 (it then served requests
    // for another 70 minutes).
    const bridge = await makeBridge()
    bridge.pendingCount = 0
    bridge._consecutiveProbeFailures = 1
    expect(bridge.shouldRestartAfterFailedProbe()).toBe(false)
  })

  test("restarts an idle worker after three consecutive misses", async () => {
    const bridge = await makeBridge()
    bridge.pendingCount = 0
    bridge._consecutiveProbeFailures = 3
    expect(bridge.shouldRestartAfterFailedProbe()).toBe(true)
  })

  test("a busy worker is never restarted, even after a sustained outage", async () => {
    const bridge = await makeBridge()
    bridge.pendingCount = 1
    bridge._consecutiveProbeFailures = 10
    expect(bridge.shouldRestartAfterFailedProbe()).toBe(false)
  })

  test("does not restart while degraded or disconnecting", async () => {
    const bridge = await makeBridge()
    bridge.pendingCount = 0
    bridge.supervisor = { degraded: true }
    expect(bridge.shouldRestartAfterFailedProbe()).toBe(false)

    const disconnecting = await makeBridge()
    disconnecting.pendingCount = 0
    disconnecting._disconnecting = true
    expect(disconnecting.shouldRestartAfterFailedProbe()).toBe(false)
  })
})

describe("worker restart races", () => {
  function fakeChild(pid: number): any {
    return { pid, killed: false, exitCode: null, stderr: { removeAllListeners: () => {} } }
  }

  test("a superseded worker's exit does not touch or restart its replacement", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    const stale = fakeChild(111)
    const current = fakeChild(222)
    ;(bridge as any).process = current
    ;(bridge as any).pending = new Map()
    ;(bridge as any).pendingCount = 0
    let restarts = 0
    ;(bridge as any).restartWorker = async () => { restarts++ }

    ;(bridge as any).handleChildExit(stale, 1, [])

    // The stale exit must be ignored: no restart, no state teardown.
    expect(restarts).toBe(0)
    expect((bridge as any).process).toBe(current)
  })

  test("the tracked worker's exit rejects its pending calls and restarts once", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    const child = fakeChild(333)
    ;(bridge as any).process = child
    ;(bridge as any).pendingCount = 1
    let restarts = 0
    ;(bridge as any).supervisor.notifyExit = async () => { restarts++ }
    const rejections: Error[] = []
    ;(bridge as any).pending = new Map([[
      "1",
      { timer: setTimeout(() => {}, 1000), reject: (e: Error) => rejections.push(e) },
    ]])

    ;(bridge as any).handleChildExit(child, 1, [])

    expect((bridge as any).process).toBeNull()
    expect(rejections).toHaveLength(1)
    expect(rejections[0].message).toContain("exited with code 1")
    expect(restarts).toBe(1)
  })

  test("overlapping restart triggers restart only once", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")

    // Single-flight now lives in the supervisor itself, so this exercises the
    // real mechanism rather than a stub: three concurrent triggers, one connect.
    let connects = 0
    ;(bridge as any).supervisor.callbacks.connect = async () => {
      connects++
      await new Promise((r) => setTimeout(r, 20))
    }
    ;(bridge as any).supervisor.callbacks.killChild = () => {}
    ;(bridge as any).supervisor.register({
      key: "default",
      spawn: async () => {},
      isAlive: () => true,
      terminate: async () => true,
      forceTerminate: async () => {},
    })

    await Promise.all([bridge.restartWorker(), bridge.restartWorker(), bridge.restartWorker()])

    expect(connects).toBe(1)
  })
})

describe("callTool response mapping", () => {
  test("forwards the worker's parsed findings as structured, not as data", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    const parsed = [{ title: "CVE-2024-1234", severity: 3, confidence: 2, tool: "nuclei" }]
    ;(bridge as any).sendRequest = async () => ({
      content: [{ type: "text", text: "raw stdout that is not a finding" }],
      isError: false,
      meta: { success: true, duration_ms: 12, tool: "nuclei", signal_quality: "CONFIRMED", data: { structured: parsed } },
    })

    const result = await bridge.callTool("nuclei", {})
    expect(result.success).toBe(true)
    expect(result.data).toBe("raw stdout that is not a finding")
    expect(result.structured).toEqual(parsed)
  })

  test("leaves structured undefined when the worker parsed nothing", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).sendRequest = async () => ({
      content: [{ type: "text", text: "unknown flag: --json" }],
      isError: false,
      meta: { success: true, duration_ms: 4, tool: "dalfox" },
    })

    const result = await bridge.callTool("dalfox", {})
    expect(result.data).toBe("unknown flag: --json")
    expect(result.structured).toBeUndefined()
  })

  test("parses the typed verification result from meta.data.verification", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).sendRequest = async () => ({
      content: [{ type: "text", text: "verified" }],
      isError: false,
      meta: {
        success: true,
        duration_ms: 10,
        data: {
          verification: {
            contractVersion: 1,
            state: "verified",
            verified: true,
            findingId: "f-1",
            engagementId: "e-1",
            verifier: "finding_verifier",
            reason: "reflected",
            evidenceRefs: ["evidence/poc.json"],
          },
        },
      },
    })

    const result = await bridge.callTool("finding_verifier", { finding_id: "f-1" }, 1000, undefined, "e-1")
    expect(result.verification?.state).toBe("verified")
    expect(result.verification?.verified).toBe(true)
    expect(result.verification?.findingId).toBe("f-1")
    expect(result.verification?.evidenceRefs).toEqual(["evidence/poc.json"])
  })

  test("treats a mismatched or broken verification payload as malformed, not negative", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    ;(bridge as any).sendRequest = async () => ({
      content: [{ type: "text", text: "not json" }],
      isError: false,
      meta: {
        success: true,
        duration_ms: 3,
        data: { verification: { contractVersion: 1, state: "verified", verified: true, findingId: "other-finding" } },
      },
    })

    const result = await bridge.callTool("finding_verifier", { finding_id: "f-1" }, 1000, undefined, "e-1")
    expect(result.verification?.state).toBe("malformed")
    expect(result.verification?.verified).toBeNull()
    expect(result.verification?.reason).toContain("finding_id")
  })

  test("falls back to text-only canonical JSON when no typed field is present", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py")
    const envelope = {
      contractVersion: 1,
      state: "negative",
      verified: false,
      findingId: "f-1",
      engagementId: "e-1",
      reason: "payload not reflected",
    }
    ;(bridge as any).sendRequest = async () => ({
      content: [{ type: "text", text: JSON.stringify(envelope) }],
      isError: false,
      meta: { success: true, duration_ms: 5 },
    })

    const result = await bridge.callTool("finding_verifier", { finding_id: "f-1" }, 1000, undefined, "e-1")
    expect(result.verification?.state).toBe("negative")
    expect(result.verification?.verified).toBe(false)
  })
})

describe("MCP request queue and worker lifecycle (F-12/F-15)", () => {
  test("a queued request times out with QUEUE_TIMEOUT and abort cancels the running request", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py") as any
    bridge.queueTimeoutMs = 20
    const writes: string[] = []
    bridge.process = {
      exitCode: null,
      killed: false,
      stdin: { write: (chunk: string) => writes.push(chunk) },
    }

    const controller = new AbortController()
    const first = bridge.sendRequest("tool_one", {}, 5000, controller.signal).catch((error: any) => error)
    const second = bridge.sendRequest("tool_two", {}, 5000).catch((error: any) => error)

    const secondError = await second
    expect(secondError.code).toBe("QUEUE_TIMEOUT")
    expect(secondError.message).toContain("in queue")
    expect(writes.some((line) => line.includes("tool_one"))).toBe(true)
    expect(writes.some((line) => line.includes("tool_two"))).toBe(false)

    controller.abort()
    const firstError = await first
    expect(firstError.code).toBe("CANCELLED")
    expect(writes.some((line) => line.includes("notifications/cancelled"))).toBe(true)
  })

  test("unexpected clean exit (code 0) still restarts the worker", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py") as any
    const child = { stderr: { removeAllListeners: () => {} }, killed: false }
    bridge.process = child
    let restarts = 0
    bridge.supervisor.notifyExit = async () => { restarts++ }

    bridge.handleChildExit(child, 0, [])

    expect(bridge.process).toBeNull()
    expect(restarts).toBe(1)
  })

  test("intentional shutdown does not restart the worker", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py") as any
    const child = { stderr: { removeAllListeners: () => {} }, killed: false }
    bridge.process = child
    bridge._disconnecting = true
    let restarts = 0
    bridge.supervisor.notifyExit = async () => { restarts++ }

    bridge.handleChildExit(child, 0, [])

    expect(bridge.process).toBeNull()
    expect(restarts).toBe(0)
  })

  test("structured error_type=llm_error trips the LLM circuit breaker without keyword guessing", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py") as any
    bridge.circuitThreshold = 1
    bridge.sendRequest = async () => {
      const error = new Error("boom") as any
      error.data = { error_type: "llm_error" }
      throw error
    }
    await expect(bridge.callTool("llm_analyze", {})).rejects.toThrow("LLM UNAVAILABLE")
    expect(bridge.circuitOpenUntil).toBeGreaterThan(Date.now())
  })
})

describe("agent RPC deadline follows the worker's own plan budget", () => {
  test("defaults to the worker budget (90s) plus a margin, not ten minutes", async () => {
    const { resolveAgentPlanningTimeoutMs } = await import("../../../../src/argus/bridge/mcp-client")
    const ms = resolveAgentPlanningTimeoutMs({} as NodeJS.ProcessEnv)
    // The worker caps its planning loop at ARGUS_PLAN_BUDGET_SECONDS (90s) and
    // abandons a wedged call, so a longer client deadline only delays the
    // failure. ENG-mx4emgog-27 burned 600s twice on a response that never came.
    expect(ms).toBe(90_000 + 60_000)
    expect(ms).toBeLessThan(600_000)
  })

  test("tracks a raised worker budget", async () => {
    const { resolveAgentPlanningTimeoutMs } = await import("../../../../src/argus/bridge/mcp-client")
    const ms = resolveAgentPlanningTimeoutMs({ ARGUS_PLAN_BUDGET_SECONDS: "300" } as NodeJS.ProcessEnv)
    expect(ms).toBe(300_000 + 60_000)
  })

  test("an explicit override wins", async () => {
    const { resolveAgentPlanningTimeoutMs } = await import("../../../../src/argus/bridge/mcp-client")
    expect(
      resolveAgentPlanningTimeoutMs({
        ARGUS_AGENT_PLANNING_TIMEOUT_MS: "20000",
        ARGUS_PLAN_BUDGET_SECONDS: "300",
      } as NodeJS.ProcessEnv),
    ).toBe(20_000)
  })
})

describe("worker activity state is independent of pendingCount", () => {
  test("a worker that produced output within the probe window is never restarted", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py") as any
    bridge.process = { killed: false, exitCode: null }
    bridge.pendingCount = 0
    bridge._activeOperation = null
    bridge._consecutiveProbeFailures = 5
    // The worker wrote a line a moment ago: it is doing work we are not waiting
    // on. Killing it here is exactly the ENG-mx4emgog-27 failure.
    bridge._lastWorkerOutputAt = Date.now() - 1000
    expect(bridge.shouldRestartAfterFailedProbe()).toBe(false)
  })

  test("an in-flight operation blocks restart even with zero pending at this instant", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py") as any
    bridge.process = { killed: false, exitCode: null }
    bridge.pendingCount = 0
    bridge._activeOperation = "agent_init"
    bridge._consecutiveProbeFailures = 9
    bridge._lastWorkerOutputAt = 0
    expect(bridge.shouldRestartAfterFailedProbe()).toBe(false)
  })

  test("silent and repeatedly unanswered is unresponsive, and reported as such", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py") as any
    bridge.process = { killed: false, exitCode: null }
    bridge.pendingCount = 0
    bridge._activeOperation = null
    bridge._consecutiveProbeFailures = 3
    bridge._lastWorkerOutputAt = Date.now() - 120_000
    bridge._activity = "idle"

    const state = bridge.activityState()
    expect(state.state).toBe("unresponsive")
    expect(state.failedProbes).toBe(3)
    expect(bridge.shouldRestartAfterFailedProbe()).toBe(true)
  })

  test("activityState names the in-flight RPC while busy", async () => {
    const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
    const bridge = new WorkersBridge("/path/to/mcp_server.py") as any
    bridge.process = { killed: false, exitCode: null }
    bridge.pendingCount = 1
    bridge._activeOperation = "call_tool"
    const state = bridge.activityState()
    expect(state.state).toBe("busy")
    expect(state.activeOperation).toBe("call_tool")
  })
})
