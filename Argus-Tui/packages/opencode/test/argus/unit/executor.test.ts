import { describe, expect, test, mock } from "bun:test"
import { InProcessExecutor, normalizeParsedFinding } from "../../../src/argus/planner/executor"

// `executeHybrid` resolves the worker's LLM handoff, and for an `opencode*`
// provider that means acquiring a real `opencode serve`. Unit tests must not
// spawn servers, and the server transport has its own coverage in
// planner/opencode-server.test.ts.
process.env.ARGUS_LLM_TRANSPORT = "direct"
import { ConfidenceEngine } from "../../../src/argus/engagement/confidence"
import { ToolConfig } from "../../../src/argus/config/tool-config"
import type { PhaseExecutionRequest } from "../../../src/argus/planner/types"
import type { ProgressEvent, ErrorHintData } from "../../../src/argus/shared/progress"
import { ProofStatus } from "../../../src/argus/shared/types"
import { Capability } from "../../../src/argus/shared/capabilities"

class MockToolRegistry {
  // 2.2/2.3: the hybrid loop rejects actions for tools that are neither
  // registered nor covered by a fallback, so the mock registers test-tool —
  // mirroring a real readiness where the planned tool exists.
  getToolsByCapability(_cap?: string) { return [{ name: "test-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, supports_api: false, supports_web: true, timeout_seconds: 300 }] }
  // The executor's fallback picks tools through selectBest(), which only the
  // real registry implements. These fakes model capability lookup.
  selectBest(caps: any[]) { return caps.flatMap((cap) => this.getToolsByCapability(cap)) }
  getTool(name: string) {
    if (name === "test-tool") return { name: "test-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 300 }
    return undefined
  }
  getToolTimeout(_name: string) { return 300 }
  listTools() { return [] }
  load() {}
  // Worker tool state — nothing is blocked in these tests.
  getWorkerBlockReason(_name: string) { return undefined }
  setWorkerToolStatus() { return [] }
  isWorkerBlocked(_name: string) { return false }
}

const mockBridge = {
  callTool: async () => ({ success: true, data: [], durationMs: 10 }),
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

describe("InProcessExecutor fixes", () => {
  describe("setToolConfig re-attaches onErrorHint", () => {
    test("error hints fire after setToolConfig when onProgress is set", () => {
      const executor = new InProcessExecutor(
        new MockToolRegistry() as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      const captured: ProgressEvent[] = []
      executor.setOnProgress((event) => captured.push(event))
      const config = new ToolConfig()
      executor.setToolConfig(config)
      const hint: ErrorHintData = {
        tool: "nuclei",
        summary: "nuclei failed",
        detail: "Connection refused",
      }
      ;(executor as any).toolHealth.onErrorHint(hint)
      expect(captured.length).toBeGreaterThanOrEqual(1)
      const event = captured[0] as ProgressEvent & { type: "error_hint" }
      expect(event.type).toBe("error_hint")
      expect(event.tool).toBe("nuclei")
      expect(event.summary).toBe("nuclei failed")
      expect(event.detail).toBe("Connection refused")
    })

    test("error hints fire without onProgress (no crash)", () => {
      const executor = new InProcessExecutor(
        new MockToolRegistry() as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      const config = new ToolConfig()
      executor.setToolConfig(config)
      const hint: ErrorHintData = {
        tool: "nuclei",
        summary: "nuclei failed",
        detail: "Connection refused",
      }
      expect(() => {
        ;(executor as any).toolHealth.onErrorHint(hint)
      }).not.toThrow()
    })
  })

  describe("executeHybrid passes timeout from registry", () => {
    test("callTool receives timeout from getToolTimeout multiplied by 1000", async () => {
      let capturedTimeout: number | undefined
      const bridge = {
        ...mockBridge,
        callTool: async (_name: string, _args: unknown, timeout?: number) => {
          capturedTimeout = timeout
          return { success: true, data: [], durationMs: 10 }
        },
      }
      const registry = new MockToolRegistry()
      registry.getToolTimeout = () => 600
      const executor = new InProcessExecutor(
        registry as any,
        bridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      executor.loadGates("test")
      await executor.execute(makePhase({ toolExecution: "llm_driven" as const, requiredCapabilities: [Capability.WEB_RECON] }))
      expect(capturedTimeout).toBe(600_000)
    })

    test("callTool receives timeout from per-tool registry value", async () => {
      let capturedTimeout: number | undefined
      const bridge = {
        ...mockBridge,
        callTool: async (_name: string, _args: unknown, timeout?: number) => {
          capturedTimeout = timeout
          return { success: true, data: [], durationMs: 10 }
        },
      }
      const registry = new MockToolRegistry()
      registry.getToolTimeout = (name: string) => name === "test-tool" ? 120 : 300
      const executor = new InProcessExecutor(
        registry as any,
        bridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      executor.loadGates("test")
      await executor.execute(makePhase({ toolExecution: "llm_driven" as const, requiredCapabilities: [Capability.WEB_RECON] }))
      expect(capturedTimeout).toBe(120_000)
    })
  })

  describe("consumeVerificationResult", () => {
    function makeExecutor() {
      return new InProcessExecutor(
        new MockToolRegistry() as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
    }

    test("cascades MEDIUM→HIGH→VERIFIED→CONFIRMED in single call (real proof)", () => {
      const executor = makeExecutor()
      const finding = {
        id: "find-sqli-1",
        title: "SQL Injection",
        severity: 3,
        confidence: 2, // MEDIUM
        status: "PENDING" as const,
        description: "SQLi in login",
        tool: "scanner",
        phase: "scan",
        cwe: "CWE-89",
        evidence: [{ packageId: "pkg-1", findingId: "f-1", artifacts: [{ path: "evidence/pkg-1/har.har", type: "har" as const }], packageHash: "abc", createdAt: "" }],
        verificationResult: { passed: true, proofStatus: ProofStatus.REPRODUCED, controls: [], confidence: 0.9, summary: "Confirmed", verifier: "browser", verifiedAt: new Date().toISOString() },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }
      const result = executor.consumeVerificationResult(finding)
      expect(result).toBe(5) // CONFIRMED
      expect(finding.confidence).toBe(5) // In-place mutation
    })

    test("cascades HIGH→VERIFIED→CONFIRMED when starting from HIGH (real proof)", () => {
      const executor = makeExecutor()
      const finding = {
        id: "find-xss-1",
        title: "Reflected XSS",
        severity: 3,
        confidence: 3, // HIGH
        status: "PENDING" as const,
        description: "XSS in search",
        tool: "scanner",
        phase: "scan",
        evidence: [{ packageId: "pkg-1", findingId: "f-1", artifacts: [{ path: "evidence/pkg-1/har.har", type: "har" as const }], packageHash: "abc", createdAt: "" }],
        verificationResult: { passed: true, proofStatus: ProofStatus.REPRODUCED, controls: [], confidence: 0.9, summary: "Confirmed", verifier: "browser", verifiedAt: new Date().toISOString() },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }
      const result = executor.consumeVerificationResult(finding)
      expect(result).toBe(5) // CONFIRMED
      expect(finding.confidence).toBe(5)
    })

    test("stops at HIGH when the verification is only suspected (bare passed:true)", () => {
      const executor = makeExecutor()
      const finding = {
        id: "find-xss-2",
        title: "Reflected XSS",
        severity: 3,
        confidence: 3, // HIGH
        status: "PENDING" as const,
        description: "XSS in search",
        tool: "scanner",
        phase: "scan",
        evidence: [{ packageId: "pkg-1", findingId: "f-1", artifacts: [{ path: "evidence/pkg-1/har.har", type: "har" as const }], packageHash: "abc", createdAt: "" }],
        verificationResult: { passed: true, proofStatus: ProofStatus.SUSPECTED, controls: [], confidence: 0.9, summary: "probe passed", verifier: "browser", verifiedAt: new Date().toISOString() },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }
      const result = executor.consumeVerificationResult(finding)
      expect(result).toBe(3) // HIGH — no proof claim without a reproduction
      expect(finding.confidence).toBe(3)
    })

    test("stops at HIGH when the verification could not reproduce the issue", () => {
      const executor = makeExecutor()
      const finding = {
        id: "find-xss-3",
        title: "Reflected XSS",
        severity: 3,
        confidence: 3, // HIGH
        status: "PENDING" as const,
        description: "XSS in search",
        tool: "scanner",
        phase: "scan",
        evidence: [{ packageId: "pkg-1", findingId: "f-1", artifacts: [{ path: "evidence/pkg-1/har.har", type: "har" as const }], packageHash: "abc", createdAt: "" }],
        verificationResult: { passed: false, proofStatus: ProofStatus.NOT_REPRODUCED, controls: [], confidence: 0.9, summary: "no alert fired", verifier: "browser", verifiedAt: new Date().toISOString() },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }
      const result = executor.consumeVerificationResult(finding)
      expect(result).toBe(3) // HIGH — repeated promotion cannot override a negative
      expect(finding.confidence).toBe(3)
    })

    test("does not promote when finding has no metadata beyond baseline", () => {
      const executor = makeExecutor()
      const finding = {
        id: "find-info-1",
        title: "Info leak",
        severity: 0,
        confidence: 0, // INFORMATIONAL
        status: "PENDING" as const,
        description: "Server header leak",
        tool: "scanner",
        phase: "scan",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }
      const result = executor.consumeVerificationResult(finding)
      // INFORMATIONAL→LOW is unconditional, then no further promotions
      expect(result).toBe(1) // LOW
      expect(finding.confidence).toBe(1)
    })

    test("keeps CONFIRMED when already confirmed", () => {
      const executor = makeExecutor()
      const finding = {
        id: "find-rce-1",
        title: "RCE Confirmed",
        severity: 4,
        confidence: 5, // Already CONFIRMED
        status: "CONFIRMED" as const,
        description: "RCE in upload endpoint",
        tool: "scanner",
        phase: "scan",
        verificationResult: { passed: true, proofStatus: ProofStatus.SUSPECTED, controls: [], confidence: 0.9, summary: "Confirmed", verifier: "browser", verifiedAt: new Date().toISOString() },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }
      const result = executor.consumeVerificationResult(finding)
      expect(result).toBe(5) // Stays CONFIRMED
      expect(finding.confidence).toBe(5)
    })

    test("does not promote to CONFIRMED when verificationResult.passed is false", () => {
      const executor = makeExecutor()
      const finding = {
        id: "find-ssrf-1",
        title: "SSRF Probe",
        severity: 3,
        confidence: 4, // VERIFIED (from evidence)
        status: "PENDING" as const,
        description: "SSRF in fetch",
        tool: "scanner",
        phase: "scan",
        evidence: [{ packageId: "pkg-1", findingId: "f-1", artifacts: [], packageHash: "abc", createdAt: "" }],
        verificationResult: { passed: false, proofStatus: ProofStatus.SUSPECTED, controls: [], confidence: 0.2, summary: "Probe failed", verifier: "ssrf", verifiedAt: new Date().toISOString() },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }
      const result = executor.consumeVerificationResult(finding)
      // VERIFIED stays VERIFIED because passed=false prevents promotion to CONFIRMED
      expect(result).toBe(4)
      expect(finding.confidence).toBe(4)
    })
  })

  describe("reset clears emitProgress and executionOptions", () => {
    test("reset nullifies emitProgress", () => {
      const executor = new InProcessExecutor(
        new MockToolRegistry() as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      const handler = () => {}
      executor.setOnProgress(handler)
      expect((executor as any).emitProgress).toBe(handler)
      executor.reset()
      expect((executor as any).emitProgress).toBeNull()
    })

    test("reset clears executionOptions", () => {
      const executor = new InProcessExecutor(
        new MockToolRegistry() as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      executor.setExecutionOptions({ cacheMode: "no_cache", verbose: true })
      expect((executor as any).executionOptions).toEqual({ cacheMode: "no_cache", verbose: true })
      executor.reset()
      expect((executor as any).executionOptions).toEqual({})
    })

    test("reset does not throw when nothing is set", () => {
      const executor = new InProcessExecutor(
        new MockToolRegistry() as any,
        mockBridge as any,
        new ConfidenceEngine(),
        mockWorkflowRegistry as any,
      )
      expect(() => executor.reset()).not.toThrow()
    })
  })
})

describe("credential-gated tools are skipped, not failed", () => {
  class CredentialToolRegistry extends MockToolRegistry {
    override getToolsByCapability(cap: string) {
      if (cap === Capability.BROWSER_VERIFICATION) {
        return [{
          name: "playwright-bola",
          capabilities: [Capability.BROWSER_VERIFICATION],
          requires_auth: true,
          credential_roles: ["attacker", "victim"],
          destructive: false,
          supports_api: false,
          supports_web: true,
          timeout_seconds: 300,
        }]
      }
      return super.getToolsByCapability(cap)
    }
    override getTool(name: string) {
      if (name === "playwright-bola") {
        return {
          name,
          capabilities: [Capability.BROWSER_VERIFICATION],
          requires_auth: true,
          credential_roles: ["attacker", "victim"],
          destructive: false,
          supports_web: true,
          timeout_seconds: 300,
        }
      }
      return super.getTool(name)
    }
  }

  test("playwright-bola with no credentials completes the phase and never calls it", async () => {
    let called = false
    const bridge = {
      ...mockBridge,
      callTool: async (name: string) => {
        called = true
        throw new Error(`callTool should not run for a credential-gated tool (saw ${name})`)
      },
    }
    const executor = new InProcessExecutor(
      new CredentialToolRegistry() as any,
      bridge as any,
      new ConfidenceEngine(),
      mockWorkflowRegistry as any,
    )
    executor.loadGates("test")
    const result = await executor.execute(makePhase({
      requiredCapabilities: [Capability.BROWSER_VERIFICATION],
      toolExecution: "sequential" as const,
    }))
    expect(called).toBe(false)
    expect(result.errors).toEqual([])
    expect(result.status).toBe("completed")
    const record = (result.actionRecords ?? []).find((r) => r.tool === "playwright-bola")
    expect(record?.outcome).toBe("skipped")
    expect(record?.detail).toContain("credentials")
    expect(record?.detail).toContain("attacker")
  })
})

describe("a tool whose binary is missing is skipped, not failed", () => {
  class MissingBinaryRegistry extends MockToolRegistry {
    override getToolsByCapability(_cap?: string) {
      return [{
        name: "sn1per",
        capabilities: [Capability.VULNERABILITY_SCANNING],
        requires_auth: false,
        destructive: false,
        supports_api: false,
        supports_web: true,
        timeout_seconds: 300,
      }]
    }
    override getTool(name: string) {
      if (name === "sn1per") {
        return {
          name,
          capabilities: [Capability.VULNERABILITY_SCANNING],
          requires_auth: false,
          destructive: false,
          supports_web: true,
          timeout_seconds: 300,
        }
      }
      return super.getTool(name)
    }
  }

  test("the phase completes with no error when the binary is not installed", async () => {
    const bridge = {
      ...mockBridge,
      callTool: async () => ({
        success: false,
        data: "",
        error: "Tool 'sn1per' binary 'sn1per' not found on PATH. Install it or add its directory to PATH.",
        durationMs: 1,
      }),
    }
    const executor = new InProcessExecutor(
      new MissingBinaryRegistry() as any,
      bridge as any,
      new ConfidenceEngine(),
      mockWorkflowRegistry as any,
    )
    executor.loadGates("test")
    const result = await executor.execute(makePhase({
      requiredCapabilities: [Capability.VULNERABILITY_SCANNING],
      toolExecution: "sequential" as const,
    }))
    expect(result.errors).toEqual([])
    expect(result.status).toBe("completed")
    const record = (result.actionRecords ?? []).find((r) => r.tool === "sn1per")
    expect(record?.outcome).toBe("skipped")
    expect(record?.detail).toContain("binary")
  })
})

describe("normalizeParsedFinding", () => {
  test("keeps the evidence and response the worker sent", () => {
    // The vulnbank.org run reported MEDIUM findings with no observed response
    // because this projection dropped evidence entirely.
    const normalized = normalizeParsedFinding(
      {
        title: "Missing csp: /",
        severity: "MEDIUM",
        confidence: 0.95,
        tool: "web_scanner",
        evidence: {
          message: "No Content-Security-Policy header found",
          http_response: {
            url: "https://vulnbank.org/",
            status_code: 200,
            headers: { server: "cloudflare" },
            body_bytes: 5,
            body_sha256: "e".repeat(64),
            body_preview: "hello",
          },
        },
      },
      "web_scanner",
      "phase-1-vuln_scan",
    )

    expect(normalized.evidence).toBeDefined()
    expect(normalized.responseEvidence).toEqual({
      url: "https://vulnbank.org/",
      statusCode: 200,
      headers: { server: "cloudflare" },
      bodyBytes: 5,
      bodySha256: "e".repeat(64),
      preview: "hello",
    })
  })

  test("a finding without a response block keeps none", () => {
    const normalized = normalizeParsedFinding(
      { title: "Open port: 443/tcp", severity: "MEDIUM", confidence: 0.9, tool: "naabu" },
      "naabu",
      "phase-1-recon",
    )
    expect(normalized.responseEvidence).toBeUndefined()
  })
})
