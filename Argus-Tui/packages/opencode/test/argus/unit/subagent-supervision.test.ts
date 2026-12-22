import { describe, expect, test } from "bun:test"
import {
  buildProgressSnapshot,
  buildSnapshotFromText,
  formatHandoverText,
  limitsFromStoredLimits,
  limitsPayload,
  resolveSubagentLimits,
} from "../../../src/argus/engagement/subagent-supervision"
import { formatAutoBrief } from "../../../src/argus/prompt/auto-brief"

describe("subagent supervision limits", () => {
  test("uses defaults, environment overrides, and per-task overrides", () => {
    const defaults = resolveSubagentLimits(undefined, {})
    expect(defaults).toEqual({
      heartbeatMs: 30_000,
      evaluationIntervalMs: 60_000,
      softRuntimeMs: 600_000,
      stagnationMs: 300_000,
      checkpointGraceMs: 30_000,
      hardRuntimeMs: 900_000,
    })
    const fromEnv = resolveSubagentLimits(undefined, {
      ARGUS_SUBAGENT_HEARTBEAT_SECONDS: "5",
      ARGUS_SUBAGENT_HARD_RUNTIME_MS: "12345",
      ARGUS_STAGNATION_REVIEW_SECONDS: "9",
    })
    expect(fromEnv.heartbeatMs).toBe(5_000)
    expect(fromEnv.hardRuntimeMs).toBe(12_345)
    expect(fromEnv.stagnationMs).toBe(9_000)
    const perTask = resolveSubagentLimits({ heartbeatMs: 50, stagnationMs: 0 }, {})
    expect(perTask.heartbeatMs).toBe(50)
    expect(perTask.stagnationMs).toBe(0)
    expect(limitsPayload(perTask)).toMatchObject({ heartbeat_ms: 50, stagnation_ms: 0 })
  })

  test("replacement inherits stored limits unless explicitly overridden", () => {
    const stored = {
      heartbeat_seconds: 7,
      evaluation_interval_seconds: 11,
      soft_runtime_seconds: 20,
      stagnation_seconds: 9,
      checkpoint_grace_seconds: 3,
      hard_runtime_seconds: 42,
    }
    const inherited = limitsFromStoredLimits(stored, {}, {})
    expect(inherited).toEqual({
      heartbeatMs: 7_000,
      evaluationIntervalMs: 11_000,
      softRuntimeMs: 20_000,
      stagnationMs: 9_000,
      checkpointGraceMs: 3_000,
      hardRuntimeMs: 42_000,
    })
    const overridden = limitsFromStoredLimits(stored, { stagnationMs: 100 }, {})
    expect(overridden.stagnationMs).toBe(100)
    expect(overridden.hardRuntimeMs).toBe(42_000)
    // Missing/empty stored fields must fall back to defaults, not 0 ms.
    const partial = limitsFromStoredLimits({ stagnation_seconds: 9, hard_runtime_seconds: "", heartbeat_seconds: null }, {}, {})
    expect(partial.stagnationMs).toBe(9_000)
    expect(partial.hardRuntimeMs).toBe(900_000)
    expect(partial.heartbeatMs).toBe(30_000)
  })
})

describe("subagent progress snapshot", () => {
  test("extracts structured markers, flags, URLs and tool metadata without the raw transcript", () => {
    const messages: any[] = [
      {
        info: { role: "assistant" },
        parts: [
          {
            type: "text",
            text: [
              "OBJECTIVE: Verify partner JWT confusion",
              "HYPOTHESIS: HS256 accepts the partner public key",
              "EVIDENCE: partner token has tenant_id claim",
              "FINDING: JWT key confusion on /api/partner/v1/profile",
              "REJECTED: anonymous admin route",
              "BLOCKER: WAF challenge on /api/admin",
              "NEXT: use jwt_tool against the partner profile endpoint",
              "FLAG: flag{snapshot-value-1}",
              "See https://app.example.test/api/partner/v1/profile and https://app.example.test/docs.",
            ].join("\n"),
          },
          {
            type: "tool",
            tool: "httpx",
            state: {
              status: "completed",
              input: { url: "https://app.example.test/api/partner/v1/profile" },
              output: "FINDING: reflected partner header\nFLAG: flag{from-tool-output}",
            },
          },
        ],
      },
    ]
    const snapshot = buildProgressSnapshot({ messages, status: "running" })
    expect(snapshot.status).toBe("running")
    expect(snapshot.current_objective).toBe("Verify partner JWT confusion")
    expect(snapshot.current_hypothesis).toBe("HS256 accepts the partner public key")
    expect(snapshot.next_proposed_action).toContain("jwt_tool")
    expect(snapshot.new_evidence).toContain("partner token has tenant_id claim")
    expect(snapshot.findings.some((item) => item.includes("JWT key confusion"))).toBe(true)
    expect(snapshot.hypotheses_rejected).toContain("anonymous admin route")
    expect(snapshot.blockers).toContain("WAF challenge on /api/admin")
    expect(snapshot.flags).toEqual(["flag{snapshot-value-1}", "flag{from-tool-output}"])
    expect(snapshot.tools_invoked).toEqual(["httpx"])
    expect(snapshot.endpoints_examined).toContain("https://app.example.test/api/partner/v1/profile")
    expect(snapshot.endpoints_examined).toContain("https://app.example.test/docs")
    // The raw first line is not copied wholesale; only the bounded summary is.
    expect(snapshot.summary.length).toBeLessThanOrEqual(600)
  })

  test("deduplicates repeated markers and final text snapshots", () => {
    const snapshot = buildSnapshotFromText(
      [
        "EVIDENCE: same clue",
        "EVIDENCE: same clue",
        "FINDING: same finding",
        "https://app.example.test/a",
        "https://app.example.test/a",
      ].join("\n"),
      "completed",
      "Test objective",
    )
    expect(snapshot.status).toBe("completed")
    expect(snapshot.current_objective).toBe("Test objective")
    expect(snapshot.new_evidence.filter((item) => item === "same clue")).toHaveLength(1)
    expect(snapshot.findings.filter((item) => item === "same finding")).toHaveLength(1)
    expect(snapshot.endpoints_examined.filter((item) => item === "https://app.example.test/a")).toHaveLength(1)
  })
})

describe("handover and automatic brief supervision sections", () => {
  test("formats replacement handover with discoveries, rejected leads, negative results and blocker", () => {
    const text = formatHandoverText({
      available: true,
      original_objective: "Find the 4 flags in this public lab",
      target: "https://app.example.test",
      original_task: { objective: "Test partner JWT" },
      strategy: { active: { name: "JWT key confusion" } },
      completed_work: { objectives: [{ id: "obj-1", status: "verified" }], subagents: [{ task_id: "old-task" }] },
      active_hypotheses: [{ id: "hyp-1", description: "RS256 key exposed" }],
      discoveries: {
        new_evidence: ["EVIDENCE: partner token has tenant_id"],
        findings: [{ id: "find-1", title: "JWT confusion", status: "verified" }],
      },
      rejected_hypotheses: [{ id: "hyp-0", description: "Anonymous admin", rationale: "No access" }],
      negative_results: [{ test_performed: "HS256 test", reason: "Rejected" }],
      tool_failures: [{ tool: "sqlmap", outcome: "failed" }],
      loaded_skills: [{ skill_id: "web-exploit/jwt--SKILL", mapped_tools: ["jwt_tool"] }],
      do_not_repeat: { note: "Do not repeat rejected hypotheses." },
      blocker: { reason: "WAF challenge" },
    })
    expect(text).toContain("Replacement handover")
    expect(text).toContain("Find the 4 flags in this public lab")
    expect(text).toContain("https://app.example.test")
    expect(text).toContain("JWT key confusion")
    expect(text).toContain("EVIDENCE: partner token has tenant_id")
    expect(text).toContain("JWT confusion")
    expect(text).toContain("Anonymous admin")
    expect(text).toContain("sqlmap")
    expect(text).toContain("WAF challenge")
    expect(text).toContain("Do not repeat rejected hypotheses.")
    expect(formatHandoverText({ available: false })).toContain("No structured handover was available")
  })

  test("formats objectives, strategy, replan, skill activation and capability map", () => {
    const text = formatAutoBrief({
      objectives: {
        tracked: true,
        total: 5,
        verified: 1,
        in_progress: 1,
        blocked: 0,
        pending: 3,
        unresolved: [{ id: "ctf:flag-2", status: "pending", description: "Capture CTF flag flag-2" }],
      },
      goal: { original_objective: "Capture 4 CTF flags" },
      strategy: { active: { strategy: { name: "JWT key confusion", methodology: "Test token confusion", tools: ["jwt_tool"] } } },
      replan: {
        replanned: true,
        reason: "strategy switched",
        trigger_reason: "stagnation: repeated 401",
        selected_strategy: { name: "JWT key confusion", hypothesis: "HS256 accepts partner key", tools: ["jwt_tool"] },
        blocker: { reason: "WAF requires operator" },
      },
      activation: {
        loaded: true,
        skill_id: "web-exploit/jwt--SKILL",
        selection_reason: "matched jwt",
        mapped_tools: ["jwt_tool"],
        procedures: [{ order: 1, step: "Decode the token and inspect claims" }],
        instructions_excerpt: "Step 1: verify the header algorithm.",
      },
      capability_map: {
        available: true,
        available_tools: [{ name: "jwt_tool" }, { name: "httpx" }],
        policy: { source: "deny_all" },
      },
    })
    expect(text).toContain("### Objectives")
    expect(text).toContain("1/5 verified")
    expect(text).toContain("Capture 4 CTF flags")
    expect(text).toContain("### Investigation strategy")
    expect(text).toContain("automatic replan: strategy switched")
    expect(text).toContain("BLOCKER: WAF requires operator")
    expect(text).toContain("### Activated skill")
    expect(text).toContain("web-exploit/jwt--SKILL")
    expect(text).toContain("Step 1: verify the header algorithm.")
    expect(text).toContain("### Capability map")
    expect(text).toContain("jwt_tool")
    expect(text).toContain("selection only; execution remains governed")
  })
})
