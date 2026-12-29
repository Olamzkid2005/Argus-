import { afterEach, describe, expect, test } from "bun:test"
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { buildAgentFailureReport } from "../../../src/argus/self-maintenance/index"
import { resolveRepairModel, installProductionRepairRunner } from "../../../src/argus/repair/production-runner"
import {
  getRepairActivity,
  hasRepairRunner,
  listRepairActivity,
  recordRepairApproval,
  recordRepairOutcome,
  setRepairRunner,
} from "../../../src/argus/repair/autonomous"
import { getRepairPersistence } from "../../../src/argus/self-maintenance/persistence"
import { BUILTIN_TOOL_IDS } from "../../../src/argus/capabilities/catalog"
import { SECURITY_ROLES } from "../../../src/argus/agents/security-roles"

describe("repair runtime wiring and failure report contract", () => {
  afterEach(() => setRepairRunner(undefined))

  test("resolves the repair model from env, project config, repository .opencode config and user config", () => {
    const dir = mkdtempSync(join(tmpdir(), "argus-repair-model-"))
    try {
      const cwd = join(dir, "cwd")
      const root = join(dir, "root")
      const home = join(dir, "home")
      mkdirSync(cwd)
      mkdirSync(join(root, ".opencode"), { recursive: true })
      mkdirSync(join(home, ".config", "opencode"), { recursive: true })

      expect(resolveRepairModel({ env: {}, cwd, projectRoot: root, home })).toBeUndefined()

      writeFileSync(join(home, ".config", "opencode", "opencode.json"), JSON.stringify({ model: "user/model" }))
      expect(resolveRepairModel({ env: {}, cwd, projectRoot: root, home })).toEqual({
        providerID: "user",
        modelID: "model",
      })

      writeFileSync(join(root, ".opencode", "opencode.json"), JSON.stringify({ model: "repo/model-repo" }))
      expect(resolveRepairModel({ env: {}, cwd, projectRoot: root, home })).toEqual({
        providerID: "repo",
        modelID: "model-repo",
      })

      writeFileSync(join(root, "opencode.jsonc"), `{ // project config\n "model": "project/model-project" }`)
      expect(resolveRepairModel({ env: {}, cwd, projectRoot: root, home })).toEqual({
        providerID: "project",
        modelID: "model-project",
      })

      writeFileSync(join(cwd, "opencode.json"), JSON.stringify({ model: "cwd/model-cwd" }))
      expect(resolveRepairModel({ env: {}, cwd, projectRoot: root, home })).toEqual({
        providerID: "cwd",
        modelID: "model-cwd",
      })

      expect(
        resolveRepairModel({ env: { ARGUS_REPAIR_MODEL: "repair/model-r" }, cwd, projectRoot: root, home }),
      ).toEqual({ providerID: "repair", modelID: "model-r" })
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("installing the production runner makes repair attempts use a registered runtime", () => {
    setRepairRunner(undefined)
    expect(hasRepairRunner()).toBe(false)
    installProductionRepairRunner()
    expect(hasRepairRunner()).toBe(true)
  })

  test("failure report carries the complete contract and redacts secrets", () => {
    const error = new Error("request failed with Bearer abcdefghijklmnopqrstuvwxyz and sk-1234567890abcdefghijkl")
    error.stack = `${error.message}\n    at run (packages/opencode/src/tool/http.ts:12:3)`
    const report = buildAgentFailureReport({
      failureId: "fail-agent-1",
      engagementId: "ENG-1",
      sessionId: "ses_1",
      agent: "attacker",
      tool: "httpx",
      component: "argus.tool.httpx",
      operation: "probe",
      error,
      input: { headers: { Authorization: "Bearer abcdefghijklmnopqrstuvwxyz" } },
      output: "HTTP 500",
      reproductionSteps: "1. call argus tool httpx on the target\n2. observe crash",
      expected: "tool returns a result",
      actual: "tool throws a TypeError",
      logs: "Authorization: Bearer abcdefghijklmnopqrstuvwxyz\nstack line",
      sourceLocation: "src/tool/http.ts:12:3",
      blocking: true,
    })
    expect(report.failureId).toBe("fail-agent-1")
    expect(report.engagementId).toBe("ENG-1")
    expect(report.agent).toBe("attacker")
    expect(report.tool).toBe("httpx")
    expect(report.component).toBe("argus.tool.httpx")
    expect(report.reproductionSteps).toContain("call argus tool httpx")
    expect(report.expected).toBe("tool returns a result")
    expect(report.actual).toBe("tool throws a TypeError")
    expect(report.blocking).toBe(true)
    expect(report.sourceLocation).toBe("src/tool/http.ts:12:3")
    expect(report.logs).toContain("[REDACTED]")
    expect(JSON.stringify(report)).not.toContain("abcdefghijklmnopqrstuvwxyz")
    expect(JSON.stringify(report)).not.toContain("sk-1234567890abcdefghijkl")
  })

  test("verified repair persists as awaiting integration; user approval/rejection is recorded without merging", () => {
    const id = `rep-approval-${Date.now()}`
    const now = Date.now()
    const persistence = getRepairPersistence()
    persistence.saveRecord({
      id,
      failureId: id,
      fingerprint: `fp-${id}`,
      engagementId: "ENG-1-1",
      component: "argus.tool.httpx",
      status: "AWAITING_INTEGRATION",
      repairBranch: "repair/test",
      commitSha: "abc123",
      worktreePath: "/tmp/worktree",
      changedFiles: ["src/x.ts"],
      regressionTests: ["test/x.test.ts"],
      verification: { reproduced: false, checks: [], verdict: "VERIFIED" } as never,
      coordinatorDecision: "await_user_approval",
      finalOutcome: "await_user_approval:VERIFIED",
      occurrences: 1,
      attempts: 1,
      createdAt: now,
      updatedAt: now,
    })
    expect(listRepairActivity({ limit: 50 }).some((record) => record.id === id)).toBe(true)
    expect(recordRepairApproval(id, "approved", "reviewed by operator")).toBe(true)
    const approved = getRepairActivity(id)
    expect(approved.record?.status).toBe("AWAITING_INTEGRATION")
    expect(approved.record?.coordinatorDecision).toBe("user_approved_for_integration")
    expect(approved.record?.finalOutcome).toContain("user_approved")
    expect(approved.events.some((event) => event.kind === "user_approved")).toBe(true)
    expect(recordRepairApproval("missing-repair", "approved")).toBe(false)
  })

  test("repair outcome preserves the failure id, maps verifier evidence and redacts text", () => {
    const id = `rep-outcome-${Date.now()}`
    const now = Date.now()
    const persistence = getRepairPersistence()
    persistence.saveRecord({
      id,
      failureId: "fail-original",
      fingerprint: `fp-${id}`,
      engagementId: "ENG-1-1",
      component: "argus.tool.httpx",
      status: "CLASSIFIED",
      changedFiles: [],
      regressionTests: [],
      occurrences: 1,
      attempts: 0,
      createdAt: now,
      updatedAt: now,
    })
    const verification = {
      verdict: "VERIFIED" as const,
      candidateCommit: "abc123",
      checkedCommit: "abc123",
      reasons: ["passed with Bearer abcdefghijklmnopqrstuvwxyz"],
      testsRun: [{ name: "targeted regression", passed: true }],
    }
    recordRepairOutcome(
      {
        failureId: id,
        component: "argus.tool.httpx",
        errorType: "TypeError",
        message: "failed",
        engagementId: "ENG-1-1",
      } as never,
      {
        started: true,
        classification: { eligible: true } as never,
        attempts: [
          {
            attempt: 1,
            workspace: { repairId: id, repo: "/tmp/repo", baseSha: "base", worktree: "/tmp/worktree", branch: "repair/test", protectedRoot: "/tmp/repo" },
            handover: {
              rootCause: "secret Bearer abcdefghijklmnopqrstuvwxyz",
              changedFiles: ["src/x.ts"],
              fixExplanation: "fix",
              regressionTests: ["test/x.test.ts"],
              commandsRun: [],
              worktree: "/tmp/worktree",
              branch: "repair/test",
              baseSha: "base",
              repairCommit: "abc123",
            },
            verification,
            decision: "await_user_approval",
          },
        ],
        workspace: { repairId: id, repo: "/tmp/repo", baseSha: "base", worktree: "/tmp/worktree", branch: "repair/test", protectedRoot: "/tmp/repo" },
        verification,
        decision: "await_user_approval",
      } as never,
    )
    const saved = getRepairActivity(id).record!
    expect(saved.failureId).toBe("fail-original")
    expect(saved.status).toBe("AWAITING_INTEGRATION")
    expect(saved.verification?.verdict).toBe("VERIFIED")
    expect(saved.verification?.reproduced).toBe(true)
    expect(saved.verification?.checks[0]?.passed).toBe(true)
    expect(JSON.stringify(saved)).not.toContain("abcdefghijklmnopqrstuvwxyz")

    const failedId = `rep-failed-${Date.now()}`
    persistence.saveRecord({
      id: failedId,
      failureId: failedId,
      fingerprint: `fp-${failedId}`,
      status: "FAILED",
      changedFiles: [],
      regressionTests: [],
      occurrences: 1,
      attempts: 1,
      createdAt: now,
      updatedAt: now,
    })
    expect(recordRepairApproval(failedId, "approved")).toBe(false)
    expect(getRepairActivity(failedId).record?.status).toBe("FAILED")
  })

  test("agent-facing repair and history tools are built in and allowed for security roles", () => {
    expect(BUILTIN_TOOL_IDS).toContain("argus-repair")
    expect(BUILTIN_TOOL_IDS).toContain("argus-history")
    for (const role of SECURITY_ROLES) {
      expect(role.permission["argus-history"]).toBe("allow")
      expect(role.permission["argus-repair"]).toBe("allow")
    }
  })
})
