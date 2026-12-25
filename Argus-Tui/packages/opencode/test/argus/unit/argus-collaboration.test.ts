import { afterEach, describe, expect, test } from "bun:test"
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import {
  runCollaborationTool,
  toolCallFor,
} from "../../../src/tool/argus-collaboration"
import { argusFreeformPrompt } from "../../../src/argus/prompt/freeform"
import { SECURITY_ROLES } from "../../../src/argus/agents/security-roles"

const tempDirs: string[] = []
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "argus-collab-"))
  tempDirs.push(dir)
  return dir
}

afterEach(() => {
  delete process.env.ARGUS_MODE
  delete process.env.ARGUS_PYTHON
  while (tempDirs.length) {
    const dir = tempDirs.pop()
    if (dir) rmSync(dir, { recursive: true, force: true })
  }
})

describe("argus-collaboration tool call mapping", () => {
  test("maps every coordination action to the Python tool and arguments", () => {
    expect(
      toolCallFor({
        action: "publish_discovery",
        discovery_type: "endpoint",
        summary: "/api/v2/orders",
        payload: '{"method":"GET"}',
        confidence: 0.8,
        evidence_refs: "ev-1,ev-2",
      }),
    ).toEqual({
      tool: "publish_discovery",
      args: {
        discovery_type: "endpoint",
        summary: "/api/v2/orders",
        payload: '{"method":"GET"}',
        confidence: 0.8,
        evidence_refs: "ev-1,ev-2",
      },
    })
    expect(toolCallFor({ action: "query_discoveries", query: "orders", limit: 10 })).toEqual({
      tool: "query_discoveries",
      args: { query: "orders", limit: 10 },
    })
    expect(
      toolCallFor({
        action: "send_message",
        recipient_id: "agent-1",
        message_type: "DISCOVERY",
        payload: '{"summary":"found"}',
        correlation_id: "corr-1",
        evidence_refs: "ev-1",
      }),
    ).toEqual({
      tool: "send_agent_message",
      args: {
        recipient_id: "agent-1",
        message_type: "DISCOVERY",
        payload: '{"summary":"found"}',
        correlation_id: "corr-1",
        evidence_refs: "ev-1",
      },
    })
    expect(toolCallFor({ action: "read_messages", message_types: "CHALLENGE", limit: 5 })).toEqual({
      tool: "read_agent_messages",
      args: { message_types: "CHALLENGE", limit: 5 },
    })
    expect(toolCallFor({ action: "acknowledge_messages", message_ids: "m1,m2" })).toEqual({
      tool: "acknowledge_agent_messages",
      args: { message_ids: "m1,m2" },
    })
    expect(toolCallFor({ action: "hierarchy" })).toEqual({
      tool: "collaboration_hierarchy",
      args: {},
    })
    expect(toolCallFor({ action: "children" })).toEqual({
      tool: "list_agent_children",
      args: {},
    })
    expect(toolCallFor({ action: "update_progress", progress: "probing auth", objective: "verify" })).toEqual({
      tool: "update_agent_progress",
      args: { progress: "probing auth", objective: "verify" },
    })
    expect(
      toolCallFor({
        action: "request_verification",
        discovery_id: "disc-1",
        agent_id: "agent-2",
        reason: "check independently",
      }),
    ).toEqual({
      tool: "request_verification",
      args: {
        discovery_id: "disc-1",
        verifier_agent_id: "agent-2",
        reason: "check independently",
      },
    })
    expect(
      toolCallFor({
        action: "submit_verification_result",
        discovery_id: "disc-1",
        outcome: "verified",
        evidence_refs: "ev-3",
        notes: "reproduced",
      }),
    ).toEqual({
      tool: "submit_verification_result",
      args: {
        discovery_id: "disc-1",
        outcome: "verified",
        evidence_refs: "ev-3",
        notes: "reproduced",
      },
    })
    expect(toolCallFor({ action: "wait", agent_id: "agent-3", timeout: 30 })).toEqual({
      tool: "wait_for_agent",
      args: { agent_id: "agent-3", timeout: 30 },
    })
    expect(toolCallFor({ action: "cancel", reason: "stop" })).toEqual({
      tool: "cancel_agent_subtree",
      args: { reason: "stop" },
    })
    expect(toolCallFor({ action: "cancel", agent_id: "agent-3", reason: "stop" })).toEqual({
      tool: "cancel_agent_subtree",
      args: { reason: "stop", agent_id: "agent-3" },
    })
  })

  test("rejects unsupported actions instead of silently succeeding", () => {
    expect(() => toolCallFor({ action: "delegate_agent" })).toThrow(/Unsupported/)
    expect(() => toolCallFor({ action: "" })).toThrow(/Unsupported/)
  })
})

describe("argus-collaboration helper runner", () => {
  test("passes engagement, sessions and JSON arguments and parses the outcome", async () => {
    const dir = tempDir()
    const echo = join(dir, "echo-python")
    writeFileSync(
      echo,
      `#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps({"success": True, "tool": "x", "argv": sys.argv[1:], "output": json.dumps({"ok": True})}))\n`,
    )
    chmodSync(echo, 0o755)
    process.env.ARGUS_PYTHON = echo
    const outcome = await runCollaborationTool({
      engagementId: "eng-tui",
      sessionId: "session-child",
      parentSessionId: "session-parent",
      tool: "publish_discovery",
      arguments: { discovery_type: "endpoint", summary: "/x" },
    })
    expect(outcome.success).toBe(true)
    const argv = (outcome as unknown as { argv: string[] }).argv
    expect(argv[argv.indexOf("--engagement-id") + 1]).toBe("eng-tui")
    expect(argv[argv.indexOf("--session-id") + 1]).toBe("session-child")
    expect(argv[argv.indexOf("--parent-session-id") + 1]).toBe("session-parent")
    expect(argv[argv.indexOf("--tool") + 1]).toBe("publish_discovery")
    expect(JSON.parse(argv[argv.indexOf("--arguments") + 1])).toEqual({
      discovery_type: "endpoint",
      summary: "/x",
    })
  })

  test("rejects non-JSON helper output", async () => {
    const dir = tempDir()
    const bad = join(dir, "bad-python")
    writeFileSync(bad, "#!/bin/sh\necho not-json >&2\nexit 2\n")
    chmodSync(bad, 0o755)
    process.env.ARGUS_PYTHON = bad
    await expect(
      runCollaborationTool({
        engagementId: "eng-tui",
        sessionId: "session-main",
        tool: "hierarchy",
        arguments: {},
      }),
    ).rejects.toThrow()
  })
})

describe("argus-collaboration guidance and permissions", () => {
  test("is advertised in ARGUS_MODE free-form guidance only", () => {
    delete process.env.ARGUS_MODE
    expect(argusFreeformPrompt()).toBeUndefined()
    process.env.ARGUS_MODE = "1"
    expect(argusFreeformPrompt() ?? "").toContain("argus-collaboration")
  })

  test("all security roles permit the coordination surface", () => {
    for (const role of SECURITY_ROLES) {
      expect(role.permission["argus-collaboration"], role.name).toBe("allow")
    }
  })
})
