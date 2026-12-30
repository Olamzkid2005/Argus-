/**
 * Twinjar capability awareness and agent-role tests:
 * - availability/connection failures are represented honestly in capabilities;
 * - role permissions limit which agents can inspect or send Twinjar traffic;
 * - unavailable Twinjar tools are never presented as executable.
 */
import { describe, expect, test } from "bun:test"
import { Effect, Layer } from "effect"
import type { PermissionV1 } from "@opencode-ai/core/v1/permission"
import { Agent } from "@/agent/agent"
import { Permission } from "@/permission"
import { ArgusCapabilitiesTool } from "@/tool/argus-capabilities"
import * as Tool from "@/tool/tool"
import { Truncate } from "@/tool/truncate"
import { SECURITY_ROLES } from "@/argus/agents/security-roles"
import { BUILTIN_TOOL_IDS } from "@/argus/capabilities/catalog"
import { REGISTRY_TOOL_SPECS } from "@/tool/argus-tools.specs.generated"
import { twinjarToolIds } from "@/argus/integrations/twinjar"
import { testEffect } from "../../lib/effect"

const it = testEffect(Layer.mergeAll(Truncate.defaultLayer, Agent.defaultLayer))

const ALL_REGISTERED = [
  ...new Set([...REGISTRY_TOOL_SPECS.map((spec) => spec.id), ...BUILTIN_TOOL_IDS]),
]

function roleRules(role: string): PermissionV1.Ruleset {
  const found = SECURITY_ROLES.find((item) => item.name === role)
  if (!found) throw new Error(`no such role: ${role}`)
  return Permission.fromConfig(found.permission as any)
}

function makeCtx(agentName: string, extra: Record<string, unknown>, asks: any[]): Tool.Context {
  return {
    sessionID: "ses_test",
    messageID: "msg_test",
    agent: agentName,
    abort: new AbortController().signal,
    callID: "call_test",
    extra,
    messages: [],
    metadata: () => Effect.void,
    ask: (req: any) => {
      asks.push(req)
      return Effect.void
    },
  } as unknown as Tool.Context
}

function extraFor(role: string, twinjar: Record<string, unknown>, connected: boolean) {
  const tools = connected ? [...ALL_REGISTERED, ...twinjarToolIds()] : ALL_REGISTERED
  return {
    toolIDs: tools,
    enabledToolIDs: tools,
    mcpToolIDs: connected ? twinjarToolIds() : [],
    effectivePermission: roleRules(role),
    twinjar,
  }
}

describe("Twinjar capability awareness", () => {
  it.instance("reports failed Twinjar server state and never presents its tools as executable", () =>
    Effect.gen(function* () {
      const info = yield* ArgusCapabilitiesTool
      const def = yield* Tool.init(info)
      const asks: any[] = []
      const extra = extraFor("attacker", { configured: true, status: "failed", error: "spawn npx ENOENT" }, false)
      const output = JSON.parse(
        (yield* def.execute({ action: "inspect", tool: "twinjar_send_request" } as any, makeCtx("attacker", extra, asks))).output,
      )
      expect(output.found).toBe(false)
      expect(output.capability.registered).toBe(false)
      expect(output.capability.executable).toBe(false)
      expect(output.error).toContain("not registered")
      expect(output.error).toContain("Twinjar state")
      expect(output.integrations.twinjar.ready).toBe(false)
      expect(["server_unavailable", "not_installed"]).toContain(output.integrations.twinjar.state)
      expect(output.integrations.twinjar.mcp_status).toBe("failed")
      expect(output.integrations.twinjar.expected_tools).toContain("twinjar_compare_accounts")
    }),
  )

  it.instance("reports a connected Twinjar as ready and applies role permissions to its tools", () =>
    Effect.gen(function* () {
      const info = yield* ArgusCapabilitiesTool
      const def = yield* Tool.init(info)
      const asks: any[] = []
      const connected = { configured: true, status: "connected" }

      const attackerExtra = extraFor("attacker", connected, true)
      const sent = JSON.parse(
        (yield* def.execute({ action: "inspect", tool: "twinjar_send_request" } as any, makeCtx("attacker", attackerExtra, asks))).output,
      )
      expect(sent.found).toBe(true)
      expect(sent.capability.source).toBe("mcp")
      expect(sent.capability.permission).toBe("allow")
      expect(sent.capability.executable).toBe(true)
      expect(sent.integrations.twinjar.state).toBe("ready")
      expect(sent.integrations.twinjar.ready).toBe(true)

      const reconExtra = extraFor("recon", connected, true)
      const reconSend = JSON.parse(
        (yield* def.execute({ action: "inspect", tool: "twinjar_send_request" } as any, makeCtx("recon", reconExtra, asks))).output,
      )
      expect(reconSend.found).toBe(true)
      expect(reconSend.capability.permission).toBe("deny")
      expect(reconSend.capability.executable).toBe(false)
      const reconList = JSON.parse(
        (yield* def.execute({ action: "inspect", tool: "twinjar_list_requests" } as any, makeCtx("recon", reconExtra, asks))).output,
      )
      expect(reconList.capability.executable).toBe(true)

      const verifierExtra = extraFor("verifier", connected, true)
      const verifierSend = JSON.parse(
        (yield* def.execute({ action: "inspect", tool: "twinjar_send_request" } as any, makeCtx("verifier", verifierExtra, asks))).output,
      )
      expect(verifierSend.capability.permission).toBe("ask")
      expect(verifierSend.capability.state).toBe("requires_approval")
      expect(verifierSend.capability.executable).toBe(false)

      const reporterExtra = extraFor("reporter", connected, true)
      const reporterSend = JSON.parse(
        (yield* def.execute({ action: "inspect", tool: "twinjar_send_request" } as any, makeCtx("reporter", reporterExtra, asks))).output,
      )
      expect(reporterSend.capability.permission).toBe("deny")
      expect(reporterSend.capability.executable).toBe(false)
    }),
  )

  it.instance("summary carries the integration state for every action", () =>
    Effect.gen(function* () {
      const info = yield* ArgusCapabilitiesTool
      const def = yield* Tool.init(info)
      const asks: any[] = []
      const extra = extraFor("recon", { configured: true, status: "disabled" }, false)
      const summary = JSON.parse(
        (yield* def.execute({ action: "summary" } as any, makeCtx("recon", extra, asks))).output,
      )
      expect(summary.success).toBe(true)
      expect(summary.integrations.twinjar.state).toBe("disabled")
      expect(summary.integrations.twinjar.ready).toBe(false)
      expect(summary.integrations.twinjar.expected_tools).toContain("twinjar_status")
    }),
  )
})

describe("Twinjar agent role permissions", () => {
  function permissionOf(role: string): Record<string, unknown> {
    const found = SECURITY_ROLES.find((item) => item.name === role)
    if (!found) throw new Error(`no such role: ${role}`)
    return found.permission as Record<string, unknown>
  }

  test("recon can inspect traffic and pair a browser but cannot replay or compare", () => {
    const permission = permissionOf("recon")
    for (const tool of ["twinjar_status", "twinjar_connect_browser", "twinjar_list_requests", "twinjar_get_request"]) {
      expect(permission[tool]).toBe("allow")
    }
    expect(permission.twinjar_send_request).toBeUndefined()
    expect(permission.twinjar_compare_accounts).toBeUndefined()
  })

  test("attacker may use all six Twinjar tools while Twinjar's own send permission remains the gate", () => {
    const permission = permissionOf("attacker")
    for (const tool of twinjarToolIds()) expect(permission[tool]).toBe("allow")
  })

  test("verifier can read traffic and its replay/compare calls require approval", () => {
    const permission = permissionOf("verifier")
    for (const tool of ["twinjar_status", "twinjar_list_requests", "twinjar_get_request"]) {
      expect(permission[tool]).toBe("allow")
    }
    expect(permission.twinjar_send_request).toBe("ask")
    expect(permission.twinjar_compare_accounts).toBe("ask")
  })

  test("vuln-scan is read-only for Twinjar; reporter and code-refactor get no Twinjar access", () => {
    const scanner = permissionOf("vuln-scan")
    for (const tool of ["twinjar_status", "twinjar_list_requests", "twinjar_get_request"]) {
      expect(scanner[tool]).toBe("allow")
    }
    expect(scanner.twinjar_send_request).toBeUndefined()
    expect(scanner.twinjar_compare_accounts).toBeUndefined()
    for (const role of ["reporter", "code-refactor"]) {
      const permission = permissionOf(role)
      expect(permission["*"]).toBe("deny")
      for (const tool of twinjarToolIds()) expect(permission[tool]).toBeUndefined()
    }
  })
})
