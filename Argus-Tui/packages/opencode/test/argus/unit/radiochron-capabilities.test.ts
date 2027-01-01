/**
 * Radiochron capability awareness and agent-role tests:
 * - availability/connection failures are represented honestly in capabilities;
 * - role permissions limit which agents can run diagnostics or change local state;
 * - unavailable Radiochron tools are never presented as executable.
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
import {
  radiochronPortableToolIds,
  radiochronReadToolIds,
  radiochronStateToolIds,
  radiochronToolIds,
  radiochronWindowsToolIds,
} from "@/argus/integrations/radiochron"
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

function extraFor(role: string, radiochron: Record<string, unknown>, connected: boolean) {
  const tools = connected ? [...ALL_REGISTERED, ...radiochronToolIds()] : ALL_REGISTERED
  return {
    toolIDs: tools,
    enabledToolIDs: tools,
    mcpToolIDs: connected ? radiochronToolIds() : [],
    effectivePermission: roleRules(role),
    twinjar: { configured: false },
    radiochron,
  }
}

describe("Radiochron capability awareness", () => {
  it.instance("reports failed Radiochron server state and never presents its tools as executable", () =>
    Effect.gen(function* () {
      const info = yield* ArgusCapabilitiesTool
      const def = yield* Tool.init(info)
      const asks: any[] = []
      const extra = extraFor("attacker", { configured: true, status: "failed", error: "spawn npx ENOENT" }, false)
      const output = JSON.parse(
        (yield* def.execute({ action: "inspect", tool: "radiochron_wifi_status" } as any, makeCtx("attacker", extra, asks))).output,
      )
      expect(output.found).toBe(false)
      expect(output.capability.registered).toBe(false)
      expect(output.capability.executable).toBe(false)
      expect(output.error).toContain("not registered")
      expect(output.error).toContain("Radiochron state")
      expect(output.integrations.radiochron.ready).toBe(false)
      expect(["server_unavailable", "not_installed"]).toContain(output.integrations.radiochron.state)
      expect(output.integrations.radiochron.mcp_status).toBe("failed")
      expect(output.integrations.radiochron.expected_tools).toEqual(radiochronPortableToolIds())
      expect(output.integrations.radiochron.expected_tools).not.toContain("radiochron_wifi_history")
      expect(output.integrations.radiochron.windows_only_tools).toEqual(["radiochron_wifi_history"])
      expect(output.integrations.radiochron.windows_only_tools).toEqual(radiochronWindowsToolIds())
      expect(output.integrations.radiochron.capabilities.active_wireless_attacks).toBe(false)
      expect(output.integrations.radiochron.capabilities.wpa_cracking).toBe(false)
    }),
  )

  it.instance("reports a connected Radiochron as ready and applies role permissions to its tools", () =>
    Effect.gen(function* () {
      const info = yield* ArgusCapabilitiesTool
      const def = yield* Tool.init(info)
      const asks: any[] = []
      const connected = { configured: true, status: "connected" }

      const attackerExtra = extraFor("attacker", connected, true)
      const scan = JSON.parse(
        (yield* def.execute({ action: "inspect", tool: "radiochron_wifi_scan" } as any, makeCtx("attacker", attackerExtra, asks))).output,
      )
      expect(scan.found).toBe(true)
      expect(scan.capability.source).toBe("mcp")
      expect(scan.capability.permission).toBe("allow")
      expect(scan.capability.executable).toBe(true)
      expect(scan.integrations.radiochron.state).toBe("ready")
      expect(scan.integrations.radiochron.ready).toBe(true)

      const reconExtra = extraFor("recon", connected, true)
      const reconScan = JSON.parse(
        (yield* def.execute({ action: "inspect", tool: "radiochron_wifi_networks" } as any, makeCtx("recon", reconExtra, asks))).output,
      )
      expect(reconScan.found).toBe(true)
      expect(reconScan.capability.permission).toBe("allow")
      expect(reconScan.capability.executable).toBe(true)
      const reconStart = JSON.parse(
        (yield* def.execute({ action: "inspect", tool: "radiochron_chronicle_start" } as any, makeCtx("recon", reconExtra, asks))).output,
      )
      expect(reconStart.found).toBe(true)
      expect(reconStart.capability.permission).toBe("deny")
      expect(reconStart.capability.executable).toBe(false)

      const verifierExtra = extraFor("verifier", connected, true)
      const verifierStart = JSON.parse(
        (yield* def.execute({ action: "inspect", tool: "radiochron_chronicle_start" } as any, makeCtx("verifier", verifierExtra, asks))).output,
      )
      expect(verifierStart.capability.permission).toBe("ask")
      expect(verifierStart.capability.state).toBe("requires_approval")
      expect(verifierStart.capability.executable).toBe(false)

      const reporterExtra = extraFor("reporter", connected, true)
      const reporterScan = JSON.parse(
        (yield* def.execute({ action: "inspect", tool: "radiochron_wifi_status" } as any, makeCtx("reporter", reporterExtra, asks))).output,
      )
      expect(reporterScan.capability.permission).toBe("deny")
      expect(reporterScan.capability.executable).toBe(false)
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
      expect(summary.integrations.radiochron.state).toBe("disabled")
      expect(summary.integrations.radiochron.ready).toBe(false)
      expect(summary.integrations.radiochron.expected_tools).toEqual(radiochronPortableToolIds())
      expect(summary.integrations.radiochron.windows_only_tools).toEqual(radiochronWindowsToolIds())
      expect(summary.integrations.twinjar.state).toBe("not_configured")
    }),
  )
})

describe("Radiochron agent role permissions", () => {
  function permissionOf(role: string): Record<string, unknown> {
    const found = SECURITY_ROLES.find((item) => item.name === role)
    if (!found) throw new Error(`no such role: ${role}`)
    return found.permission as Record<string, unknown>
  }

  test("recon and vuln-scan get read-only diagnostics and no local-state tools", () => {
    for (const role of ["recon", "vuln-scan"]) {
      const permission = permissionOf(role)
      for (const tool of radiochronReadToolIds()) expect(permission[tool]).toBe("allow")
      for (const tool of radiochronStateToolIds()) expect(permission[tool]).toBeUndefined()
    }
  })

  test("attacker gets all documented Radiochron tools", () => {
    const permission = permissionOf("attacker")
    for (const tool of radiochronToolIds()) expect(permission[tool]).toBe("allow")
  })

  test("verifier gets read-only diagnostics and approval-gated local state tools", () => {
    const permission = permissionOf("verifier")
    for (const tool of radiochronReadToolIds()) expect(permission[tool]).toBe("allow")
    for (const tool of radiochronStateToolIds()) expect(permission[tool]).toBe("ask")
  })

  test("reporter and code-refactor get no Radiochron access", () => {
    for (const role of ["reporter", "code-refactor"]) {
      const permission = permissionOf(role)
      expect(permission["*"]).toBe("deny")
      for (const tool of radiochronToolIds()) expect(permission[tool]).toBeUndefined()
    }
  })
})
