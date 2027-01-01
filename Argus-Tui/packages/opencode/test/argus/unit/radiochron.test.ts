/**
 * Radiochron integration unit tests: default MCP registration, availability
 * classification, engagement/scope governance and evidence capture. These run
 * without the real Radiochron package or wireless hardware.
 */
import { afterEach, describe, expect, test } from "bun:test"
import { mkdtempSync, readFileSync, rmSync, existsSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import {
  RADIOCHRON_PORTABLE_TOOL_NAMES,
  RADIOCHRON_SERVER_NAME,
  RADIOCHRON_TOOL_NAMES,
  RADIOCHRON_WINDOWS_TOOL_NAMES,
  applyArgusRadiochronDefaultMcpServer,
  describeRadiochronIntegration,
  isRadiochronTool,
  probeRadiochronPrerequisites,
  radiochronDefaultServerConfig,
  radiochronPortableToolIds,
  radiochronSnapshotFromMcpStatus,
  radiochronToolId,
  radiochronToolIds,
  radiochronToolName,
  radiochronWindowsToolIds,
  resetRadiochronProbeCache,
  type RadiochronPrerequisites,
} from "../../../src/argus/integrations/radiochron"
import {
  buildRadiochronObservation,
  captureRadiochronObservation,
  radiochronArgumentsSummary,
  validateRadiochronCall,
} from "../../../src/argus/integrations/radiochron-runtime"
import { applyArgusDefaultMcpServers, twinjarDefaultServerConfig } from "../../../src/argus/integrations/twinjar"
import { EvidenceCollector } from "../../../src/argus/evidence/collector"
import type { EngagementBinding } from "../../../src/argus/engagement/session-binding"

const SCOPE_KEYS = ["ARGUS_SCOPE_MODE", "ARGUS_ALLOWED_TARGETS", "ARGUS_BLOCKED_TARGETS"] as const

function withScope(env: Partial<Record<(typeof SCOPE_KEYS)[number], string>>, fn: () => void) {
  const saved = Object.fromEntries(SCOPE_KEYS.map((key) => [key, process.env[key]])) as Record<string, string | undefined>
  for (const key of SCOPE_KEYS) delete process.env[key]
  for (const [key, value] of Object.entries(env)) if (value !== undefined) process.env[key] = value
  try {
    fn()
  } finally {
    for (const key of SCOPE_KEYS) {
      if (saved[key] === undefined) delete process.env[key]
      else process.env[key] = saved[key]
    }
  }
}

async function withScopeAsync(
  env: Partial<Record<(typeof SCOPE_KEYS)[number], string>>,
  fn: () => Promise<void>,
) {
  const saved = Object.fromEntries(SCOPE_KEYS.map((key) => [key, process.env[key]])) as Record<string, string | undefined>
  for (const key of SCOPE_KEYS) delete process.env[key]
  for (const [key, value] of Object.entries(env)) if (value !== undefined) process.env[key] = value
  try {
    await fn()
  } finally {
    for (const key of SCOPE_KEYS) {
      if (saved[key] === undefined) delete process.env[key]
      else process.env[key] = saved[key]
    }
  }
}

const binding: EngagementBinding = {
  engagementId: "ENG-test-1",
  target: "https://app.example.com",
  boundAt: 0,
  source: "freeform",
}

const prereqOk: RadiochronPrerequisites = {
  node: { ok: true, version: "v24.0.0", requiredMajor: 18 },
  npx: { ok: true, path: "/usr/local/bin/npx" },
}

describe("Radiochron default MCP registration", () => {
  test("exposes the 17 portable tools plus the Windows-only history tool", () => {
    expect(RADIOCHRON_PORTABLE_TOOL_NAMES).toEqual([
      "wifi_status",
      "wifi_networks",
      "wifi_analyze",
      "wifi_sample",
      "wifi_scan",
      "connectivity_diagnose",
      "chronicle_start",
      "chronicle_stop",
      "chronicle_status",
      "chronicle_recent",
      "ble_scan",
      "ble_identify",
      "ble_tracker_reset",
      "ble_observe",
      "ble_histories",
      "ble_evaluate",
      "diagnose_incident",
    ])
    expect(RADIOCHRON_WINDOWS_TOOL_NAMES).toEqual(["wifi_history"])
    expect(RADIOCHRON_TOOL_NAMES).toEqual([...RADIOCHRON_PORTABLE_TOOL_NAMES, "wifi_history"])
    expect(radiochronPortableToolIds()).toEqual(
      RADIOCHRON_PORTABLE_TOOL_NAMES.map((name) => `radiochron_${name}`),
    )
    expect(radiochronPortableToolIds()).not.toContain("radiochron_wifi_history")
    expect(radiochronWindowsToolIds()).toEqual(["radiochron_wifi_history"])
    expect(radiochronToolIds()).toEqual([...radiochronPortableToolIds(), ...radiochronWindowsToolIds()])
    expect(radiochronToolId("wifi_status")).toBe("radiochron_wifi_status")
    expect(radiochronToolName("radiochron_diagnose_incident")).toBe("diagnose_incident")
    expect(radiochronToolName("radiochron_wifi_history")).toBe("wifi_history")
    expect(radiochronToolName("other_wifi_status")).toBeUndefined()
    expect(radiochronToolName("radiochron_not_a_real_tool")).toBeUndefined()
    expect(isRadiochronTool("radiochron_ble_scan")).toBe(true)
    expect(isRadiochronTool("fixture_fixture_echo")).toBe(false)
  })

  test("default server entry uses npx with the documented package and no daemon", () => {
    const entry = radiochronDefaultServerConfig()
    expect(entry.type).toBe("local")
    expect(entry.command).toEqual(["npx", "-y", "radiochron-mcp"])
    expect(entry.timeout).toBe(60_000)
    expect((entry as any).environment).toBeUndefined()
  })

  test("is enabled by default only in Argus mode and coexists with Twinjar", () => {
    expect(applyArgusRadiochronDefaultMcpServer(undefined, false)).toBeUndefined()

    const enabled = applyArgusRadiochronDefaultMcpServer(undefined, true)!
    expect(enabled[RADIOCHRON_SERVER_NAME]).toEqual(radiochronDefaultServerConfig())

    const disabled = applyArgusRadiochronDefaultMcpServer({ radiochron: { enabled: false } } as any, true)!
    expect(disabled.radiochron).toMatchObject({
      type: "local",
      command: ["npx", "-y", "radiochron-mcp"],
      enabled: false,
    })

    const custom = {
      radiochron: { type: "local", command: ["/custom/radiochron", "mcp"] },
    } as any
    expect(applyArgusRadiochronDefaultMcpServer(custom, true)?.radiochron).toEqual(custom.radiochron)

    const withTwinjar = applyArgusDefaultMcpServers(undefined, true)
    const merged = applyArgusRadiochronDefaultMcpServer(withTwinjar, true)!
    expect(merged[RADIOCHRON_SERVER_NAME]).toEqual(radiochronDefaultServerConfig())
    expect(merged.twinjar).toEqual(twinjarDefaultServerConfig())
  })
})

describe("Radiochron availability classification", () => {
  test("distinguishes not configured, disabled, not installed, unavailable and ready", () => {
    expect(describeRadiochronIntegration({ configured: false }).state).toBe("not_configured")
    expect(describeRadiochronIntegration({ configured: true, status: "disabled" }, prereqOk).state).toBe("disabled")

    const oldNode: RadiochronPrerequisites = {
      node: { ok: false, version: "v16.20.0", requiredMajor: 18 },
      npx: { ok: true, path: "/usr/local/bin/npx" },
    }
    const notInstalled = describeRadiochronIntegration({ configured: true, status: "failed" }, oldNode)
    expect(notInstalled.state).toBe("not_installed")
    expect(notInstalled.ready).toBe(false)
    expect(notInstalled.reason).toContain("older than the required v18")

    const noNpx: RadiochronPrerequisites = {
      node: { ok: true, version: "v24.0.0", requiredMajor: 18 },
      npx: { ok: false, path: null },
    }
    expect(describeRadiochronIntegration({ configured: true, status: "failed" }, noNpx).state).toBe("not_installed")

    const failed = describeRadiochronIntegration(
      { configured: true, status: "failed", error: "spawn npx ENOENT" },
      prereqOk,
    )
    expect(failed.state).toBe("server_unavailable")
    expect(failed.reason).toContain("failed to start or connect")

    const ready = describeRadiochronIntegration({ configured: true, status: "connected" }, prereqOk)
    expect(ready.state).toBe("ready")
    expect(ready.ready).toBe(true)
    expect(ready.expected_tools).toEqual(radiochronPortableToolIds())
    expect(ready.expected_tools).not.toContain("radiochron_wifi_history")
    expect(ready.windows_only_tools).toEqual(radiochronWindowsToolIds())
    expect(ready.next_step).toContain("radiochron_wifi_status")
    expect(ready.capabilities).toEqual({
      wifi_diagnostics: true,
      ble_observation: true,
      active_wireless_attacks: false,
      wpa_cracking: false,
    })
  })

  test("snapshot maps MCP status records without inventing configuration and redacts errors", () => {
    expect(radiochronSnapshotFromMcpStatus(undefined)).toEqual({ configured: false })
    expect(radiochronSnapshotFromMcpStatus({ status: "connected" })).toEqual({
      configured: true,
      status: "connected",
      error: undefined,
    })
    const failed = radiochronSnapshotFromMcpStatus({ status: "failed", error: "Authorization: Bearer secret-token" })
    expect(failed.configured).toBe(true)
    expect(failed.status).toBe("failed")
    expect(failed.error).not.toContain("secret-token")
  })

  test("prerequisite probe reports this environment deterministically", () => {
    resetRadiochronProbeCache()
    const probe = probeRadiochronPrerequisites()
    expect(probe.node.requiredMajor).toBe(18)
    expect(typeof probe.node.ok).toBe("boolean")
    expect(typeof probe.npx.ok).toBe("boolean")
  })
})

describe("Radiochron engagement and target-scope governance", () => {
  test("every tool fails closed without an engagement binding", () => {
    for (const tool of RADIOCHRON_TOOL_NAMES) {
      const decision = validateRadiochronCall({ binding: undefined, tool, args: {} })
      expect(decision.ok).toBe(false)
      if (!decision.ok) expect(decision.error).toContain("no engagement is bound")
    }
  })

  test("local read tools need only the binding and do not synthesize targets", () => {
    const read = validateRadiochronCall({ binding, tool: "wifi_status", args: {} })
    expect(read.ok).toBe(true)
    if (read.ok) {
      expect(read.context).toMatchObject({ action: "read", targets: [], evidence: false, engagementId: "ENG-test-1" })
    }
    const networks = validateRadiochronCall({ binding, tool: "wifi_networks", args: {} })
    expect(networks.ok).toBe(true)
    if (networks.ok) expect(networks.context.evidence).toBe(true)
    const ble = validateRadiochronCall({ binding, tool: "ble_scan", args: {} })
    expect(ble.ok).toBe(true)
    if (ble.ok) expect(ble.context.evidence).toBe(true)
  })

  test("local-state tools are classified separately and never claim evidence", () => {
    for (const tool of ["chronicle_start", "chronicle_stop", "ble_tracker_reset", "ble_observe"] as const) {
      const decision = validateRadiochronCall({ binding, tool, args: {} })
      expect(decision.ok).toBe(true)
      if (decision.ok) {
        expect(decision.context.action).toBe("state")
        expect(decision.context.evidence).toBe(false)
        expect(decision.context.targets).toEqual([])
      }
    }
  })

  test("target-capable diagnostics stay local without arguments and require scope with arguments", () => {
    const local = validateRadiochronCall({ binding, tool: "diagnose_incident", args: {} })
    expect(local.ok).toBe(true)
    if (local.ok) {
      expect(local.context.action).toBe("read")
      expect(local.context.targets).toEqual([])
      expect(local.context.evidence).toBe(true)
    }

    withScope({ ARGUS_SCOPE_MODE: "allowlist", ARGUS_ALLOWED_TARGETS: "app.example.com" }, () => {
      const allowed = validateRadiochronCall({
        binding,
        tool: "connectivity_diagnose",
        args: { dns_name: "app.example.com", tcp_target: "app.example.com:443" },
      })
      expect(allowed.ok).toBe(true)
      if (allowed.ok) {
        expect(allowed.context.action).toBe("network")
        expect(allowed.context.targetArgs).toEqual(["dns_name", "tcp_target"])
        expect(allowed.context.targets).toEqual(["https://app.example.com", "https://app.example.com:443"])
        expect(allowed.context.evidence).toBe(true)
      }

      const portal = validateRadiochronCall({
        binding,
        tool: "diagnose_incident",
        args: { captive_portal_url: "https://app.example.com/portal" },
      })
      expect(portal.ok).toBe(true)

      const otherHost = validateRadiochronCall({
        binding,
        tool: "connectivity_diagnose",
        args: { dns_name: "other.example" },
      })
      expect(otherHost.ok).toBe(false)
      if (!otherHost.ok) expect(otherHost.error).toContain("does not match engagement")

      const httpBinding: EngagementBinding = { ...binding, target: "http://app.example.com" }
      const httpTarget = validateRadiochronCall({
        binding: httpBinding,
        tool: "connectivity_diagnose",
        args: { tcp_target: "app.example.com:80" },
      })
      expect(httpTarget.ok).toBe(true)
      if (httpTarget.ok) expect(httpTarget.context.targets[0]).toBe("http://app.example.com:80")

      const otherBound: EngagementBinding = { ...binding, target: "https://other.example" }
      const outOfScope = validateRadiochronCall({
        binding: otherBound,
        tool: "diagnose_incident",
        args: { tls_target: "other.example:443" },
      })
      expect(outOfScope.ok).toBe(false)
      if (!outOfScope.ok) expect(outOfScope.error).toContain("outside the engagement scope")
    })

    withScope({ ARGUS_SCOPE_MODE: "warn" }, () => {
      const noAllowlist = validateRadiochronCall({
        binding,
        tool: "connectivity_diagnose",
        args: { internet_target: "app.example.com" },
      })
      expect(noAllowlist.ok).toBe(false)
      if (!noAllowlist.ok) expect(noAllowlist.error).toContain("no explicit allowlist scope is active")
    })
  })

  test("malformed targets and loopback destinations are refused before the MCP call", () => {
    withScope({ ARGUS_SCOPE_MODE: "allowlist", ARGUS_ALLOWED_TARGETS: "app.example.com,127.0.0.1" }, () => {
      const badScheme = validateRadiochronCall({
        binding,
        tool: "connectivity_diagnose",
        args: { captive_portal_url: "ftp://app.example.com/portal" },
      })
      expect(badScheme.ok).toBe(false)
      if (!badScheme.ok) expect(badScheme.error).toContain("captive_portal_url")

      const badDns = validateRadiochronCall({
        binding,
        tool: "connectivity_diagnose",
        args: { dns_name: "https://app.example.com/path" },
      })
      expect(badDns.ok).toBe(false)
      if (!badDns.ok) expect(badDns.error).toContain("dns_name")

      const badType = validateRadiochronCall({
        binding,
        tool: "connectivity_diagnose",
        args: { tcp_target: 1234 },
      })
      expect(badType.ok).toBe(false)

      const empty = validateRadiochronCall({
        binding,
        tool: "connectivity_diagnose",
        args: { tls_target: "   " },
      })
      expect(empty.ok).toBe(false)

      const loopbackBinding: EngagementBinding = { ...binding, target: "https://127.0.0.1" }
      const loopback = validateRadiochronCall({
        binding: loopbackBinding,
        tool: "connectivity_diagnose",
        args: { tcp_target: "127.0.0.1:443" },
      })
      expect(loopback.ok).toBe(false)
      if (!loopback.ok) expect(loopback.error).toContain("loopback")
    })
  })

  test("unknown tool names are refused even with a binding", () => {
    const decision = validateRadiochronCall({
      binding,
      tool: "not_a_tool" as any,
      args: {},
    })
    expect(decision.ok).toBe(false)
    if (!decision.ok) expect(decision.error).toContain("not a registered RadioChron tool")
  })
})

describe("Radiochron evidence capture", () => {
  let baseDir = ""
  afterEach(() => {
    if (baseDir) rmSync(baseDir, { recursive: true, force: true })
    baseDir = ""
  })

  test("persists a redacted observed-evidence log with provenance and target metadata", async () => {
    baseDir = mkdtempSync(join(tmpdir(), "argus-radiochron-evidence-"))
    const collector = new EvidenceCollector(baseDir)
    const output = [
      "SSID: CorpNet",
      "BSSID: aa:bb:cc:dd:ee:ff",
      "signal: -48 dBm",
      "Authorization: Bearer SUPERSECRETTOKEN123",
      "token=SUPERSECRETQUERYTOKEN",
      '{"note":"x","password":"hunter2","token":"SUPERSECRETJSONTOKEN"}',
      "TCP app.example.com:443 reachable in 12 ms",
    ].join("\n")

    await withScopeAsync({ ARGUS_SCOPE_MODE: "allowlist", ARGUS_ALLOWED_TARGETS: "app.example.com" }, async () => {
      const decision = validateRadiochronCall({
        binding,
        tool: "connectivity_diagnose",
        args: { tcp_target: "app.example.com:443", timeout_ms: 1500 },
      })
      expect(decision.ok).toBe(true)
      if (!decision.ok) return
      const captured = await captureRadiochronObservation({
        engagementId: binding.engagementId,
        agent: "verifier",
        sessionID: "ses_example",
        tool: "connectivity_diagnose",
        args: decision.args,
        context: decision.context,
        output,
        collector,
        evidenceBaseDir: baseDir,
      })
      expect(captured.ok).toBe(true)
      expect(captured.packageId).toBeTruthy()
      expect(captured.manifestPath && existsSync(captured.manifestPath)).toBe(true)
      const manifest = JSON.parse(readFileSync(captured.manifestPath!, "utf8"))
      expect(manifest.engagement_id).toBe(binding.engagementId)
      expect(manifest.source_tool).toBe("radiochron")
      expect(manifest.target_url).toBe("https://app.example.com:443")
      expect(manifest.phase).toBe("verify")
      expect(manifest.parent_finding_id).toBeUndefined()

      const artifactPath = join(baseDir, binding.engagementId, "artifacts", captured.packageId!, captured.artifactPath!)
      const body = readFileSync(artifactPath, "utf8")
      expect(body).not.toContain("SUPERSECRETTOKEN123")
      expect(body).not.toContain("SUPERSECRETQUERYTOKEN")
      expect(body).not.toContain("SUPERSECRETJSONTOKEN")
      expect(body).not.toContain("hunter2")
      expect(body).toContain("CorpNet")
      const observation = JSON.parse(body)
      expect(observation.kind).toBe("radiochron_observation")
      expect(observation.source_tool).toBe("radiochron")
      expect(observation.radiochron_tool).toBe("radiochron_connectivity_diagnose")
      expect(observation.verification_status).toBe("observed")
      expect(observation.engagement_id).toBe(binding.engagementId)
      expect(observation.target_endpoints).toEqual(["https://app.example.com:443"])
      expect(observation.target_arguments).toEqual(["tcp_target"])
      expect(observation.arguments_summary.tcp_target).toBe("app.example.com:443")
      expect(observation.arguments_summary.timeout_ms).toBe(1500)
      expect(observation.timestamp).toBeTruthy()
      expect(observation.note).toContain("does not capture handshakes")
      expect(observation.verification_status).not.toBe("verified")
    })
  })

  test("argument summaries keep nested payloads out and redact secret-looking strings", () => {
    const summary = radiochronArgumentsSummary({
      advertisement: { token: "RAWSECRET", payload: "AAAA" },
      observation: { rssi: -60 },
      device: "Authorization: Bearer RAWSECRET2",
      duration_ms: 1000,
    })
    expect(summary.advertisement).toEqual({ type: "object", keys: ["payload", "token"] })
    expect(summary.observation).toEqual({ type: "object", keys: ["rssi"] })
    expect(String(summary.device)).not.toContain("RAWSECRET2")
    expect(summary.duration_ms).toBe(1000)

    const observation = buildRadiochronObservation({
      engagementId: binding.engagementId,
      agent: "attacker",
      tool: "ble_scan",
      args: { duration_ms: 1000, sensor_id: "sensor-1" },
      context: {
        action: "read",
        binding,
        engagementId: binding.engagementId,
        engagementTarget: binding.target,
        targets: [],
        evidence: true,
        targetArgs: [],
      },
      output: "BLE device aa:bb:cc:dd:ee:ff RSSI -55 token=HIDDEN123",
    })
    expect(observation.kind).toBe("radiochron_observation")
    expect(observation.action).toBe("read")
    expect(observation.target_endpoints).toEqual([])
    expect((observation.arguments_summary as any).sensor_id).toBe("sensor-1")
    expect(String(observation.observation)).not.toContain("HIDDEN123")
    expect(observation.verification_status).toBe("observed")
  })
})
