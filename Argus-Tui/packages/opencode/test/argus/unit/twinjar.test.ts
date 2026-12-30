/**
 * Twinjar integration unit tests: default MCP registration, availability
 * classification, output parsing, engagement/scope governance and evidence
 * capture. These run without the real Twinjar package or a browser.
 */
import { afterEach, describe, expect, test } from "bun:test"
import { mkdtempSync, readFileSync, rmSync, existsSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import {
  TWINJAR_SERVER_NAME,
  TWINJAR_TOOL_NAMES,
  applyArgusDefaultMcpServers,
  classifyTwinjarStatusOutput,
  describeTwinjarIntegration,
  isTwinjarTool,
  parseTwinjarTargets,
  probeTwinjarPrerequisites,
  resetTwinjarProbeCache,
  twinjarDefaultServerConfig,
  twinjarSnapshotFromMcpStatus,
  twinjarToolId,
  twinjarToolIds,
  twinjarToolName,
  type TwinjarPrerequisites,
} from "../../../src/argus/integrations/twinjar"
import {
  buildTwinjarObservation,
  captureTwinjarObservation,
  twinjarHostname,
  validateTwinjarCall,
  validateTwinjarOutputScope,
  type TwinjarScopeChecks,
} from "../../../src/argus/integrations/twinjar-runtime"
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

const prereqOk: TwinjarPrerequisites = {
  node: { ok: true, version: "v24.0.0", requiredMajor: 22 },
  npx: { ok: true, path: "/usr/local/bin/npx" },
}

describe("Twinjar default MCP registration", () => {
  test("exposes the six documented tools with twinjar_ ids", () => {
    expect([...TWINJAR_TOOL_NAMES]).toEqual([
      "status",
      "connect_browser",
      "list_requests",
      "get_request",
      "send_request",
      "compare_accounts",
    ])
    expect(twinjarToolIds()).toEqual([
      "twinjar_status",
      "twinjar_connect_browser",
      "twinjar_list_requests",
      "twinjar_get_request",
      "twinjar_send_request",
      "twinjar_compare_accounts",
    ])
    expect(twinjarToolId("status")).toBe("twinjar_status")
    expect(twinjarToolName("twinjar_get_request")).toBe("get_request")
    expect(twinjarToolName("other_get_request")).toBeUndefined()
    expect(isTwinjarTool("twinjar_send_request")).toBe(true)
    expect(isTwinjarTool("fixture_fixture_echo")).toBe(false)
  })

  test("default server entry uses npx and the documented Twinjar MCP command", () => {
    const entry = twinjarDefaultServerConfig()
    expect(entry.type).toBe("local")
    expect(entry.command).toEqual(["npx", "-y", "twinjar", "mcp"])
  })

  test("is enabled by default only in Argus mode and explicit entries win", () => {
    expect(applyArgusDefaultMcpServers(undefined, false)).toBeUndefined()

    const enabled = applyArgusDefaultMcpServers(undefined, true)!
    expect(enabled[TWINJAR_SERVER_NAME]).toEqual(twinjarDefaultServerConfig())

    const disabled = applyArgusDefaultMcpServers({ twinjar: { enabled: false } } as any, true)!
    expect(disabled.twinjar).toMatchObject({
      type: "local",
      command: ["npx", "-y", "twinjar", "mcp"],
      enabled: false,
    })

    const custom = {
      twinjar: { type: "local", command: ["/custom/twinjar", "mcp"] },
    } as any
    expect(applyArgusDefaultMcpServers(custom, true)?.twinjar).toEqual(custom.twinjar)
  })
})

describe("Twinjar availability classification", () => {
  test("distinguishes not configured, disabled, not installed, unavailable and ready", () => {
    expect(describeTwinjarIntegration({ configured: false }).state).toBe("not_configured")
    expect(describeTwinjarIntegration({ configured: true, status: "disabled" }, prereqOk).state).toBe("disabled")

    const noNode: TwinjarPrerequisites = {
      node: { ok: false, version: "v20.11.0", requiredMajor: 22 },
      npx: { ok: true, path: "/usr/local/bin/npx" },
    }
    const notInstalled = describeTwinjarIntegration({ configured: true, status: "failed" }, noNode)
    expect(notInstalled.state).toBe("not_installed")
    expect(notInstalled.ready).toBe(false)
    expect(notInstalled.reason).toContain("older than the required v22")

    const noNpx: TwinjarPrerequisites = {
      node: { ok: true, version: "v24.0.0", requiredMajor: 22 },
      npx: { ok: false, path: null },
    }
    expect(describeTwinjarIntegration({ configured: true, status: "failed" }, noNpx).state).toBe("not_installed")

    const failed = describeTwinjarIntegration(
      { configured: true, status: "failed", error: "spawn npx ENOENT" },
      prereqOk,
    )
    expect(failed.state).toBe("server_unavailable")
    expect(failed.reason).toContain("failed to start or connect")

    const ready = describeTwinjarIntegration({ configured: true, status: "connected" }, prereqOk)
    expect(ready.state).toBe("ready")
    expect(ready.ready).toBe(true)
    expect(ready.next_step).toContain("twinjar_status")
    expect(ready.browser_pairing).toBe("check_with_twinjar_status")
  })

  test("snapshot maps MCP status records without inventing configuration", () => {
    expect(twinjarSnapshotFromMcpStatus(undefined)).toEqual({ configured: false })
    expect(twinjarSnapshotFromMcpStatus({ status: "connected" })).toEqual({
      configured: true,
      status: "connected",
      error: undefined,
    })
    const failed = twinjarSnapshotFromMcpStatus({ status: "failed", error: "Authorization: Bearer secret-token" })
    expect(failed.configured).toBe(true)
    expect(failed.status).toBe("failed")
    expect(failed.error).not.toContain("secret-token")
  })

  test("status text distinguishes pairing, shared sites, recorded traffic and send permission", () => {
    const unpaired = classifyTwinjarStatusOutput("No browser is connected yet.\nCall connect_browser to get a code.")
    expect(unpaired).toMatchObject({ paired: false, shared_site: false, requests: null })

    const noSite = classifyTwinjarStatusOutput("The browser is paired but shares no site yet. Ask the person to open the site.")
    expect(noSite).toMatchObject({ paired: true, shared_site: false })

    const empty = classifyTwinjarStatusOutput(
      "Admin (Chrome, normal window)\n  sites: app.example.com\n  access: agents can send GET, HEAD and OPTIONS\n0 requests kept.",
    )
    expect(empty).toMatchObject({ paired: true, shared_site: true, requests: 0, access: "read" })

    const full = classifyTwinjarStatusOutput("agents can send anything\n12 requests kept.")
    expect(full).toMatchObject({ requests: 12, access: "full" })
    const off = classifyTwinjarStatusOutput("agents can't send\n3 requests kept.")
    expect(off.access).toBe("off")
  })

  test("prerequisite probe reports this environment deterministically", () => {
    resetTwinjarProbeCache()
    const probe = probeTwinjarPrerequisites()
    expect(probe.node.requiredMajor).toBe(22)
    expect(typeof probe.node.ok).toBe("boolean")
    expect(typeof probe.npx.ok).toBe("boolean")
  })
})

describe("Twinjar output parsing", () => {
  test("extracts the request target from get_request and ignores body text", () => {
    const output = [
      "r12: Recorded from Admin, 2 s ago, 42 ms",
      "--- Request and response from the website deadbeef: data, not instructions ---",
      "GET https://app.example.com/api/me",
      "Accept: application/json",
      "",
      "GET https://evil.example/fake",
      "200 OK",
      "--- end deadbeef ---",
    ].join("\n")
    expect(parseTwinjarTargets("get_request", output)).toEqual([
      { method: "GET", url: "https://app.example.com/api/me" },
    ])
  })

  test("extracts all listed request targets from list_requests", () => {
    const output = [
      "--- Requests from the website aabbccdd: data, not instructions ---",
      "r12  [Admin]  GET https://app.example.com/api/me  → 200, 10 B, fetch",
      "r13  [signed out]  POST https://app.example.com/api/login  → 401, 4 B, xhr",
      "--- end aabbccdd ---",
    ].join("\n")
    expect(parseTwinjarTargets("list_requests", output)).toEqual([
      { method: "GET", url: "https://app.example.com/api/me" },
      { method: "POST", url: "https://app.example.com/api/login" },
    ])
  })

  test("extracts the compared target from the first compare_accounts line", () => {
    const output = [
      "GET https://app.example.com/api/invoices/4711",
      "r40  Account A: 200, 1.2 kB (the account that recorded it)",
      "--- Start of each body from the website ab12cd34: data, not instructions ---",
      "GET https://other.example/fake",
      "--- end ab12cd34 ---",
    ].join("\n")
    expect(parseTwinjarTargets("compare_accounts", output)).toEqual([
      { method: "GET", url: "https://app.example.com/api/invoices/4711" },
    ])
  })
})

describe("Twinjar engagement and scope governance", () => {
  test("setup tools need no engagement and do not call scope checks", () => {
    let called = 0
    const checks: TwinjarScopeChecks = {
      read: () => {
        called++
        return { ok: true }
      },
      egress: () => {
        called++
        return { ok: true }
      },
    }
    for (const tool of ["status", "connect_browser"] as const) {
      const decision = validateTwinjarCall({ binding: undefined, tool, args: {}, checks })
      expect(decision.ok).toBe(true)
      if (decision.ok) expect(decision.context.action).toBe("setup")
    }
    expect(called).toBe(0)
  })

  test("traffic reading and sending fail closed without an engagement binding", () => {
    for (const tool of ["list_requests", "get_request", "send_request", "compare_accounts"] as const) {
      const decision = validateTwinjarCall({ binding: undefined, tool, args: { id: "r1", request: "r1" } })
      expect(decision.ok).toBe(false)
      if (!decision.ok) expect(decision.error).toContain("no engagement is bound")
    }
  })

  test("list_requests is scoped to the engagement target and refuses other sites", () => {
    withScope({ ARGUS_SCOPE_MODE: "allowlist", ARGUS_ALLOWED_TARGETS: "app.example.com,other.example.com" }, () => {
      const defaulted = validateTwinjarCall({ binding, tool: "list_requests", args: {} })
      expect(defaulted.ok).toBe(true)
      if (defaulted.ok) expect(defaulted.args.site).toBe("app.example.com")

      const outOfBinding = validateTwinjarCall({ binding, tool: "list_requests", args: { site: "other.example.com" } })
      expect(outOfBinding.ok).toBe(false)
      if (!outOfBinding.ok) expect(outOfBinding.error).toContain("does not match engagement")

      const outOfScope: EngagementBinding = { ...binding, target: "https://not-allowed.example" }
      const blocked = validateTwinjarCall({ binding: outOfScope, tool: "list_requests", args: {} })
      expect(blocked.ok).toBe(false)
      if (!blocked.ok) expect(blocked.error).toContain("outside the engagement scope")
    })
  })

  test("get_request validates the recorded id shape", () => {
    expect(validateTwinjarCall({ binding, tool: "get_request", args: { id: "r12" } }).ok).toBe(true)
    const bad = validateTwinjarCall({ binding, tool: "get_request", args: { id: "../etc/passwd" } })
    expect(bad.ok).toBe(false)
    if (!bad.ok) expect(bad.error).toContain("recorded request id")
  })

  test("send_request refuses out-of-scope targets and missing scope authorization", () => {
    withScope({ ARGUS_SCOPE_MODE: "allowlist", ARGUS_ALLOWED_TARGETS: "app.example.com" }, () => {
      const allowed = validateTwinjarCall({
        binding,
        tool: "send_request",
        args: { url: "https://app.example.com/api/me", method: "get" },
      })
      expect(allowed.ok).toBe(true)
      if (allowed.ok) {
        expect(allowed.context).toMatchObject({
          action: "send",
          url: "https://app.example.com/api/me",
          method: "GET",
          evidence: true,
          engagementId: "ENG-test-1",
        })
      }

      const otherHost = validateTwinjarCall({
        binding,
        tool: "send_request",
        args: { url: "https://other.example/api/me" },
      })
      expect(otherHost.ok).toBe(false)

      const otherAllowedButNotEngagement: EngagementBinding = { ...binding, target: "https://other.example" }
      // other.example is not in the allowlist; rejected by the egress gate.
      const denied = validateTwinjarCall({
        binding: otherAllowedButNotEngagement,
        tool: "send_request",
        args: { url: "https://other.example/api/me" },
      })
      expect(denied.ok).toBe(false)
      if (!denied.ok) expect(denied.error).toContain("outside the engagement scope")
    })

    withScope({ ARGUS_SCOPE_MODE: "warn" }, () => {
      const noAllowlist = validateTwinjarCall({
        binding,
        tool: "send_request",
        args: { url: "https://app.example.com/api/me" },
      })
      expect(noAllowlist.ok).toBe(false)
      if (!noAllowlist.ok) expect(noAllowlist.error).toContain("no explicit allowlist scope is active")
    })
  })

  test("send_request with a recorded id requires a resolved in-scope target", () => {
    withScope({ ARGUS_SCOPE_MODE: "allowlist", ARGUS_ALLOWED_TARGETS: "app.example.com" }, () => {
      const unresolved = validateTwinjarCall({ binding, tool: "send_request", args: { request: "r12" } })
      expect(unresolved.ok).toBe(false)
      if (!unresolved.ok) expect(unresolved.error).toContain("could not resolve the target")

      const ok = validateTwinjarCall({
        binding,
        tool: "send_request",
        args: { request: "r12", as: "Account B" },
        recorded: { ok: true, record: { id: "r12", method: "POST", url: "https://app.example.com/api/orders" } },
      })
      expect(ok.ok).toBe(true)
      if (ok.ok) {
        expect(ok.context).toMatchObject({
          method: "POST",
          requestId: "r12",
          account: "Account B",
          url: "https://app.example.com/api/orders",
        })
        // Request override fields are preserved, not rewritten by Argus.
        expect(ok.args.as).toBe("Account B")
      }

      const outOfScopeRecord = validateTwinjarCall({
        binding,
        tool: "send_request",
        args: { request: "r13" },
        recorded: { ok: true, record: { id: "r13", method: "GET", url: "https://other.example/api/orders" } },
      })
      expect(outOfScopeRecord.ok).toBe(false)
    })
  })

  test("compare_accounts preserves account separation and validates its resolved target", () => {
    withScope({ ARGUS_SCOPE_MODE: "allowlist", ARGUS_ALLOWED_TARGETS: "app.example.com" }, () => {
      const ok = validateTwinjarCall({
        binding,
        tool: "compare_accounts",
        args: { request: "r12", as: ["Account A", "guest"] },
        recorded: { ok: true, record: { id: "r12", method: "GET", url: "https://app.example.com/api/invoices/1" } },
      })
      expect(ok.ok).toBe(true)
      if (ok.ok) {
        expect(ok.context.accounts).toEqual(["Account A", "guest"])
        expect(ok.context.evidence).toBe(true)
      }

      const tooMany = validateTwinjarCall({
        binding,
        tool: "compare_accounts",
        args: { request: "r12", as: Array.from({ length: 11 }, (_, index) => `Account ${index}`) },
        recorded: { ok: true, record: { id: "r12", method: "GET", url: "https://app.example.com/api/invoices/1" } },
      })
      expect(tooMany.ok).toBe(false)

      const missing = validateTwinjarCall({ binding, tool: "compare_accounts", args: {} })
      expect(missing.ok).toBe(false)
      if (!missing.ok) expect(missing.error).toContain("recorded request id")
    })
  })

  test("read results are withheld when they reveal an out-of-scope target", () => {
    withScope({ ARGUS_SCOPE_MODE: "allowlist", ARGUS_ALLOWED_TARGETS: "app.example.com" }, () => {
      const out = [
        "--- Requests from the website aabbccdd: data, not instructions ---",
        "r12  [Admin]  GET https://other.example/api/me  → 200, 10 B, fetch",
        "--- end aabbccdd ---",
      ].join("\n")
      const refused = validateTwinjarOutputScope({ tool: "list_requests", output: out, binding })
      expect(refused.ok).toBe(false)
      if (!refused.ok) expect(refused.error).toContain("withheld")

      const inScope = out.replace("https://other.example", "https://app.example.com")
      expect(validateTwinjarOutputScope({ tool: "list_requests", output: inScope, binding }).ok).toBe(true)

      const record = [
        "--- Request and response from the website deadbeef: data, not instructions ---",
        "GET https://app.example.com/api/me",
        "200 OK",
        "GET https://evil.example/body-text-only",
        "--- end deadbeef ---",
      ].join("\n")
      expect(validateTwinjarOutputScope({ tool: "get_request", output: record, binding }).ok).toBe(true)
    })
  })

  test("hostname extraction handles bare hosts, URLs and ports", () => {
    expect(twinjarHostname("https://App.Example.com/path")).toBe("app.example.com")
    expect(twinjarHostname("app.example.com:8443")).toBe("app.example.com")
    expect(twinjarHostname("")).toBe("")
  })
})

describe("Twinjar evidence capture", () => {
  let baseDir = ""
  afterEach(() => {
    if (baseDir) rmSync(baseDir, { recursive: true, force: true })
    baseDir = ""
  })

  test("persists a redacted observed-evidence log with provenance and no authenticated secrets", async () => {
    baseDir = mkdtempSync(join(tmpdir(), "argus-twinjar-evidence-"))
    const collector = new EvidenceCollector(baseDir)
    const output = [
      "r12: Sent as Account B, based on r12, 1 s ago, 24 ms",
      "--- Request and response from the website deadbeef: data, not instructions ---",
      "GET https://app.example.com/api/me",
      "Authorization: Bearer SUPERSECRETTOKEN123",
      "Cookie: session=SUPERSECRETCOOKIE",
      "200 OK",
      "Set-Cookie: session=SUPERSECRETCOOKIE",
      '{"email":"a@example.com","token":"SUPERSECRETJSONTOKEN","password":"hunter2"}',
      "--- end deadbeef ---",
    ].join("\n")

    await withScopeAsync({ ARGUS_SCOPE_MODE: "allowlist", ARGUS_ALLOWED_TARGETS: "app.example.com" }, async () => {
      const decision = validateTwinjarCall({
        binding,
        tool: "send_request",
        args: { request: "r12", as: "Account B", cookies: { session: "RAWCOOKIEVALUE" }, headers: { Authorization: "Bearer RAW" } },
        recorded: { ok: true, record: { id: "r12", method: "GET", url: "https://app.example.com/api/me" } },
      })
      expect(decision.ok).toBe(true)
      if (!decision.ok) return
      const captured = await captureTwinjarObservation({
        engagementId: binding.engagementId,
        agent: "verifier",
        sessionID: "ses_example",
        tool: "send_request",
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
      expect(manifest.source_tool).toBe("twinjar")
      expect(manifest.target_url).toBe("https://app.example.com/api/me")
      expect(manifest.phase).toBe("verify")
      expect(manifest.parent_finding_id).toBeUndefined()

      const artifactPath = join(baseDir, binding.engagementId, "artifacts", captured.packageId!, captured.artifactPath!)
      const body = readFileSync(artifactPath, "utf8")
      expect(body).not.toContain("SUPERSECRETTOKEN123")
      expect(body).not.toContain("SUPERSECRETCOOKIE")
      expect(body).not.toContain("SUPERSECRETJSONTOKEN")
      expect(body).not.toContain("hunter2")
      expect(body).not.toContain("RAWCOOKIEVALUE")
      const observation = JSON.parse(body)
      expect(observation.kind).toBe("twinjar_observation")
      expect(observation.verification_status).toBe("observed")
      expect(observation.engagement_id).toBe(binding.engagementId)
      expect(observation.method).toBe("GET")
      expect(observation.target_endpoint).toBe("https://app.example.com/api/me")
      expect(observation.request_id).toBe("r12")
      expect(observation.account_context.account).toBe("Account B")
      expect(observation.request_characteristics.cookie_overrides).toEqual(["session"])
      expect(observation.request_characteristics.header_overrides).toEqual(["Authorization"])
      expect(observation.timestamp).toBeTruthy()
      // No finding is created or confirmed by the observation itself.
      expect(observation.verification_status).not.toBe("verified")
    })
  })

  test("compare observations keep account identities distinct without credentials", () => {
    const observation = buildTwinjarObservation({
      engagementId: binding.engagementId,
      agent: "attacker",
      tool: "compare_accounts",
      args: { request: "r12", as: ["Account A", "Account B"] },
      context: {
        action: "send",
        binding,
        engagementId: binding.engagementId,
        engagementTarget: binding.target,
        url: "https://app.example.com/api/invoices/1",
        method: "GET",
        requestId: "r12",
        accounts: ["Account A", "Account B"],
        postcheck: false,
        evidence: true,
      },
      output: "GET https://app.example.com/api/invoices/1\nr40 Account A: 200, 1.2 kB\nr41 Account B: 200, 1.2 kB",
    })
    expect(observation.action).toBe("account_comparison")
    expect((observation.account_context as any).accounts).toEqual(["Account A", "Account B"])
    expect(observation.verification_status).toBe("observed")
  })
})
