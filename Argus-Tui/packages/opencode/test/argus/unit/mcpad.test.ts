/**
 * mcpAD integration unit tests: default MCP registration, availability
 * classification, engagement governance and evidence capture. Runs without an
 * AD server or the real package.
 */
import { afterEach, describe, expect, test } from "bun:test"
import { existsSync, mkdtempSync, readFileSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import {
  MCPAD_OPTIONAL_WRITE_TOOL_NAMES,
  MCPAD_SERVER_NAME,
  MCPAD_TOOL_NAMES,
  MCPAD_TOOL_NAMES_ALL,
  applyArgusMcpadDefaultMcpServer,
  describeMcpadIntegration,
  isMcpadTool,
  mcpadDefaultServerConfig,
  mcpadSnapshotFromMcpStatus,
  mcpadToolId,
  mcpadToolName,
  resetMcpadProbeCache,
  type McpadPrerequisites,
  type McpadToolName,
} from "../../../src/argus/integrations/mcpad"
import {
  MCPAD_TARGET_ENV,
  buildMcpadObservation,
  captureMcpadObservation,
  resolveMcpadAdTarget,
  validateMcpadCall,
  type McpadScopeLookup,
} from "../../../src/argus/integrations/mcpad-runtime"
import { EvidenceCollector } from "../../../src/argus/evidence/collector"
import type { EngagementBinding } from "../../../src/argus/engagement/session-binding"

const binding: EngagementBinding = {
  engagementId: "ENG-mcpad-1",
  target: "https://app.example.com",
  boundAt: 0,
  source: "freeform",
}

const AD_ENV_KEYS = [MCPAD_TARGET_ENV, "MSAD_HOST", "MSAD_DOMAIN", "MSAD_BASE"] as const

function withAdEnv<T>(
  env: Partial<Record<(typeof AD_ENV_KEYS)[number], string>>,
  fn: () => T,
): T {
  const saved = Object.fromEntries(AD_ENV_KEYS.map((key) => [key, process.env[key]])) as Record<
    string,
    string | undefined
  >
  for (const key of AD_ENV_KEYS) delete process.env[key]
  for (const [key, value] of Object.entries(env)) {
    if (value !== undefined) process.env[key] = value
  }
  resetMcpadProbeCache()
  try {
    return fn()
  } finally {
    for (const key of AD_ENV_KEYS) {
      if (saved[key] === undefined) delete process.env[key]
      else process.env[key] = saved[key]
    }
    resetMcpadProbeCache()
  }
}

const inScopeEnv = { [MCPAD_TARGET_ENV]: "app.example.com" }

const prereqOk: McpadPrerequisites = {
  uv: { ok: true, version: "uv 0.11.6" },
  uvx: { ok: true, path: "/usr/local/bin/uvx" },
  ad_config: { ok: true, source: "msad.toml" },
}

describe("mcpAD default MCP registration", () => {
  test("exposes the 81 read-only tools and the 3 optional write tools", () => {
    expect(MCPAD_TOOL_NAMES).toHaveLength(81)
    expect(new Set(MCPAD_TOOL_NAMES).size).toBe(81)
    expect(MCPAD_OPTIONAL_WRITE_TOOL_NAMES).toEqual([
      "add_group_member",
      "remove_group_member",
      "unlock_account",
    ])
    expect(MCPAD_TOOL_NAMES_ALL).toHaveLength(84)
    expect(MCPAD_TOOL_NAMES).toContain("find_computers_by_os")
    expect(MCPAD_TOOL_NAMES).toContain("list_dns_zones")
    expect(MCPAD_TOOL_NAMES).toContain("find_users")
    expect(MCPAD_TOOL_NAMES).toContain("first_look")
    expect(MCPAD_TOOL_NAMES).toContain("health")
    expect(mcpadToolId("health")).toBe("mcpad_health")
    expect(mcpadToolName("mcpad_find_users")).toBe("find_users")
    expect(mcpadToolName("mcpad_not_a_real_tool")).toBeUndefined()
    expect(isMcpadTool("mcpad_health")).toBe(true)
    expect(isMcpadTool("other_health")).toBe(false)
  })

  test("default server entry runs the pinned PyPI package read-only with no write opt-in", () => {
    const entry = mcpadDefaultServerConfig()
    expect(entry.type).toBe("local")
    expect(entry.command).toEqual(["uvx", "--from", "mcpad==0.10.0", "mcpad"])
    expect(entry.timeout).toBe(300_000)
    expect((entry as any).environment).toBeUndefined()
  })

  test("is enabled by default only in Argus mode and honors disable/custom entries", () => {
    expect(applyArgusMcpadDefaultMcpServer(undefined, false)).toBeUndefined()

    const enabled = applyArgusMcpadDefaultMcpServer(undefined, true)!
    expect(enabled[MCPAD_SERVER_NAME]).toEqual(mcpadDefaultServerConfig())

    const disabled = applyArgusMcpadDefaultMcpServer({ mcpad: { enabled: false } } as any, true)!
    expect(disabled.mcpad).toMatchObject({
      type: "local",
      command: ["uvx", "--from", "mcpad==0.10.0", "mcpad"],
      enabled: false,
    })

    const custom = { mcpad: { type: "local", command: ["/custom/mcpad", "--readonly"] } } as any
    expect(applyArgusMcpadDefaultMcpServer(custom, true)?.mcpad).toEqual(custom.mcpad)
  })
})

describe("mcpAD availability classification", () => {
  test("distinguishes not configured, disabled, not installed, unavailable and ready", () => {
    expect(describeMcpadIntegration({ configured: false }).state).toBe("not_configured")
    expect(describeMcpadIntegration({ configured: true, status: "disabled" }, prereqOk).state).toBe("disabled")

    const noUv: McpadPrerequisites = {
      ...prereqOk,
      uv: { ok: false, version: null },
      uvx: { ok: false, path: null },
    }
    const notInstalled = describeMcpadIntegration({ configured: true, status: "failed" }, noUv)
    expect(notInstalled.state).toBe("not_installed")
    expect(notInstalled.ready).toBe(false)
    expect(notInstalled.reason).toContain("uv was not found on PATH")

    const failed = describeMcpadIntegration(
      { configured: true, status: "failed", error: "Authorization: Bearer top-secret" },
      prereqOk,
    )
    expect(failed.state).toBe("server_unavailable")
    expect(failed.reason).toContain("failed to start or connect")
    expect(failed.reason).not.toContain("top-secret")

    const ready = describeMcpadIntegration({ configured: true, status: "connected" }, prereqOk)
    expect(ready.state).toBe("ready")
    expect(ready.ready).toBe(true)
    expect(ready.expected_tools).toHaveLength(81)
    expect(ready.optional_write_tools).toHaveLength(3)
    expect(ready.next_step).toContain("mcpad_health")
    expect(ready.capabilities).toEqual({
      active_directory_read_only: true,
      audit_tools: true,
      write_tools_default_disabled: true,
      writes_require_server_opt_in: true,
    })

    const noAdConfig = describeMcpadIntegration(
      { configured: true, status: "connected" },
      { ...prereqOk, ad_config: { ok: false, source: "missing" } },
    )
    expect(noAdConfig.state).toBe("ready")
    expect(noAdConfig.next_step).toContain("~/.msad.toml")
  })

  test("snapshot maps MCP status records and redacts error secrets", () => {
    expect(mcpadSnapshotFromMcpStatus(undefined)).toEqual({ configured: false })
    const failed = mcpadSnapshotFromMcpStatus({
      status: "failed",
      error: "Authorization: Bearer secret-token token=querysecret",
    })
    expect(failed.configured).toBe(true)
    expect(failed.status).toBe("failed")
    expect(failed.error).not.toContain("secret-token")
    expect(failed.error).not.toContain("querysecret")
  })
})

describe("mcpAD engagement governance", () => {
  test("every read and write tool fails closed without an engagement binding", () => {
    for (const tool of MCPAD_TOOL_NAMES_ALL) {
      const decision = validateMcpadCall({ binding: undefined, tool, args: {} })
      expect(decision.ok).toBe(false)
      if (!decision.ok) expect(decision.error).toContain("no engagement is bound")
    }
  })

  test("read tools require only the binding; setup diagnostics skip evidence", () => {
    withAdEnv(inScopeEnv, () => {
      const read = validateMcpadCall({ binding, tool: "find_users", args: { enabled: true } })
      expect(read.ok).toBe(true)
      if (read.ok) {
        expect(read.context).toMatchObject({
          action: "read",
          targets: [],
          evidence: true,
          engagementId: binding.engagementId,
          engagementTarget: binding.target,
        })
      }
      for (const setupTool of ["health", "test_connection", "whoami", "get_rootdse_info"] as const) {
        const setup = validateMcpadCall({ binding, tool: setupTool, args: {} })
        expect(setup.ok).toBe(true)
        if (setup.ok) expect(setup.context.evidence).toBe(false)
      }
    })
  })

  test("optional write tools are labelled write and stay server-opt-in gated", () => {
    withAdEnv(inScopeEnv, () => {
      for (const tool of MCPAD_OPTIONAL_WRITE_TOOL_NAMES) {
        const write = validateMcpadCall({ binding, tool: tool as McpadToolName, args: {} })
        expect(write.ok).toBe(true)
        if (write.ok) {
          expect(write.context.action).toBe("write")
          expect(write.context.evidence).toBe(true)
        }
      }
    })
  })

  test("unknown tool names are refused even with a binding", () => {
    const decision = validateMcpadCall({ binding, tool: "not_a_tool" as any, args: {} })
    expect(decision.ok).toBe(false)
    if (!decision.ok) expect(decision.error).toContain("not a registered mcpAD tool")
  })
})

describe("mcpAD AD target authorization", () => {
  const scope = (domains: string[], extra: { authorized?: boolean; unscopedAllowed?: boolean } = {}) =>
    ({
      status: "found",
      scope: {
        policy: "allowlist",
        source: "test",
        authorized: true,
        domains,
        ipRanges: [],
        unscopedAllowed: false,
        ...extra,
      },
    }) satisfies ReturnType<McpadScopeLookup>

  const scopeLookupOf =
    (result: ReturnType<McpadScopeLookup>): McpadScopeLookup =>
    () =>
      result

  test("resolves the AD target with explicit binding priority and DN normalization", () => {
    expect(
      resolveMcpadAdTarget({
        [MCPAD_TARGET_ENV]: "ad.app.example.com",
        MSAD_HOST: "dc.other.example",
        MSAD_DOMAIN: "other.example",
      }),
    ).toEqual({ raw: "ad.app.example.com", host: "ad.app.example.com", source: MCPAD_TARGET_ENV })

    expect(resolveMcpadAdTarget({ MSAD_HOST: "ldap://dc1.app.example.com:389" })).toEqual({
      raw: "ldap://dc1.app.example.com:389",
      host: "dc1.app.example.com",
      source: "MSAD_HOST",
    })
    expect(resolveMcpadAdTarget({ MSAD_DOMAIN: "APP.EXAMPLE.COM" })).toEqual({
      raw: "APP.EXAMPLE.COM",
      host: "app.example.com",
      source: "MSAD_DOMAIN",
    })
    expect(resolveMcpadAdTarget({ MSAD_BASE: "DC=app,DC=example,DC=com" })).toEqual({
      raw: "DC=app,DC=example,DC=com",
      host: "app.example.com",
      source: "MSAD_BASE",
    })
    expect(resolveMcpadAdTarget({})).toBeUndefined()
  })

  test("allows an AD target that matches the engagement host", () => {
    withAdEnv(inScopeEnv, () => {
      const decision = validateMcpadCall({ binding, tool: "find_users", args: {} })
      expect(decision.ok).toBe(true)
    })
    withAdEnv({ MSAD_HOST: "app.example.com" }, () => {
      const decision = validateMcpadCall({ binding, tool: "whoami", args: {} })
      expect(decision.ok).toBe(true)
    })
  })

  test("allows an AD target authorized by the engagement scope domains", () => {
    withAdEnv({ [MCPAD_TARGET_ENV]: "dc1.corp.example.com" }, () => {
      const decision = validateMcpadCall({
        binding,
        tool: "find_users",
        args: {},
        scopeLookup: scopeLookupOf(scope(["corp.example.com"])),
      })
      expect(decision.ok).toBe(true)
    })
  })

  test("refuses an out-of-scope AD target for reads and writes", () => {
    withAdEnv({ [MCPAD_TARGET_ENV]: "dc.other.example" }, () => {
      const lookup = scopeLookupOf(scope(["app.example.com"]))
      for (const tool of ["find_users", ...MCPAD_OPTIONAL_WRITE_TOOL_NAMES] as const) {
        const decision = validateMcpadCall({
          binding,
          tool: tool as McpadToolName,
          args: {},
          scopeLookup: lookup,
        })
        expect(decision.ok).toBe(false)
        if (!decision.ok) {
          expect(decision.error).toContain("refusing mcpad_")
          expect(decision.error).toContain("the AD target 'dc.other.example' is not authorized")
          expect(decision.error).toContain(binding.engagementId)
          expect(decision.error).toContain(MCPAD_TARGET_ENV)
        }
      }
    })
  })

  test("refuses when the engagement scope is explicitly not authorized", () => {
    withAdEnv({ [MCPAD_TARGET_ENV]: "dc.app.example.com" }, () => {
      const decision = validateMcpadCall({
        binding,
        tool: "find_users",
        args: {},
        scopeLookup: scopeLookupOf(scope(["app.example.com"], { authorized: false })),
      })
      expect(decision.ok).toBe(false)
      if (!decision.ok) expect(decision.error).toContain("is not authorized")
    })
  })

  test("refuses when the AD target cannot be determined", () => {
    withAdEnv({}, () => {
      const decision = validateMcpadCall({
        binding,
        tool: "find_users",
        args: {},
        scopeLookup: scopeLookupOf(scope(["app.example.com"])),
      })
      expect(decision.ok).toBe(false)
      if (!decision.ok) {
        expect(decision.error).toContain("cannot determine the Active Directory target")
        expect(decision.error).toContain(MCPAD_TARGET_ENV)
      }
      for (const tool of MCPAD_OPTIONAL_WRITE_TOOL_NAMES) {
        const write = validateMcpadCall({
          binding,
          tool: tool as McpadToolName,
          args: {},
          scopeLookup: scopeLookupOf(scope(["app.example.com"])),
        })
        expect(write.ok).toBe(false)
      }
    })
  })
})

describe("mcpAD evidence capture", () => {
  let baseDir = ""
  afterEach(() => {
    if (baseDir) rmSync(baseDir, { recursive: true, force: true })
    baseDir = ""
  })

  test("persists a redacted observed-evidence log with provenance", async () => {
    baseDir = mkdtempSync(join(tmpdir(), "argus-mcpad-evidence-"))
    const collector = new EvidenceCollector(baseDir)
    const decision = withAdEnv(inScopeEnv, () =>
      validateMcpadCall({
        binding,
        tool: "find_users",
        args: { search: "svc", limit: 25 },
      }),
    )
    expect(decision.ok).toBe(true)
    if (!decision.ok) return
    const captured = await captureMcpadObservation({
      engagementId: binding.engagementId,
      agent: "attacker",
      sessionID: "ses_mcpad",
      tool: "find_users",
      args: decision.args,
      context: decision.context,
      output:
        '{"users":[{"sam":"svc_sql","description":"password=Hunter2Secret"}]}\nAuthorization: Bearer TOPSECRETTOKEN',
      collector,
      evidenceBaseDir: baseDir,
    })
    expect(captured.ok).toBe(true)
    expect(captured.manifestPath && existsSync(captured.manifestPath)).toBe(true)
    const manifest = JSON.parse(readFileSync(captured.manifestPath!, "utf8"))
    expect(manifest.engagement_id).toBe(binding.engagementId)
    expect(manifest.source_tool).toBe("mcpad")

    const artifactPath = join(baseDir, binding.engagementId, "artifacts", captured.packageId!, captured.artifactPath!)
    const body = readFileSync(artifactPath, "utf8")
    expect(body).not.toContain("TOPSECRETTOKEN")
    expect(body).not.toContain("Hunter2Secret")
    const observation = JSON.parse(body)
    expect(observation.kind).toBe("mcpad_observation")
    expect(observation.source_tool).toBe("mcpad")
    expect(observation.external_tool).toBe("mcpad_find_users")
    expect(observation.action).toBe("read")
    expect(observation.verification_status).toBe("observed")
    expect(observation.arguments_summary.search).toBe("svc")
    expect(observation.arguments_summary.limit).toBe(25)
    expect(observation.note).toContain("MCPAD_ALLOW_WRITE=1")
  })

  test("build observation redacts secret-looking strings", () => {
    const decision = withAdEnv(inScopeEnv, () =>
      validateMcpadCall({ binding, tool: "health", args: {} }),
    )
    expect(decision.ok).toBe(true)
    if (!decision.ok) return
    const observation = buildMcpadObservation({
      engagementId: binding.engagementId,
      agent: "recon",
      tool: "health",
      args: {},
      context: decision.context,
      output: "bind ok password=Secret123 token=HIDDEN99",
    })
    expect(String(observation.observation)).not.toContain("Secret123")
    expect(String(observation.observation)).not.toContain("HIDDEN99")
    expect(observation.verification_status).toBe("observed")
  })
})
