/**
 * mcpAD external MCP integration — shared constants, defaults, availability
 * classification and tool metadata.
 *
 * mcpAD (https://github.com/matteoredaelli/mcpAD) is an optional local MCP
 * server exposing Active Directory / LDAP inventory and security-audit queries
 * through the `msad` library. All 81 registered tools are read-only by default.
 * Three optional group-membership/account write tools exist only when the
 * operator starts the server with `MCPAD_ALLOW_WRITE=1`; Argus never sets that
 * and permission-gates them separately.
 *
 * This module is deliberately dependency-light: `config.ts` imports it to merge
 * the default server entry, so it must not pull in the session/tool runtime.
 */
import { spawnSync } from "node:child_process"
import { existsSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import type { ConfigMCPV1 } from "@opencode-ai/core/v1/config/mcp"

export const MCPAD_SERVER_NAME = "mcpad"
export const MCPAD_VERSION = "0.10.0"
export const MCPAD_PACKAGE = `mcpad==${MCPAD_VERSION}`

/** Read-only AD/LDAP audit tools registered by mcpAD 0.10.0 (81 tools). */
export const MCPAD_TOOL_NAMES = [
  "find_users",
  "get_user",
  "find_groups",
  "get_group",
  "find_computers",
  "get_computer",
  "find_contacts",
  "find_ous",
  "get_ou",
  "get_ou_contents",
  "find_empty_ous",
  "find_inactive_users",
  "find_stale_computers",
  "find_computers_by_os",
  "find_disabled_computers",
  "disabled_users",
  "locked_users",
  "never_expires_password",
  "never_expiring_accounts",
  "expired_accounts",
  "password_not_required",
  "kerberos_preauth_not_required",
  "not_delegated",
  "find_service_accounts",
  "find_admin_count_accounts",
  "find_must_change_password",
  "find_users_without_email",
  "find_almost_locked_out",
  "find_credentials_in_description",
  "find_shadow_credentials",
  "find_unconstrained_delegation",
  "find_constrained_delegation",
  "find_rbcd",
  "find_computers_without_laps",
  "find_managed_service_accounts",
  "find_sid_history",
  "password_changed_in_days",
  "find_obsolete_os_computers",
  "audit_admin_accounts",
  "list_fsmo_roles",
  "list_replication_connections",
  "list_replication_conflicts",
  "first_look",
  "list_dns_zones",
  "list_dns_records",
  "list_authorized_dhcp_servers",
  "list_dfs_namespaces",
  "list_trusts",
  "list_sites",
  "list_subnets",
  "get_site",
  "get_subnet",
  "list_site_links",
  "list_servers",
  "list_domain_controllers",
  "summarize_computer_os",
  "list_empty_groups",
  "find_security_groups",
  "find_distribution_groups",
  "find_admin_count_groups",
  "list_gpos",
  "get_gpo",
  "list_fine_grained_password_policies",
  "find_recently_modified",
  "find_recently_created",
  "get_domain_info",
  "get_password_policy",
  "get_password_policy_violations",
  "get_privileged_groups",
  "get_by_dn",
  "get_dn",
  "search_ldap",
  "group_members",
  "user_groups",
  "is_member",
  "is_disabled",
  "is_locked",
  "test_connection",
  "whoami",
  "get_rootdse_info",
  "health",
] as const

export type McpadReadToolName = (typeof MCPAD_TOOL_NAMES)[number]

/** Optional write tools; registered only when the server runs with MCPAD_ALLOW_WRITE=1. */
export const MCPAD_OPTIONAL_WRITE_TOOL_NAMES = [
  "add_group_member",
  "remove_group_member",
  "unlock_account",
] as const

export const MCPAD_TOOL_NAMES_ALL = [
  ...MCPAD_TOOL_NAMES,
  ...MCPAD_OPTIONAL_WRITE_TOOL_NAMES,
] as const

export type McpadToolName = (typeof MCPAD_TOOL_NAMES_ALL)[number]

/** Read-only audit tools. */
export const MCPAD_READ_TOOLS: ReadonlySet<McpadToolName> = new Set<McpadToolName>(MCPAD_TOOL_NAMES)

/** Optional AD write tools (disabled unless the server operator opts in). */
export const MCPAD_WRITE_TOOLS: ReadonlySet<McpadToolName> = new Set<McpadToolName>(
  MCPAD_OPTIONAL_WRITE_TOOL_NAMES,
)

/** Connection/health diagnostics that do not need an evidence package. */
export const MCPAD_SETUP_TOOLS: ReadonlySet<McpadToolName> = new Set<McpadToolName>([
  "health",
  "test_connection",
  "whoami",
  "get_rootdse_info",
])

/** Successful audit/read calls and writes are persisted as observed evidence. */
export const MCPAD_EVIDENCE_TOOLS: ReadonlySet<McpadToolName> = new Set<McpadToolName>([
  ...MCPAD_TOOL_NAMES.filter((tool) => !MCPAD_SETUP_TOOLS.has(tool)),
  ...MCPAD_OPTIONAL_WRITE_TOOL_NAMES,
])

/** MCP tool id Argus exposes for one mcpAD tool (`mcpad_<name>`). */
export function mcpadToolId(name: McpadToolName): string {
  return `${MCPAD_SERVER_NAME}_${name}`
}

export function mcpadToolName(toolId: string): McpadToolName | undefined {
  const prefix = `${MCPAD_SERVER_NAME}_`
  if (!toolId.startsWith(prefix)) return undefined
  const name = toolId.slice(prefix.length)
  return (MCPAD_TOOL_NAMES_ALL as readonly string[]).includes(name) ? (name as McpadToolName) : undefined
}

export function isMcpadTool(toolId: string): boolean {
  return mcpadToolName(toolId) !== undefined
}

/** Read-only tool ids expected from the default read-only server. */
export function mcpadToolIds(): string[] {
  return MCPAD_TOOL_NAMES.map(mcpadToolId)
}

/** Optional write tool ids (never expected from a default read-only server). */
export function mcpadWriteToolIds(): string[] {
  return MCPAD_OPTIONAL_WRITE_TOOL_NAMES.map(mcpadToolId)
}

/**
 * Default MCP server entry for mcpAD. uvx downloads and runs the pinned PyPI
 * package with no Daemon or Docker. The default server is read-only because
 * Argus does not set MCPAD_ALLOW_WRITE.
 */
export function mcpadDefaultServerConfig(): ConfigMCPV1.Local {
  return {
    type: "local",
    command: ["uvx", "--from", MCPAD_PACKAGE, "mcpad"],
    // First run resolves and installs the Python package; later runs use the
    // uv cache. The MCP layer connects servers concurrently and isolates
    // failures, so a slow first install never blocks unrelated servers.
    timeout: 300_000,
  }
}

/** Merge the default mcpAD server entry into the loaded MCP map (Argus mode only). */
export function applyArgusMcpadDefaultMcpServer(
  mcp: Record<string, ConfigMCPV1.Info> | undefined,
  argusMode: boolean,
): Record<string, ConfigMCPV1.Info> | undefined {
  if (!argusMode) return mcp
  const current = (mcp ?? {}) as Record<string, ConfigMCPV1.Info>
  const existing = (current as Record<string, unknown>)[MCPAD_SERVER_NAME]
  const fallback = mcpadDefaultServerConfig()
  if (existing === undefined) return { ...current, [MCPAD_SERVER_NAME]: fallback }
  if (typeof existing === "object" && existing !== null && !("type" in existing)) {
    const toggle = (existing as { enabled?: unknown }).enabled
    if (typeof toggle === "boolean") {
      return { ...current, [MCPAD_SERVER_NAME]: { ...fallback, enabled: toggle } }
    }
  }
  return current
}

export interface McpadPrerequisites {
  uv: { ok: boolean; version: string | null }
  uvx: { ok: boolean; path: string | null }
  /** msad connection settings: ~/.msad.toml, MSAD_CONFIG_FILE or MSAD_* env. */
  ad_config: { ok: boolean; source: "msad.toml" | "environment" | "missing" }
}

const PASS_CACHE = new Map<string, string>()
const FAIL_CACHE_TTL_MS = 60_000
const failCache = new Map<string, { value: boolean; at: number }>()

function runCommand(command: string, args: string[], timeoutMs = 3000): string | null {
  const key = `${command} ${args.join(" ")}`
  const cachedPass = PASS_CACHE.get(key)
  if (cachedPass !== undefined) return cachedPass
  const cachedFail = failCache.get(key)
  if (cachedFail && Date.now() - cachedFail.at < FAIL_CACHE_TTL_MS) return null
  try {
    const result = spawnSync(command, args, {
      encoding: "utf8",
      timeout: timeoutMs,
      stdio: ["ignore", "pipe", "ignore"],
      shell: process.platform === "win32",
    })
    if (result.status === 0 && typeof result.stdout === "string") {
      const value = result.stdout.trim()
      PASS_CACHE.set(key, value)
      return value
    }
    failCache.set(key, { value: false, at: Date.now() })
    return null
  } catch {
    failCache.set(key, { value: false, at: Date.now() })
    return null
  }
}

/**
 * Probe uv/uvx and whether AD connection settings exist. Results are cached
 * (successes for process lifetime, failures briefly) so capability and doctor
 * calls do not spawn a shell on every tool call.
 */
export function probeMcpadPrerequisites(): McpadPrerequisites {
  const uvVersion = runCommand("uv", ["--version"])
  const uvxVersion = runCommand("uvx", ["--version"])
  const uvxPath = runCommand("which", ["uvx"]) ?? (uvxVersion ? "uvx" : null)
  const envConfig = Boolean(
    process.env.MSAD_CONFIG_FILE ||
      process.env.MSAD_HOST ||
      process.env.MSAD_DOMAIN ||
      process.env.MSAD_BASE,
  )
  const fileConfig = existsSync(join(homedir(), ".msad.toml"))
  return {
    uv: { ok: uvVersion !== null, version: uvVersion },
    uvx: { ok: uvxVersion !== null, path: uvxPath },
    ad_config: {
      ok: fileConfig || envConfig,
      source: fileConfig ? "msad.toml" : envConfig ? "environment" : "missing",
    },
  }
}

export function resetMcpadProbeCache(): void {
  PASS_CACHE.clear()
  failCache.clear()
}

export type McpadMcpStatusName =
  | "connected"
  | "disabled"
  | "failed"
  | "needs_auth"
  | "needs_client_registration"

export interface McpadMcpSnapshot {
  configured: boolean
  status?: McpadMcpStatusName
  error?: string
}

export function mcpadSnapshotFromMcpStatus(status: unknown): McpadMcpSnapshot {
  if (!status || typeof status !== "object") return { configured: false }
  const raw = status as { status?: unknown; error?: unknown }
  const name = typeof raw.status === "string" ? (raw.status as McpadMcpStatusName) : undefined
  if (!name) return { configured: false }
  return {
    configured: true,
    status: name,
    error: typeof raw.error === "string" ? redactErrorText(raw.error) : undefined,
  }
}

export function mcpadSnapshotFromExtra(value: unknown): McpadMcpSnapshot {
  if (!value || typeof value !== "object") return { configured: false }
  const raw = value as Record<string, unknown>
  if (typeof raw.configured === "boolean") {
    const status = typeof raw.status === "string" ? (raw.status as McpadMcpStatusName) : undefined
    return {
      configured: raw.configured,
      status,
      error: typeof raw.error === "string" ? redactErrorText(raw.error) : undefined,
    }
  }
  return mcpadSnapshotFromMcpStatus(value)
}

function redactErrorText(text: string): string {
  return text
    .replace(/(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s'")]+/gi, "$1[redacted]")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, "Bearer [redacted]")
    .replace(
      /(^|[\s?&;,(])((?:[A-Za-z0-9]+_)?(?:token|key|secret|password|passwd|sig|signature|auth|apikey|api_key)=)[^\s&'")]+/gi,
      "$1$2[redacted]",
    )
    .slice(0, 500)
}

export type McpadIntegrationState =
  | "not_installed"
  | "not_configured"
  | "disabled"
  | "server_unavailable"
  | "ready"

export interface McpadIntegrationDescription {
  server: string
  state: McpadIntegrationState
  ready: boolean
  configured: boolean
  mcp_status: McpadMcpStatusName | "not_configured"
  reason: string
  next_step: string
  expected_tools: string[]
  optional_write_tools: string[]
  prerequisites: McpadPrerequisites
  capabilities: {
    active_directory_read_only: true
    audit_tools: true
    write_tools_default_disabled: true
    writes_require_server_opt_in: true
  }
}

/**
 * Classify the mcpAD integration from config/MCP state and prerequisites.
 * A connected server is "ready" even when AD connection settings are missing;
 * `prerequisites.ad_config` and `next_step` state that queries need those
 * settings. No finding or directory write is claimed by this description.
 */
export function describeMcpadIntegration(
  snapshot: McpadMcpSnapshot,
  prereq?: McpadPrerequisites,
): McpadIntegrationDescription {
  const base = {
    server: MCPAD_SERVER_NAME,
    expected_tools: mcpadToolIds(),
    optional_write_tools: mcpadWriteToolIds(),
    capabilities: {
      active_directory_read_only: true as const,
      audit_tools: true as const,
      write_tools_default_disabled: true as const,
      writes_require_server_opt_in: true as const,
    },
  }
  if (!snapshot.configured) {
    return {
      ...base,
      state: "not_configured",
      ready: false,
      configured: false,
      mcp_status: "not_configured",
      reason:
        "mcpAD is not configured as an MCP server in this session. In Argus mode it is enabled by default; " +
        'add an mcp.mcpad entry (type local, command ["uvx", "--from", "mcpad==0.10.0", "mcpad"]) to enable it.',
      next_step: "Configure mcp.mcpad and restart the session, or run argus doctor to check prerequisites.",
      prerequisites: prereq ?? {
        uv: { ok: true, version: null },
        uvx: { ok: true, path: null },
        ad_config: { ok: false, source: "missing" },
      },
    }
  }
  if (snapshot.status === "disabled") {
    return {
      ...base,
      state: "disabled",
      ready: false,
      configured: true,
      mcp_status: "disabled",
      reason: "mcpAD is configured but disabled (mcp.mcpad.enabled is false). It is unavailable in this session.",
      next_step: "Enable mcp.mcpad (remove enabled:false or set enabled:true) and restart the session.",
      prerequisites: prereq ?? probeMcpadPrerequisites(),
    }
  }
  const prerequisites = prereq ?? probeMcpadPrerequisites()
  if (snapshot.status === "connected") {
    return {
      ...base,
      state: "ready",
      ready: true,
      configured: true,
      mcp_status: "connected",
      reason:
        "mcpAD MCP server is connected and its read-only Active Directory / LDAP audit tools are discoverable. " +
        "Optional write tools exist only when the operator starts the server with MCPAD_ALLOW_WRITE=1; Argus does not set it.",
      next_step: prerequisites.ad_config.ok
        ? "Call mcpad_health or mcpad_test_connection to verify the AD bind, then use the read-only audit tools such as mcpad_first_look or mcpad_find_users."
        : "Configure AD connection settings first: create ~/.msad.toml with `msad init` (chmod 600 if it stores a password) or set MSAD_* environment variables, then call mcpad_test_connection.",
      prerequisites,
    }
  }
  if (!prerequisites.uv.ok || !prerequisites.uvx.ok) {
    const missing: string[] = []
    if (!prerequisites.uv.ok) missing.push("uv was not found on PATH")
    if (!prerequisites.uvx.ok) missing.push("uvx was not found on PATH")
    return {
      ...base,
      state: "not_installed",
      ready: false,
      configured: true,
      mcp_status: snapshot.status ?? "not_configured",
      reason: `mcpAD prerequisites are not satisfied: ${missing.join("; ")}.`,
      next_step:
        "Install uv (which provides uvx) or point Argus at a PATH that has it. mcpAD needs Python 3.11+ managed by uvx.",
      prerequisites,
    }
  }
  const detail = snapshot.error ? ` (${redactErrorText(snapshot.error)})` : ""
  return {
    ...base,
    state: "server_unavailable",
    ready: false,
    configured: true,
    mcp_status: snapshot.status ?? "not_configured",
    reason:
      snapshot.status === "failed"
        ? `The mcpAD MCP server failed to start or connect${detail}. The first uvx install can take several minutes.`
        : "The mcpAD MCP server is configured but not connected yet.",
    next_step:
      "Check `argus mcp list` / the /mcps dialog for the mcpad server status, verify `uvx --from mcpad==0.10.0 mcpad` starts, and retry. Unrelated Argus functionality is unaffected.",
    prerequisites,
  }
}
