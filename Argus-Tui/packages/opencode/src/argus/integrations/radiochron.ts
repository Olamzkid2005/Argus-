/**
 * Radiochron external MCP integration — shared constants, defaults, availability
 * classification and tool metadata.
 *
 * Radiochron (https://github.com/sergii-ziborov/radiochron-mcp) is an optional
 * local MCP server for Wi-Fi diagnostics and BLE observation. It is a safe,
 * read-only alternative to active wireless tools such as Aircrack-ng on macOS:
 * it can scan and analyze nearby networks and observe BLE advertisements, but
 * it intentionally cannot capture handshakes, deauthenticate clients, create
 * evil twins or crack WPA keys. Argus registers it through the existing MCP
 * client, gates its tools through the existing engagement/permission controls
 * (see `radiochron-runtime.ts`) and exposes an accurate availability state.
 *
 * This module is deliberately dependency-light: `config.ts` imports it to merge
 * the default server entry, so it must not pull in the session/tool runtime.
 */
import { spawnSync } from "node:child_process"
import type { ConfigMCPV1 } from "@opencode-ai/core/v1/config/mcp"

export const RADIOCHRON_SERVER_NAME = "radiochron"

/** Portable tools documented for every platform, in the server's order. */
export const RADIOCHRON_PORTABLE_TOOL_NAMES = [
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
] as const

/** Windows exposes an eighteenth tool backed by WLAN AutoConfig event history. */
export const RADIOCHRON_WINDOWS_TOOL_NAMES = ["wifi_history"] as const

export const RADIOCHRON_TOOL_NAMES = [
  ...RADIOCHRON_PORTABLE_TOOL_NAMES,
  ...RADIOCHRON_WINDOWS_TOOL_NAMES,
] as const

export type RadiochronToolName = (typeof RADIOCHRON_TOOL_NAMES)[number]

/** Read-only observation/diagnostic tools (local scans plus optional target probes). */
export const RADIOCHRON_READ_TOOLS: ReadonlySet<RadiochronToolName> = new Set<RadiochronToolName>([
  "wifi_status",
  "wifi_networks",
  "wifi_analyze",
  "wifi_sample",
  "wifi_scan",
  "connectivity_diagnose",
  "chronicle_status",
  "chronicle_recent",
  "ble_scan",
  "ble_identify",
  "ble_histories",
  "ble_evaluate",
  "diagnose_incident",
  "wifi_history",
])

/** Local-state tools: they change only RadioChron's local journal/BLE history. */
export const RADIOCHRON_STATE_TOOLS: ReadonlySet<RadiochronToolName> = new Set<RadiochronToolName>([
  "chronicle_start",
  "chronicle_stop",
  "ble_tracker_reset",
  "ble_observe",
])

/**
 * Tools that accept caller-supplied network targets. With no target arguments
 * they stay local; with a target they pass the engagement target match and the
 * network egress allowlist before the MCP call is sent.
 */
export const RADIOCHRON_TARGET_TOOLS: ReadonlySet<RadiochronToolName> = new Set<RadiochronToolName>([
  "connectivity_diagnose",
  "diagnose_incident",
])

/** Argument names accepted by the two target-capable tools. */
export const RADIOCHRON_TARGET_ARGS = [
  "captive_portal_url",
  "dns_name",
  "internet_target",
  "quality_target",
  "tcp_target",
  "tls_target",
] as const

export type RadiochronTargetArg = (typeof RADIOCHRON_TARGET_ARGS)[number]

/** Observation tools whose successful output becomes an evidence log. */
export const RADIOCHRON_EVIDENCE_TOOLS: ReadonlySet<RadiochronToolName> = new Set<RadiochronToolName>([
  "wifi_networks",
  "wifi_analyze",
  "wifi_sample",
  "wifi_scan",
  "connectivity_diagnose",
  "chronicle_recent",
  "ble_scan",
  "ble_identify",
  "ble_histories",
  "ble_evaluate",
  "diagnose_incident",
  "wifi_history",
])

export const RADIOCHRON_MIN_NODE_MAJOR = 18

/** MCP tool id Argus exposes for one RadioChron tool (`radiochron_<name>`). */
export function radiochronToolId(name: RadiochronToolName): string {
  return `${RADIOCHRON_SERVER_NAME}_${name}`
}

export function radiochronToolName(toolId: string): RadiochronToolName | undefined {
  const prefix = `${RADIOCHRON_SERVER_NAME}_`
  if (!toolId.startsWith(prefix)) return undefined
  const name = toolId.slice(prefix.length)
  return (RADIOCHRON_TOOL_NAMES as readonly string[]).includes(name) ? (name as RadiochronToolName) : undefined
}

export function isRadiochronTool(toolId: string): boolean {
  return radiochronToolName(toolId) !== undefined
}

/** All documented ids (including the Windows-only historical tool). */
export function radiochronToolIds(): string[] {
  return RADIOCHRON_TOOL_NAMES.map(radiochronToolId)
}

/** Portable ids expected on every platform. */
export function radiochronPortableToolIds(): string[] {
  return RADIOCHRON_PORTABLE_TOOL_NAMES.map(radiochronToolId)
}

/** Windows-only ids (present only when the server runs on Windows). */
export function radiochronWindowsToolIds(): string[] {
  return RADIOCHRON_WINDOWS_TOOL_NAMES.map(radiochronToolId)
}

/** Read-only ids for role permissions. */
export function radiochronReadToolIds(): string[] {
  return [...RADIOCHRON_READ_TOOLS].map(radiochronToolId)
}

/** Local-state ids for role permissions. */
export function radiochronStateToolIds(): string[] {
  return [...RADIOCHRON_STATE_TOOLS].map(radiochronToolId)
}

/**
 * Default MCP server entry for RadioChron. The npm package starts the native
 * stdio server directly (`npx -y radiochron-mcp`); it needs Node.js 18+ and no
 * credentials, daemon or Docker. Nothing machine-specific is hardcoded: `npx`
 * resolves from PATH and the server keeps its local chronicle under the user's
 * state directory (or `RADIOCHRON_CHRONICLE_PATH`).
 */
export function radiochronDefaultServerConfig(): ConfigMCPV1.Local {
  return {
    type: "local",
    command: ["npx", "-y", "radiochron-mcp"],
    // First run may download the package through npx; allow more than the
    // generic 30s default while keeping the server non-blocking for other MCP
    // servers (the MCP layer connects servers concurrently).
    timeout: 60_000,
  }
}

/**
 * Merge Argus's default RadioChron MCP server into the loaded MCP map.
 *
 * Enabled by default in Argus mode (`ARGUS_MODE=1`). An explicit server entry
 * wins; the bare `{ enabled: boolean }` toggle is materialised into the default
 * entry with that enabled value.
 */
export function applyArgusRadiochronDefaultMcpServer(
  mcp: Record<string, ConfigMCPV1.Info> | undefined,
  argusMode: boolean,
): Record<string, ConfigMCPV1.Info> | undefined {
  if (!argusMode) return mcp
  const current = (mcp ?? {}) as Record<string, ConfigMCPV1.Info>
  const existing = (current as Record<string, unknown>)[RADIOCHRON_SERVER_NAME]
  const fallback = radiochronDefaultServerConfig()
  if (existing === undefined) {
    return { ...current, [RADIOCHRON_SERVER_NAME]: fallback }
  }
  if (typeof existing === "object" && existing !== null && !("type" in existing)) {
    const toggle = (existing as { enabled?: unknown }).enabled
    if (typeof toggle === "boolean") {
      return { ...current, [RADIOCHRON_SERVER_NAME]: { ...fallback, enabled: toggle } }
    }
  }
  return current
}

export interface RadiochronPrerequisites {
  node: { ok: boolean; version: string | null; requiredMajor: number }
  npx: { ok: boolean; path: string | null }
}

const PASS_CACHE = new Map<string, string>()
const FAIL_CACHE_TTL_MS = 60_000
const failCache = new Map<string, { value: boolean; at: number }>()

function runCommand(command: string, args: string[], timeoutMs = 2000): string | null {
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

function parseNodeMajor(version: string): number | null {
  const match = /^v?(\d+)\./.exec(version.trim())
  return match ? Number(match[1]) : null
}

/**
 * Probe the Node.js and npx prerequisites RadioChron declares (`engines.node >=18`).
 * Results are cached (successes for the process lifetime, failures briefly) so
 * capability and doctor calls do not spawn a shell on every tool call.
 */
export function probeRadiochronPrerequisites(): RadiochronPrerequisites {
  const nodeVersion = runCommand("node", ["--version"])
  const nodeMajor = nodeVersion ? parseNodeMajor(nodeVersion) : null
  const npxVersion = runCommand("npx", ["--version"])
  const npxPath = runCommand("which", ["npx"]) ?? (npxVersion ? "npx" : null)
  return {
    node: {
      ok: nodeMajor !== null && nodeMajor >= RADIOCHRON_MIN_NODE_MAJOR,
      version: nodeVersion,
      requiredMajor: RADIOCHRON_MIN_NODE_MAJOR,
    },
    npx: { ok: npxVersion !== null, path: npxPath },
  }
}

/** Reset cached probes (tests and long-lived processes after an install). */
export function resetRadiochronProbeCache(): void {
  PASS_CACHE.clear()
  failCache.clear()
}

export type RadiochronMcpStatusName =
  | "connected"
  | "disabled"
  | "failed"
  | "needs_auth"
  | "needs_client_registration"

/** Minimal, safe view of the MCP layer's status for the `radiochron` server. */
export interface RadiochronMcpSnapshot {
  /** Whether an `mcp.radiochron` entry exists in the effective configuration. */
  configured: boolean
  status?: RadiochronMcpStatusName
  error?: string
}

export function radiochronSnapshotFromMcpStatus(status: unknown): RadiochronMcpSnapshot {
  if (!status || typeof status !== "object") return { configured: false }
  const raw = status as { status?: unknown; error?: unknown }
  const name = typeof raw.status === "string" ? (raw.status as RadiochronMcpStatusName) : undefined
  if (!name) return { configured: false }
  return {
    configured: true,
    status: name,
    error: typeof raw.error === "string" ? redactErrorText(raw.error) : undefined,
  }
}

export function radiochronSnapshotFromExtra(value: unknown): RadiochronMcpSnapshot {
  if (!value || typeof value !== "object") return { configured: false }
  const raw = value as Record<string, unknown>
  if (typeof raw.configured === "boolean") {
    const status = typeof raw.status === "string" ? (raw.status as RadiochronMcpStatusName) : undefined
    return {
      configured: raw.configured,
      status,
      error: typeof raw.error === "string" ? redactErrorText(raw.error) : undefined,
    }
  }
  return radiochronSnapshotFromMcpStatus(value)
}

function redactErrorText(text: string): string {
  return text
    .replace(/(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s'"]+/gi, "$1[redacted]")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, "Bearer [redacted]")
    .replace(/([?&](?:token|key|secret|password|passwd|sig|signature|auth)=)[^&\s'"]+/gi, "$1[redacted]")
    .slice(0, 500)
}

export type RadiochronIntegrationState =
  | "not_installed"
  | "not_configured"
  | "disabled"
  | "server_unavailable"
  | "ready"

export interface RadiochronIntegrationDescription {
  server: string
  state: RadiochronIntegrationState
  /** True only when the MCP server is connected and its tools are discoverable. */
  ready: boolean
  configured: boolean
  mcp_status: RadiochronMcpStatusName | "not_configured"
  reason: string
  next_step: string
  expected_tools: string[]
  windows_only_tools: string[]
  prerequisites: RadiochronPrerequisites
  capabilities: {
    wifi_diagnostics: boolean
    ble_observation: boolean
    active_wireless_attacks: false
    wpa_cracking: false
  }
}

/**
 * Classify the RadioChron integration from config/MCP state and environment
 * prerequisites. Distinguishes not installed, not configured, disabled,
 * server unavailable and ready.
 */
export function describeRadiochronIntegration(
  snapshot: RadiochronMcpSnapshot,
  prereq?: RadiochronPrerequisites,
): RadiochronIntegrationDescription {
  const base = {
    server: RADIOCHRON_SERVER_NAME,
    expected_tools: radiochronPortableToolIds(),
    windows_only_tools: radiochronWindowsToolIds(),
    capabilities: {
      wifi_diagnostics: true,
      ble_observation: true,
      active_wireless_attacks: false as const,
      wpa_cracking: false as const,
    },
  }
  if (!snapshot.configured) {
    const prerequisites = prereq ?? {
      node: { ok: true, version: null, requiredMajor: RADIOCHRON_MIN_NODE_MAJOR },
      npx: { ok: true, path: null },
    }
    return {
      ...base,
      state: "not_configured",
      ready: false,
      configured: false,
      mcp_status: "not_configured",
      reason:
        "RadioChron is not configured as an MCP server in this session. In Argus mode it is enabled by default; " +
        'add an mcp.radiochron entry (type local, command ["npx", "-y", "radiochron-mcp"]) to enable it.',
      next_step: "Configure mcp.radiochron and restart the session, or run argus doctor to check prerequisites.",
      prerequisites,
    }
  }
  if (snapshot.status === "disabled") {
    const prerequisites = prereq ?? probeRadiochronPrerequisites()
    return {
      ...base,
      state: "disabled",
      ready: false,
      configured: true,
      mcp_status: "disabled",
      reason:
        "RadioChron is configured but disabled (mcp.radiochron.enabled is false). It is unavailable in this session.",
      next_step: "Enable mcp.radiochron (remove enabled:false or set enabled:true) and restart the session.",
      prerequisites,
    }
  }
  const prerequisites = prereq ?? probeRadiochronPrerequisites()
  if (snapshot.status === "connected") {
    return {
      ...base,
      state: "ready",
      ready: true,
      configured: true,
      mcp_status: "connected",
      reason:
        "RadioChron MCP server is connected and its tools are discoverable. It provides local Wi-Fi diagnostics " +
        "and BLE observation only; it does not capture handshakes, deauthenticate, create evil twins or crack WPA keys.",
      next_step:
        "Call radiochron_wifi_status to check the wireless adapter, then radiochron_wifi_networks or " +
        "radiochron_wifi_analyze. Grant Location permission (Wi-Fi details) and Bluetooth permission (BLE) to the " +
        "terminal on macOS if the operating system refuses a scan.",
      prerequisites,
    }
  }
  if (!prerequisites.node.ok || !prerequisites.npx.ok) {
    const missing: string[] = []
    if (!prerequisites.node.ok) {
      missing.push(
        prerequisites.node.version
          ? `Node.js ${prerequisites.node.version} is older than the required v${RADIOCHRON_MIN_NODE_MAJOR}`
          : `Node.js v${RADIOCHRON_MIN_NODE_MAJOR}+ was not found on PATH`,
      )
    }
    if (!prerequisites.npx.ok) missing.push("npx was not found on PATH")
    return {
      ...base,
      state: "not_installed",
      ready: false,
      configured: true,
      mcp_status: snapshot.status ?? "not_configured",
      reason: `RadioChron prerequisites are not satisfied: ${missing.join("; ")}.`,
      next_step: `Install Node.js ${RADIOCHRON_MIN_NODE_MAJOR}+ (with npx) or point Argus at a PATH that has it; do not change the system Node.js installation silently.`,
      prerequisites,
    }
  }
  const detail = snapshot.error ? ` (${snapshot.error})` : ""
  return {
    ...base,
    state: "server_unavailable",
    ready: false,
    configured: true,
    mcp_status: snapshot.status ?? "not_configured",
    reason:
      snapshot.status === "failed"
        ? `The RadioChron MCP server failed to start or connect${detail}.`
        : snapshot.status === "needs_auth" || snapshot.status === "needs_client_registration"
          ? `The RadioChron MCP server requires authentication (${snapshot.status})${detail}.`
          : "The RadioChron MCP server is configured but not connected yet.",
    next_step:
      "Check `argus mcp list` / the /mcps dialog for the radiochron server status, verify Node.js 18+ and npx, and retry. Unrelated Argus functionality is unaffected.",
    prerequisites,
  }
}
