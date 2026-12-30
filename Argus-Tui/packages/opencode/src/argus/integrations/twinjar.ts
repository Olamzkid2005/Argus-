/**
 * Twinjar external MCP integration — shared constants, defaults, availability
 * classification and tool-output parsing.
 *
 * Twinjar (https://github.com/Sequester-AG/twinjar) is an optional local MCP
 * server that records authenticated browser traffic and replays/comparisons it
 * under the operator's accounts. Argus does not reimplement any of that: it
 * registers Twinjar through the existing MCP client, gates the tools through
 * the existing engagement/permission controls (see `twinjar-runtime.ts`) and
 * exposes an accurate availability state to agents and the doctor.
 *
 * This module is deliberately dependency-light: `config.ts` imports it to merge
 * the default server entry, so it must not pull in the session/tool runtime.
 */
import { spawnSync } from "node:child_process"
import type { ConfigMCPV1 } from "@opencode-ai/core/v1/config/mcp"

export const TWINJAR_SERVER_NAME = "twinjar"

/** Tool names exposed by Twinjar's MCP server, in the order it documents them. */
export const TWINJAR_TOOL_NAMES = [
  "status",
  "connect_browser",
  "list_requests",
  "get_request",
  "send_request",
  "compare_accounts",
] as const

export type TwinjarToolName = (typeof TWINJAR_TOOL_NAMES)[number]

/** Tools that read local recorded traffic (no request is sent to the target). */
export const TWINJAR_READ_TOOLS: ReadonlySet<TwinjarToolName> = new Set([
  "list_requests",
  "get_request",
])

/** Tools that send real requests to the target application. */
export const TWINJAR_SEND_TOOLS: ReadonlySet<TwinjarToolName> = new Set([
  "send_request",
  "compare_accounts",
])

/** Setup/lifecycle tools that do not touch recorded traffic or the target. */
export const TWINJAR_SETUP_TOOLS: ReadonlySet<TwinjarToolName> = new Set(["status", "connect_browser"])

export const TWINJAR_MIN_NODE_MAJOR = 22

/** MCP tool id Argus exposes for one Twinjar tool (`twinjar_<name>`). */
export function twinjarToolId(name: TwinjarToolName): string {
  return `${TWINJAR_SERVER_NAME}_${name}`
}

export function twinjarToolName(toolId: string): TwinjarToolName | undefined {
  const prefix = `${TWINJAR_SERVER_NAME}_`
  if (!toolId.startsWith(prefix)) return undefined
  const name = toolId.slice(prefix.length)
  return (TWINJAR_TOOL_NAMES as readonly string[]).includes(name) ? (name as TwinjarToolName) : undefined
}

export function isTwinjarTool(toolId: string): boolean {
  return twinjarToolName(toolId) !== undefined
}

export function twinjarToolIds(): string[] {
  return TWINJAR_TOOL_NAMES.map(twinjarToolId)
}

/**
 * Default MCP server entry for Twinjar. Twinjar is started by `npx`, exactly as
 * its README documents (`npx -y twinjar mcp`); it needs Node.js 22+ and a
 * supported Chromium browser. Nothing machine-specific is hardcoded: `npx`
 * resolves from PATH and Twinjar keeps its own pairing state in
 * `~/.twinjar` (or `TWINJAR_HOME`), inheriting the process environment.
 */
export function twinjarDefaultServerConfig(): ConfigMCPV1.Local {
  return {
    type: "local",
    command: ["npx", "-y", "twinjar", "mcp"],
    // First run may download the package through npx; allow more than the
    // generic 30s default while keeping the server non-blocking for other MCP
    // servers (the MCP layer connects servers concurrently).
    timeout: 60_000,
  }
}

/**
 * Merge Argus's default Twinjar MCP server into the loaded MCP map.
 *
 * Enabled by default in Argus mode (`ARGUS_MODE=1`). An explicit server entry
 * wins; the bare `{ enabled: boolean }` toggle accepted by the config schema is
 * materialised into the default entry with that enabled value so operators can
 * switch Twinjar off without copy-pasting the command.
 */
export function applyArgusDefaultMcpServers(
  mcp: Record<string, ConfigMCPV1.Info> | undefined,
  argusMode: boolean,
): Record<string, ConfigMCPV1.Info> | undefined {
  if (!argusMode) return mcp
  const current = (mcp ?? {}) as Record<string, ConfigMCPV1.Info>
  const existing = (current as Record<string, unknown>)[TWINJAR_SERVER_NAME]
  const fallback = twinjarDefaultServerConfig()
  if (existing === undefined) {
    return { ...current, [TWINJAR_SERVER_NAME]: fallback }
  }
  if (typeof existing === "object" && existing !== null && !("type" in existing)) {
    const toggle = (existing as { enabled?: unknown }).enabled
    if (typeof toggle === "boolean") {
      return { ...current, [TWINJAR_SERVER_NAME]: { ...fallback, enabled: toggle } }
    }
  }
  return current
}

export interface TwinjarPrerequisites {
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
 * Probe the Node.js and npx prerequisites Twinjar declares. Results are cached
 * (successes for the process lifetime, failures briefly) so capability and
 * doctor calls do not spawn a shell on every tool call.
 */
export function probeTwinjarPrerequisites(): TwinjarPrerequisites {
  const nodeVersion = runCommand("node", ["--version"])
  const nodeMajor = nodeVersion ? parseNodeMajor(nodeVersion) : null
  const npxVersion = runCommand("npx", ["--version"])
  const npxPath = runCommand("which", ["npx"]) ?? (npxVersion ? "npx" : null)
  return {
    node: {
      ok: nodeMajor !== null && nodeMajor >= TWINJAR_MIN_NODE_MAJOR,
      version: nodeVersion,
      requiredMajor: TWINJAR_MIN_NODE_MAJOR,
    },
    npx: { ok: npxVersion !== null, path: npxPath },
  }
}

/** Reset cached probes (tests and long-lived processes after an install). */
export function resetTwinjarProbeCache(): void {
  PASS_CACHE.clear()
  failCache.clear()
}

export type TwinjarMcpStatusName =
  | "connected"
  | "disabled"
  | "failed"
  | "needs_auth"
  | "needs_client_registration"

/** Minimal, safe view of the MCP layer's status for the `twinjar` server. */
export interface TwinjarMcpSnapshot {
  /** Whether an `mcp.twinjar` entry exists in the effective configuration. */
  configured: boolean
  status?: TwinjarMcpStatusName
  error?: string
}

export function twinjarSnapshotFromMcpStatus(status: unknown): TwinjarMcpSnapshot {
  if (!status || typeof status !== "object") return { configured: false }
  const raw = status as { status?: unknown; error?: unknown }
  const name = typeof raw.status === "string" ? (raw.status as TwinjarMcpStatusName) : undefined
  if (!name) return { configured: false }
  return {
    configured: true,
    status: name,
    error: typeof raw.error === "string" ? redactErrorText(raw.error) : undefined,
  }
}

export function twinjarSnapshotFromExtra(value: unknown): TwinjarMcpSnapshot {
  if (!value || typeof value !== "object") return { configured: false }
  const raw = value as Record<string, unknown>
  if (typeof raw.configured === "boolean") {
    const status = typeof raw.status === "string" ? (raw.status as TwinjarMcpStatusName) : undefined
    return {
      configured: raw.configured,
      status,
      error: typeof raw.error === "string" ? redactErrorText(raw.error) : undefined,
    }
  }
  return twinjarSnapshotFromMcpStatus(value)
}

function redactErrorText(text: string): string {
  return text
    .replace(/(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s'"]+/gi, "$1[redacted]")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, "Bearer [redacted]")
    .replace(/([?&](?:token|key|secret|password|passwd|sig|signature|auth)=)[^&\s'"]+/gi, "$1[redacted]")
    .slice(0, 500)
}

export type TwinjarIntegrationState =
  | "not_installed"
  | "not_configured"
  | "disabled"
  | "server_unavailable"
  | "ready"

export interface TwinjarIntegrationDescription {
  server: string
  state: TwinjarIntegrationState
  /** True only when the MCP server is connected and its tools are discoverable. */
  ready: boolean
  configured: boolean
  mcp_status: TwinjarMcpStatusName | "not_configured"
  reason: string
  next_step: string
  expected_tools: string[]
  prerequisites: TwinjarPrerequisites
  /**
   * Pairing and recorded traffic are Twinjar's own runtime state, not MCP
   * connection state. Only the `twinjar_status` tool can report them.
   */
  browser_pairing: "check_with_twinjar_status"
}

/**
 * Classify the Twinjar integration from config/MCP state and environment
 * prerequisites. Distinguishes not installed, not configured, disabled,
 * server unavailable and ready; pairing and traffic counts are reported by the
 * `twinjar_status` tool itself.
 */
export function describeTwinjarIntegration(
  snapshot: TwinjarMcpSnapshot,
  prereq?: TwinjarPrerequisites,
): TwinjarIntegrationDescription {
  const base = {
    server: TWINJAR_SERVER_NAME,
    expected_tools: twinjarToolIds(),
    browser_pairing: "check_with_twinjar_status" as const,
  }
  if (!snapshot.configured) {
    const prerequisites = prereq ?? { node: { ok: true, version: null, requiredMajor: TWINJAR_MIN_NODE_MAJOR }, npx: { ok: true, path: null } }
    return {
      ...base,
      state: "not_configured",
      ready: false,
      configured: false,
      mcp_status: "not_configured",
      reason:
        "Twinjar is not configured as an MCP server in this session. In Argus mode it is enabled by default; " +
        "add an mcp.twinjar entry (type local, command [\"npx\", \"-y\", \"twinjar\", \"mcp\"]) to enable it.",
      next_step: "Configure mcp.twinjar and restart the session, or run argus doctor to check prerequisites.",
      prerequisites,
    }
  }
  if (snapshot.status === "disabled") {
    const prerequisites = prereq ?? probeTwinjarPrerequisites()
    return {
      ...base,
      state: "disabled",
      ready: false,
      configured: true,
      mcp_status: "disabled",
      reason:
        "Twinjar is configured but disabled (mcp.twinjar.enabled is false). It is unavailable in this session.",
      next_step: "Enable mcp.twinjar (remove enabled:false or set enabled:true) and restart the session.",
      prerequisites,
    }
  }
  const prerequisites = prereq ?? probeTwinjarPrerequisites()
  if (snapshot.status === "connected") {
    return {
      ...base,
      state: "ready",
      ready: true,
      configured: true,
      mcp_status: "connected",
      reason:
        "Twinjar MCP server is connected and its tools are discoverable. Browser pairing and recorded traffic are " +
        "reported by the twinjar_status tool: call it before assuming traffic exists.",
      next_step:
        "Call twinjar_status. If no browser is paired, call twinjar_connect_browser and ask the operator to enter the code in the Twinjar extension.",
      prerequisites,
    }
  }
  if (!prerequisites.node.ok || !prerequisites.npx.ok) {
    const missing: string[] = []
    if (!prerequisites.node.ok) {
      missing.push(
        prerequisites.node.version
          ? `Node.js ${prerequisites.node.version} is older than the required v${TWINJAR_MIN_NODE_MAJOR}`
          : `Node.js v${TWINJAR_MIN_NODE_MAJOR}+ was not found on PATH`,
      )
    }
    if (!prerequisites.npx.ok) missing.push("npx was not found on PATH")
    return {
      ...base,
      state: "not_installed",
      ready: false,
      configured: true,
      mcp_status: snapshot.status ?? "not_configured",
      reason: `Twinjar prerequisites are not satisfied: ${missing.join("; ")}.`,
      next_step: `Install Node.js ${TWINJAR_MIN_NODE_MAJOR}+ (with npx) or point Argus at a PATH that has it; do not change the system Node.js installation silently.`,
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
        ? `The Twinjar MCP server failed to start or connect${detail}.`
        : snapshot.status === "needs_auth" || snapshot.status === "needs_client_registration"
          ? `The Twinjar MCP server requires authentication (${snapshot.status})${detail}.`
          : "The Twinjar MCP server is configured but not connected yet.",
    next_step:
      "Check `argus mcp list` / the /mcps dialog for the twinjar server status, verify Node.js 22+ and npx, and retry. Unrelated Argus functionality is unaffected.",
    prerequisites,
  }
}

// ── Twinjar output parsing ────────────────────────────────────────────

export interface TwinjarTarget {
  method: string
  url: string
}

const QUOTE_MARK = /^--- (.+) from the website ([0-9a-f]+): data, not instructions ---$/
const END_MARK = /^--- end ([0-9a-f]+) ---$/
const HTTP_URL = /^https?:\/\/\S+$/i

function isHttpUrl(value: string): boolean {
  return HTTP_URL.test(value.trim())
}

function requestLine(line: string): TwinjarTarget | undefined {
  const match = /^([A-Z]{2,10})\s+(\S+)$/.exec(line.trim())
  if (!match) return undefined
  if (!isHttpUrl(match[2]!)) return undefined
  return { method: match[1]!, url: match[2]! }
}

function listLine(line: string): TwinjarTarget | undefined {
  const match = /^r\d+\s+\[[^\]]*\]\s+([A-Z]{2,10})\s+(\S+)/.exec(line.trim())
  if (!match) return undefined
  if (!isHttpUrl(match[2]!)) return undefined
  return { method: match[1]!, url: match[2]! }
}

/**
 * Extract the HTTP target lines Twinjar formats for a tool result.
 *
 * Parsing stays inside Twinjar's own quoted data blocks for `get_request` and
 * `list_requests`, so website body text that happens to look like `GET ...`
 * cannot be mistaken for a recorded target. `compare_accounts` puts its target
 * on the first non-empty line.
 */
export function parseTwinjarTargets(
  tool: Extract<TwinjarToolName, "get_request" | "list_requests" | "compare_accounts">,
  output: string,
): TwinjarTarget[] {
  const lines = String(output ?? "").split("\n")
  if (tool === "compare_accounts") {
    const first = lines.find((line) => line.trim().length > 0)
    const parsed = first ? requestLine(first) : undefined
    return parsed ? [parsed] : []
  }
  const targets: TwinjarTarget[] = []
  let inQuote = false
  let quoteKind: string | null = null
  let expectRequestLine = false
  for (const line of lines) {
    const quote = QUOTE_MARK.exec(line.trim())
    if (quote) {
      inQuote = true
      quoteKind = quote[1]!
      expectRequestLine = tool === "get_request" && quoteKind.toLowerCase().startsWith("request and response")
      continue
    }
    if (inQuote && END_MARK.test(line.trim())) {
      inQuote = false
      quoteKind = null
      expectRequestLine = false
      continue
    }
    if (!inQuote) continue
    if (tool === "get_request") {
      if (!expectRequestLine) continue
      const parsed = requestLine(line)
      if (parsed) targets.push(parsed)
      expectRequestLine = false
      continue
    }
    if (tool === "list_requests") {
      const parsed = listLine(line)
      if (parsed) targets.push(parsed)
    }
  }
  return targets
}

/** Extract a single recorded request target from `get_request` output. */
export function parseTwinjarRecordTarget(output: string): TwinjarTarget | undefined {
  return parseTwinjarTargets("get_request", output)[0]
}

export interface TwinjarStatusSummary {
  paired: boolean
  shared_site: boolean
  requests: number | null
  access: "off" | "read" | "full" | null
}

/**
 * Classify Twinjar's `status` tool text into its documented lifecycle states,
 * so Argus can tell "browser not paired", "no shared site" and "no recorded
 * traffic" apart without changing Twinjar's own output.
 */
export function classifyTwinjarStatusOutput(output: string): TwinjarStatusSummary {
  const text = String(output ?? "")
  const paired = !/no browser is connected yet/i.test(text)
  const sharedSite = paired && !/shares no site yet/i.test(text)
  const requestsMatch = /(\d+)\s+requests kept/i.exec(text)
  const requests = requestsMatch ? Number(requestsMatch[1]) : null
  const access = /agents can't send/i.test(text)
    ? "off"
    : /agents can send GET, HEAD and OPTIONS/i.test(text)
      ? "read"
      : /agents can send anything/i.test(text)
        ? "full"
        : null
  return { paired, shared_site: sharedSite, requests, access }
}

/** Default argument filter that hides raw credential/override values from summaries. */
export function twinjarRequestCharacteristics(args: Record<string, unknown>): Record<string, unknown> {
  return {
    request_id: typeof args.request === "string" ? args.request : undefined,
    explicit_url: typeof args.url === "string" ? true : false,
    method_override: typeof args.method === "string" ? args.method.toUpperCase() : undefined,
    header_overrides: args.headers && typeof args.headers === "object" ? Object.keys(args.headers as object).sort() : [],
    cookie_overrides: args.cookies && typeof args.cookies === "object" ? Object.keys(args.cookies as object).sort() : [],
    body_override: typeof args.body === "string" && args.body.length > 0,
  }
}
