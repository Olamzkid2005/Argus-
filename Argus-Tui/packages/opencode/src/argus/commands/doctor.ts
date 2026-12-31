import { promises as dns } from "dns"
import { accessSync, constants, existsSync, readFileSync, readdirSync, statSync } from "fs"
import { delimiter as pathDelimiter, join, resolve } from "path"
import { homedir } from "os"
import { StoragePaths } from "../storage/paths"
import { spawn } from "child_process"
import { connect as tcpConnect } from "net"
import { xdgData } from "xdg-basedir"
import { EngagementStore } from "../engagement/store"
import { CredentialStore } from "../engagement/credentials"
import { TargetValidator } from "../shared/target-validator"
import { WorkersBridge, resolveDefaultPython } from "../bridge/mcp-client"
import { acquireSharedWorker } from "../bridge/shared-worker"
import { PROJECT_ROOT } from "../shared/path"
import { ToolRegistry } from "../workflows/tool-registry"
import { LLMPlannerService } from "../planner/llm-service"
import { SECURITY_ROLES, describePermissionSurface } from "../agents/security-roles"
import { TWINJAR_MIN_NODE_MAJOR, probeTwinjarPrerequisites } from "../integrations/twinjar"
import { RADIOCHRON_MIN_NODE_MAJOR, probeRadiochronPrerequisites } from "../integrations/radiochron"
import { probeMcpadPrerequisites } from "../integrations/mcpad"
import { PENTESTER_TOOL_COUNT, PENTESTER_TOOLKIT_COUNT, probePentesterPrerequisites } from "../integrations/pentester"
import {
  ALLOW_AMBIENT_ENV_VAR,
  ignoredAmbientLlmEnvVars,
  resolvePlannerModel,
} from "../planner/model-registry"

/**
 * Read provider credentials from OpenCode's own auth.json (stored in XDG data dir).
 * This is the canonical source of provider config when users configure providers
 * through the OpenCode TUI or `opencode providers set` — not through .env files.
 */
interface OpenCodeAuthEntry {
  type: "api" | "oauth" | "wellknown"
  key?: string
  access?: string
  token?: string
  [key: string]: unknown
}

function readOpenCodeProviders(): Record<string, OpenCodeAuthEntry> {
  const dataDir = xdgData ?? join(homedir(), ".local", "share")
  const authPath = join(dataDir, "opencode", "auth.json")
  try {
    return JSON.parse(readFileSync(authPath, "utf-8"))
  } catch {
    return {}
  }
}

/**
 * Extract usable API keys from OpenCode's provider registry.
 * Returns the first key found (api.type.key, oauth.access, or wellknown.key/token).
 */
function findOpenCodeApiKey(): string | undefined {
  const providers = readOpenCodeProviders()
  // Prefer the provider the planner is actually configured to use (e.g. the
  // "refuseless/" prefix of ARGUS_PLANNER_MODEL) before falling back to the
  // first registry entry. Taking the first entry blindly tested an unrelated
  // provider's key against the wrong endpoint.
  const plannerProvider = process.env.ARGUS_PLANNER_MODEL?.split("/")[0]
  const ordered = plannerProvider && providers[plannerProvider]
    ? [plannerProvider, ...Object.keys(providers)]
    : Object.keys(providers)
  const keyOf = (entry: OpenCodeAuthEntry | undefined) => {
    if (!entry) return undefined
    if (entry.type === "api" && entry.key) return entry.key
    if (entry.type === "oauth" && entry.access) return entry.access
    if (entry.type === "wellknown" && (entry.key || entry.token)) return entry.key ?? entry.token
    return undefined
  }
  for (const id of ordered) {
    const key = keyOf(providers[id])
    if (key) return key
  }
  return undefined
}

interface CheckResult {
  name: string
  status: "PASS" | "WARN" | "FAIL"
  message: string
}

export async function doctorCommand(options?: {
  workersPath?: string
  pythonPath?: string
  online?: boolean
  /** Already-connected worker to reuse instead of spawning. */
  bridge?: WorkersBridge
  /** Use the process-wide TUI worker cache and leave it running for reuse. */
  sharedWorker?: boolean
}): Promise<CheckResult[]> {
  // The checks are independent (local probes plus one shared-worker ping), so
  // run them concurrently. Sequential awaits made /doctor the sum of its
  // slowest checks (e.g. a 30s Playwright fallback plus worker startup).
  //
  // Two phases: the synchronous checks plus the Redis ping run first, while
  // the event loop is quiet. The spawn-heavy checks below (worker startup,
  // ~40 concurrent toolchain probes, Playwright) can saturate a Windows box
  // for seconds (Defender scans every child process), which used to trip the
  // Redis 5s timer and the MCP 10s race even though both services answered in
  // milliseconds when probed directly.
  const phase1: CheckResult[] = await Promise.all([
    runtimeCheck(),
    pythonCheck(options?.pythonPath),
    redisCheck(),
    dbCheck(),
    credCheck(),
    envCheck(),
    scopeCheck(),
    configValidationCheck(),
    securityAgentsCheck(),
    dnsCheck(),
    twinjarCheck(),
    radiochronCheck(),
    mcpadCheck(),
    pentesterCheck(),
  ])
  const phase2: CheckResult[] = await Promise.all([
    mcpCheck(options?.workersPath, options?.pythonPath, {
      bridge: options?.bridge,
      shared: options?.sharedWorker,
    }),
    playwrightCheck(),
    toolchainCheck(),
    zwordCheck(options?.pythonPath),
  ])
  // The planner check boots OpenCode's managed Effect runtime, which keeps
  // background fibers alive. Running it alongside the spawn-heavy checks made
  // Bun's child_process spawns stall while that runtime was active, so run it
  // only after they have finished. The result order below is unaffected.
  phase2.push(await plannerLLMCheck())
  // Preserve the historical check order in the output.
  const byName = new Map<string, CheckResult>(
    [...phase1, ...phase2].map((r) => [r.name, r]),
  )
  const order = [
    "Runtime",
    "Python Runtime",
    "MCP Worker",
    "Playwright",
    "Redis",
    "Database",
    "Credentials",
    "Configuration",
    "Scope Protection",
    "Planner LLM",
    "DNS Resolution",
    "Config Validation",
    "Toolchain",
    "Zword (optional)",
    "Security Agents",
    "Twinjar (optional)",
    "Radiochron (optional)",
    "mcpAD (optional)",
    "Pentester MCP (optional)",
  ]
  const results: CheckResult[] = order.map((name) => byName.get(name)!)

  // --online flag: runs LLM provider connectivity check
  if (options?.online) {
    results.push(await llmProviderCheck())
  }

  return results
}

function twinjarCheck(): CheckResult {
  // Optional external MCP capability: a missing prerequisite is a WARN, never a
  // FAIL, because Argus must remain fully usable without Twinjar.
  const prereq = probeTwinjarPrerequisites()
  const issues: string[] = []
  if (!prereq.node.ok) {
    issues.push(
      prereq.node.version
        ? `Node.js ${prereq.node.version} is older than Twinjar's required v${TWINJAR_MIN_NODE_MAJOR}`
        : `Node.js v${TWINJAR_MIN_NODE_MAJOR}+ was not found on PATH`,
    )
  }
  if (!prereq.npx.ok) issues.push("npx was not found on PATH")
  if (issues.length > 0) {
    return {
      name: "Twinjar (optional)",
      status: "WARN",
      message:
        `${issues.join("; ")}. Twinjar is optional — Argus works without it. ` +
        "Install Node.js 22+ with npx to enable authenticated traffic recording/replay.",
    }
  }
  return {
    name: "Twinjar (optional)",
    status: "PASS",
    message:
      `Node.js ${prereq.node.version} and npx (${prereq.npx.path ?? "npx"}) available. ` +
      "MCP server 'twinjar' is enabled by default in Argus sessions " +
      "(disable with mcp.twinjar.enabled=false). Browser pairing and recorded traffic are " +
      "reported by the twinjar_status tool inside a session; the /mcps dialog shows server status.",
  }
}

function radiochronCheck(): CheckResult {
  // Optional external MCP capability: a missing prerequisite is a WARN, never a
  // FAIL, because Argus must remain fully usable without RadioChron.
  const prereq = probeRadiochronPrerequisites()
  const issues: string[] = []
  if (!prereq.node.ok) {
    issues.push(
      prereq.node.version
        ? `Node.js ${prereq.node.version} is older than RadioChron's required v${RADIOCHRON_MIN_NODE_MAJOR}`
        : `Node.js v${RADIOCHRON_MIN_NODE_MAJOR}+ was not found on PATH`,
    )
  }
  if (!prereq.npx.ok) issues.push("npx was not found on PATH")
  if (issues.length > 0) {
    return {
      name: "Radiochron (optional)",
      status: "WARN",
      message:
        `${issues.join("; ")}. RadioChron is optional — Argus works without it. ` +
        "Install Node.js 18+ with npx to enable local Wi-Fi diagnostics and BLE observation.",
    }
  }
  return {
    name: "Radiochron (optional)",
    status: "PASS",
    message:
      `Node.js ${prereq.node.version} and npx (${prereq.npx.path ?? "npx"}) available. ` +
      "MCP server 'radiochron' is enabled by default in Argus sessions " +
      "(disable with mcp.radiochron.enabled=false). It provides read-only Wi-Fi/BLE diagnostics; " +
      "it does not capture handshakes, deauthenticate or crack WPA keys. " +
      "The /mcps dialog shows server status.",
  }
}

function mcpadCheck(): CheckResult {
  // Optional external MCP capability: a missing prerequisite is a WARN, never a
  // FAIL, because Argus must remain fully usable without mcpAD.
  const prereq = probeMcpadPrerequisites()
  const issues: string[] = []
  if (!prereq.uv.ok) issues.push("uv was not found on PATH")
  if (!prereq.uvx.ok) issues.push("uvx was not found on PATH")
  if (issues.length > 0) {
    return {
      name: "mcpAD (optional)",
      status: "WARN",
      message:
        `${issues.join("; ")}. mcpAD is optional — Argus works without it. ` +
        "Install uv (which provides uvx) to enable read-only Active Directory / LDAP audit tools.",
    }
  }
  if (!prereq.ad_config.ok) {
    return {
      name: "mcpAD (optional)",
      status: "WARN",
      message:
        `uv/uvx available, but AD connection settings are missing. MCP server 'mcpad' is enabled by default in Argus ` +
        "sessions (disable with mcp.mcpad.enabled=false). Configure ~/.msad.toml with `msad init` or set MSAD_* environment " +
        "variables before calling the read-only audit tools. Optional write tools exist only with server-side " +
        "MCPAD_ALLOW_WRITE=1, which Argus never sets.",
    }
  }
  return {
    name: "mcpAD (optional)",
    status: "PASS",
    message:
      `uv/uvx available (${prereq.uv.version ?? "uv"}) and AD settings found (${prereq.ad_config.source}). ` +
      "MCP server 'mcpad' is enabled by default in Argus sessions (disable with mcp.mcpad.enabled=false). " +
      "It provides read-only AD/LDAP audit tools; optional group/account writes require server-side " +
      "MCPAD_ALLOW_WRITE=1. The /mcps dialog shows server status.",
  }
}

function pentesterCheck(): CheckResult {
  // Optional external MCP capability: a missing prerequisite is a WARN, never a
  // FAIL, because Argus must remain fully usable without Pentester-MCP.
  const prereq = probePentesterPrerequisites()
  const issues: string[] = []
  if (!prereq.uv.ok) issues.push("uv was not found on PATH")
  if (!prereq.uvx.ok) issues.push("uvx was not found on PATH")
  if (!prereq.config.ok) issues.push(`full config file not found at ${prereq.config.path}`)
  if (issues.length > 0) {
    return {
      name: "Pentester MCP (optional)",
      status: "WARN",
      message:
        `${issues.join("; ")}. Pentester-MCP is optional — Argus works without it. ` +
        "Install uv (which provides uvx) to run the pinned upstream package with the bundled full config.",
    }
  }
  return {
    name: "Pentester MCP (optional)",
    status: "PASS",
    message:
      `uv/uvx available (${prereq.uv.version ?? "uv"}) and full config present (${PENTESTER_TOOLKIT_COUNT} toolkits, ` +
      `${PENTESTER_TOOL_COUNT} MCP tools). MCP server 'pentester' is enabled by default in Argus sessions ` +
      "(disable with mcp.pentester.enabled=false). It runs locally via uvx from a pinned git commit; host tool " +
      "binaries (nmap, ffuf, sqlmap, john, ...) must be installed separately. The /mcps dialog shows server status.",
  }
}

export function securityAgentsCheck(): CheckResult {
  // Report the same roster agent.ts registers, and derive each allow/ask/deny
  // surface from the ruleset itself. A permission edit therefore changes this
  // report; a hand-written summary could silently drift from what is enforced.
  return {
    name: "Security Agents",
    status: "PASS",
    message: SECURITY_ROLES.map(
      (role) => `${role.name} [${role.mode}] ${describePermissionSurface(role.permission)}`,
    ).join("\n  "),
  }
}

function runtimeCheck(): CheckResult {
  return {
    name: "Runtime",
    status: "PASS",
    message: `Node.js ${process.version} on ${process.platform} ${process.arch}`,
  }
}

/**
 * Per-process cache for environment probes that passed. Spawning the venv
 * Python or the Playwright CLI costs seconds on a loaded machine, and the
 * installation does not change mid-process. Only PASS results are cached —
 * a failure is always re-probed, so fixing the setup is picked up on the
 * next run.
 */
const passCache = new Map<string, CheckResult>()

/**
 * Version-probe results keyed by `tool:path:mtimeMs`. A repeat run re-stats
 * the binary (cheap) and skips the spawn; an upgrade changes the mtime and
 * is always re-probed.
 */
const versionCache = new Map<string, string | null>()

async function pythonCheck(pythonPath?: string): Promise<CheckResult> {
  // Check exactly the interpreter the worker bridge will spawn, not a separate
  // search order — a passing check on a different Python proves nothing about
  // the one that has to import the worker's dependencies.
  const py = pythonPath ?? resolveDefaultPython()
  const cached = passCache.get(`python:${py}`)
  if (cached) return cached

  try {
    const version = await execCapture(py, ["--version"])
    if (version) {
      const result: CheckResult = {
        name: "Python Runtime",
        status: "PASS",
        message: `${version.trim()} (via ${py})`,
      }
      passCache.set(`python:${py}`, result)
      return result
    }
  } catch (error) {
    process.stderr.write(`[doctor] python check failed for ${py}: ${(error as Error).message}\n`)
  }

  return {
    name: "Python Runtime",
    status: "FAIL",
    message: `No usable Python runtime at ${py}. Set ARGUS_PYTHON or install python3.`,
  }
}

async function mcpCheck(
  workersPath?: string,
  pythonPath?: string,
  reuse?: { bridge?: WorkersBridge; shared?: boolean },
): Promise<CheckResult> {
  const wp = workersPath ?? join(PROJECT_ROOT, "argus-workers/mcp_server.py")

  if (!existsSync(wp)) {
    const alt = join(homedir(), "argus-workers", "mcp_server.py")
    if (existsSync(alt)) {
      return {
        name: "MCP Worker",
        status: "WARN",
        message: `Worker not at default path, found at ${alt}`,
      }
    }
    return {
      name: "MCP Worker",
      status: "FAIL",
      message: `Worker script not found at ${wp}. Ensure argus-workers is installed.`,
    }
  }

  const py = pythonPath ?? resolveDefaultPython()
  let bridge = reuse?.bridge
  if (!bridge && reuse?.shared) {
    try {
      bridge = await acquireSharedWorker({ workersPath: wp, pythonPath: py })
    } catch (error) {
      // Do not spawn a second worker here: the shared acquire already tried,
      // and a second 45s startup would just repeat the same failure.
      return {
        name: "MCP Worker",
        status: "FAIL",
        message: `Worker error: ${(error as Error).message}`,
      }
    }
  }
  const sharedBridge = bridge
  if (!bridge) bridge = new WorkersBridge(wp, py)
  const ownsBridge = sharedBridge === undefined
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    // A shared worker is already connected: a ping is the whole check. It must
    // not be disconnected here, or the next slash command pays the spawn cost
    // again.
    const connected = ownsBridge
      ? bridge.connect().then(async () => bridge.isHealthy())
      : bridge.isHealthy(10000)
    // Timeout the MCP connect/health check at 20s — Python worker startup
    // can hang if the interpreter or worker script has issues. 10s was too
    // tight on Windows: a cold start alone measures ~4s best-case (imports +
    // Defender scans), and any concurrent load pushed a healthy worker over
    // the line. The losing side of the race still settles (or rejects) after
    // we stop awaiting it; swallow it so a timed-out connect cannot surface
    // as an unhandled rejection.
    connected.catch(() => {})
    const healthy = await Promise.race([
      connected,
      new Promise<boolean>((_, reject) => {
        timer = setTimeout(() => reject(new Error("MCP worker connect timed out after 20s")), 20000)
      }),
    ])
    if (!healthy) {
      return {
        name: "MCP Worker",
        status: "FAIL",
        message: "Worker did not answer its ping",
      }
    }
    return {
      name: "MCP Worker",
      status: "PASS",
      message: ownsBridge ? "Worker responding via stdio JSON-RPC" : "Reused running worker — responding via stdio JSON-RPC",
    }
  } catch (error) {
    return {
      name: "MCP Worker",
      status: "FAIL",
      message: `Worker error: ${(error as Error).message}`,
    }
  } finally {
    if (timer) clearTimeout(timer)
    // Always tear down a bridge this check spawned, even when connect never
    // resolved: the spawned worker's stdio pipes keep the process alive, so a
    // timed-out health check would otherwise leave `argus doctor` hanging
    // forever. A shared bridge belongs to the caller and stays alive.
    if (ownsBridge) await bridge.disconnect().catch(() => {})
  }
}

async function playwrightCheck(): Promise<CheckResult> {
  const cached = passCache.get("playwright")
  if (cached) return cached

  // Run the package-local CLI with the current runtime instead of shelling out
  // to `npx`: npm's cold start takes 15-20s on Windows, which used to blow the
  // old 5s timeout and report Playwright missing on machines where it was
  // installed. Resolving the CLI directly is sub-second and platform-neutral.
  try {
    const { fileURLToPath } = await import("node:url")
    const { dirname } = await import("node:path")
    // Resolve the package entry point, not "playwright/cli.js": the package's
    // exports map does not expose cli.js, so a subpath resolve is rejected.
    const entry = fileURLToPath(import.meta.resolve("playwright"))
    const cli = join(dirname(entry), "cli.js")
          const output = await execCapture(process.execPath, [cli, "--version"], 15000)
      const version = output.trim().split(/\s+/).pop()
      const result: CheckResult = {
        name: "Playwright",
        status: "PASS",
        message: `Playwright CLI available${version ? ` (${version})` : ""}`,
      }
      passCache.set("playwright", result)
      return result
  } catch {
    // Playwright may be installed outside this package — fall back to npx.
  }

  try {
    // Use --no-install to avoid npx downloading packages on check. npm's cold
    // start is slow on Windows, so give it more headroom than a bare exec.
    await execCapture("npx", ["--no-install", "playwright", "--version"], 30000)
    const fallback: CheckResult = {
      name: "Playwright",
      status: "PASS",
      message: "Playwright CLI available",
    }
    passCache.set("playwright", fallback)
    return fallback
  } catch {
    return {
      name: "Playwright",
      status: "WARN",
      message: "Playwright CLI not found. Run: npx playwright install chromium",
    }
  }
}

/**
 * Encode one command in Redis' RESP protocol.
 *
 * Raw TCP keeps the doctor free of a Redis client dependency; the reply parser
 * below only needs the line terminator, so no library is pulled in.
 */
function respCommand(args: string[]): string {
  return `*${args.length}\r\n${args.map((arg) => `$${Buffer.byteLength(arg)}\r\n${arg}\r\n`).join("")}`
}

/**
 * Check Redis connectivity by TCP-connecting to the configured URL,
 * authenticating when the URL carries credentials, and sending PING.
 * Uses raw TCP (no redis client library needed).
 */
export async function redisCheck(): Promise<CheckResult> {
  const redisUrl = process.env.REDIS_URL || process.env.CELERY_BROKER_URL || ""
  if (!redisUrl) {
    return {
      name: "Redis",
      status: "WARN",
      message: "REDIS_URL not set — Celery/caching unavailable. Set REDIS_URL for full functionality.",
    }
  }

  // Parse host/port (and credentials) from redis:// URL
  let host = "localhost"
  let port = 6379
  let username = ""
  let password = ""
  try {
    const u = new URL(redisUrl)
    if (!u.hostname) {
      return {
        name: "Redis",
        status: "WARN",
        message: `REDIS_URL has no host: ${redisUrl}. Expected redis://host:port`,
      }
    }
    host = u.hostname
    port = parseInt(u.port || "6379", 10) || 6379
    username = u.username ? decodeURIComponent(u.username) : ""
    password = u.password ? decodeURIComponent(u.password) : ""
  } catch {
    return {
      name: "Redis",
      status: "WARN",
      message: `Cannot parse REDIS_URL: ${redisUrl}. Expected redis://host:port`,
    }
  }

  // TCP connect, AUTH when credentials are present, then PING.
  try {
    const result = await new Promise<{ ok: boolean; data: string }>((resolve_) => {
      const socket = tcpConnect(port, host, () => {
        // A password-protected server answers a bare PING with -NOAUTH, which
        // the old check reported as "did not respond with PONG" even though
        // Redis and its credentials were fine.
        const auth = password
          ? respCommand(username ? ["AUTH", username, password] : ["AUTH", password])
          : ""
        socket.write(auth + respCommand(["PING"]))
      })
      let data = ""
      const finish = (ok: boolean) => {
        clearTimeout(timer)
        socket.destroy()
        resolve_({ ok, data })
      }
      const timer = setTimeout(() => {
        data = "connection timed out after 5s"
        finish(false)
      }, 5000)
      // Redis keeps the connection open after replying, so resolving on "end"
      // (the previous behaviour) always burned the full timeout. A reply is
      // complete once PONG arrives or an error line starts.
      socket.on("data", (chunk: Buffer) => {
        data += chunk.toString()
        if (data.includes("+PONG") || /(^|\r\n)-/.test(data)) finish(true)
      })
      socket.on("end", () => finish(false))
      socket.on("error", (err: Error) => {
        data = err.message
        finish(false)
      })
    })

    // Redis PONG response is "+PONG\r\n"
    if (result.ok && result.data.includes("PONG")) {
      return {
        name: "Redis",
        status: "PASS",
        message: `Redis reachable at ${host}:${port}${password ? " (authenticated)" : ""} — responded to PING`,
      }
    }

    if (/NOAUTH|WRONGPASS|invalid password/i.test(result.data)) {
      return {
        name: "Redis",
        status: "FAIL",
        message: `Redis at ${host}:${port} rejected authentication: ${result.data.trim().slice(0, 80)}`,
      }
    }

    return {
      name: "Redis",
      status: "FAIL",
      message: `Redis at ${host}:${port} did not respond with PONG. Got: ${result.data.slice(0, 80)}`,
    }
  } catch (err) {
    return {
      name: "Redis",
      status: "FAIL",
      message: `Redis unreachable at ${host}:${port}: ${(err as Error).message}`,
    }
  }
}

function dbCheck(): CheckResult {
  try {
    const store = new EngagementStore()
    const path = StoragePaths.db
    const exists = existsSync(path)
    const engCount = store.listEngagements().length

    return {
      name: "Database",
      status: "PASS",
      message: exists
        ? `SQLite (WAL mode) at ${path} — ${engCount} engagement(s) stored`
        : "SQLite (WAL mode) ready — will be created on first assessment",
    }
  } catch (error) {
    return {
      name: "Database",
      status: "FAIL",
      message: `Database error: ${(error as Error).message}`,
    }
  }
}

async function dnsCheck(): Promise<CheckResult> {
  try {
    await dns.resolve("dns.google")
    return {
      name: "DNS Resolution",
      status: "PASS",
      message: "DNS resolution working (dns.google resolved)",
    }
  } catch {
    return {
      name: "DNS Resolution",
      status: "WARN",
      message: "DNS resolution failed — DNS-reliant tools (subfinder, amass, dnsx) may not work. Check container DNS config.",
    }
  }
}

function scopeCheck(): CheckResult {
  try {
    const validator = new TargetValidator()
    const cfg = validator.load()
    const scope = cfg.scope
    const state = validator.scopeConfigurationState
    const mode = String(scope?.mode ?? "allowlist").toLowerCase()
    const allowed = scope?.allowed_targets ?? []
    if (state === "fail_closed") {
      return {
        name: "Scope Protection",
        status: "FAIL",
        message:
          "Scope configuration is unreadable or invalid — failing closed (all targets denied). Fix the YAML/JSON error in argus.config.yaml or ~/.argus/config.yaml.",
      }
    }
    if (mode === "warn" || mode === "open") {
      return {
        name: "Scope Protection",
        status: "WARN",
        message:
          `Legacy unsafe scope mode '${mode}' is not authorization; Argus enforces allowlist and fails closed. ` +
          `Set security.scope.mode: allowlist and add authorized hosts to security.scope.allowed_targets.`,
      }
    }
    if (allowed.length === 0) {
      return {
        name: "Scope Protection",
        status: "WARN",
        message:
          `Scope mode is '${mode}' but security.scope.allowed_targets is empty — all network operations will be refused (fail-closed). ` +
          `Add authorized target host(s) in argus.config.yaml.`,
      }
    }
    if ((process.env.ARGUS_ALLOW_UNSCOPED ?? "").toLowerCase() in (["1", "true", "yes"])) {
      return {
        name: "Scope Protection",
        status: "WARN",
        message:
          `Scope allowlist has ${allowed.length} target(s), but ARGUS_ALLOW_UNSCOPED is set; the override is ignored under ` +
          `allowlist/enforce scope, autonomous runs and production. Unset it to avoid confusion.`,
      }
    }
    return {
      name: "Scope Protection",
      status: "PASS",
      message: `Scope mode is '${mode}' with ${allowed.length} allowed target pattern(s)`,
    }
  } catch (error) {
    return {
      name: "Scope Protection",
      status: "FAIL",
      message: `Scope configuration could not be inspected: ${(error as Error).message}`,
    }
  }
}

function envCheck(): CheckResult {
  const envPath = StoragePaths.env
  const localEnv = join(PROJECT_ROOT, ".env")
  const workerEnv = join(PROJECT_ROOT, "argus-workers", ".env")
  const envFileFound = existsSync(envPath) || existsSync(localEnv) || existsSync(workerEnv)

  // Argus's own convention (used by the Python worker) is LLM_API_KEY.
  const argusOwnKey = !!process.env.LLM_API_KEY

  // Ambient provider keys belong to whichever tool exported them — Argus no
  // longer uses them, so they must not count as "configured".
  const ignoredAmbient = ignoredAmbientLlmEnvVars()

  // OpenCode's own provider registry is the supported source.
  const providers = readOpenCodeProviders()
  const providerCount = Object.keys(providers).length
  const providerNames = Object.keys(providers).join(", ")
  const openCodeKey = findOpenCodeApiKey()

  if (openCodeKey) {
    return {
      name: "Configuration",
      status: "PASS",
      message: `${providerCount} provider(s) configured in OpenCode registry: ${providerNames}`,
    }
  }

  if (argusOwnKey) {
    return {
      name: "Configuration",
      status: "PASS",
      message: "LLM_API_KEY set in the environment (argus-workers convention)",
    }
  }

  if (envFileFound) {
    return {
      name: "Configuration",
      status: "WARN",
      message: "Environment file found but no LLM provider configured. Configure a provider in OpenCode, or set LLM_API_KEY.",
    }
  }

  if (ignoredAmbient.length > 0) {
    return {
      name: "Configuration",
      status: "WARN",
      message:
        `No provider configured for Argus. Ignoring ambient ${ignoredAmbient.join(", ")} — ` +
        `Argus uses OpenCode's provider registry only (set ${ALLOW_AMBIENT_ENV_VAR}=1 to opt in).`,
    }
  }

  return {
    name: "Configuration",
    status: "WARN",
    message: "No .env file, OpenCode provider registry, or LLM_API_KEY found. Deterministic mode will still work.",
  }
}

/**
 * Check the planner LLM configuration.
 *
 * The planner resolves provider, model and credentials from OpenCode's
 * provider registry (auth.json + models.dev) — ambient provider env vars are
 * ignored. This check reports exactly what the planner *will* use, so a
 * mis-resolved provider can never be silent.
 */
async function plannerLLMCheck(): Promise<CheckResult> {
  const modelDesc = LLMPlannerService.getModelEnvVarDescription()
  const ignored = ignoredAmbientLlmEnvVars()
  const ignoredNote = ignored.length
    ? ` Ignored ambient ${ignored.join(", ")} — set ${ALLOW_AMBIENT_ENV_VAR}=1 to opt in.`
    : ""

  try {
    const resolution = await resolvePlannerModel()

    if (!resolution.ok) {
      return {
        name: "Planner LLM",
        status: "WARN",
        message: `${modelDesc} — ${resolution.reason} Planner will use deterministic mode.${ignoredNote}`,
      }
    }

    const sourceLabel =
      resolution.source === "explicit"
        ? "ARGUS_PLANNER_MODEL"
        : resolution.source === "default"
          ? "OpenCode default model"
          : "first configured provider"

    return {
      name: "Planner LLM",
      status: "PASS",
      message: `Model: ${resolution.providerID}/${resolution.modelID} — from OpenCode provider registry (${sourceLabel}).${ignoredNote}`,
    }
  } catch (e) {
    return {
      name: "Planner LLM",
      status: "WARN",
      message: `Planner LLM check failed: ${(e as Error).message}`,
    }
  }
}

/**
 * Validate that key .env configuration values are consistent.
 * Checks:
 *  - POSTGRES_PASSWORD matches the password embedded in DATABASE_URL
 *  - .env file exists (warn if it doesn't)
 *  - REDIS_URL is set (Path B / Celery only)
 */
function configValidationCheck(): CheckResult {
  const issues: string[] = []

  // docker-compose reads a repo-root .env; the worker reads argus-workers/.env.
  const envPath = join(PROJECT_ROOT, ".env")
  const workerEnvPath = join(PROJECT_ROOT, "argus-workers", ".env")
  const anyEnvFile = existsSync(envPath) || existsSync(workerEnvPath)
  if (!anyEnvFile) {
    issues.push("No .env file found at project root or argus-workers/.env. Copy .env.example to .env before running docker-compose.")
  }

  // Check POSTGRES_PASSWORD matches the password in DATABASE_URL
  const pgPass = process.env.POSTGRES_PASSWORD
  const dbUrl = process.env.DATABASE_URL

  if (pgPass && dbUrl) {
    try {
      // Extract password from DATABASE_URL: postgresql://user:password@host:port/db
      const match = dbUrl.match(/postgresql:\/\/[^:]+:([^@]+)@/)
      if (match) {
        const urlPassword = match[1]
        if (urlPassword !== pgPass) {
          issues.push(
            `POSTGRES_PASSWORD ("${pgPass}") does not match the password in DATABASE_URL ("${urlPassword}"). ` +
            "PostgreSQL authentication will fail. Update both to match."
          )
        }
      }
    } catch {
      // If parsing fails, skip the check
    }
  }

  // Check REDIS_URL is set for workflows (celery/cache need it — Path B only)
  if (!process.env.REDIS_URL) {
    issues.push("REDIS_URL is not set. The unattended Celery path requires Redis; the CLI paths (assess/report) do not.")
  }

  if (issues.length === 0) {
    return {
      name: "Config Validation",
      status: "PASS",
      message: "Environment configuration is consistent",
    }
  }

  return {
    name: "Config Validation",
    status: "WARN",
    message: issues.join(" | "),
  }
}


function credCheck(): CheckResult {
  const credStore = new CredentialStore()
  const inspection = credStore.inspect()
  const path = inspection.path
  switch (inspection.state) {
    case "absent":
      return {
        name: "Credentials",
        status: "WARN",
        message: `No credentials file found at ${path}. Browser verifiers may fail for authenticated targets.`,
      }
    case "encrypted":
    case "plaintext": {
      const count = inspection.roleCount ?? 0
      if (count > 0) {
        return {
          name: "Credentials",
          status: "PASS",
          message: `${count} role(s) available in ${inspection.state} credentials file at ${path}`,
        }
      }
      return {
        name: "Credentials",
        status: "WARN",
        message: `${inspection.state === "encrypted" ? "Encrypted" : "Plaintext"} credentials file exists at ${path} but has no role entries.`,
      }
    }
    case "encrypted_no_key":
      return {
        name: "Credentials",
        status: "WARN",
        message: `Encrypted credentials file exists at ${path}, but the master key is unavailable. Load the key (argus encryption init/import) or credentials cannot be used.`,
      }
    case "unreadable":
      return {
        name: "Credentials",
        status: "WARN",
        message: `Credentials file at ${path} is unreadable${inspection.error ? `: ${inspection.error}` : ""}.`,
      }
    case "corrupt":
    default:
      return {
        name: "Credentials",
        status: "WARN",
        message: `Credentials file at ${path} is corrupt or has an invalid format${inspection.error ? `: ${inspection.error}` : ""}; it was not loaded.`,
      }
  }
}

interface ToolVersionDef {
  name: string
  min_version?: string
  version_cmd?: string
  version_regex?: string
}

/**
 * Build a version check map from the canonical tool-definitions.yaml.
 * Falls back to an empty map if the YAML can't be loaded.
 */
export function loadToolVersionChecks(definitionsPath?: string): Map<string, ToolVersionDef> {
  const map = new Map<string, ToolVersionDef>()
  try {
    const registry = new ToolRegistry()
    const defsPath = definitionsPath ?? join(PROJECT_ROOT, "Argus-Tui/packages/opencode/src/argus/workflows/tool-definitions.yaml")
    registry.load(defsPath)
    for (const tool of registry.listTools()) {
      if (tool.version_cmd) {
        map.set(tool.name, {
          name: tool.name,
          version_cmd: tool.version_cmd,
          version_regex: tool.version_regex,
          min_version: tool.min_version,
        })
      }
    }
  } catch (e) {
    process.stderr.write(`[doctor] Failed to load tool version checks: ${(e as Error).message}\n`)
  }
  return map
}

/**
 * Resolve a binary via PATH without spawning `where`/`which`, returning its
 * full path (or null).
 *
 * Mirrors executable lookup: the current directory plus every PATH entry, with
 * PATHEXT suffixes on Windows and the executable bit elsewhere. Plain `stat`
 * calls are milliseconds; one child process per tool is not.
 */
function findOnPath(tool: string): string | null {
  const rawPath = process.env.PATH ?? ""
  const extraDirs: string[] = []
  // Mirror the Python worker's augmented PATH (tools/tool_utils.py
  // get_augmented_path) so Doctor sees a tool installed in the worker venv,
  // project venv, ~/.local/bin, ~/go/bin or an operator-declared
  // ARGUS_EXTRA_PATH directory — not only what the shell PATH happens to hold.
  try {
    extraDirs.push(join(homedir(), ".local", "bin"))
    extraDirs.push(join(homedir(), "go", "bin"))
    extraDirs.push(join(PROJECT_ROOT, "argus-workers", "venv", "bin"))
    extraDirs.push(join(PROJECT_ROOT, "argus-workers", ".venv", "bin"))
    const py = resolveDefaultPython()
    if (py) extraDirs.push(join(py, ".."))
  } catch {
    // Resolution helpers are best-effort; fall back to PATH.
  }
  for (const part of (process.env.ARGUS_EXTRA_PATH ?? "").split(pathDelimiter)) {
    if (part) extraDirs.push(part.replace(/^["']|["']$/g, ""))
  }
  const dirs = [
    process.cwd(),
    ...extraDirs,
    ...rawPath
      .split(pathDelimiter)
      .filter(Boolean)
      .map((d) => d.replace(/^["']|["']$/g, "")),
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
  ]
  if (process.platform === "win32") {
    const exts = (process.env.PATHEXT ?? ".EXE;.BAT;.CMD").split(";").map((e) => e.toLowerCase())
    const candidates = new Set<string>([tool])
    for (const ext of exts) {
      if (ext) candidates.add(tool.toLowerCase().endsWith(ext) ? tool : tool + ext)
    }
    for (const dir of dirs) {
      for (const name of candidates) {
        try {
          const full = join(dir, name)
          if (existsSync(full)) return full
        } catch {
          // unreadable directory — keep looking
        }
      }
    }
    return null
  }
  for (const dir of dirs) {
    try {
      const full = join(dir, tool)
      accessSync(full, constants.X_OK)
      return full
    } catch {
      // not here — keep looking
    }
  }
  return null
}

export function parseSemver(version: string): number[] {
  return version.split(".").map((p) => {
    const n = parseInt(p, 10)
    return isNaN(n) ? 0 : n
  })
}

export function compareVersions(a: string, b: string): number {
  const aParts = parseSemver(a)
  const bParts = parseSemver(b)
  for (let i = 0; i < Math.max(aParts.length, bParts.length); i++) {
    const diff = (aParts[i] ?? 0) - (bParts[i] ?? 0)
    if (diff !== 0) return diff
  }
  return 0
}

/** Toolchain check: verify security tool binaries exist on PATH and check versions.
 *
 * Async and parallel: the synchronous version ran `where`/`which` plus a version
 * probe per tool back-to-back on the main thread, which alone cost tens of
 * seconds on a loaded machine and stalled every other check behind it.
 */
/**
 * Report the optional Zword backend — never a failure.
 *
 * Zword adds fast whole-binary static analysis (pseudocode, cross-references,
 * binary diffing) for REA; its absence leaves every existing reversing tool in
 * place. So this check is PASS when it resolves a version, WARN when it is
 * missing or disabled, and never FAIL: a machine without Zword is a supported
 * configuration, not a broken one.
 *
 * The probe runs the worker's own adapter (`--op availability`) so the doctor
 * reports exactly what the tool calls will see — same PATH augmentation,
 * same import root and store — instead of a second, drifting resolution.
 */
async function zwordCheck(pythonPath?: string): Promise<CheckResult> {
  const py = pythonPath ?? resolveDefaultPython()
  const shim = join(PROJECT_ROOT, "argus-workers/tools/scripts/zword_shim.py")
  const name = "Zword (optional)"

  if (!existsSync(shim)) {
    return { name, status: "WARN", message: `adapter missing at ${shim}; REA runs without Zword` }
  }

  try {
    const output = await execCapture(py, [shim, "--op", "availability"], 20000)
    const document = JSON.parse(output) as {
      success?: boolean
      zword?: { available?: boolean; version?: string; binary?: string; reason?: string; mcp_binary?: string }
      import_root?: string
    }
    const zword = document.zword ?? {}
    if (document.success && zword.available) {
      return {
        name,
        status: "PASS",
        message: `zword ${zword.version ?? "(version unknown)"} at ${zword.binary}` +
          (zword.mcp_binary ? `; mcp: ${zword.mcp_binary}` : "; zword-mcp not found") +
          (document.import_root ? `; imports: ${document.import_root}` : ""),
      }
    }
    return {
      name,
      status: "WARN",
      message: `${zword.reason ?? "not available"}; REA continues with its existing reversing tools`,
    }
  } catch (error) {
    // execCapture rejects on a non-zero exit, which is exactly what an absent
    // or disabled Zword returns — that is the WARN path, not an error.
    const message = (error as Error).message ?? String(error)
    const detail = message.match(/\{.*\}/s)?.[0]
    if (detail) {
      try {
        const document = JSON.parse(detail) as { zword?: { reason?: string } }
        return {
          name,
          status: "WARN",
          message: `${document.zword?.reason ?? "not available"}; REA continues with its existing reversing tools`,
        }
      } catch {
        // fall through to the generic wording
      }
    }
    return {
      name,
      status: "WARN",
      message: `availability probe failed (${message}); REA continues with its existing reversing tools`,
    }
  }
}

async function toolchainCheck(): Promise<CheckResult> {
  const found: string[] = []
  const missing: string[] = []
  const versionWarnings: string[] = []

  // Build a map of tool → version check info from the canonical tool-definitions.yaml
  const versionCheckMap = loadToolVersionChecks()

  // Tools considered "core" (expected to be installed, warn if missing).
  // sqlmap is one of the worker's six critical tools and drives the SQLi
  // verification contract; a missing binary used to surface only at worker
  // startup/preflight, not in Doctor.
  const coreTools = new Set<string>(["nuclei", "nmap", "gitleaks", "semgrep", "trivy", "sqlmap"])

  // ── Scan the authoritative tool definitions directory ──────────────
  // This is the same directory the Python MCP worker reads.
  const toolsDefDir = join(PROJECT_ROOT, "argus-workers/tools/definitions")
  let allToolNames: string[] = []
  try {
    const files = readdirSync(toolsDefDir)
    for (const file of files) {
      if (file.endsWith(".yaml") || file.endsWith(".yml")) {
        allToolNames.push(file.replace(/\.(yaml|yml)$/, ""))
      }
    }
    allToolNames.sort()
  } catch {
    // tools/definitions/ not available — fall back to builtin names
    allToolNames = Array.from(versionCheckMap.keys()).sort()
  }

  // ── Check each tool ────────────────────────────────────────────────
  // PATH scan with plain filesystem stats — spawning `where`/`which` once
  // per tool meant 40+ child processes fighting the worker and Playwright
  // probes for the CPU, which alone cost ~10s on a loaded machine.
  // Resolved paths double as version-probe cache keys (see below).
  const toolPaths = new Map<string, string>()
  for (const tool of allToolNames) {
    const full = findOnPath(tool)
    if (full) {
      found.push(tool)
      toolPaths.set(tool, full)
    } else if (coreTools.has(tool)) {
      missing.push(tool)
    }
  }

  // Version checks — only for found tools that have a version check defined.
  // Concurrent in small batches: each probe has its own 5s timeout, but an
  // unbounded Promise.all over ~40 spawns saturated Windows boxes (Defender
  // scans every child), starving the Redis/MCP checks sharing the loop.
  // Results are cached against the binary's mtime, so repeats skip the spawn
  // entirely while an upgrade (new mtime) is always re-probed.
  const probeVersion = async (tool: string): Promise<string | null> => {
      const versionDef = versionCheckMap.get(tool)
      if (!versionDef?.version_cmd || !versionDef?.min_version) return null
      const full = toolPaths.get(tool)!
      let mtimeMs = 0
      try {
        mtimeMs = statSync(full).mtimeMs
      } catch {
        return null
      }
      const cacheKey = `${tool}:${full}:${mtimeMs}`
      const hit = versionCache.get(cacheKey)
      if (hit !== undefined) return hit
      let warning: string | null = null
      try {
        const parts = versionDef.version_cmd.split(/\s+/)
        const output = await execCapture(parts[0]!, parts.slice(1), 5000)
        const regex = versionDef.version_regex
        const match = regex ? output.match(new RegExp(regex)) : null
        if (match) {
          const version = match[0]
          if (compareVersions(version, versionDef.min_version) < 0) {
            warning = `${tool} v${version} < min v${versionDef.min_version}`
          }
        }
      } catch {
        // version check failed — skip (tool still works, just can't verify version)
      }
      versionCache.set(cacheKey, warning)
      return warning
  }
  const versionResults: (string | null)[] = []
  const PROBE_CONCURRENCY = 4
  for (let i = 0; i < found.length; i += PROBE_CONCURRENCY) {
    const chunk = await Promise.all(found.slice(i, i + PROBE_CONCURRENCY).map(probeVersion))
    versionResults.push(...chunk)
  }
  for (const warning of versionResults) {
    if (warning) versionWarnings.push(warning)
  }

  // Build a clean message. The registry has 46 tools, but many are niche/optional.
  // Only the "core" set are expected — everything else is a bonus.
  const corePresent = [...coreTools].filter((t) => found.includes(t))
  const extrasCount = found.length - corePresent.length

  const parts: string[] = []
  if (found.length > 0) {
    parts.push(`${found.length} tools on PATH`)
    parts.push(`core: ${corePresent.join(", ")}`)
    if (extrasCount > 0) parts.push(`+${extrasCount} additional`)
  } else {
    parts.push("0 tools found on PATH")
  }
  if (missing.length > 0) parts.push(`MISSING: ${missing.join(", ")}`)
  if (versionWarnings.length > 0) parts.push(...versionWarnings)

  const hasErrors = missing.length > 0
  const hasWarnings = versionWarnings.length > 0 || found.length === 0

  return {
    name: "Toolchain",
    status: hasErrors ? "FAIL" : hasWarnings ? "WARN" : "PASS",
    message: parts.join("; "),
  }
}

/** Mask an API key for safe display — shows only the first 4 chars + type hint */
function maskKey(key: string): string {
  if (key.length <= 8) return "<configured>"
  const prefix = key.slice(0, 4)
  const hash = key.length.toString(16)
  return `${prefix}-<${hash}>`
}

/** Match an API key to its likely provider based on known prefixes */
function matchKeyToProvider(key: string): string | null {
  if (key.startsWith("ul_")) return "uncensoredlabs"
  if (key.startsWith("sk-ant-")) return "anthropic"
  if (key.startsWith("sk-or-")) return "openrouter"
  if (key.startsWith("sk-") && !key.startsWith("sk-ant-")) return "openai"
  return null
}

/** Known endpoint URLs for common providers used in connectivity pings */
const PROVIDER_ENDPOINTS: Record<string, string> = {
  // The custom UncensoredLabs/Refuseless endpoints work with the operator key in
  // this build, so try them first: a non-401 from an earlier public provider
  // otherwise stops the probe before a valid key is ever checked.
  uncensoredlabs: "https://uncensoredlabs.dev/v1/models",
  refuseless: "https://api.refuseless.com/v1/models",
  openai: "https://api.openai.com/v1/models",
  anthropic: "https://api.anthropic.com/v1/messages",
  google: "https://generativelanguage.googleapis.com/v1beta/models",
  groq: "https://api.groq.com/openai/v1/models",
  mistral: "https://api.mistral.ai/v1/models",
  openrouter: "https://openrouter.ai/api/v1/models",
  together: "https://api.together.xyz/v1/models",
  deepseek: "https://api.deepseek.com/v1/models",
}

/** Known auth-header formats for common providers */
function buildAuthHeader(providerID: string, key: string): [string, string] {
  switch (providerID) {
    case "google":
      return ["x-goog-api-key", key]
    case "anthropic":
      return ["x-api-key", key]
    default:
      return ["Authorization", `Bearer ${key}`]
  }
}

/** LLM provider check: tests LLM connectivity with a minimal ping */
async function llmProviderCheck(): Promise<CheckResult> {
  // Collect API keys from all sources
  const envKeys: Array<{ key: string; source: string }> = []
  if (process.env.LLM_API_KEY) envKeys.push({ key: process.env.LLM_API_KEY, source: "LLM_API_KEY" })
  if (process.env.UNCENSOREDLABS_API_KEY) envKeys.push({ key: process.env.UNCENSOREDLABS_API_KEY, source: "UNCENSOREDLABS_API_KEY" })
  if (process.env.ANTHROPIC_API_KEY) envKeys.push({ key: process.env.ANTHROPIC_API_KEY, source: "ANTHROPIC_API_KEY" })
  if (process.env.OPENAI_API_KEY) envKeys.push({ key: process.env.OPENAI_API_KEY, source: "OPENAI_API_KEY" })

  // Also try keys from OpenCode's provider registry
  const openCodeKey = findOpenCodeApiKey()
  if (openCodeKey) {
    envKeys.push({ key: openCodeKey, source: "OpenCode provider registry" })
  }

  if (envKeys.length === 0) {
    return { name: "LLM Provider", status: "WARN", message: "No API key configured. Set LLM_API_KEY or configure a provider in OpenCode." }
  }

  // Determine which provider to test based on env or fallback
  const configuredProvider = process.env.LLM_PROVIDER || ""
  const providers = readOpenCodeProviders()

  // Try each discovered key against the configured/default endpoint
  for (const { key, source } of envKeys) {
    // Determine which providers this key is suitable for based on key prefix
    const matchedProvider = matchKeyToProvider(key)

    // Try the explicitly configured provider first
    if (configuredProvider && PROVIDER_ENDPOINTS[configuredProvider]) {
      // Skip if the key doesn't match the configured provider's key pattern
      if (matchedProvider && matchedProvider !== configuredProvider) {
        continue
      }
      const [header, value] = buildAuthHeader(configuredProvider, key)
      const result = await tryPing(configuredProvider, PROVIDER_ENDPOINTS[configuredProvider], header, value)
      if (result) return result
      continue // if this provider failed, try the next key
    }

    // Try each known provider endpoint with this key
    for (const [providerID, url] of Object.entries(PROVIDER_ENDPOINTS)) {
      // Skip providers that don't match this key's prefix pattern
      if (matchedProvider && matchedProvider !== providerID) {
        continue
      }
      const [header, value] = buildAuthHeader(providerID, key)
      const result = await tryPing(providerID, url, header, value)
      if (result) return result
    }
  }

  // All attempts failed — give the best diagnostic
  const attempted = configuredProvider || Object.keys(PROVIDER_ENDPOINTS).join(", ")
  return {
    name: "LLM Provider",
    status: "WARN",
    message: `None of the attempted providers (${attempted}) accepted the key from ${envKeys.map((k) => k.source).join(", ")}. Check API key and endpoint.`,
  }
}

/** Try pinging a single provider endpoint with the given auth header. Returns a PASS result or undefined. */
async function tryPing(
  providerID: string,
  url: string,
  header: string,
  value: string,
): Promise<CheckResult | undefined> {
  try {
    const resp = await fetch(url, {
      headers: { [header]: value },
      signal: AbortSignal.timeout(10000),
    })
    if (resp.ok) {
      return { name: "LLM Provider", status: "PASS", message: `${providerID} endpoint reachable (HTTP ${resp.status})` }
    }
    // 401 means key was tried but rejected — don't retry other providers with same key
    if (resp.status === 401) {
      return undefined // let the caller try the next key
    }
    // Other errors (429 rate limit, 403 forbidden, etc.)
    return { name: "LLM Provider", status: "WARN", message: `${providerID} returned HTTP ${resp.status}` }
  } catch (error) {
    // Network errors are non-fatal — try the next provider
    return undefined
  }
}

function execCapture(cmd: string, args: string[], timeoutMs = 5000): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"] })
    const timer = setTimeout(() => {
      child.kill()
      reject(new Error(`Command timed out after ${timeoutMs}ms: ${cmd} ${args.join(" ")}`))
    }, timeoutMs)
    let stdout = ""
    let stderr = ""
    child.stdout.on("data", (d: Buffer) => { stdout += d.toString() })
    child.stderr.on("data", (d: Buffer) => { stderr += d.toString() })
    child.on("error", (err) => { clearTimeout(timer); reject(err) })
    child.on("close", (code) => {
      clearTimeout(timer)
      if (code === 0) resolve(stdout || stderr)
      else reject(new Error(`exit code ${code}: ${stderr.trim()}`))
    })
  })
}
