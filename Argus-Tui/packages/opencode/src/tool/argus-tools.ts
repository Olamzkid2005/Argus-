/**
 * Registry-driven execution for Argus native tools.
 *
 * The wrappers themselves are generated (`./argus-tools.generated.ts`) from
 * the canonical Python registry (`tool_definitions.TOOLS`), so the TUI LLM
 * calls every executable Argus tool exactly like grep/glob: a name, a
 * description and a JSON Schema. This module holds the hand-written runtime:
 * argv construction, subprocess execution and result shaping.
 *
 * `buildRegistryArgv` mirrors `agent/tool_arguments.build_tool_argv` on the
 * Python side (static `default_args` first, then each declared parameter's
 * flag and value in declaration order; booleans are switches; flag-less
 * parameters stay positional). The two must stay in step — a dedicated unit
 * test pins the parity cases.
 */
import { join, dirname, delimiter, isAbsolute, relative, sep } from "path"
import { homedir } from "os"
import { fileURLToPath } from "url"
import { accessSync, constants, lstatSync, realpathSync, statSync } from "fs"
import { execFile, execFileSync } from "child_process"
import { isIP } from "net"
import {
  getTargetValidator,
  ALLOWED_TARGETS_ENV_VAR,
  BLOCKED_TARGETS_ENV_VAR,
  SCOPE_MODE_ENV_VAR,
} from "../argus/shared/target-validator"
import { Effect, Option } from "effect"
import { Session } from "@/session/session"
import type { SessionID } from "@/session/schema"
import {
  ensureSessionBinding,
  lookupEngagementScope,
  resolveSessionBinding,
  targetMismatchError,
  validateEngagementId,
  type EngagementBinding,
  type EngagementBindingError,
  type SessionBindingStore,
} from "../argus/engagement/session-binding"
import type { EngagementScopeSnapshot } from "../argus/engagement/run-context"
import { cidrMatches } from "../argus/shared/ip-cidr"
import { ToolHealthMonitor } from "../argus/bridge/tool-health"
import { recordNativeToolActivity } from "../argus/security/runtime-telemetry"

/**
 * Engagement-resolved authorization snapshot attached to one native tool
 * invocation. `policy`/`source` mirror the Python worker's effective scope;
 * no process-wide environment allowlist may widen it.
 */
export interface ToolEngagementScope {
  policy: string
  source: string
  authorized: boolean
  domains: string[]
  ipRanges: string[]
  unscopedAllowed: boolean
  error?: string
}

/** Validated engagement identity attached to one registry-tool invocation. */
export interface ToolEngagement {
  engagementId: string
  target: string
  /** Resolved effective scope; required for session-resolved bindings. */
  scope?: ToolEngagementScope
}

/** One declared parameter, in registry declaration order. */
export interface RegistryToolParamSpec {
  readonly name: string
  readonly flag: string | null
}

/** Everything the runner needs to invoke one registry tool. */
export interface RegistryToolSpec {
  /** Native tool id (kebab-case, e.g. "finding-correlation-engine"). */
  readonly id: string
  /** Registry name (snake_case, e.g. "finding_correlation_engine"). */
  readonly toolName: string
  /** Binary on PATH, or "python3" for shim/launcher tools. */
  readonly command: string
  /**
   * What kind of value `target` carries (mirrors `tool_definitions.TOOLS`).
   * `path` means a local filesystem artifact: it is never scope-validated as a
   * hostname. Absent means `any`.
   */
  readonly targetKind?: "any" | "url" | "host" | "path"
  /** Static argv prefix (shim scripts, subcommands, fixed flags). */
  readonly args: readonly string[]
  /** Declared parameters in registry order. */
  readonly params: readonly RegistryToolParamSpec[]
  /** Per-tool timeout in milliseconds. */
  readonly timeoutMs: number
  /** Env vars the tool cannot run without (e.g. an API key). */
  readonly requiredEnv: readonly string[]
  /** Env vars the tool can use when present but does not require. */
  readonly optionalEnv: readonly string[]
  /**
   * External binaries this launcher strictly needs on PATH beyond its
   * interpreter — the engine a shim delegates to (semgrep for the SAST
   * delegates, trivy for pip-audit). Optional helpers are not listed: testssl
   * uses Python's ssl module for protocols and only enriches certificate
   * details with openssl when it is installed. Availability reports a missing
   * dependency separately from a missing interpreter or launcher script, and
   * never by executing the script.
   */
  readonly dependencies: readonly string[]
  /** Registry phases (drives role eligibility, e.g. recon-only tools). */
  readonly phases: readonly string[]
  /**
   * Registry risk tier (low, medium, high, critical, unclassified).
   * `unclassified` means the registry declares no risk level — never treated
   * as low risk, and ineligible for automatic execution until classified.
   */
  readonly risk: string
  /**
   * True when the tool is started only by an explicit slash command
   * (/assess, /recon, /blitz) and must never appear in the conversational LLM
   * tool catalogue. Mirrors `ToolDefinition.command_only` in
   * argus-workers/tool_definitions.py; absent means false.
   */
  readonly commandOnly?: boolean
  /**
   * Descriptive registry metadata. These fields never grant permissions or
   * bypass scope/policy checks; absent fields mean the registry did not
   * declare a value. The generated specs always include them.
   */
  readonly headsUp?: readonly string[]
  readonly permissions?: readonly string[]
  readonly outputSchema?: readonly string[]
  readonly sideEffects?: readonly string[]
  readonly authRequirements?: readonly string[]
  readonly prerequisites?: readonly string[]
  readonly metadataEnforcement?: "descriptive_only"
  /**
   * Non-zero exits that mean "findings present, not an error" for this tool.
   * Mirrors the worker's FINDINGS_EXIT_CODES (mcp_server.py,
   * tools/tool_runner.py, tool_core/async_runner.py): exactly the seven
   * findings-bearing scanners with exit code 1. Every other non-zero exit is
   * a failure, even with output on stdout.
   */
  readonly findingsExitCodes: readonly number[]
}

export interface RegistryToolResult {
  success: boolean
  data: string
  error: string
  durationMs: number
}

/**
 * Fixed heading that separates registry-authored operational warnings from the
 * tool's ordinary description. The model sees both in the tool definition it
 * is given before it chooses a tool; the heading keeps "what this tool does"
 * and "what to expect when it runs" distinguishable instead of blending the
 * warnings into the prose as if they described behaviour.
 */
export const OPERATIONAL_NOTES_HEADING = "Operational notes (registry-declared, advisory only):"

/**
 * Render `RegistryToolSpec.headsUp` as an operational-notes section.
 *
 * The entries are registry-authored advisory text: they inform the model's
 * choice of tool but never grant permission, change a risk tier, alter a
 * parameter or bypass the deterministic scope/policy checks in
 * `runRegistryInvocation`. An empty, absent or malformed list renders nothing,
 * so a tool without warnings keeps exactly its previous description.
 */
export function operationalNotesSection(headsUp: readonly string[] | undefined | null): string {
  const notes = (Array.isArray(headsUp) ? headsUp : []).filter(
    (note): note is string => typeof note === "string" && note.trim() !== "",
  )
  if (notes.length === 0) return ""
  return [OPERATIONAL_NOTES_HEADING, ...notes.map((note) => `- ${note.trim()}`)].join("\n")
}

/**
 * The description a registry tool advertises to the model: the registry's own
 * description, then this tool's operational notes when it has any.
 *
 * The generated wrappers call this with `<Tool>Spec.headsUp`, so the warning
 * data has one source of truth (the generated spec) and cannot drift from what
 * the registry declares. Only static registry metadata reaches this function —
 * tool output never does, so a scanner's stdout cannot forge a note.
 */
export function describeRegistryTool(
  description: string,
  headsUp: readonly string[] | undefined | null,
): string {
  const section = operationalNotesSection(headsUp)
  return section === "" ? description : `${description}\n\n${section}`
}

/**
 * Find the project root by walking up from this file's location.
 * This file is at: Argus-Tui/packages/opencode/src/tool/argus-tools.ts
 * Project root is: Argus Cli/ (parent of Argus-Tui/ and argus-workers/)
 */
export function findProjectRoot(): string {
  // Start from this file's directory
  let dir = dirname(fileURLToPath(import.meta.url))
  // Walk up until we find a directory containing both Argus-Tui and argus-workers
  for (let i = 0; i < 10; i++) {
    try {
      accessSync(join(dir, "argus-workers", "mcp_server.py"), constants.R_OK)
      return dir // Found it — dir contains argus-workers/
    } catch {
      dir = dirname(dir) // Go up one level
    }
  }
  return ""
}

/**
 * Build the argv for a registry tool from LLM-chosen parameters.
 * Mirrors `agent/tool_arguments.build_tool_argv`: unknown names are ignored
 * (the registry schema the LLM sees only offers declared parameters), absent
 * parameters are not invented, and a definition without a `target` parameter
 * still receives the target positionally.
 */
export function buildRegistryArgv(
  spec: RegistryToolSpec,
  params: Record<string, unknown>,
): string[] {
  const argv = spec.args.map(String)
  for (const param of spec.params) {
    const value = params[param.name]
    if (value === undefined || value === null) continue
    // Booleans are switches: `--deep-domxss True` is not a CLI argument.
    if (typeof value === "boolean") {
      if (value && param.flag) argv.push(param.flag)
      continue
    }
    if (param.flag) argv.push(param.flag)
    argv.push(String(value))
  }

  // A definition without a target parameter still needs the target — several
  // tools take it positionally without declaring it in the schema.
  if (
    params["target"] !== undefined &&
    params["target"] !== null &&
    !spec.params.some((p) => p.name === "target")
  ) {
    argv.push(String(params["target"]))
  }

  // nikto does not infer TLS from an https:// target on every build, and
  // without -ssl it reports a successful scan of a port it never spoke TLS
  // on. Say it explicitly (mirrors the Python builder).
  if (
    spec.toolName === "nikto" &&
    typeof params["target"] === "string" &&
    (params["target"] as string).toLowerCase().startsWith("https://") &&
    !argv.includes("-ssl")
  ) {
    argv.push("-ssl")
  }

  return argv
}

/** True when the tool runs through the agent-tool launcher (JSON envelope). */
function isLauncherTool(spec: RegistryToolSpec): boolean {
  return spec.args.some((a) => a.endsWith("run_agent_tool.py"))
}

// ── Mandatory scope enforcement ──────────────────────────────────────
//
// The native path used to execute with no engagement boundary at all:
// whatever `target` the LLM supplied was scanned. Every native invocation
// now passes this gate before a subprocess is spawned. The gate consumes the
// actual configured scope — `argus.config.yaml` (`security.scope`) overlaid
// with its environment overrides — through `getTargetValidator().load()`,
// the same source `scopeEnvironment()` forwards to the MCP worker. An
// explicitly set worker environment (`ARGUS_SCOPE_MODE` /
// `ARGUS_ALLOWED_TARGETS` / `ARGUS_BLOCKED_TARGETS`) wins over the file so a
// correctly scoped worker subprocess and a directly executed native tool
// agree. In `allowlist`/`enforce` mode an empty or unavailable allowlist
// fails closed; blocked targets (configured plus the permanent SSRF set)
// always refuse, in every mode.

/** Hostnames that are never legitimate scan targets, in any engagement. */
const ALWAYS_BLOCKED_HOSTS: ReadonlySet<string> = new Set([
  "localhost",
  "127.0.0.1",
  "::1",
  "0.0.0.0",
  "169.254.169.254",
  "metadata.google.internal",
  "metadata",
  "instance-data",
  "100.100.100.200",
])

function stripZone(host: string): string {
  return host.split("%")[0]
}

function extractHostname(target: string): string {
  const t = target.trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, "")
  // Authority ends at the first path/query/fragment separator.
  const authority = t.split(/[\/?#]/)[0]
  // Strip userinfo (user:pass@host).
  const hostport = authority.includes("@")
    ? authority.slice(authority.lastIndexOf("@") + 1)
    : authority
  // Bracketed IPv6: [::1], [fe80::1%eth0], [::1]:8080.
  if (hostport.startsWith("[")) {
    const close = hostport.indexOf("]")
    if (close !== -1) return stripZone(hostport.slice(1, close))
    return stripZone(hostport.replace(/[\[\]]/g, ""))
  }
  // Bare IPv6 literals contain more than one colon and carry no port
  // separator — splitting on ":" would return only the first hextet.
  const colons = (hostport.match(/:/g) ?? []).length
  if (colons > 1) return stripZone(hostport)
  return stripZone(hostport.split(":")[0])
}

function isLoopbackOrLinkLocal(host: string): boolean {
  const h = stripZone(host.toLowerCase())
  if (ALWAYS_BLOCKED_HOSTS.has(h)) return true
  const version = isIP(h)
  if (version === 4) {
    // 127.0.0.0/8 loopback, 169.254.0.0/16 link-local (IMDS range).
    if (h.startsWith("127.")) return true
    if (h.startsWith("169.254.")) return true
    return false
  }
  if (version === 6) {
    // Normalize IPv4-mapped IPv6 (::ffff:127.0.0.1) before the v4 checks.
    if (h.includes(".")) {
      const tail = h.slice(h.lastIndexOf(":") + 1)
      if (tail.startsWith("127.") || tail.startsWith("169.254.")) return true
    }
    if (h === "::1" || h === "::") return true
    // fe80::/10 link-local: first hextet 0xfe80–0xfebf.
    const first = h.split(":")[0]
    if (/^[0-9a-f]{4}$/i.test(first)) {
      const value = parseInt(first, 16)
      if (value >= 0xfe80 && value <= 0xfebf) return true
    }
    return false
  }
  // Non-literal hostnames: link-local textual forms are covered above via
  // ALWAYS_BLOCKED_HOSTS; nothing more to test without DNS.
  return false
}

function matchesGlob(value: string, pattern: string): boolean {
  const v = value.toLowerCase()
  const p = pattern.toLowerCase().trim()
  if (p === "*") return true
  if (p.startsWith("*.")) {
    const suffix = p.slice(1)
    return v.endsWith(suffix) && v.length > suffix.length
  }
  if (p.endsWith(".*")) {
    const prefix = p.slice(0, -2)
    return v.startsWith(prefix) && v.length > prefix.length + 1
  }
  return v === p
}

function matchesOriginPattern(target: string, pattern: string): boolean {
  // An allowlist entry naming an origin (scheme://host[:port][/path])
  // authorizes that origin and anything beneath it — but never a sibling
  // host that merely shares a string prefix (allowed.example vs
  // allowed.example.evil.com). The scheme and host ride inside the
  // comparison, so one origin cannot authorize another scheme or port.
  const p = pattern.toLowerCase().replace(/\/+$/, "")
  const t = target.toLowerCase()
  return t === p || t.startsWith(`${p}/`)
}

function matchesAllowlist(target: string, pattern: string): boolean {
  if (pattern.includes("://")) return matchesOriginPattern(target, pattern)
  if (matchesGlob(target, pattern)) return true
  return matchesGlob(extractHostname(target), pattern)
}

interface EffectiveScope {
  mode: string
  allowed: string[]
  blocked: string[]
}

function readEnvScope(): EffectiveScope | null {
  const hasMode = SCOPE_MODE_ENV_VAR in process.env
  const hasAllowed = ALLOWED_TARGETS_ENV_VAR in process.env
  const hasBlocked = BLOCKED_TARGETS_ENV_VAR in process.env
  if (!hasMode && !hasAllowed && !hasBlocked) return null
  const splitList = (raw: string | undefined): string[] =>
    (raw ?? "")
      .split(/[\s,]+/)
      .map((entry) => entry.trim())
      .filter(Boolean)
  return {
    mode: (process.env[SCOPE_MODE_ENV_VAR] ?? "").trim().toLowerCase(),
    allowed: splitList(process.env[ALLOWED_TARGETS_ENV_VAR]),
    blocked: splitList(process.env[BLOCKED_TARGETS_ENV_VAR]),
  }
}

function effectiveScope(): EffectiveScope {
  // An explicitly configured worker environment wins: the MCP subprocess is
  // spawned with scopeEnvironment(), and a native tool running inside that
  // context must enforce the same boundary. Otherwise read the operator's
  // configured scope (file plus env overrides) directly, so a YAML allowlist
  // protects native execution even when no worker environment was forwarded.
  const fromEnv = readEnvScope()
  if (fromEnv) return fromEnv
  try {
    const { scope } = getTargetValidator().load()
    return {
      mode: (scope?.mode ?? "").trim().toLowerCase(),
      allowed: [...(scope?.allowed_targets ?? [])],
      blocked: [...(scope?.blocked_targets ?? [])],
    }
  } catch {
    return { mode: "", allowed: [], blocked: [] }
  }
}

/** Scope verdict for one native invocation. `{ ok: true }` runs; otherwise refused. */
export function checkNativeScope(target: unknown): { ok: true } | { ok: false; reason: string } {
  if (typeof target !== "string" || target.trim() === "") {
    return { ok: false, reason: "refusing to run: no target was supplied" }
  }
  const host = extractHostname(target)
  if (isLoopbackOrLinkLocal(host)) {
    return {
      ok: false,
      reason: `refusing to run: ${target} is a loopback, link-local or cloud-metadata target (SSRF prevention)`,
    }
  }
  const scope = effectiveScope()
  // Configured blocked targets refuse in every mode, before any allowlist.
  const blockedHit = scope.blocked.find((pattern) => matchesAllowlist(target, pattern))
  if (blockedHit) {
    return {
      ok: false,
      reason:
        `refusing to run: target ${target} matches blocked pattern ${blockedHit}. ` +
        `Blocked targets are never scanned, in any scope mode.`,
    }
  }
  const mode = scope.mode
  // F-01: legacy warn/open/unset modes never authorize a native target.
  // Every network-capable native tool is allowlist-only, matching the shell
  // and worker gates.
  if (mode !== "allowlist" && mode !== "enforce") {
    return {
      ok: false,
      reason:
        `refusing to run: no explicit allowlist scope is active (scope mode '${mode || "unset"}'). ` +
        `Set security.scope.mode: allowlist and add the target to security.scope.allowed_targets.`,
    }
  }
  // Fail closed: an enforcement mode with no usable allowlist authorizes nothing.
  if (scope.allowed.length === 0) {
    return {
      ok: false,
      reason:
        `refusing to run: scope mode is '${mode}' but no allowlist is configured ` +
        `(allowlist is empty or unavailable). An empty allowlist authorizes nothing — ` +
        `add the target to security.scope.allowed_targets in argus.config.yaml.`,
    }
  }
  if (scope.allowed.some((pattern) => matchesAllowlist(target, pattern))) return { ok: true }
  return {
    ok: false,
    reason:
      `refusing to run: target ${target} is outside the engagement scope ` +
      `(allowlist: ${scope.allowed.join(", ")}). The scope is the engagement's authorization ` +
      `boundary — a target the LLM supplies can never authorize itself.`,
  }
}

function snapshotToToolScope(snapshot: EngagementScopeSnapshot): ToolEngagementScope {
  return {
    policy: snapshot.policy,
    source: snapshot.source,
    authorized: snapshot.authorized,
    domains: [...snapshot.domains],
    ipRanges: [...snapshot.ipRanges],
    unscopedAllowed: snapshot.unscopedAllowed,
    ...(snapshot.error ? { error: snapshot.error } : {}),
  }
}

function unavailableToolScope(error: string): ToolEngagementScope {
  return {
    policy: "deny_all",
    source: "authorization_unavailable",
    authorized: false,
    domains: [],
    ipRanges: [],
    unscopedAllowed: false,
    error,
  }
}

function matchesEngagementScope(target: string, scope: ToolEngagementScope): boolean {
  if (scope.domains.some((pattern) => matchesAllowlist(target, pattern))) return true
  const host = extractHostname(target).toLowerCase()
  return scope.ipRanges.some((entry) => {
    const pattern = entry.trim()
    if (!pattern) return false
    if (cidrMatches(pattern, host)) return true
    const bare = pattern.replace(/^\[|\]$/g, "").toLowerCase()
    return host === bare
  })
}

/**
 * Scope verdict against one engagement's resolved authorization.
 *
 * Blocked patterns and SSRF targets are refused in every mode, including the
 * explicit unscoped development override. An allowlist with no entries, a
 * deny-all policy or an unavailable authority all fail closed — the native
 * runner may not substitute its own env/config scope for a missing answer.
 */
function checkEngagementScope(
  target: unknown,
  scope: ToolEngagementScope,
  engagementId: string,
): { ok: true } | { ok: false; reason: string } {
  if (typeof target !== "string" || target.trim() === "") {
    return { ok: false, reason: "refusing to run: no target was supplied" }
  }
  const host = extractHostname(target)
  if (isLoopbackOrLinkLocal(host)) {
    return {
      ok: false,
      reason: `refusing to run: ${target} is a loopback, link-local or cloud-metadata target (SSRF prevention)`,
    }
  }
  const configured = effectiveScope()
  const blockedHit = configured.blocked.find((pattern) => matchesAllowlist(target, pattern))
  if (blockedHit) {
    return {
      ok: false,
      reason:
        `refusing to run: target ${target} matches blocked pattern ${blockedHit}. ` +
        `Blocked targets are never scanned, in any scope mode.`,
    }
  }
  if (!scope.authorized && scope.policy !== "allowlist") {
    // fall through to the deny-all refusal below
  } else if (!scope.authorized) {
    const detail = scope.error ? `: ${scope.error}` : ""
    return {
      ok: false,
      reason:
        `refusing to run: target ${target} is outside the engagement scope — ` +
        `engagement ${engagementId} is not authorized (source: ${scope.source || "deny_all"}${detail}).`,
    }
  }
  if (scope.policy === "allowlist" && scope.authorized) {
    const entries = [...scope.domains, ...scope.ipRanges]
    if (entries.length === 0) {
      return {
        ok: false,
        reason:
          `refusing to run: target ${target} is outside the engagement scope — ` +
          `engagement ${engagementId} has an empty allowlist and authorizes nothing.`,
      }
    }
    if (matchesEngagementScope(target, scope)) return { ok: true }
    return {
      ok: false,
      reason:
        `refusing to run: target ${target} is outside the engagement scope ` +
        `(engagement ${engagementId} allowlist: ${entries.join(", ")}; source: ${scope.source}). ` +
        `The scope is the engagement's authorization boundary — a target the LLM supplies can never authorize itself.`,
    }
  }
  if (scope.policy === "unscoped_override") return { ok: true }
  const detail = scope.error ? `: ${scope.error}` : ""
  return {
    ok: false,
    reason:
      `refusing to run: target ${target} is outside the engagement scope — ` +
      `engagement ${engagementId} denies all targets (source: ${scope.source || "deny_all"}${detail}).`,
  }
}

/**
 * Resolve the effective scope for a direct `runRegistryInvocation` caller.
 *
 * Session-resolved bindings carry `scope` from `resolveRegistryToolEngagement`.
 * Any binding with a non-empty engagement id is enforced fail-closed: a missing
 * record, an unavailable lookup or a record without a scope snapshot denies
 * execution. The legacy ambient `checkNativeScope` path is kept only for a
 * genuinely unbound invocation with no engagement id at all.
 */
function resolveDirectToolScope(engagement: ToolEngagement): {
  scope?: ToolEngagementScope
  legacy: boolean
} {
  if (engagement.scope) return { scope: engagement.scope, legacy: false }
  const id = String(engagement.engagementId ?? "").trim()
  if (!id) return { legacy: true }
  const lookup = lookupEngagementScope(id)
  if (lookup.status === "found") {
    if (!lookup.scope) {
      return {
        scope: unavailableToolScope(`engagement ${id} lookup returned no scope snapshot`),
        legacy: false,
      }
    }
    return { scope: snapshotToToolScope(lookup.scope), legacy: false }
  }
  if (lookup.status === "unavailable") {
    return {
      scope: unavailableToolScope(lookup.error ?? `engagement ${id} scope lookup failed`),
      legacy: false,
    }
  }
  return {
    scope: unavailableToolScope(`engagement ${id} does not exist in the engagement store`),
    legacy: false,
  }
}

function boundToolScope(engagementId: string): ToolEngagementScope {
  const lookup = lookupEngagementScope(engagementId)
  if (lookup.status === "found") {
    if (lookup.scope) return snapshotToToolScope(lookup.scope)
    return unavailableToolScope(`engagement ${engagementId} lookup returned no scope snapshot`)
  }
  if (lookup.status === "unavailable") {
    return unavailableToolScope(lookup.error ?? `engagement ${engagementId} scope lookup failed`)
  }
  return unavailableToolScope(`engagement ${engagementId} does not exist in the engagement store`)
}

/**
 * Strict destination verdict for the shell and webfetch egress gate.
 *
 * `checkNativeScope` keeps its legacy compatibility for genuinely local runs
 * (unset/warn/open scope adds no allowlist check). Shell and webfetch traffic
 * is different: the December 28 assessment had a deny-all/empty-scope policy
 * and still reached target hosts through curl. These tools therefore require
 * an explicit allowlist authorization. An unset, warn, open or empty-allowlist
 * scope authorizes no network destination, and the denial names the reason.
 */
export function checkShellDestination(
  target: unknown,
  options?: { engagementId?: string },
): { ok: true } | { ok: false; reason: string } {
  if (typeof target !== "string" || target.trim() === "") {
    return { ok: false, reason: "network access refused: no destination was supplied" }
  }
  const host = extractHostname(target)
  if (isLoopbackOrLinkLocal(host)) {
    return {
      ok: false,
      reason: `network access refused: ${target} is a loopback, link-local or cloud-metadata destination (SSRF prevention)`,
    }
  }
  const engagementId = String(options?.engagementId ?? "").trim()
  if (engagementId) {
    // A non-empty engagement id is a bound call. Missing or unavailable scope
    // must deny network access: never fall through to the ambient operator
    // scope. Only a genuinely unbound session (no engagement id) uses it.
    const lookup = lookupEngagementScope(engagementId)
    let resolved: ToolEngagementScope
    if (lookup.status === "found") {
      resolved = lookup.scope
        ? snapshotToToolScope(lookup.scope)
        : unavailableToolScope(`engagement ${engagementId} lookup returned no scope snapshot`)
    } else if (lookup.status === "unavailable") {
      resolved = unavailableToolScope(
        lookup.error ?? `engagement ${engagementId} scope lookup failed`,
      )
    } else {
      resolved = unavailableToolScope(
        `engagement ${engagementId} does not exist in the engagement store`,
      )
    }
    const configured = effectiveScope()
    const blockedHit = configured.blocked.find((pattern) => matchesAllowlist(target, pattern))
    if (blockedHit) {
      return {
        ok: false,
        reason: `network access refused: destination ${target} matches blocked pattern ${blockedHit}`,
      }
    }
    if (resolved.policy === "allowlist" && resolved.authorized) {
      const entries = [...resolved.domains, ...resolved.ipRanges]
      if (entries.length === 0) {
        return {
          ok: false,
          reason:
            `network access refused: engagement ${engagementId} has an empty allowlist; ` +
            "an empty allowlist authorizes no network destination",
        }
      }
      if (matchesEngagementScope(target, resolved)) return { ok: true }
      return {
        ok: false,
        reason:
          `network access refused: destination ${target} is outside the engagement scope ` +
          `(engagement ${engagementId} allowlist: ${entries.join(", ")}; source: ${resolved.source})`,
      }
    }
    const detail = resolved.error ? `: ${resolved.error}` : ""
    return {
      ok: false,
      reason:
        `network access refused: engagement ${engagementId} does not authorize this destination ` +
        `(policy: ${resolved.policy}, source: ${resolved.source || "deny_all"}${detail}); ` +
        "shell and webfetch require an explicit allowlist",
    }
  }
  const scope = effectiveScope()
  const blockedHit = scope.blocked.find((pattern) => matchesAllowlist(target, pattern))
  if (blockedHit) {
    return {
      ok: false,
      reason: `network access refused: destination ${target} matches blocked pattern ${blockedHit}`,
    }
  }
  const mode = scope.mode
  if (mode !== "allowlist" && mode !== "enforce") {
    return {
      ok: false,
      reason:
        `network access refused: no explicit allowlist scope is active ` +
        `(scope mode '${mode || "unset"}'); an empty or non-enforcing scope authorizes no network destination`,
    }
  }
  if (scope.allowed.length === 0) {
    return {
      ok: false,
      reason: "network access refused: scope mode is allowlist but no allowed targets are configured",
    }
  }
  if (!scope.allowed.some((pattern) => matchesAllowlist(target, pattern))) {
    return {
      ok: false,
      reason: `network access refused: destination ${target} is outside the engagement scope (allowlist: ${scope.allowed.join(", ")})`,
    }
  }
  return { ok: true }
}

/**
 * Local-file verdict for a path-only tool: `{ ok: true }` runs, else refused.
 *
 * Mirrors `_local_path_input_error` in `argus-workers/mcp_server.py`. It is a
 * shape check only — an existing regular file reached without a symlink — so
 * the same input is accepted or refused on both execution paths. Directory
 * authorization stays with the tool.
 */
export function checkLocalPathInput(target: unknown): { ok: true } | { ok: false; reason: string } {
  if (typeof target !== "string" || target.trim() === "") {
    return { ok: false, reason: "refusing to run: no local input path was supplied" }
  }
  const text = target.trim()
  if (text.includes("\0") || text.includes("\n") || text.includes("\r")) {
    return { ok: false, reason: "refusing to run: local input path contains control characters" }
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(text)) {
    return { ok: false, reason: `refusing to run: local input ${text} is a URL, not a filesystem path` }
  }
  try {
    if (!statSync(text).isFile()) {
      return { ok: false, reason: `refusing to run: local input ${text} is not a regular file` }
    }
    if (lstatSync(text).isSymbolicLink()) {
      return { ok: false, reason: `refusing to run: local input ${text} is a symlink; pass the real file` }
    }
  } catch {
    return { ok: false, reason: `refusing to run: local input ${text} does not exist` }
  }
  return { ok: true }
}

/**
 * The approved Zword directories a *relative* path may be resolved inside.
 *
 * Mirrors `approval_roots()` in `argus-workers/tools/zword_backend.py`: an
 * import names a source, so it may resolve in the import root or any approved
 * source root; every other operation reads the engagement's imported copy and
 * may only resolve in the import root. Defaults mirror the adapter's layout so
 * the two paths agree without the operator configuring anything.
 */
function zwordApprovalRoots(operation: string): string[] {
  const dataDir = (process.env["ARGUS_DATA_DIR"] ?? "").trim() || join(homedir(), ".argus")
  const importRoot =
    (process.env["ARGUS_ZWORD_IMPORT_ROOT"] ?? "").trim() || join(dataDir, "zword", "imports")
  const roots = [importRoot]
  if (operation === "import_artifact") {
    const configured = (process.env["ARGUS_ZWORD_SOURCE_ROOTS"] ?? "").trim()
    const sources = configured
      ? configured.split(delimiter).filter(Boolean)
      : [join(dataDir, "zword", "sources")]
    roots.push(...sources)
  }
  return roots
}

/**
 * Local-file verdict for a Zword artifact tool, mirroring
 * `zword_path_input_error` in `argus-workers/tools/zword_backend.py`.
 *
 * The one thing this gate must not do is resolve a relative path against the
 * process working directory: the backend looks inside the approved Zword roots,
 * so doing otherwise accepted nothing the backend accepted and refused paths it
 * would have taken. Absolute paths keep the shape check above.
 */
export function checkZwordPathInput(
  operation: string,
  target: unknown,
): { ok: true } | { ok: false; reason: string } {
  if (typeof target !== "string" || target.trim() === "") {
    return { ok: false, reason: "refusing to run: no local input path was supplied" }
  }
  const text = target.trim()
  if (text.includes("\0") || text.includes("\n") || text.includes("\r")) {
    return { ok: false, reason: "refusing to run: local input path contains control characters" }
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(text)) {
    return { ok: false, reason: `refusing to run: local input ${text} is a URL, not a filesystem path` }
  }
  if (text.split(/[\\/]+/).includes("..")) {
    return {
      ok: false,
      reason: `refusing to run: local input ${text} contains traversal segments; pass a path inside an approved Zword directory`,
    }
  }
  if (isAbsolute(text)) {
    return checkLocalPathInput(text)
  }
  // Relative: resolved inside the approved roots only, never against cwd.
  for (const root of zwordApprovalRoots(operation)) {
    const joined = join(root, text)
    try {
      if (lstatSync(joined).isSymbolicLink()) {
        return { ok: false, reason: `refusing to run: local input ${text} is a symlink; pass the real file` }
      }
      if (!statSync(joined).isFile()) {
        return { ok: false, reason: `refusing to run: local input ${text} is not a regular file` }
      }
      // The spelled path is a descendant by construction; the real one must be
      // too, or a symlinked directory inside the root smuggles the read out.
      const realRoot = realpathSync(root)
      const realFile = realpathSync(joined)
      const rel = relative(realRoot, realFile)
      if (rel === "" || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
        return {
          ok: false,
          reason: `refusing to run: local input ${text} resolves outside the approved Zword directory ${root}`,
        }
      }
      return { ok: true }
    } catch {
      continue
    }
  }
  const approved = zwordApprovalRoots(operation).join(", ")
  return {
    ok: false,
    reason: `refusing to run: local input ${text} does not exist in any approved Zword directory (${approved})`,
  }
}

/** The Zword operation an artifact tool runs (`zword_import_artifact` -> `import_artifact`). */
function zwordOperation(toolName: string): string {
  return toolName.replace(/^zword_/, "")
}

// ── Runtime availability ─────────────────────────────────────────────
//
// The generated registry exposes a tool as soon as the Python registry
// declares it, but the binary may be absent from this machine. Reporting
// that *before* spawning (instead of a failed exec) tells the LLM whether
// a tool is runnable right now: available, missing binary, missing script,
// or missing credentials.

/**
 * True when `candidate` is a regular file this process may execute.
 *
 * `accessSync(X_OK)` alone reports a *directory* named `zword` as executable on
 * POSIX, which then fails at spawn time with a confusing error. The Python
 * resolver (`tools/tool_utils._iter_candidates`) requires `isfile() and
 * access(X_OK)`; this is the same rule, applied to PATH candidates and to an
 * explicit command path alike.
 */
function isExecutableFile(candidate: string): boolean {
  try {
    if (!statSync(candidate).isFile()) return false
    if (process.platform === "win32") return true
    accessSync(candidate, constants.X_OK)
    return true
  } catch {
    return false
  }
}

function resolveOnPath(command: string): string | null {
  if (command.includes("/")) {
    return isExecutableFile(command) ? command : null
  }
  // ARGUS_EXTRA_PATH first, then PATH: that is the order the worker resolves
  // with (`tools/tool_utils.get_augmented_path`), so a tool installed in an
  // operator-declared directory is reported the same way by the native runner
  // and by the worker that actually executes it.
  const dirs = [
    ...(process.env["ARGUS_EXTRA_PATH"] ?? "").split(delimiter),
    ...(process.env["PATH"] ?? "").split(delimiter),
  ]
  for (const dir of dirs) {
    if (!dir) continue
    const candidate = join(dir, command)
    if (isExecutableFile(candidate)) return candidate
  }
  return null
}

/**
 * Declared dependency -> environment variable that may name its executable.
 *
 * Mirrors `DECLARED_BINARY_ENV_OVERRIDES` in
 * `argus-workers/tools/tool_utils.py`: the registry gate, the worker and this
 * native runner must reach one verdict, or an explicitly configured binary
 * yields tools that run but are reported unavailable (or the reverse).
 */
const DECLARED_DEPENDENCY_ENV_OVERRIDES: Readonly<Record<string, string>> = {
  zword: "ARGUS_ZWORD_BIN",
}

/**
 * Declared dependency -> environment variable that switches it off.
 *
 * Mirrors `DECLARED_BINARY_DISABLED_ENV` in
 * `argus-workers/tools/tool_utils.py`. Disablement belongs in the dependency
 * contract, not only in the adapter: a backend the operator turned off must
 * leave the tool list in every path, including this one.
 */
const DECLARED_DEPENDENCY_DISABLED_ENV: Readonly<Record<string, string>> = {
  zword: "ARGUS_ZWORD_DISABLED",
}

/** True when a declared dependency is switched off by the operator. */
export function declaredDependencyDisabled(name: string): boolean {
  const envVar = DECLARED_DEPENDENCY_DISABLED_ENV[name]
  if (!envVar) return false
  const raw = (process.env[envVar] ?? "").trim().toLowerCase()
  return raw === "1" || raw === "true" || raw === "yes" || raw === "on"
}

/**
 * Resolve a declared dependency: explicit override first, then the search PATH.
 *
 * Fail-closed on a bad override: a variable that names a missing or
 * non-executable file does not fall through to a different binary on PATH.
 * A disabled dependency resolves to null whatever is installed, matching the
 * Python resolver.
 */
export function resolveDeclaredDependency(name: string): string | null {
  if (declaredDependencyDisabled(name)) return null
  const envVar = DECLARED_DEPENDENCY_ENV_OVERRIDES[name]
  const override = envVar ? (process.env[envVar] ?? "").trim() : ""
  if (override) {
    // A regular *executable file*, matching the Python resolver: a directory
    // that happens to be executable passes `accessSync(X_OK)` alone and then
    // fails at spawn time with a confusing error.
    try {
      if (!statSync(override).isFile()) return null
      accessSync(override, constants.X_OK)
      return override
    } catch {
      return null
    }
  }
  return resolveOnPath(name)
}

/**
 * Shared native-tool circuit breaker and temporarily-unavailable probe.
 *
 * `runRegistryInvocation`/`runRegistryInvocationAsync` record real run
 * outcomes here; the capability catalogue reports an open circuit as
 * `temporarily_unavailable` and preflight refuses new runs until a probe
 * succeeds (or the cooldown elapses).
 */
export const nativeToolHealth = new ToolHealthMonitor()

/**
 * Invocation preflight check: a reason when a registry tool is temporarily
 * unavailable, else null. This ACQUIRES the single half-open probe when the
 * cooldown has expired, so it must only run immediately before a real spawn —
 * never from a status reader.
 */
export function checkNativeTemporarilyUnavailable(tool: string): string | null {
  const status = nativeToolHealth.getToolStatus(tool)
  if (!status) return null
  if (nativeToolHealth.isHealthy(tool)) return null
  return `Tool ${tool} is temporarily unavailable: circuit open after ${status.consecutiveFailures} consecutive failures. Retry after a successful probe or cooldown.`
}

/**
 * Status-only health inspection for the capability catalogue. It never
 * mutates the circuit breaker and never reserves the half-open probe.
 */
export function inspectNativeTemporarilyUnavailable(tool: string): string | null {
  const status = nativeToolHealth.getToolStatus(tool)
  if (!status) return null
  if (nativeToolHealth.isHealthyReadOnly(tool)) return null
  if (status.halfOpen) {
    return `Tool ${tool} is temporarily unavailable: circuit is half-open with a probe in flight. Retry after the probe completes.`
  }
  return `Tool ${tool} is temporarily unavailable: circuit open after ${status.consecutiveFailures} consecutive failures. Retry after a successful probe or cooldown.`
}

/**
 * Whether the declared binaries/scripts/dependencies are installed and
 * runnable. Required environment variables (credentials) are checked by
 * `checkNativeAvailability`, so a tool can be `installed: true` but
 * `available: false` while missing a credential.
 */
export function checkNativeInstallation(spec: RegistryToolSpec): string | null {
  // Repo scripts (python3 launcher/shim/delegate tools) must exist in the tree,
  // and their interpreter must be runnable — otherwise the failure surfaces
  // as a bare spawn error instead of a missing-dependency report.
  const repoScripts = spec.args.filter((a) => a.endsWith(".py"))
  if (repoScripts.length > 0) {
    if (spec.command === "python3" && !resolveOnPath("python3")) {
      return `Tool ${spec.id} is unavailable: python3 is not installed on PATH (required to run ${repoScripts.join(", ")}).`
    }
    const root = findProjectRoot()
    if (!root) {
      return "Could not locate Argus project root (expected argus-workers/mcp_server.py in parent directories)."
    }
    for (const script of repoScripts) {
      try {
        accessSync(join(root, script), constants.R_OK)
      } catch {
        return `Tool ${spec.id} is unavailable: launcher script ${script} is missing from the repository.`
      }
    }
  } else if (spec.command !== "python3" && !resolveOnPath(spec.command)) {
    return `Tool ${spec.id} is unavailable: binary ${spec.command} is not installed on PATH.`
  }
  // Declared engine dependencies must resolve through the same contract the
  // registry and the worker use. A launcher is never available merely because
  // its interpreter exists: pip-audit without trivy, or bandit without semgrep,
  // can only fail — and zword without ARGUS_ZWORD_BIN still resolves on PATH.
  for (const dependency of spec.dependencies ?? []) {
    if (resolveDeclaredDependency(dependency)) continue
    const disableVar = DECLARED_DEPENDENCY_DISABLED_ENV[dependency]
    if (declaredDependencyDisabled(dependency)) {
      return `Tool ${spec.id} is unavailable: required dependency ${dependency} is disabled by ${disableVar}.`
    }
    const envVar = DECLARED_DEPENDENCY_ENV_OVERRIDES[dependency]
    return (
      `Tool ${spec.id} is unavailable: required dependency ${dependency} is not installed` +
      ` (not on PATH${envVar ? `, and ${envVar} is not set to an executable file` : ""}).`
    )
  }
  return null
}

/** Why a tool cannot run right now, or null when it can. */
export function checkNativeAvailability(spec: RegistryToolSpec): string | null {
  for (const env of spec.requiredEnv) {
    if (!process.env[env]) {
      return `Tool ${spec.id} requires the ${env} environment variable, which is not set (missing credentials).`
    }
  }
  return checkNativeInstallation(spec)
}

function recordNativeResult(spec: RegistryToolSpec, result: RegistryToolResult): RegistryToolResult {
  if (result.success) nativeToolHealth.recordSuccess(spec.id, result.durationMs)
  else nativeToolHealth.recordFailure(spec.id, result.error || "native tool execution failed", undefined, result.durationMs)
  return result
}

// ── Per-tool child environment ───────────────────────────────────────
//
// Native tools used to be spawned with no `env`, so every child inherited the
// whole TUI process environment: `GITHUB_TOKEN`, provider keys, cloud and
// database credentials, and identity-specific `ARGUS_AUTH_*` session values
// reached scanners that never asked for them. The worker solved this in
// `tools/tool_runner._locked_env`; this is the native-execution equivalent.
//
// A child now receives exactly two groups: (1) operational plumbing it cannot
// run without — PATH, HOME, tmpdir, locale and the engagement-scoped
// pass-through values the worker also forwards — and (2) the variables the
// tool itself declares through `requiredEnv`/`optionalEnv`, copied only when
// they are actually set. Nothing else crosses the boundary, and the parent
// `process.env` is never mutated.

/**
 * Environment a native tool needs to run at all. Not credentials: process
 * plumbing, plus the engagement-scoped values `tools/tool_runner._locked_env`
 * forwards so coverage logging, local-model routing and the worker's own
 * tool-level scope guards keep working in the child.
 */
const OPERATIONAL_ENV_VARS: readonly string[] = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "TMPDIR",
  "TMP",
  "TEMP",
  "LANG",
  "LANGUAGE",
  "LC_ALL",
  "LC_CTYPE",
  "LC_MESSAGES",
  "TZ",
  // Windows process plumbing: a child without these cannot load its own DLLs.
  "SYSTEMROOT",
  "SystemRoot",
  "COMSPEC",
  "PATHEXT",
  "WINDIR",
  "APPDATA",
  "LOCALAPPDATA",
  "PROGRAMDATA",
  "USERPROFILE",
  // Engagement-scoped pass-through (mirrors the worker's `_passthrough`):
  // coverage ledger and local LLM route.
  "ARGUS_COVERAGE_FILE",
  "ARGUS_COVERAGE_BUDGET",
  // Operator-declared extra tool directories. The child resolves binaries
  // through this, so it must reach the child rather than only shape our PATH.
  "ARGUS_EXTRA_PATH",
  // The optional Zword backend's operational configuration: where it is
  // installed, whether it is switched off, and where its store, approved input
  // directories, evidence records and budgets live. Paths and numbers, never
  // credentials — and exactly the set the worker forwards to the same shim, so
  // a native invocation and an MCP invocation analyse the same store and
  // record evidence in the same place. Without this the native child fell back
  // to the developer's default data directory and wrote its records somewhere
  // the engagement never looks.
  "ARGUS_DATA_DIR",
  "ARGUS_ZWORD_BIN",
  "ARGUS_ZWORD_MCP_BIN",
  "ARGUS_ZWORD_DISABLED",
  "ARGUS_ZWORD_STORE",
  "ARGUS_ZWORD_IMPORT_ROOT",
  "ARGUS_ZWORD_SOURCE_ROOTS",
  "ARGUS_ZWORD_EVIDENCE_DIR",
  "ARGUS_ZWORD_MAX_BYTES",
  "ARGUS_ZWORD_BUDGET_BYTES",
  "ARGUS_ZWORD_TIMEOUT",
  "ARGUS_ZWORD_COMMIT",
  "OLLAMA_HOST",
  "ARGUS_LOCAL_MODEL",
  "OLLAMA_MODEL",
  // The scope decision the worker's tool-level guards read from the
  // environment; the native gate already applied it before spawning, and the
  // child must agree rather than fall back to its own fail-closed default.
  SCOPE_MODE_ENV_VAR,
  ALLOWED_TARGETS_ENV_VAR,
  BLOCKED_TARGETS_ENV_VAR,
  "ARGUS_ALLOW_INTERNAL_TARGETS",
  // ARGUS_ALLOW_UNSCOPED is deliberately NOT forwarded: F-01 requires that a
  // child agent cannot inherit or expand a parent's unscoped bypass. Oracle
  // children stay allowlist-scoped like the parent gate.
]

/**
 * Names that identify a credential. Undeclared ones are never inherited, and
 * this also keeps an operational entry from ever naming one (defense in
 * depth). An explicitly declared variable is unaffected: the declaration is
 * the authorization.
 */
const SENSITIVE_ENV_PATTERN =
  /(?:^|_)(?:TOKEN|TOKENS|KEY|KEYS|SECRET|SECRETS|PASSWORD|PASSWORDS|PASSWD|PASSPHRASE|CREDENTIAL|CREDENTIALS|AUTH|SESSION|COOKIE|COOKIES|CERT|CERTIFICATE|PRIVATE)(?:_|$)/i

/** Credential families that are sensitive even when the suffix reads innocently. */
const SENSITIVE_ENV_PREFIXES: readonly string[] = [
  "ARGUS_AUTH_",
  "AWS_",
  "AZURE_",
  "ARM_",
  "GOOGLE_",
  "GCP_",
  "GITHUB_",
  "GITLAB_",
  "BITBUCKET_",
  "OPENAI_",
  "ANTHROPIC_",
  "COHERE_",
  "HUGGINGFACE_",
  "HF_",
  "DATABASE_",
  "DB_",
  "PGHOST",
  "PGPORT",
  "PGUSER",
  "PGPASSWORD",
  "PGDATABASE",
  "PGSSLMODE",
  "MONGO",
  "REDIS_",
  "VAULT_",
  "DOCKER_",
  "NPM_",
  "SLACK_",
  "SENDGRID_",
  "STRIPE_",
  "TWILIO_",
  "DIGITALOCEAN_",
  "SSH_",
]

/** True when `name` looks like a credential rather than process plumbing. */
export function isSensitiveEnvName(name: string): boolean {
  const upper = name.toUpperCase()
  if (SENSITIVE_ENV_PREFIXES.some((prefix) => upper.startsWith(prefix))) return true
  return SENSITIVE_ENV_PATTERN.test(upper)
}

/**
 * Remove credential values from text that may reach an operator or the LLM.
 *
 * Tools can print their own environment (usage banners, debug dumps, a
 * traceback that echoes argv). Only values belonging to sensitive variable
 * names are replaced, so ordinary diagnostics survive; the child's own stderr
 * is still the primary error text, just with secrets blanked out.
 */
export function redactSensitiveEnvValues(
  text: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  let out = text
  for (const [name, value] of Object.entries(env)) {
    if (!value || value.length < 4 || !isSensitiveEnvName(name)) continue
    out = out.split(value).join("[REDACTED]")
  }
  return out
}

/** The variables a spec explicitly declared, deduplicated, declaration order. */
function declaredEnvNames(spec: RegistryToolSpec): string[] {
  const names: string[] = []
  for (const group of [spec.requiredEnv, spec.optionalEnv]) {
    for (const entry of group ?? []) {
      const name = String(entry).trim()
      if (name && !names.includes(name)) names.push(name)
    }
  }
  return names
}

/**
 * The explicit environment one native tool runs with.
 *
 * Required and optional variables are treated identically here — a value is
 * copied only when it is set. A missing *required* variable is
 * `checkNativeAvailability`'s refusal, never this builder's; a missing
 * *optional* one is simply absent and must not make the tool unavailable.
 * Credential values are never logged or serialized, only copied.
 */
export function buildNativeToolEnv(
  spec: RegistryToolSpec,
  parentEnv: NodeJS.ProcessEnv = process.env,
): Record<string, string> {
  const env: Record<string, string> = {}
  for (const name of OPERATIONAL_ENV_VARS) {
    if (isSensitiveEnvName(name)) continue
    const value = parentEnv[name]
    if (value !== undefined && value !== "") env[name] = value
  }
  for (const name of declaredEnvNames(spec)) {
    const value = parentEnv[name]
    if (value !== undefined && value !== "") env[name] = value
  }
  // Put the repo venv and the tool install dirs ahead of the inherited PATH.
  // The worker resolves every binary (`python3` included) through the same
  // augmented dirs, so without this a `python3` shim ran under the system
  // interpreter — which lacks the repo's dependencies (`requests`, `httpx`, …)
  // — and failed with an ImportError the worker path never sees.
  env["PATH"] = augmentedNativePath(
    parentEnv["PATH"] ?? env["PATH"] ?? "",
    parentEnv["ARGUS_EXTRA_PATH"],
  )
  return env
}

/**
 * Inherited PATH with the repo venv and tool install dirs prepended.
 *
 * `extraPath` is passed in rather than read from `process.env` here: the
 * environment builder's contract is that a child receives the supplied
 * environment, and reading one variable from the global process while copying
 * the rest from `parentEnv` made the generated PATH disagree with the
 * `ARGUS_EXTRA_PATH` the child is actually handed.
 */
function augmentedNativePath(parentPath: string, extraPathValue: string | undefined): string {
  const dirs: string[] = []
  // Operator-declared tool directories first: the worker prepends these to the
  // PATH its children receive, so the native child must search the same places
  // or a tool installed there resolves in one execution path and not the other.
  const extraPath = (extraPathValue ?? "").trim()
  if (extraPath) dirs.push(...extraPath.split(delimiter).filter(Boolean))
  const root = findProjectRoot()
  if (root) dirs.push(join(root, "argus-workers", "venv", "bin"))
  dirs.push(
    join(homedir(), "go", "bin"),
    join(homedir(), ".local", "bin"),
    "/opt/homebrew/bin",
    "/usr/local/bin",
  )
  const seen = new Set<string>()
  const out: string[] = []
  for (const dir of [...dirs, ...parentPath.split(delimiter)]) {
    if (!dir || seen.has(dir)) continue
    seen.add(dir)
    out.push(dir)
  }
  return out.join(delimiter)
}

const AUTH_HYDRATION_ENV_VARS: readonly string[] = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "TMPDIR",
  "TMP",
  "TEMP",
  "LANG",
  "LC_ALL",
  "DATABASE_URL",
  "AUTH_CHECKPOINT_KEY",
  "ARGUS_LOCAL_MODE",
  "ARGUS_DATA_DIR",
  "PGHOST",
  "PGPORT",
  "PGUSER",
  "PGPASSWORD",
  "PGDATABASE",
  "PGSSLMODE",
]

/** Resolve the worker Python that owns the auth checkpoint helper. */
function resolveWorkerPython(root: string): string {
  for (const candidate of [
    join(root, "argus-workers", ".venv", "bin", "python"),
    join(root, "argus-workers", "venv", "bin", "python"),
  ]) {
    try {
      accessSync(candidate, constants.X_OK)
      return candidate
    } catch {
      // try the next interpreter
    }
  }
  return resolveOnPath("python3") ?? "python3"
}

/**
 * Load a saved auth checkpoint for the native direct-spawn path.
 *
 * The helper process reads the encrypted checkpoint and prints only the
 * identity-scoped `ARGUS_AUTH_*` values. Nothing is logged, written to argv,
 * or exposed to tools that do not consume auth.
 */
function loadAuthCheckpointEnv(
  engagementId: string,
  spec: RegistryToolSpec,
  params: Record<string, unknown>,
): { env: Record<string, string>; error?: string } {
  const parent = process.env
  if (!parent.DATABASE_URL || !parent.AUTH_CHECKPOINT_KEY) return { env: {} }
  const localMode = (parent.ARGUS_LOCAL_MODE ?? "").trim().toLowerCase()
  if (localMode === "1" || localMode === "true") return { env: {} }
  const root = findProjectRoot()
  if (!root) return { env: {} }
  const helperEnv: Record<string, string> = {}
  for (const name of AUTH_HYDRATION_ENV_VARS) {
    const value = parent[name]
    if (value !== undefined && value !== "") helperEnv[name] = value
  }
  const args = [
    "-m",
    "agent.auth_env",
    "--engagement-id",
    engagementId,
    "--tool",
    spec.toolName,
  ]
  if (typeof params.identity === "string" && params.identity.trim()) {
    args.push("--identity", params.identity.trim())
  }
  try {
    const stdout = execFileSync(resolveWorkerPython(root), args, {
      cwd: join(root, "argus-workers"),
      env: helperEnv,
      encoding: "utf-8",
      timeout: 15000,
      maxBuffer: 1024 * 1024,
      input: "",
      stdio: ["pipe", "pipe", "pipe"],
    })
    const parsed = JSON.parse(stdout || "{}")
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { env: {} }
    }
    const env: Record<string, string> = {}
    for (const [name, value] of Object.entries(parsed)) {
      if (typeof value !== "string") continue
      if (
        !name.startsWith("ARGUS_AUTH_") &&
        name !== "ARGUS_CSRF_TOKEN" &&
        name !== "ARGUS_API_AUTH_HEADER"
      ) {
        continue
      }
      env[name] = value
    }
    return { env }
  } catch (error: any) {
    const status = typeof error?.status === "number" ? error.status : undefined
    const stderr = error?.stderr === undefined ? "" : String(error.stderr)
    if (status === 4 || /auth session expired/i.test(stderr)) {
      return {
        env: {},
        error: `refusing to run ${spec.id}: the saved authentication session expired. Provide fresh operator credentials before retrying.`,
      }
    }
    if (status === 2 || /auth checkpoint hydration failed/i.test(stderr)) {
      return {
        env: {},
        error: `refusing to run ${spec.id}: saved authentication checkpoints could not be loaded.`,
      }
    }
    return { env: {} }
  }
}

/** Shims that accept `--engagement-id` on the command line. */
function acceptsEngagementFlag(spec: RegistryToolSpec): boolean {
  if (spec.args.some((arg) => arg.endsWith("delegate_shim.py") || arg.endsWith("run_agent_tool.py"))) {
    return true
  }
  return spec.params.some((param) => param.name === "engagement_id" && param.flag === "--engagement-id")
}

/** Remove any caller-supplied engagement flag so the run binding is authoritative. */
function stripEngagementFlag(argv: string[]): string[] {
  const out: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === "--engagement-id") {
      i++
      continue
    }
    if (arg.startsWith("--engagement-id=")) continue
    out.push(arg)
  }
  return out
}

/**
 * Bind one invocation to a validated engagement.
 *
 * The engagement id arrives from the caller's validated session binding (see
 * `resolveRegistryToolEngagement`). It is passed two ways: shims that accept it
 * take `--engagement-id`, and every child receives `ARGUS_ENGAGEMENT_ID` so a
 * nested worker process operates on the same engagement. Model-supplied
 * engagement ids are stripped: the resolved binding is authoritative.
 *
 * There is no fallback to a process-global pointer, `ARGUS_ENGAGEMENT_ID` from
 * the parent environment, or the on-disk `run-engagement.json`: those are
 * shared across sessions. All tools, including path-only tools, require a
 * binding; without one the call fails closed before spawning anything.
 */
function checkEngagementBinding(
  spec: RegistryToolSpec,
  params: Record<string, unknown>,
  engagement: ToolEngagement | undefined,
): { ok: true; engagement: ToolEngagement } | { ok: false; error: string } {
  if (!engagement?.engagementId) {
    return {
      ok: false,
      error:
        `refusing to run ${spec.id}: no engagement is bound to this session or run. ` +
        "Start an assessment with /assess, /recon, or /blitz, or open one by passing a target.",
    }
  }
  let engagementId: string
  try {
    engagementId = validateEngagementId(engagement.engagementId, "engagementId")
  } catch (error) {
    return {
      ok: false,
      error: `refusing to run ${spec.id}: ${error instanceof Error ? error.message : String(error)}`,
    }
  }
  const target = typeof engagement.target === "string" ? engagement.target.trim() : ""
  if (spec.targetKind !== "path") {
    const binding: EngagementBinding = {
      engagementId,
      target,
      boundAt: 0,
      source: "freeform",
    }
    const mismatch = targetMismatchError(binding, params["target"], spec.id)
    if (mismatch) return { ok: false, error: mismatch }
  }
  return { ok: true, engagement: { engagementId, target } }
}

type Attempt<T> = { ok: true; value: T } | { ok: false; error: EngagementBindingError }

function attempt<T>(effect: Effect.Effect<T, EngagementBindingError>): Effect.Effect<Attempt<T>> {
  return effect.pipe(
    Effect.map((value) => ({ ok: true as const, value })),
    Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
  )
}

/**
 * Resolve the validated engagement for a registry tool from the calling
 * session's own binding (`Session.metadata`).
 *
 * - Existing binding: authoritative; a mismatched target is refused.
 * - No binding, target supplied: opens and binds an engagement for this
 *   session (free-flow security start).
 * - No binding, no target: fails explicitly.
 * - No session context: fails explicitly, never falls back to env/global/disk.
 */
export function resolveRegistryToolEngagement(
  sessionID: SessionID,
  spec: RegistryToolSpec,
  params: Record<string, unknown>,
): Effect.Effect<{ ok: true; binding: ToolEngagement } | { ok: false; error: string }> {
  return Effect.gen(function* () {
    const maybeService = yield* Effect.serviceOption(Session.Service)
    if (Option.isNone(maybeService)) {
      return {
        ok: false as const,
        error: `refusing to run ${spec.id}: no session context is available to resolve a validated engagement`,
      }
    }
    const sessions = maybeService.value as unknown as SessionBindingStore
    const rawTarget = typeof params["target"] === "string" ? String(params["target"]).trim() : ""
    const target = spec.targetKind === "path" ? "" : rawTarget

    const resolved = yield* attempt(resolveSessionBinding(sessions, sessionID))
    if (!resolved.ok) {
      return { ok: false as const, error: `refusing to run ${spec.id}: ${resolved.error.message}` }
    }
    const existing = resolved.value
    if (existing) {
      if (spec.targetKind !== "path") {
        const mismatch = targetMismatchError(existing, rawTarget, spec.id)
        if (mismatch) return { ok: false as const, error: mismatch }
      }
      return {
        ok: true as const,
        binding: {
          engagementId: existing.engagementId,
          target: existing.target,
          scope: boundToolScope(existing.engagementId),
        },
      }
    }
    if (!target) {
      return {
        ok: false as const,
        error:
          `refusing to run ${spec.id}: no engagement is bound to this session. ` +
          "Start an assessment with /assess, /recon, or /blitz, or pass a target.",
      }
    }
    const ensured = yield* attempt(ensureSessionBinding(sessions, sessionID, target))
    if (!ensured.ok) {
      return { ok: false as const, error: `refusing to run ${spec.id}: ${ensured.error.message}` }
    }
    return {
      ok: true as const,
      binding: {
        engagementId: ensured.value.engagementId,
        target: ensured.value.target,
        scope: boundToolScope(ensured.value.engagementId),
      },
    }
  })
}

function bindRunEngagement(
  spec: RegistryToolSpec,
  params: Record<string, unknown>,
  argv: string[],
  engagement: ToolEngagement | undefined,
): { argv: string[]; env: Record<string, string>; error?: string } {
  const env = buildNativeToolEnv(spec)
  const checked = checkEngagementBinding(spec, params, engagement)
  if (!checked.ok) return { argv, env, error: checked.error }
  const engagementId = checked.engagement.engagementId
  env["ARGUS_ENGAGEMENT_ID"] = engagementId
  // Bind the child to the engagement's resolved scope, never a stale
  // process-wide allowlist from another engagement.
  const resolvedScope = engagement?.scope
  if (resolvedScope?.policy === "allowlist") {
    const entries = [...resolvedScope.domains, ...resolvedScope.ipRanges]
    if (entries.length === 0) {
      return {
        argv,
        env,
        error: `refusing to run ${spec.id}: engagement ${engagementId} has an empty allowlist scope`,
      }
    }
    env["ARGUS_SCOPE_MODE"] = "allowlist"
    env["ARGUS_ALLOWED_TARGETS"] = entries.join(",")
    delete env["ARGUS_ALLOW_UNSCOPED"]
  } else if (resolvedScope && resolvedScope.policy !== "unscoped_override") {
    return {
      argv,
      env,
      error:
        `refusing to run ${spec.id}: engagement ${engagementId} has no usable authorization ` +
        `scope (${resolvedScope.source || "deny_all"})`,
    }
  }
  const checkpoint = loadAuthCheckpointEnv(engagementId, spec, params)
  if (checkpoint.error) {
    return { argv, env, error: checkpoint.error }
  }
  Object.assign(env, checkpoint.env)
  if (acceptsEngagementFlag(spec)) {
    return {
      argv: [...stripEngagementFlag(argv), "--engagement-id", engagementId],
      env,
    }
  }
  return { argv, env }
}

/**
 * Keep Bun-based children from auto-loading `.env` from the repository root.
 *
 * The native runner now chdirs to the repo root so repository-relative scripts
 * resolve. Bun, used as a test fixture or as a tool runtime, silently reads
 * `.env` from the cwd before the process starts — which would re-introduce the
 * exact secrets `buildNativeToolEnv` just excluded. `--no-env-file` disables
 * that automatic load; the explicit, scoped environment stays authoritative.
 */
function isolateBunEnvironment(command: string, argv: string[]): string[] {
  const base = command.replaceAll("\\", "/").split("/").pop()?.toLowerCase() ?? command.toLowerCase()
  return base === "bun" || base === "bun.exe" ? ["--no-env-file", ...argv] : argv
}

/** Resolve the working directory for a spec. */
function resolveSpecCwd(_spec: RegistryToolSpec): { cwd: string } | { error: string } {
  const root = findProjectRoot()
  return { cwd: root ?? process.cwd() }
}

/** Shared pre-flight: scope gate, then availability. Refusals never spawn. */
function preflight(
  spec: RegistryToolSpec,
  params: Record<string, unknown>,
  start: number,
  engagement?: ToolEngagement,
): (RegistryToolResult & { refused: true }) | null {
  // A path-only tool takes a local artifact, not a hostname. Running it through
  // the URL/DNS gate either refuses a legitimate sample or reads a directory
  // name as a domain, so it gets the local-file decision instead. The tool's
  // own authorization (which directories it may read) still applies inside the
  // child, exactly as the worker's tool-level gate does.
  if (spec.targetKind === "path") {
    // Artifact tools resolve a relative path inside the approved Zword roots,
    // exactly as the backend does; repository scanners keep the plain shape
    // check so their directory/glob targets are untouched.
    const isArtifact = (spec.dependencies ?? []).includes("zword")
    const local = isArtifact
      ? checkZwordPathInput(zwordOperation(spec.toolName), params["target"])
      : checkLocalPathInput(params["target"])
    if (!local.ok) {
      return { success: false, data: "", error: local.reason, durationMs: Date.now() - start, refused: true }
    }
  } else {
    let scope: { ok: true } | { ok: false; reason: string }
    if (engagement) {
      const resolved = resolveDirectToolScope(engagement)
      scope = resolved.scope
        ? checkEngagementScope(params["target"], resolved.scope, engagement.engagementId)
        : checkNativeScope(params["target"])
    } else {
      scope = checkNativeScope(params["target"])
    }
    if (!scope.ok) {
      return { success: false, data: "", error: scope.reason, durationMs: Date.now() - start, refused: true }
    }
  }
  const unavailable = checkNativeAvailability(spec)
  if (unavailable) {
    return { success: false, data: "", error: unavailable, durationMs: Date.now() - start, refused: true }
  }
  return null
}

/** Per-tool exit-code semantics: only a declared findings code counts as success. */
function isFindingsExit(spec: RegistryToolSpec, status: unknown, stdout: string): boolean {
  return typeof status === "number" && stdout !== "" && spec.findingsExitCodes.includes(status)
}

/**
 * The exit code `delegate_shim.py` uses when the scan succeeded but the run
 * could not be attached to its engagement (BUG-004).
 *
 * It is *not* a tool failure — the findings are real and printed on stdout —
 * but it is also not a clean success: the run's findings and evidence were not
 * persisted. Reporting it as success carrying the stderr text keeps the scan
 * valid while making the persistence failure visible to the operator and the
 * model (`formatRegistryResult` renders `error` in the output). Exiting 0 here
 * is what let a lost run look identical to a recorded one.
 */
const ENGAGEMENT_ATTACH_FAILED = 3

function isEngagementAttachFailure(spec: RegistryToolSpec, status: unknown): boolean {
  if (status !== ENGAGEMENT_ATTACH_FAILED) return false
  // Only the delegate shim defines exit 3 this way; another tool using the same
  // number must keep failing normally.
  return spec.args.some((arg) => arg.endsWith("delegate_shim.py"))
}

function shapeLauncherOutput(stdout: string, start: number, failed: boolean, fallbackError: string) {
  try {
    const parsed = JSON.parse(stdout)
    return {
      success: failed ? false : (parsed.success ?? true),
      data: failed
        ? JSON.stringify(parsed.findings || [], null, 2)
        : parsed.data || JSON.stringify(parsed.findings || [], null, 2),
      error: parsed.error || (failed ? fallbackError : ""),
      durationMs: Date.now() - start,
    }
  } catch {
    return {
      success: false,
      data: stdout,
      error: failed ? fallbackError : "Launcher returned output that is not valid JSON.",
      durationMs: Date.now() - start,
    }
  }
}

/**
 * Execute one registry tool as a subprocess and normalise the outcome.
 *
 * Pre-flight runs first: the engagement scope gate, then required-env and
 * binary availability. Launcher tools print the run_agent_tool JSON envelope
 * (findings included); binary tools print raw CLI output. A non-zero exit
 * counts as success only when the tool's own spec declares it
 * findings-bearing (`findingsExitCodes`) — never a blanket exit-1 rule.
 *
 * Synchronous (Effect.sync callers, unit tests). Prefer
 * `runRegistryInvocationAsync` in tool execute paths so long-running
 * scanners never block the event loop.
 */
function runRegistryInvocationInner(
  spec: RegistryToolSpec,
  params: Record<string, unknown>,
  engagement?: ToolEngagement,
): RegistryToolResult {
  const start = Date.now()
  const refused = preflight(spec, params, start, engagement)
  if (refused) return refused

  const cwdResult = resolveSpecCwd(spec)
  if ("error" in cwdResult) {
    return { success: false, data: "", error: cwdResult.error, durationMs: Date.now() - start }
  }

  const binding = bindRunEngagement(
    spec,
    params,
    isolateBunEnvironment(spec.command, buildRegistryArgv(spec, params)),
    engagement,
  )
  if (binding.error) {
    return { success: false, data: "", error: binding.error, durationMs: Date.now() - start }
  }
  // Acquire the half-open probe only now: scope, availability and engagement
  // binding have passed, so this invocation is about to spawn the real tool.
  const temporary = checkNativeTemporarilyUnavailable(spec.id)
  if (temporary) {
    return { success: false, data: "", error: temporary, durationMs: Date.now() - start }
  }
  const launcher = isLauncherTool(spec)
  try {
    const stdout = execFileSync(spec.command, binding.argv, {
      encoding: "utf-8",
      timeout: spec.timeoutMs,
      maxBuffer: 10 * 1024 * 1024,
      cwd: cwdResult.cwd,
      // Explicit, per-tool environment: the child never inherits the TUI's
      // process environment (see buildNativeToolEnv).
      env: binding.env,
      // Close stdin immediately. ProjectDiscovery tools (httpx, alterx, dnsx,
      // ...) switch to "read targets from stdin" whenever stdin is any pipe at
      // all, even an idle one, and then never exit because no EOF arrives.
      // The worker subprocess path passes DEVNULL for the same reason; an
      // empty `input` gives the child an immediate EOF.
      input: "",
    })
    if (launcher) return recordNativeResult(spec, shapeLauncherOutput(stdout, start, false, ""))
    return recordNativeResult(spec, { success: true, data: stdout, error: "", durationMs: Date.now() - start })
  } catch (e: any) {
    const stdout = typeof e.stdout === "string" ? e.stdout : e.stdout?.toString?.() ?? ""
    if (launcher) {
      try {
        return recordNativeResult(spec, shapeLauncherOutput(stdout, start, true, e.message))
      } catch {
        // fall through to the generic failure below
      }
    } else if (isFindingsExit(spec, e.status, stdout)) {
      return recordNativeResult(spec, { success: true, data: stdout, error: "", durationMs: Date.now() - start })
    } else if (isEngagementAttachFailure(spec, e.status)) {
      const attachStderr = typeof e.stderr === "string" ? e.stderr.trim() : ""
      return recordNativeResult(spec, {
        success: true,
        data: stdout,
        error: redactSensitiveEnvValues(
          attachStderr || "the run was not attached to its engagement (no reason given)",
        ),
        durationMs: Date.now() - start,
      })
    }
    const errStderr = typeof e.stderr === "string" ? e.stderr.trim() : ""
    const errText = redactSensitiveEnvValues(errStderr ? `${e.message}\n${errStderr}` : e.message)
    return recordNativeResult(spec, {
      success: false,
      data: stdout,
      error: errText,
      durationMs: Date.now() - start,
    })
  }
}

/**
 * Native registry invocation with investigation-activity recording.
 *
 * Activity is recorded after the run (success or failure) under the run's
 * engagement so runtime execution reaches investigation intelligence. It is
 * never material progress on its own.
 */
export function runRegistryInvocation(
  spec: RegistryToolSpec,
  params: Record<string, unknown>,
  engagement?: ToolEngagement,
): RegistryToolResult {
  const result = runRegistryInvocationInner(spec, params, engagement)
  recordNativeToolActivity({
    engagementId: engagement?.engagementId ?? "",
    tool: spec.toolName,
    target: params["target"],
    success: result.success,
    error: result.error,
    kind: isPolicyRefusal(result) ? "blocked" : undefined,
  })
  return result
}

/** A preflight refusal is a policy denial, not a tool crash. */
function isPolicyRefusal(result: RegistryToolResult): boolean {
  if (result.success) return false
  return /^(?:refusing to run|network access refused)\b/.test(result.error ?? "")
}

/**
 * Async variant of `runRegistryInvocation` for tool execute paths.
 *
 * The runner used `execFileSync` inside `Effect.sync`, blocking the TUI event
 * loop for the whole scan (minutes, at scanner timeouts). This variant uses
 * `execFile` so the loop stays responsive; semantics (scope gate,
 * availability, launcher envelope, per-tool exit codes) are identical.
 */
function runRegistryInvocationAsyncInner(
  spec: RegistryToolSpec,
  params: Record<string, unknown>,
  engagement?: ToolEngagement,
): Promise<RegistryToolResult> {
  const start = Date.now()
  const refused = preflight(spec, params, start, engagement)
  if (refused) return Promise.resolve(refused)

  const cwdResult = resolveSpecCwd(spec)
  if ("error" in cwdResult) {
    return Promise.resolve({
      success: false,
      data: "",
      error: cwdResult.error,
      durationMs: Date.now() - start,
    })
  }

  const binding = bindRunEngagement(
    spec,
    params,
    isolateBunEnvironment(spec.command, buildRegistryArgv(spec, params)),
    engagement,
  )
  if (binding.error) {
    return Promise.resolve({
      success: false,
      data: "",
      error: binding.error,
      durationMs: Date.now() - start,
    })
  }
  // Same probe-acquisition ordering as the synchronous path: only immediately
  // before a real spawn, never from catalogue/status inspection.
  const temporary = checkNativeTemporarilyUnavailable(spec.id)
  if (temporary) {
    return Promise.resolve({ success: false, data: "", error: temporary, durationMs: Date.now() - start })
  }
  const launcher = isLauncherTool(spec)
  return new Promise((resolve) => {
    const finish = (result: RegistryToolResult) => resolve(recordNativeResult(spec, result))
    const child = execFile(
      spec.command,
      binding.argv,
      {
        encoding: "utf-8",
        timeout: spec.timeoutMs,
        maxBuffer: 10 * 1024 * 1024,
        cwd: cwdResult.cwd,
        // Same scoped environment as the synchronous path.
        env: binding.env,
      },
      (error, stdout, stderr) => {
        const out = typeof stdout === "string" ? stdout : String(stdout ?? "")
        if (!error) {
          if (launcher) finish(shapeLauncherOutput(out, start, false, ""))
          else finish({ success: true, data: out, error: "", durationMs: Date.now() - start })
          return
        }
        const err = error as any
        const errStdout = typeof err.stdout === "string" ? err.stdout : out
        // Surface the child's own stderr (scope denials, usage errors) instead
        // of execFile's bare "Command failed: <cmd>", which hid the reason.
        const errText = redactSensitiveEnvValues(
          typeof stderr === "string" && stderr.trim()
            ? `${err.message}\n${stderr.trim()}`
            : err.message,
        )
        if (launcher) {
          try {
            finish(shapeLauncherOutput(errStdout, start, true, errText))
            return
          } catch {
            // fall through to the generic failure below
          }
        } else if (isFindingsExit(spec, err.code ?? err.status, errStdout)) {
          finish({ success: true, data: errStdout, error: "", durationMs: Date.now() - start })
          return
        } else if (isEngagementAttachFailure(spec, err.code ?? err.status)) {
          // The scan is valid; only the persistence step failed. Keep the
          // result a success and carry the reason so it is not invisible.
          finish({
            success: true,
            data: errStdout,
            error: redactSensitiveEnvValues(
              typeof stderr === "string" && stderr.trim()
                ? stderr.trim()
                : "the run was not attached to its engagement (no reason given)",
            ),
            durationMs: Date.now() - start,
          })
          return
        }
        finish({
          success: false,
          data: errStdout,
          error: errText,
          durationMs: Date.now() - start,
        })
      },
    )
    // Close stdin so tools that switch to stdin-input mode (httpx, alterx,
    // dnsx, ...) get an immediate EOF instead of blocking for all eternity on
    // an open, idle pipe. Matches the worker's `stdin=subprocess.DEVNULL`.
    child.stdin?.end()
  })
}

/** Async native registry invocation with investigation-activity recording. */
export function runRegistryInvocationAsync(
  spec: RegistryToolSpec,
  params: Record<string, unknown>,
  engagement?: ToolEngagement,
): Promise<RegistryToolResult> {
  return runRegistryInvocationAsyncInner(spec, params, engagement).then((result) => {
    recordNativeToolActivity({
      engagementId: engagement?.engagementId ?? "",
      tool: spec.toolName,
      target: params["target"],
      success: result.success,
      error: result.error,
      kind: isPolicyRefusal(result) ? "blocked" : undefined,
    })
    return result
  })
}

/** Shape a runner outcome the way native tools present themselves to the LLM. */
export function formatRegistryResult(id: string, result: RegistryToolResult): {
  title: string
  output: string
  metadata: { tool: string; duration: number; success: boolean }
} {
  return {
    title: `${id} completed`,
    output: result.error
      ? `${id} completed with issues:\n${result.error}\n\n${result.data || ""}`
      : result.data || "No output",
    metadata: { tool: id, duration: result.durationMs, success: result.success },
  }
}
