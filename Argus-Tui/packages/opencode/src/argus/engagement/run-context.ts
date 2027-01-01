/**
 * Legacy process-wide run context for the CLI / non-session helpers.
 *
 * IMPORTANT: this module is NOT an authoritative engagement-identity source for
 * session-scoped tool execution. A process serves several sessions at once and
 * the pointer file survives restarts, so reading from here inside a session
 * would attach a previous engagement to an unrelated conversation.
 *
 * Session-scoped execution must use `./session-binding` (the engagement bound
 * explicitly to the originating session, persisted in `Session.metadata`).
 * This module remains for:
 *   - `createRunEngagement(target)` / `lookupRunEngagement(id)`: stateless
 *     helpers the session-binding authority uses to open and validate a
 *     free-form engagement in the Python store;
 *   - `currentRunContext()` / `currentEngagementId()`: read-only convenience
 *     for the `/spec` CLI and self-maintenance reporting.
 *
 * The engagement id is created in the Python store, not a second TypeScript
 * one: that is the file the CLI, the findings repository and SPEC's tenant
 * resolver read, so a run cannot own an engagement that only half of Argus can
 * see.
 */

import { execFileSync } from "child_process"
import { mkdirSync, readFileSync, writeFileSync } from "fs"
import { homedir } from "os"
import { join } from "path"

import { resolveDefaultPython } from "../bridge/mcp-client"
import { PROJECT_ROOT } from "../shared/path"

export interface RunContext {
  target: string
  engagementId: string
}

let current: RunContext | null = null

/**
 * Canonical host of a run target, used to bind an engagement to one host.
 *
 * The December 28 run opened its engagement for one lab host, then continued
 * against a second lab host after a restart and kept the old engagement id
 * (and its authorization) without a scope rebind. Comparing hosts here is the
 * boundary: a different hostname is a different engagement, never an inherited
 * authorization.
 */
export function targetHost(target: unknown): string {
  const raw = String(target ?? "").trim().toLowerCase()
  if (!raw) return ""
  let authority = raw
  const scheme = raw.indexOf("://")
  if (scheme !== -1) authority = raw.slice(scheme + 3)
  authority = authority.split(/[/?#]/)[0]
  if (authority.includes("@")) authority = authority.slice(authority.lastIndexOf("@") + 1)
  if (authority.startsWith("[")) {
    const end = authority.indexOf("]")
    return (end === -1 ? authority : authority.slice(0, end + 1)).replace(/[\[\]]/g, "")
  }
  // Bare IPv6 literals carry no port separator.
  if ((authority.match(/:/g) ?? []).length > 1) return authority
  return authority.split(":")[0]
}

/**
 * Whether the existing run engagement may serve a new target.
 *
 * True only for the same canonical host (a different path/URL on that host is
 * the same engagement), or for a local artifact path that does not name a
 * network target at all. Any other host is a different engagement.
 */
export function canReuseEngagement(currentTarget: string, nextTarget: string): boolean {
  if (looksLikeLocalPath(nextTarget)) return true
  return targetHost(currentTarget) === targetHost(nextTarget)
}

/** Whether a target names a local artifact path rather than a network host. */
function looksLikeLocalPath(target: string): boolean {
  const text = String(target ?? "").trim()
  if (!text) return false
  // A URL always names a network host, not a local artifact.
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(text)) return false
  if (text.startsWith("/") || text.startsWith("./") || text.startsWith("../") || text.startsWith(".\\")) return true
  if (/^[a-zA-Z]:[\\/]/.test(text)) return true
  // A host:port, an IPv6 literal, "localhost" or a dotted authority is a
  // network target, not a bare filename or a relative path.
  const first = text.split(/[\\/]/)[0]
  if (first.includes(":") || first.includes(".") || /^localhost$/i.test(first)) return false
  if (/[\\/]/.test(text)) return true
  return !text.includes(":") && !text.includes(".")
}

function workersDir(): string {
  return join(PROJECT_ROOT, "argus-workers")
}

function dataDir(): string {
  const configured = (process.env.ARGUS_DATA_DIR ?? "").trim()
  return configured.length > 0 ? configured : join(homedir(), ".argus")
}

/** Where the last opened run engagement is recorded for `/spec` to name. */
function runFile(): string {
  return join(dataDir(), "run-engagement.json")
}

/**
 * Python for the helper: the same interpreter the MCP worker uses.
 *
 * The scope resolver imports the worker's database layer (psycopg2), so a bare
 * `python3` without the worker virtualenv makes the authorization record
 * unreadable and every target is denied.
 */
function pythonCommand(): string {
  return resolveDefaultPython()
}

function helperEnv(): NodeJS.ProcessEnv {
  return process.env
}

/**
 * Open a NEW engagement for *target* in the authoritative free-form store.
 *
 * Stateless: does not read or mutate the process-global run context and does
 * not write the on-disk pointer. Callers that need session attribution must
 * bind the returned id to the session (`session-binding`). Returns undefined
 * when the store cannot be reached so the caller can fail closed.
 */
export function createRunEngagement(target: string): { engagementId: string; target: string } | undefined {
  const wanted = String(target ?? "").trim()
  if (!wanted) return undefined
  try {
    const script = join(workersDir(), "tools", "run_engagement.py")
    const stdout = execFileSync(pythonCommand(), [script, "--target", wanted, "--json"], {
      cwd: workersDir(),
      encoding: "utf-8",
      timeout: 20_000,
      env: helperEnv(),
      // A helper that never writes must not hang the tool that called it.
      stdio: ["ignore", "pipe", "pipe"],
    })
    const parsed = JSON.parse(stdout) as { engagement_id?: unknown; target?: unknown }
    const engagementId =
      typeof parsed.engagement_id === "string" ? parsed.engagement_id.trim() : ""
    if (engagementId.length === 0) return undefined
    const storedTarget = typeof parsed.target === "string" && parsed.target.trim() ? parsed.target.trim() : wanted
    return { engagementId, target: storedTarget }
  } catch (error) {
    console.warn(
      `[engagement] could not open an engagement for ${wanted}: ` +
        `${error instanceof Error ? error.message : String(error)}`,
    )
    return undefined
  }
}

/**
 * Register an existing engagement id in the Python engagement store, keeping
 * the id.
 *
 * `/assess` mints its engagement id in the TypeScript engagement store; the
 * session-binding authority validates an engagement against the Python store
 * (`lookupRunEngagement`). Without this step an `ENG-*` assessment engagement
 * could never be bound to its session. `ensure_engagement` inserts the id with
 * the given target when absent and returns the same id when present, so this
 * is idempotent and never forks the engagement.
 */
export function registerRunEngagement(
  engagementId: string,
  target: string,
): { ok: boolean; target?: string; error?: string } {
  const id = String(engagementId ?? "").trim()
  const wanted = String(target ?? "").trim()
  if (!id || !wanted) return { ok: false, error: "engagementId and target are required" }
  try {
    const script = join(workersDir(), "tools", "run_engagement.py")
    const stdout = execFileSync(
      pythonCommand(),
      [script, "--target", wanted, "--engagement-id", id, "--json"],
      {
        cwd: workersDir(),
        encoding: "utf-8",
        timeout: 20_000,
        env: helperEnv(),
        stdio: ["ignore", "pipe", "pipe"],
      },
    )
    const parsed = JSON.parse(stdout) as { engagement_id?: unknown; target?: unknown }
    const stored = typeof parsed.engagement_id === "string" ? parsed.engagement_id.trim() : ""
    if (stored !== id) {
      return { ok: false, error: `engagement store returned '${stored}' for '${id}'` }
    }
    return { ok: true, target: typeof parsed.target === "string" ? parsed.target.trim() : wanted }
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) }
  }
}

/**
 * Snapshot of one engagement's effective authorization scope, as resolved by
 * the Python authority (`tools.effective_scope.resolve_effective_scope`).
 *
 * Kept as a data snapshot: `source` names the authority (recorded Postgres
 * scope, environment allowlist, explicit unscoped override, deny-all or
 * authorization-unavailable) so the native runner can enforce the same
 * boundary as the MCP worker instead of reading a process-wide scope.
 */
export interface EngagementScopeSnapshot {
  policy: string
  source: string
  authorized: boolean
  domains: string[]
  ipRanges: string[]
  unscopedAllowed: boolean
  error?: string
}

function parseScopeSnapshot(raw: unknown): EngagementScopeSnapshot | undefined {
  if (!raw || typeof raw !== "object") return undefined
  const obj = raw as Record<string, unknown>
  const scopeObj = obj.scope && typeof obj.scope === "object" ? (obj.scope as Record<string, unknown>) : {}
  const strings = (value: unknown): string[] =>
    Array.isArray(value)
      ? value.filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0)
      : []
  const policy = typeof obj.policy === "string" ? obj.policy.trim() : ""
  const source = typeof obj.source === "string" ? obj.source.trim() : ""
  if (!policy && !source) return undefined
  return {
    policy: policy || "deny_all",
    source: source || "authorization_unavailable",
    authorized: obj.authorized === true,
    domains: strings(scopeObj.domains),
    ipRanges: strings(scopeObj.ipRanges),
    unscopedAllowed: obj.unscoped_allowed === true,
    ...(typeof obj.error === "string" && obj.error.trim() ? { error: obj.error.trim() } : {}),
  }
}

/**
 * Read the stored record for an engagement id, without creating or mutating
 * anything. Used to validate a session binding on resume and target checks.
 *
 * `scope` is the engagement's resolved effective scope when the helper
 * returned one. An older/fake helper may omit it; callers that enforce scope
 * must treat a missing snapshot as authorization-unavailable (fail closed).
 */
export function lookupRunEngagement(engagementId: string): {
  found: boolean
  target?: string
  status?: string
  scope?: EngagementScopeSnapshot
  error?: string
} {
  const id = String(engagementId ?? "").trim()
  if (!id) return { found: false }
  try {
    const script = join(workersDir(), "tools", "run_engagement.py")
    const stdout = execFileSync(pythonCommand(), [script, "--lookup", id], {
      cwd: workersDir(),
      encoding: "utf-8",
      timeout: 20_000,
      env: helperEnv(),
      stdio: ["ignore", "pipe", "pipe"],
    })
    const parsed = JSON.parse(stdout) as {
      found?: unknown
      engagement?: { target?: unknown; target_url?: unknown; status?: unknown } | null
      scope?: unknown
    }
    if (!parsed.found || !parsed.engagement) return { found: false }
    const rawTarget = parsed.engagement.target ?? parsed.engagement.target_url
    const target = typeof rawTarget === "string" ? rawTarget.trim() : ""
    const status = typeof parsed.engagement.status === "string" ? parsed.engagement.status : undefined
    const scope = parseScopeSnapshot(parsed.scope)
    return { found: true, target, status, ...(scope ? { scope } : {}) }
  } catch (error) {
    return {
      found: false,
      error: error instanceof Error ? error.message : String(error),
    }
  }
}

/**
 * Legacy process-global run binding (CLI / self-maintenance convenience).
 *
 * Kept for read-only callers and existing tests only. Session-scoped tools
 * must not consult it; use `scopeSessionEngagement` / `resolveSessionBinding`.
 */
export function engagementForRun(target: unknown): string | undefined {
  if (typeof target !== "string" || target.trim().length === 0) return undefined
  const explicit = (process.env.ARGUS_ENGAGEMENT_ID ?? "").trim()
  if (explicit) return explicit
  const wanted = target.trim()
  if (current) {
    // Same engagement only for the same host. A different host (or a lab
    // restart that changed the hostname) must not inherit this engagement's
    // authorization; it needs an explicit new binding.
    if (canReuseEngagement(current.target, wanted)) return current.engagementId
    console.warn(
      `[engagement] refusing to reuse engagement ${current.engagementId} ` +
        `(opened for ${current.target}) for a different target ${wanted}. ` +
        "Start a new assessment or set ARGUS_ENGAGEMENT_ID to bind it explicitly.",
    )
    return undefined
  }
  const created = createRunEngagement(wanted)
  if (!created) return undefined
  current = { target: created.target, engagementId: created.engagementId }
  try {
    // The report and `/spec` run in this process, but the SPEC CLI is a
    // separate one: the id has to outlive this call somewhere both can read.
    mkdirSync(dataDir(), { recursive: true })
    writeFileSync(
      runFile(),
      JSON.stringify({
        target: created.target,
        engagementId: created.engagementId,
        recordedAt: new Date().toISOString(),
      }),
      "utf-8",
    )
  } catch {
    // Recording the pointer is a convenience; the run itself is unaffected.
  }
  return created.engagementId
}

/** The engagement this process already opened, if any (legacy read-only). */
export function currentEngagementId(): string | undefined {
  return (process.env.ARGUS_ENGAGEMENT_ID ?? "").trim() || current?.engagementId || undefined
}

/**
 * The engagement and target for this run, including the pointer written to
 * disk for the CLI. Read-only; absent state returns undefined. Not
 * authoritative for session-scoped tools.
 */
export function currentRunContext(): RunContext | undefined {
  const explicit = (process.env.ARGUS_ENGAGEMENT_ID ?? "").trim()
  if (current && (!explicit || explicit === current.engagementId)) {
    return { target: current.target, engagementId: explicit || current.engagementId }
  }
  if (explicit) {
    // The id may have come from an earlier process; recover its target when
    // the pointer file names the same engagement.
    try {
      const parsed = JSON.parse(readFileSync(runFile(), "utf-8")) as {
        target?: unknown
        engagementId?: unknown
      }
      const target = typeof parsed.target === "string" ? parsed.target.trim() : ""
      const recorded = typeof parsed.engagementId === "string" ? parsed.engagementId.trim() : ""
      return { target: recorded === explicit ? target : "", engagementId: explicit }
    } catch {
      return { target: "", engagementId: explicit }
    }
  }
  try {
    const parsed = JSON.parse(readFileSync(runFile(), "utf-8")) as {
      target?: unknown
      engagementId?: unknown
    }
    const target = typeof parsed.target === "string" ? parsed.target.trim() : ""
    const engagementId =
      typeof parsed.engagementId === "string" ? parsed.engagementId.trim() : ""
    if (target.length === 0 || engagementId.length === 0) return undefined
    return { target, engagementId }
  } catch {
    return undefined
  }
}

/** Test seam: forget the cached run so the next call creates a new one. */
export function resetRunEngagement(): void {
  current = null
}
