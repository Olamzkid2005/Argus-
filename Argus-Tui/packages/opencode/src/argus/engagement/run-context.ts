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

import { PROJECT_ROOT } from "../shared/path"

export interface RunContext {
  target: string
  engagementId: string
}

let current: RunContext | null = null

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

/** Python for the helper: the worker interpreter when one is configured. */
function pythonCommand(): string {
  const configured = process.env.ARGUS_PYTHON?.trim()
  return configured && configured.length > 0 ? configured : "python3"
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
 * Read the stored record for an engagement id, without creating or mutating
 * anything. Used to validate a session binding on resume and target checks.
 */
export function lookupRunEngagement(engagementId: string): {
  found: boolean
  target?: string
  status?: string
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
    }
    if (!parsed.found || !parsed.engagement) return { found: false }
    const rawTarget = parsed.engagement.target ?? parsed.engagement.target_url
    const target = typeof rawTarget === "string" ? rawTarget.trim() : ""
    const status = typeof parsed.engagement.status === "string" ? parsed.engagement.status : undefined
    return { found: true, target, status }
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
  if (current) return current.engagementId
  const wanted = target.trim()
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
