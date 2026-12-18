/**
 * The engagement a TUI run belongs to.
 *
 * A free-form run (the model chooses tools itself) used to execute every tool
 * with no engagement identity at all: the tool ran, its findings went back to
 * the model, and nothing was written under an engagement or its evidence
 * directory. `/assess` always created one; this is the same decision for the
 * other run path, made once per target.
 *
 * The id is created in the Python store, not a second TypeScript one: that is
 * the file the CLI, the findings repository and SPEC's tenant resolver read, so
 * a run cannot own an engagement that only half of Argus can see.
 *
 * Creation is best-effort. A run still executes if the store is unavailable —
 * the scope gate is the authorization boundary and does not depend on this —
 * but the caller gets no id, so nothing is silently attributed to a fabricated
 * engagement.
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

/**
 * The engagement for *target*, created on first use.
 *
 * One engagement per target per process: a second tool call in the same run
 * reuses the id instead of opening another engagement. An operator-supplied
 * `ARGUS_ENGAGEMENT_ID` (for example a resumed run) wins and is never replaced.
 */
export function engagementForRun(target: unknown): string | undefined {
  if (typeof target !== "string" || target.trim().length === 0) return undefined
  const explicit = (process.env.ARGUS_ENGAGEMENT_ID ?? "").trim()
  if (explicit) return explicit
  const wanted = target.trim()
  if (current && current.target === wanted) return current.engagementId

  try {
    const script = join(workersDir(), "tools", "run_engagement.py")
    const stdout = execFileSync(pythonCommand(), [script, "--target", wanted, "--json"], {
      cwd: workersDir(),
      encoding: "utf-8",
      timeout: 20_000,
      env: process.env,
      // A helper that never writes must not hang the tool that called it.
      stdio: ["ignore", "pipe", "pipe"],
    })
    const parsed = JSON.parse(stdout) as { engagement_id?: unknown }
    const engagementId =
      typeof parsed.engagement_id === "string" ? parsed.engagement_id.trim() : ""
    if (engagementId.length === 0) return undefined
    current = { target: wanted, engagementId }
    try {
      // The report and `/spec` run in this process, but the SPEC CLI is a
      // separate one: the id has to outlive this call somewhere both can read.
      mkdirSync(dataDir(), { recursive: true })
      writeFileSync(
        runFile(),
        JSON.stringify({ target: wanted, engagementId, recordedAt: new Date().toISOString() }),
        "utf-8",
      )
    } catch {
      // Recording the pointer is a convenience; the run itself is unaffected.
    }
    return engagementId
  } catch (error) {
    console.warn(
      `[engagement] could not open an engagement for ${wanted}: ` +
        `${error instanceof Error ? error.message : String(error)}`,
    )
    return undefined
  }
}

/** The engagement this process already opened, if any. */
export function currentEngagementId(): string | undefined {
  return (process.env.ARGUS_ENGAGEMENT_ID ?? "").trim() || current?.engagementId || undefined
}

/**
 * The engagement and target for this run, including the pointer written to
 * disk for the CLI. Read-only: it never opens a new engagement and never
 * fails; absent state simply returns undefined.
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
