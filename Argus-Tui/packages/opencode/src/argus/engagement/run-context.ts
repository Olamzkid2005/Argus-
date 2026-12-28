/**
 * The engagement a TUI run belongs to.
 *
 * A free-form run (the model chooses tools itself) used to execute every tool
 * with no engagement identity at all: the tool ran, its findings went back to
 * the model, and nothing was written under an engagement or its evidence
 * directory. `/assess` always created one; this is the same decision for the
 * other run path, made once per run.
 *
 * The id is created in the Python store, not a second TypeScript one: that is
 * the file the CLI, the findings repository and SPEC's tenant resolver read, so
 * a run cannot own an engagement that only half of Argus can see.
 *
 * Creation is mandatory. If the store is unavailable the caller gets no id and
 * the native runner refuses the tool call, so an unbound scan cannot run and no
 * finding can be attributed to a fabricated engagement.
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

/** Python for the helper: the worker interpreter when one is configured. */
function pythonCommand(): string {
  const configured = process.env.ARGUS_PYTHON?.trim()
  return configured && configured.length > 0 ? configured : "python3"
}

/**
 * The engagement for *target*, created on first use.
 *
 * One engagement per run/process: once opened, tools on the same canonical
 * host (and path-only tools) reuse the same id. A call against a different
 * host is refused instead of inheriting this engagement's authorization. An
 * operator-supplied `ARGUS_ENGAGEMENT_ID` (for example a resumed run) wins and
 * is never replaced.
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
    if (canReuseEngagement(current.target, wanted)) {
      return current.engagementId
    }
    console.warn(
      `[engagement] refusing to reuse engagement ${current.engagementId} ` +
        `(opened for ${current.target}) for a different target ${wanted}. ` +
        "Start a new assessment or set ARGUS_ENGAGEMENT_ID to bind it explicitly.",
    )
    return undefined
  }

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
