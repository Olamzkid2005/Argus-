/**
 * Trusted source-resolution for self-repair.
 *
 * The repair target is the Argus source installation the running code was
 * loaded from — resolved from the compiled module location (PROJECT_ROOT in
 * `argus/shared/path.ts`), never from `process.cwd()`. Argus users run the TUI
 * from arbitrary directories (often the engagement target's directory), so the
 * cwd is explicitly not trusted.
 *
 * If the source checkout cannot be located, validated and safely used, the
 * failure is recorded and escalated rather than guessed at.
 */

import { execFile, execFileSync } from "child_process"
import { existsSync, realpathSync } from "fs"
import { basename, dirname, isAbsolute, resolve, relative } from "path"

import { PROJECT_ROOT } from "../shared/path"

/**
 * Resolve symlinks and `..` segments for a path that may not exist yet.
 * Existing paths use `realpathSync`; otherwise the nearest existing ancestor is
 * canonicalized and the remaining (non-existent) segments are re-appended.
 */
export function canonicalPath(p: string): string {
  const absolute = resolve(p)
  const tail: string[] = []
  let current = absolute
  while (true) {
    try {
      const real = realpathSync(current)
      return tail.length > 0 ? resolve(real, ...tail.reverse()) : real
    } catch {
      // Current path does not exist or cannot be resolved; walk up.
    }
    const parent = dirname(current)
    if (parent === current) return absolute
    tail.push(basename(current))
    current = parent
  }
}

export interface TrustedSource {
  ok: true
  root: string
  headSha: string
  branch: string | null
  clean: boolean
}

export interface TrustedSourceUnavailable {
  ok: false
  reason: string
}

export type TrustedSourceResult = TrustedSource | TrustedSourceUnavailable

export interface ResolveSourceOptions {
  /** Explicit operator/package configuration override (never process.cwd()). */
  rootOverride?: string
  /** Engagement target, if known, to prove the repair target is not the target. */
  engagementTarget?: string
}

function git(root: string, args: string[], timeoutMs = 10_000): string | null {
  try {
    return execFileSync("git", ["-C", root, ...args], {
      encoding: "utf-8",
      timeout: timeoutMs,
      stdio: ["ignore", "pipe", "pipe"],
    })
  } catch {
    return null
  }
}

function looksLikeArgusInstall(root: string): boolean {
  return (
    existsSync(resolve(root, "Argus-Tui/packages/opencode/package.json")) &&
    existsSync(resolve(root, "argus-workers/mcp_server.py"))
  )
}

/**
 * Resolve the Argus source installation the running process belongs to.
 *
 * Order: explicit `ARGUS_SOURCE_ROOT` (runtime/package configuration) then the
 * module-relative `PROJECT_ROOT`. `process.cwd()` is intentionally never used.
 */
export function resolveTrustedSource(options: ResolveSourceOptions = {}): TrustedSourceResult {
  const configured = (options.rootOverride ?? process.env.ARGUS_SOURCE_ROOT ?? "").trim()
  const candidate = canonicalPath(configured.length > 0 ? resolve(configured) : resolve(PROJECT_ROOT))

  if (!existsSync(candidate)) {
    return { ok: false, reason: `source checkpoint not found at ${candidate}` }
  }
  if (isAbsolute(options.engagementTarget ?? "")) {
    const target = canonicalPath(options.engagementTarget!)
    if (overlapsPath(candidate, target)) {
      return { ok: false, reason: "resolved source root overlaps the engagement target" }
    }
  }
  if (!looksLikeArgusInstall(candidate)) {
    return {
      ok: false,
      reason: `not an Argus source installation (missing Argus-Tui or argus-workers) at ${candidate}`,
    }
  }
  const inside = git(candidate, ["rev-parse", "--is-inside-work-tree"])
  if (!inside || inside.trim() !== "true") {
    return { ok: false, reason: `source root is not a git work tree: ${candidate}` }
  }
  const headSha = git(candidate, ["rev-parse", "HEAD"])?.trim()
  if (!headSha || headSha.length < 7) {
    return { ok: false, reason: `could not resolve a HEAD revision in ${candidate}` }
  }
  const branchRaw = git(candidate, ["branch", "--show-current"])?.trim()
  const status = git(candidate, ["status", "--porcelain"], 15_000)
  return {
    ok: true,
    root: candidate,
    headSha,
    branch: branchRaw && branchRaw.length > 0 ? branchRaw : null,
    clean: status === "",
  }
}

function gitAsync(root: string, args: string[], timeoutMs = 10_000): Promise<string | null> {
  return new Promise((resolvePromise) => {
    try {
      execFile(
        "git",
        ["-C", root, ...args],
        { encoding: "utf-8", timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 },
        (error, stdout) => resolvePromise(error ? null : String(stdout)),
      )
    } catch {
      resolvePromise(null)
    }
  })
}

/**
 * Non-blocking variant of {@link resolveTrustedSource}.
 *
 * The coordinator awaits this off the dispatch path so git never blocks the
 * TUI/engagement event loop.
 */
export async function resolveTrustedSourceAsync(options: ResolveSourceOptions = {}): Promise<TrustedSourceResult> {
  const configured = (options.rootOverride ?? process.env.ARGUS_SOURCE_ROOT ?? "").trim()
  const candidate = canonicalPath(configured.length > 0 ? resolve(configured) : resolve(PROJECT_ROOT))

  if (!existsSync(candidate)) {
    return { ok: false, reason: `source checkpoint not found at ${candidate}` }
  }
  if (isAbsolute(options.engagementTarget ?? "")) {
    const target = canonicalPath(options.engagementTarget!)
    if (overlapsPath(candidate, target)) {
      return { ok: false, reason: "resolved source root overlaps the engagement target" }
    }
  }
  if (!looksLikeArgusInstall(candidate)) {
    return {
      ok: false,
      reason: `not an Argus source installation (missing Argus-Tui or argus-workers) at ${candidate}`,
    }
  }
  const inside = await gitAsync(candidate, ["rev-parse", "--is-inside-work-tree"])
  if (!inside || inside.trim() !== "true") {
    return { ok: false, reason: `source root is not a git work tree: ${candidate}` }
  }
  const headSha = (await gitAsync(candidate, ["rev-parse", "HEAD"]))?.trim()
  if (!headSha || headSha.length < 7) {
    return { ok: false, reason: `could not resolve a HEAD revision in ${candidate}` }
  }
  const branchRaw = (await gitAsync(candidate, ["branch", "--show-current"]))?.trim()
  const status = await gitAsync(candidate, ["status", "--porcelain"], 15_000)
  return {
    ok: true,
    root: candidate,
    headSha,
    branch: branchRaw && branchRaw.length > 0 ? branchRaw : null,
    clean: status === "",
  }
}

/** true when `child` is the same as or inside `parent`. */
export function isInside(child: string, parent: string): boolean {
  const rel = relative(resolve(parent), resolve(child))
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel))
}

/** true when either path contains the other (a target inside the source tree is
 * just as unsafe as the source tree inside the target). */
export function overlapsPath(a: string, b: string): boolean {
  return isInside(a, b) || isInside(b, a)
}

/** Whether the Argus installation at `root` is git-clean (no uncommitted changes). */
export function sourceIsClean(root: string): boolean {
  const status = git(root, ["status", "--porcelain"], 15_000)
  return status === ""
}

export { git as runGitStrict }
