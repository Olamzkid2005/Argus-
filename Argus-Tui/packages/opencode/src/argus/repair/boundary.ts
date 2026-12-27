/**
 * Repair-session boundary — runtime enforcement for the Code Refactor agent
 * (Milestone 5, AC5.3 / AC5.7).
 *
 * A repair session is one whose persisted metadata carries `argus.repair`:
 * the worktree, branch, repo and repair identity it may operate on. When a
 * session carries that binding, the execution boundary refuses operations that
 * would escape the assigned repair worktree or integrate the repair:
 *
 * - `edit` / `write` / `apply_patch` targets outside the repair worktree.
 * - `bash` commands that integrate the repair (git push, merge, rebase,
 *   cherry-pick, tag, worktree, or checkout/switch away from the repair
 *   branch) or that reference paths outside the repair worktree.
 *
 * This is enforcement at the command/tool boundary, not prompt wording. An
 * ordinary session (no repair binding) is unaffected.
 */
import path from "node:path"
import type { Session } from "../../session/session"
import { Effect } from "effect"

export const REPAIR_METADATA_KEY = "argus.repair"

export interface RepairBinding {
  repairId: string
  worktree: string
  branch: string
  repo: string
  baseSha?: string
  /** Original investigation working tree that must not be modified. */
  protectedRoot?: string
}

function str(value: unknown): string {
  return typeof value === "string" ? value.trim() : ""
}

/**
 * Read a repair binding from session metadata. Absent -> undefined (ordinary
 * session). Present but malformed throws, so a corrupted repair binding fails
 * closed rather than silently becoming an ordinary session.
 */
export function readRepairBinding(metadata: unknown): RepairBinding | undefined {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) return undefined
  const raw = (metadata as Record<string, unknown>)[REPAIR_METADATA_KEY]
  if (raw === undefined || raw === null) return undefined
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`${REPAIR_METADATA_KEY} must be an object`)
  }
  const record = raw as Record<string, unknown>
  const worktree = str(record.worktree)
  const branch = str(record.branch)
  const repairId = str(record.repairId)
  if (!worktree || !branch || !repairId) {
    throw new Error(`${REPAIR_METADATA_KEY} requires worktree, branch and repairId`)
  }
  return {
    repairId,
    worktree: path.resolve(worktree),
    branch,
    repo: str(record.repo) || path.resolve(worktree),
    baseSha: str(record.baseSha) || undefined,
    protectedRoot: str(record.protectedRoot) ? path.resolve(str(record.protectedRoot)) : undefined,
  }
}

/** True when `candidate` is `root` or inside it (resolved lexically). */
export function isInsideRoot(candidate: string, root: string): boolean {
  const rel = path.relative(path.resolve(root), path.resolve(candidate))
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel))
}

export interface RepairViolation {
  code:
    | "path_outside_worktree"
    | "protected_tree"
    | "git_integration"
    | "worktree_escape"
    | "malformed_binding"
  message: string
}

/**
 * Check a filesystem target against the repair worktree boundary.
 * Returns a violation when the path escapes the assigned worktree or targets
 * the original investigation tree.
 */
export function checkRepairPath(binding: RepairBinding, target: string): RepairViolation | undefined {
  const resolved = path.resolve(target)
  if (binding.protectedRoot && isInsideRoot(resolved, binding.protectedRoot)) {
    return {
      code: "protected_tree",
      message: `repair session cannot modify protected tree ${binding.protectedRoot}: ${resolved}`,
    }
  }
  if (!isInsideRoot(resolved, binding.worktree)) {
    return {
      code: "path_outside_worktree",
      message: `path escapes the repair worktree ${binding.worktree}: ${resolved}`,
    }
  }
  return undefined
}

/** git subcommands that would integrate, publish or re-point the repair. */
const INTEGRATING_GIT = [
  /(^|[\s;&|(])git\b[^\n]*\bpush\b/i,
  /(^|[\s;&|(])git\b[^\n]*\bmerge\b/i,
  /(^|[\s;&|(])git\b[^\n]*\brebase\b/i,
  /(^|[\s;&|(])git\b[^\n]*\bcherry-pick\b/i,
  /(^|[\s;&|(])git\b[^\n]*\btag\b/i,
  /(^|[\s;&|(])git\b[^\n]*\bworktree\b/i,
  /(^|[\s;&|(])git\b[^\n]*\bsubmodule\b/i,
  /(^|[\s;&|(])git\b[^\n]*\bformat-patch\b/i,
  /(^|[\s;&|(])git\b[^\n]*\bbranch\s+-D\b/i,
  /(^|[\s;&|(])git\b[^\n]*\bcheckout\s+(?!-b\b|--\b)[a-zA-Z0-9._\/-]+/i,
  /(^|[\s;&|(])git\b[^\n]*\bswitch\b/i,
  /(^|[\s;&|(])git\b[^\n]*\breset\b[^\n]*\b--hard\b[^\n]*\b(main|master)\b/i,
]

/**
 * Check a shell command against the repair boundary. Refuses integrating /
 * publishing git operations and any absolute path (or `cd`) that leaves the
 * repair worktree.
 */
export function checkRepairCommand(
  binding: RepairBinding,
  command: string,
  cwd: string,
): RepairViolation | undefined {
  const cwdViolation = checkRepairPath(binding, cwd)
  if (cwdViolation) return cwdViolation
  for (const pattern of INTEGRATING_GIT) {
    if (pattern.test(command)) {
      return {
        code: "git_integration",
        message: `repair session cannot run an integrating git operation: ${command.slice(0, 120)}`,
      }
    }
  }
  // Absolute paths outside the worktree, and `cd` targets outside it.
  const absolute = command.match(/(?:^|[\s'"=(])(\/[^\s'"()|;&`]+)/g) ?? []
  for (const token of absolute) {
    const candidate = token.replace(/^[\s'"=(]+/, "").replace(/["')|;&`]+$/, "")
    if (!candidate.startsWith("/")) continue
    // /dev/null, /tmp scratch and shell builtins are not filesystem mutations.
    if (/^(\/dev\/null|\/tmp\/?|\/etc\/)/.test(candidate)) continue
    if (!isInsideRoot(candidate, binding.worktree)) {
      return {
        code: "path_outside_worktree",
        message: `command references a path outside the repair worktree: ${candidate}`,
      }
    }
  }
  return undefined
}

/**
 * Resolve the repair binding for a session, then check one tool call. Returns
 * undefined for an ordinary session or a compliant call; a violation otherwise.
 * A malformed repair binding fails closed.
 */
export function checkRepairToolCall(
  metadata: unknown,
  tool: string,
  args: Record<string, unknown>,
): RepairViolation | undefined {
  let binding: RepairBinding | undefined
  try {
    binding = readRepairBinding(metadata)
  } catch (error) {
    return {
      code: "malformed_binding",
      message: error instanceof Error ? error.message : String(error),
    }
  }
  if (!binding) return undefined

  if (tool === "bash" || tool === "shell") {
    const command = typeof args.command === "string" ? args.command : ""
    const workdir = typeof args.workdir === "string" && args.workdir ? args.workdir : binding.worktree
    return checkRepairCommand(binding, command, workdir)
  }
  if (tool === "edit" || tool === "write" || tool === "read") {
    const filePath = typeof args.filePath === "string" ? args.filePath : ""
    if (!filePath) return undefined
    // `read` is allowed outside the worktree (reading the repo is fine); only
    // mutations are confined.
    if (tool === "read") return undefined
    return checkRepairPath(binding, path.isAbsolute(filePath) ? filePath : path.join(binding.worktree, filePath))
  }
  if (tool === "apply_patch") {
    const text = typeof args.patchText === "string" ? args.patchText : ""
    for (const match of text.matchAll(/^\*\*\* (?:Update|Add|Delete) File: (.+)$/gm)) {
      const target = match[1]?.trim() ?? ""
      if (!target) continue
      const violation = checkRepairPath(binding, path.isAbsolute(target) ? target : path.join(binding.worktree, target))
      if (violation) return violation
    }
    return undefined
  }
  return undefined
}

/**
 * Effect wrapper used by tools: read the session's metadata, apply the boundary
 * and fail the tool call before the prohibited action runs.
 */
export function enforceRepairBoundary(
  sessions: Pick<Session.Interface, "get">,
  sessionID: Parameters<Session.Interface["get"]>[0],
  tool: string,
  args: Record<string, unknown>,
): Effect.Effect<void, Error> {
  return Effect.gen(function* () {
    const session = yield* sessions
      .get(sessionID)
      .pipe(Effect.catchCause(() => Effect.succeed(undefined)))
    if (!session) return
    const violation = checkRepairToolCall(session.metadata, tool, args)
    if (violation) {
      yield* Effect.fail(new Error(`[repair-boundary:${violation.code}] ${violation.message}`))
    }
  })
}
