/**
 * Repair-session boundary — runtime enforcement for the Code Refactor agent
 * (Milestone 5, AC5.3 / AC5.7).
 *
 * A repair session is one whose persisted metadata carries `argus.repair`: the
 * worktree, branch, repo and repair identity it may operate on. When a session
 * carries that binding, the execution boundary refuses operations that would
 * escape the assigned repair worktree or integrate the repair:
 *
 * - `edit` / `write` / `apply_patch` targets outside the repair worktree
 *   (symlinks resolved, so a link inside the tree cannot point outside it).
 * - any mutation inside the protected original investigation tree.
 * - `task` — a repair session cannot delegate to a child session, which would
 *   otherwise escape the binding.
 * - `bash` commands that integrate the repair (git push/merge/rebase/…), move
 *   out of the worktree (`cd`, `git -C`, absolute paths, redirections), or
 *   escape through command wrappers (`env`, `sudo`, `sh -c`, …).
 *
 * An ordinary session (no binding) is unaffected. A malformed binding fails
 * closed. Bash execution in a repair session is additionally confined by an
 * OS sandbox where the platform supports one (macOS `sandbox-exec`); when no
 * sandbox is available the shell is refused rather than run unconfined.
 */
import { spawnSync } from "node:child_process"
import {
  closeSync,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  constants as fsConstants,
} from "node:fs"
import path from "node:path"
import type { SessionID } from "../../session/schema"
import { Effect } from "effect"
import { REGISTRY_TOOL_SPECS } from "../../tool/argus-tools.specs.generated"

export const REPAIR_METADATA_KEY = "argus.repair"

export interface RepairBinding {
  repairId: string
  worktree: string
  branch: string
  repo: string
  baseSha?: string
  /** Original investigation working tree that must not be modified. */
  protectedRoot?: string
  /**
   * "repair" (default): the Code Refactor session — writes only inside the
   * worktree, no integrating git. "verify": the independent Verifier session —
   * read-only, no mutations at all, only read/verification commands.
   */
  mode?: "repair" | "verify"
}

function str(value: unknown): string {
  return typeof value === "string" ? value.trim() : ""
}

/**
 * Resolve symlinks on the deepest existing ancestor so links cannot escape,
 * including dangling links whose target does not exist yet: the link target is
 * followed explicitly instead of being treated as an ordinary internal path.
 */
export function resolveReal(target: string): string {
  const absolute = path.resolve(target)
  const tail: string[] = []
  let cursor = absolute
  for (let i = 0; i < 64; i++) {
    try {
      const real = realpathSync(cursor)
      return tail.length ? path.join(real, ...tail.reverse()) : real
    } catch {
      try {
        if (lstatSync(cursor).isSymbolicLink()) {
          const link = readlinkSync(cursor)
          const rest = [...tail].reverse()
          const targetPath = path.resolve(path.dirname(cursor), link)
          cursor = rest.length ? path.join(targetPath, ...rest) : targetPath
          tail.length = 0
          continue
        }
      } catch {
        // Missing path component; walk up to the deepest existing ancestor.
      }
      const parent = path.dirname(cursor)
      if (parent === cursor) break
      tail.push(path.basename(cursor))
      cursor = parent
    }
  }
  return absolute
}

/**
 * The dedicated scratch directory for a repair or verifier session: a sibling
 * of the session's worktree (never the system temp root), so the OS sandbox can
 * allow writes there without opening arbitrary temp-file access.
 *
 * Both the sandbox profile and the path boundary use this single definition, so
 * the directory the sandbox makes writable is exactly the one the boundary
 * accepts — and nothing else. The repair id is validated so a crafted binding
 * cannot traverse out with separators or `..`.
 */
export function repairTempDir(binding: RepairBinding): string {
  const id = binding.repairId
  if (!id || id.includes("/") || id.includes("\\") || id.includes("..")) {
    throw new Error(`invalid repair id for a temp directory: ${id}`)
  }
  const base = path.dirname(path.resolve(binding.worktree))
  return path.join(base, `.tmp-${id}${binding.mode === "verify" ? "-verify" : ""}`)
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
    mode: record.mode === "verify" ? "verify" : "repair",
  }
}

/** True when `candidate` is `root` or inside it, after resolving symlinks. */
export function isInsideRoot(candidate: string, root: string): boolean {
  const rel = path.relative(resolveReal(root), resolveReal(candidate))
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel))
}

export interface RepairViolation {
  code:
    | "path_outside_worktree"
    | "protected_tree"
    | "git_integration"
    | "shell_escape"
    | "verifier_read_only"
    | "delegation_refused"
    | "tool_not_allowed"
    | "malformed_binding"
    | "session_unavailable"
  message: string
}

/**
 * Check a filesystem target against the repair worktree boundary, symlinks
 * resolved. Returns a violation when the path escapes the assigned worktree or
 * targets the original investigation tree.
 */
export function checkRepairPath(binding: RepairBinding, target: string): RepairViolation | undefined {
  const resolved = resolveReal(target)
  if (binding.protectedRoot && isInsideRoot(resolved, binding.protectedRoot)) {
    return {
      code: "protected_tree",
      message: `repair session cannot modify protected tree ${binding.protectedRoot}: ${resolved}`,
    }
  }
  if (isInsideRoot(resolved, binding.worktree)) return undefined
  // The session's own scratch directory is writable (the sandbox allows it too);
  // it is derived deterministically from the binding and never the system temp root.
  let scratch: string | undefined
  try {
    scratch = repairTempDir(binding)
  } catch {
    scratch = undefined
  }
  if (scratch && isInsideRoot(resolved, scratch)) return undefined
  return {
    code: "path_outside_worktree",
    message: `path escapes the repair worktree ${binding.worktree}: ${resolved}`,
  }
}

function checkResolvedReadPath(binding: RepairBinding, resolved: string): RepairViolation | undefined {
  if (binding.protectedRoot && isInsideRoot(resolved, binding.protectedRoot)) {
    return {
      code: "protected_tree",
      message: `repair session cannot read protected tree ${binding.protectedRoot}: ${resolved}`,
    }
  }
  if (!isInsideRoot(resolved, binding.worktree)) {
    const scope = binding.mode === "verify" ? "detached candidate checkout" : "repair worktree"
    return {
      code: "path_outside_worktree",
      message: `native read path escapes the ${scope} ${binding.worktree}: ${resolved}`,
    }
  }
  return undefined
}

/**
 * Check a native filesystem read tool (`read`, `grep`, `glob`, `list`) against
 * the assigned workspace. Read tools are not used by the Bash sandbox, so the
 * boundary must confine them separately: repair reads stay within the repair
 * clone and verifier reads within the detached candidate checkout. Symlinks are
 * resolved before containment, so a link inside the workspace cannot read an
 * outside credential file.
 */
export function checkRepairReadPath(binding: RepairBinding, target: string): RepairViolation | undefined {
  return checkResolvedReadPath(binding, resolveReal(target))
}

export class RepairBoundaryError extends Error {
  readonly code: RepairViolation["code"]
  constructor(code: RepairViolation["code"], message: string) {
    super(`[repair-boundary:${code}] ${message}`)
    this.name = "RepairBoundaryError"
    this.code = code
  }
}

export interface ConfinedReadHandle {
  fd: number
  /** Canonical target path that was validated and pinned by the open. */
  path: string
  size: number
}

export interface OpenRepairReadOptions {
  /**
   * Called after containment validation and before the OS open. Tests use this
   * to swap a symlink deterministically between validation and access.
   */
  onValidated?: (resolved: string) => void
}

/**
 * Validate and open a native-read target without a time-of-check/time-of-use
 * symlink gap: resolve the target, pin its inode by opening with O_NOFOLLOW,
 * then verify the open descriptor still matches the validated file and that the
 * path still resolves inside the workspace. All content reads must use the
 * returned descriptor, never the pathname again.
 */
export function openRepairReadFile(
  binding: RepairBinding,
  target: string,
  opts?: OpenRepairReadOptions,
): ConfinedReadHandle {
  const requested = path.isAbsolute(target) ? target : path.join(binding.worktree, target)
  const resolved = resolveReal(requested)
  const violation = checkResolvedReadPath(binding, resolved)
  if (violation) throw new RepairBoundaryError(violation.code, violation.message)

  let before
  try {
    before = lstatSync(resolved, { bigint: true })
  } catch {
    throw new RepairBoundaryError("path_outside_worktree", `native read target is unavailable: ${resolved}`)
  }
  if (!before.isFile()) {
    throw new RepairBoundaryError("path_outside_worktree", `native read target is not a regular file: ${resolved}`)
  }

  // Everything through `before` is the validation step. The callback runs here
  // so a regression test can change the link before the kernel open below.
  opts?.onValidated?.(resolved)

  let fd: number
  try {
    fd = openSync(resolved, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0))
  } catch {
    throw new RepairBoundaryError(
      "path_outside_worktree",
      `native read target could not be opened without following a symlink: ${resolved}`,
    )
  }

  try {
    const opened = fstatSync(fd, { bigint: true })
    const afterResolved = resolveReal(requested)
    const afterViolation = checkResolvedReadPath(binding, afterResolved)
    if (afterViolation) throw new RepairBoundaryError(afterViolation.code, afterViolation.message)
    if (afterResolved !== resolved) {
      throw new RepairBoundaryError("path_outside_worktree", `native read target changed during open: ${resolved}`)
    }
    let after
    try {
      after = lstatSync(resolved, { bigint: true })
    } catch {
      throw new RepairBoundaryError("path_outside_worktree", `native read target changed during open: ${resolved}`)
    }
    if (
      !opened.isFile() ||
      opened.dev !== before.dev ||
      opened.ino !== before.ino ||
      after.dev !== opened.dev ||
      after.ino !== opened.ino
    ) {
      throw new RepairBoundaryError("path_outside_worktree", `native read target changed during open: ${resolved}`)
    }
    return { fd, path: resolved, size: Number(opened.size) }
  } catch (error) {
    closeSync(fd)
    throw error
  }
}

function readToolTarget(tool: string, args: Record<string, unknown>): string | undefined {
  if (tool === "read") return typeof args.filePath === "string" ? args.filePath : ""
  if (tool === "grep" || tool === "glob") return typeof args.path === "string" ? args.path : undefined
  if (tool === "list") return typeof args.target === "string" ? args.target : undefined
  return undefined
}

function checkRepairFileReadToolCall(
  binding: RepairBinding,
  tool: string,
  args: Record<string, unknown>,
): RepairViolation | undefined {
  const raw = readToolTarget(tool, args)
  if (raw === undefined) return undefined // grep/glob/list default to the workspace root
  if (!raw) {
    if (tool === "read") {
      return {
        code: "path_outside_worktree",
        message: "native read requires a path inside the assigned workspace",
      }
    }
    return undefined
  }
  return checkRepairReadPath(binding, path.isAbsolute(raw) ? raw : path.join(binding.worktree, raw))
}

/** git subcommands that would integrate, publish or re-point the repair. */
const INTEGRATING_GIT = [
  /(^|[\s;&|(`])git\b[^\n]*\bpush\b/i,
  /(^|[\s;&|(`])git\b[^\n]*\bmerge\b/i,
  /(^|[\s;&|(`])git\b[^\n]*\brebase\b/i,
  /(^|[\s;&|(`])git\b[^\n]*\bcherry-pick\b/i,
  /(^|[\s;&|(`])git\b[^\n]*\btag\b/i,
  /(^|[\s;&|(`])git\b[^\n]*\bworktree\b/i,
  /(^|[\s;&|(`])git\b[^\n]*\bsubmodule\b/i,
  /(^|[\s;&|(`])git\b[^\n]*\bformat-patch\b/i,
  /(^|[\s;&|(`])git\b[^\n]*\bbranch\s+-D\b/i,
  /(^|[\s;&|(`])git\b[^\n]*\bcheckout\s+(?!-b\b|--\b)[a-zA-Z0-9._/-]+/i,
  /(^|[\s;&|(`])git\b[^\n]*\bswitch\b/i,
  /(^|[\s;&|(`])git\b[^\n]*\breset\b[^\n]*\b--hard\b[^\n]*\b(main|master)\b/i,
  /(^|[\s;&|(`])git\b[^\n]*\bupdate-ref\b/i,
]

/** Command wrappers that can hide a nested command or relocate cwd. */
const WRAPPERS = new Set(["env", "sudo", "nohup", "nice", "command", "exec", "time", "xargs", "timeout", "stdbuf"])

/**
 * Split a shell command into simple-command segments. Semicolons, pipes and
 * newlines inside single or double quotes are data, not command separators (so
 * `bun -e "const x = 1; ..."` stays one segment). Command substitution in
 * backticks or `$()` is still split out for inspection.
 */
function segments(command: string): string[] {
  const out: string[] = []
  let current = ""
  let quote: '"' | "'" | null = null
  const push = () => {
    const trimmed = current.trim()
    if (trimmed) out.push(trimmed)
    current = ""
  }
  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!
    if (quote === "'") {
      current += ch
      if (ch === "'") quote = null
      continue
    }
    if (quote === '"') {
      if (ch === "\\" && i + 1 < command.length) {
        current += ch + command[++i]!
        continue
      }
      if (ch === '"') {
        quote = null
        current += ch
        continue
      }
      // Bash still evaluates command substitution inside double quotes.
      if (ch === "`" || (ch === "$" && command[i + 1] === "(")) {
        push()
        if (ch === "$") i++
        continue
      }
      current += ch
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      current += ch
      continue
    }
    if (ch === "\\" && i + 1 < command.length) {
      current += ch + command[++i]!
      continue
    }
    const two = command.slice(i, i + 2)
    if (ch === "\n" || ch === ";" || ch === "|" || ch === "`" || (ch === "$" && command[i + 1] === "(")) {
      push()
      if (two === "||" || (ch === "$" && command[i + 1] === "(")) i++
      continue
    }
    if (ch === "&" && command[i + 1] === "&") {
      push()
      i++
      continue
    }
    current += ch
  }
  push()
  return out
}

/** Split one command segment into tokens, respecting simple quoting. */
function tokens(segment: string): string[] {
  const out: string[] = []
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g
  let match: RegExpExecArray | null
  while ((match = re.exec(segment))) out.push(match[1] ?? match[2] ?? match[3] ?? "")
  return out
}

function expand(token: string, cwd: string): string {
  let text = token.replace(/\$\{?PWD\}?/g, cwd).replace(/^\$HOME\b/, process.env.HOME ?? "~")
  if (text === "~" || text.startsWith("~/")) text = (process.env.HOME ?? "~") + text.slice(1)
  return text
}

/**
 * Check a shell command against the repair boundary. Refuses integrating git
 * operations, cwd changes (`cd`, `git -C`, `pushd`) that leave the worktree, and
 * any absolute or relative path argument that leaves the worktree — including
 * through command wrappers and shell redirections. No path is exempt.
 */
export function checkRepairCommand(
  binding: RepairBinding,
  command: string,
  cwd: string,
): RepairViolation | undefined {
  const cwdViolation = checkRepairPath(binding, cwd)
  if (cwdViolation) return cwdViolation
  if (!isInsideRoot(cwd, binding.worktree)) {
    return { code: "shell_escape", message: `command cwd ${cwd} is outside the repair worktree` }
  }

  for (const pattern of INTEGRATING_GIT) {
    if (pattern.test(command)) {
      return {
        code: "git_integration",
        message: `repair session cannot run an integrating git operation: ${command.slice(0, 120)}`,
      }
    }
  }

  for (const segment of segments(command)) {
    const parts = tokens(segment)
    if (parts.length === 0) continue

    // `cd <dir>` / `pushd <dir>` move the working context.
    const head = path.basename(parts[0]!)
    if (head === "cd" || head === "pushd") {
      const target = parts[1]
      if (!target || target === "-") {
        return { code: "shell_escape", message: `cd without a path is refused in a repair session` }
      }
      const resolved = path.resolve(cwd, expand(target, cwd))
      const bad = checkRepairPath(binding, resolved)
      if (bad) return { code: "shell_escape", message: `cd escapes the repair worktree: ${resolved}` }
      continue
    }

    // Unwrap command wrappers: `env VAR=x sudo sh -c "..."`.
    let i = 0
    while (i < parts.length && (WRAPPERS.has(path.basename(parts[i]!)) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(parts[i]!))) i++
    const inner = parts.slice(i)

    // `git -C <dir>` relocates git.
    if (inner[0] && path.basename(inner[0]) === "git") {
      const at = inner.indexOf("-C")
      if (at !== -1) {
        const target = inner[at + 1]
        if (!target) return { code: "shell_escape", message: "git -C without a path is refused" }
        const resolved = path.resolve(cwd, expand(target, cwd))
        const bad = checkRepairPath(binding, resolved)
        if (bad) return { code: "shell_escape", message: `git -C escapes the repair worktree: ${resolved}` }
      }
    }

    // Shell redirections write to a target.
    for (const part of parts) {
      const redir = part.match(/^(?:>>?|<)\s*(.+)$/) ?? part.match(/^[0-9]?>{1,2}(.+)$/)
      if (redir?.[1]) {
        const target = redir[1].replace(/^['"]|['"]$/g, "")
        if (target === "/dev/null" || target === "&1" || target === "&2") continue
        const resolved = path.resolve(cwd, expand(target, cwd))
        const bad = checkRepairPath(binding, resolved)
        if (bad) return { code: "shell_escape", message: `redirection escapes the repair worktree: ${resolved}` }
      }
    }

    // Any absolute path or parent-relative path left after unwrapping, including
    // paths embedded in a quoted argument such as `sh -c "touch /etc/x"`.
    for (const part of inner.slice(1)) {
      const value = part.replace(/^['"]|['"]$/g, "")
      if (!value) continue
      for (const word of value.split(/\s+/)) {
        const candidate = word.replace(/^['"]|['"]$/g, "")
        if (!candidate || candidate.startsWith("-")) continue
        const isAbsolute = candidate.startsWith("/") || candidate.startsWith("~")
        const isRelativeEscape = candidate.includes("..")
        if (!isAbsolute && !isRelativeEscape) continue
        const resolved = path.resolve(cwd, expand(candidate, cwd))
        const bad = checkRepairPath(binding, resolved)
        if (bad) return { code: "shell_escape", message: `command references a path outside the repair worktree: ${resolved}` }
      }
    }
  }
  return undefined
}

/** Shell commands the read-only verifier context may run. */
const VERIFY_ALLOWED = [
  /^\s*git\s+(status|log|show|diff|rev-parse|cat-file|ls-files|ls-tree|blame|grep|merge-base|describe|show-ref|rev-list|for-each-ref|remote\s+-v)\b/,
  /^\s*git\s+stash\s+list\b/,
  /^\s*git\s+branch(?:\s+(?:-a|--all|-r|--remotes|-v|-vv|--show-current|--list))?(?![\s])/,
  /^\s*(cat|head|tail|ls|grep|rg|find|wc|stat|file|pwd|which|type|command\s+-v|uname|sw_vers|id|whoami|echo|printf|diff|cmp|sort|uniq|cut|tr|dirname|basename|realpath|readlink|shasum|sha256sum|md5|awk|sed\s+-n)\b/,
  // Bare `env` prints only the allowlisted repair environment (see repairShellEnv).
  /^\s*env\s*$/,
  /^\s*(bun|npm|npx|node|python3?|pytest|git)\s+(--version|-v|version)\b/,
  /^\s*(bun|npm|npx|node|python3?|pytest)\s+(-e|-c|--eval)\b/,
  /^\s*(bun|node|python3?)\s+-\s*$/,
  /^\s*(bun|npm|npx|node|python3?|pytest)\s+(test|typecheck|run\b|--test)/,
  /^\s*(bun|npm|npx)\s+(test|typecheck|vitest)\b/,
  // The verifier may stage read-only copies of the base/candidate trees in its own
  // scratch dir (TMPDIR; the only writable path in the verify sandbox, and the only
  // path checkRepairPath accepts beyond the checkout). `tar -c` creates an archive;
  // extraction is refused.
  /^\s*mkdir\s+-p\s+\S+/,
  /^\s*tar\s+-(?:c|cz|cj)[a-zA-Z]*\s/,
]

export function isReadOnlyCommand(command: string): boolean {
  return segments(command).every((segment) => {
    // Allow read-only commands wrapped in a simple subshell group.
    const trimmed = segment
      .trim()
      .replace(/^\(+/, "")
      .replace(/\)+$/, "")
      .trim()
    if (!trimmed) return true
    return VERIFY_ALLOWED.some((pattern) => pattern.test(trimmed))
  })
}

/**
 * Tools a repair-mode session may call. Anything not on this explicit list is
 * refused, so an unknown registry or MCP tool cannot silently pass through.
 */
/**
 * Native registry scanners (semgrep, gitleaks, bandit, eslint, ...) are NOT
 * allowed in a repair or verifier session. They run through direct `execFile`
 * in the registry tool implementation, with its own cwd resolution and no OS
 * sandbox, so a scanner invoked with an arbitrary target path could read files
 * outside the repair clone. Registry permissions and a tool's "read-only"
 * description are not OS isolation. They stay out of REPAIR_ALLOWED until
 * their subprocesses are routed through the repair sandbox themselves.
 */
const META_TOOLS: ReadonlySet<string> = new Set([
  "argus-capabilities",
  "argus-collaboration",
  "argus-intelligence",
])
const FILE_READ_TOOLS: ReadonlySet<string> = new Set(["read", "glob", "grep", "list"])
const FILE_WRITE_TOOLS: ReadonlySet<string> = new Set(["edit", "write", "apply_patch"])
const SHELL_TOOLS: ReadonlySet<string> = new Set(["bash", "shell"])
const REPAIR_ALLOWED: ReadonlySet<string> = new Set([
  ...FILE_READ_TOOLS,
  ...FILE_WRITE_TOOLS,
  ...SHELL_TOOLS,
  ...META_TOOLS,
])
// Verifier mode is strictly read-only: only file reads, read-only shell
// commands, and the read-only Argus metadata tools. Active registry scanners
// are excluded because they run outside the shell sandbox.
const VERIFY_ALLOWED_TOOLS: ReadonlySet<string> = new Set([
  ...FILE_READ_TOOLS,
  ...SHELL_TOOLS,
  ...META_TOOLS,
])
const UNKNOWN_TOOLS_DENIED = true

/**
 * Resolve the repair binding for a session, then check one tool call. Returns
 * undefined for an ordinary session or a compliant call; a violation otherwise.
 * A malformed repair binding fails closed. Unknown tools fail closed too: the
 * repair and verifier modes each have an explicit allowlist.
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

  // Verifier mode is read-only: no file mutations, no delegation, and only
  // read-only shell commands (git log/show/diff/status, bun test, etc.).
  if (binding.mode === "verify") {
    if (FILE_WRITE_TOOLS.has(tool)) {
      return {
        code: "verifier_read_only",
        message: `the verifier context is read-only; ${tool} is refused`,
      }
    }
    if (tool === "task") {
      return { code: "verifier_read_only", message: "the verifier context is read-only; delegation is refused" }
    }
    if (SHELL_TOOLS.has(tool)) {
      const command = typeof args.command === "string" ? args.command : ""
      const cwd = typeof args.workdir === "string" && args.workdir ? args.workdir : binding.worktree
      const escape = checkRepairCommand(binding, command, cwd)
      if (escape) return escape
      if (!isReadOnlyCommand(command)) {
        return {
          code: "verifier_read_only",
          message: `the verifier context may only run read-only commands: ${command.slice(0, 100)}`,
        }
      }
      return undefined
    }
    if (UNKNOWN_TOOLS_DENIED && !VERIFY_ALLOWED_TOOLS.has(tool)) {
      return {
        code: "tool_not_allowed",
        message: `the verifier context may not call tool ${tool}`,
      }
    }
    if (FILE_READ_TOOLS.has(tool)) return checkRepairFileReadToolCall(binding, tool, args)
    return undefined
  }

  if (tool === "task") {
    return {
      code: "delegation_refused",
      message: "a repair session cannot delegate to a child session (it would escape the repair worktree)",
    }
  }

  if (SHELL_TOOLS.has(tool)) {
    const command = typeof args.command === "string" ? args.command : ""
    const workdir = typeof args.workdir === "string" && args.workdir ? args.workdir : binding.worktree
    return checkRepairCommand(binding, command, workdir)
  }
  if (tool === "edit" || tool === "write") {
    const filePath = typeof args.filePath === "string" ? args.filePath : ""
    if (!filePath) return undefined
    return checkRepairPath(binding, path.isAbsolute(filePath) ? filePath : path.join(binding.worktree, filePath))
  }
  if (FILE_READ_TOOLS.has(tool)) return checkRepairFileReadToolCall(binding, tool, args)
  if (tool === "apply_patch") {
    const text = typeof args.patchText === "string" ? args.patchText : ""
    for (const match of text.matchAll(/^\*\*\* (?:Update|Add|Delete) File: (.+)$/gm)) {
      const target = match[1]?.trim() ?? ""
      if (!target) continue
      const violation = checkRepairPath(binding, path.isAbsolute(target) ? target : path.join(binding.worktree, target))
      if (violation) return violation
    }
    for (const match of text.matchAll(/^\*\*\* Move to: (.+)$/gm)) {
      const target = match[1]?.trim() ?? ""
      if (!target) continue
      const violation = checkRepairPath(binding, path.isAbsolute(target) ? target : path.join(binding.worktree, target))
      if (violation) return violation
    }
    return undefined
  }
  if (UNKNOWN_TOOLS_DENIED && !REPAIR_ALLOWED.has(tool)) {
    return {
      code: "tool_not_allowed",
      message: `a repair session may not call tool ${tool}`,
    }
  }
  return undefined
}

/** True when this platform can confine a shell to one directory tree. */
export function shellSandboxAvailable(): boolean {
  if (process.platform !== "darwin") return false
  const probe = spawnSync("which", ["sandbox-exec"], { encoding: "utf-8" })
  return probe.status === 0
}

/**
 * System locations needed to start shells, interpreters and build tools.
 * Reads outside the assigned workspace and these explicit roots are denied by
 * the OS sandbox (default deny), not by lexical inspection of command strings.
 */
const SYSTEM_READ_ROOTS = [
  "/usr",
  "/bin",
  "/sbin",
  "/System",
  "/Library",
  "/etc",
  "/private/etc",
  "/private/var/db",
  "/dev",
  "/opt/homebrew",
  "/opt/local",
]

/** Per-user runtime and dependency-cache directories (read-only). */
const RUNTIME_HOME_DIRS = [".bun", ".nvm", ".npm", ".cache", ".local/share/uv", ".config/git"]

function addReadRoot(roots: Set<string>, value: string | undefined): void {
  if (!value) return
  const trimmed = value.trim()
  if (!trimmed) return
  const resolved = resolveReal(trimmed)
  if (!resolved || resolved === path.parse(resolved).root) return
  roots.add(resolved)
}

/** Explicitly permitted system, runtime and dependency-cache read roots. */
function runtimeReadRoots(env: NodeJS.ProcessEnv): string[] {
  const roots = new Set<string>()
  for (const root of SYSTEM_READ_ROOTS) addReadRoot(roots, root)
  const homes = new Set<string>()
  for (const key of ["HOME", "USERPROFILE"] as const) {
    const raw = env[key]?.trim()
    if (!raw) continue
    const home = resolveReal(raw)
    if (!home) continue
    homes.add(home)
    for (const rel of RUNTIME_HOME_DIRS) addReadRoot(roots, path.join(home, rel))
    addReadRoot(roots, path.join(home, ".gitconfig"))
  }
  for (const key of ["BUN_INSTALL", "BUN_INSTALL_CACHE_DIR", "XDG_CACHE_HOME"] as const) {
    addReadRoot(roots, env[key])
  }
  const pathValue = env.PATH ?? env.Path ?? ""
  for (const entry of pathValue.split(path.delimiter)) {
    const trimmed = entry.trim()
    if (!trimmed) continue
    const realEntry = resolveReal(trimmed)
    addReadRoot(roots, realEntry)
    const base = path.basename(realEntry)
    if (base === "bin" || base === "sbin") {
      const parent = resolveReal(path.dirname(realEntry))
      if (parent !== path.parse(parent).root && !homes.has(parent)) addReadRoot(roots, parent)
    }
  }
  return [...roots]
}

function addGitMetadataReadRoots(roots: Set<string>, worktree: string, repo?: string): void {
  const wt = resolveReal(worktree)
  const repairRoot = path.dirname(wt)
  const repairRootIsSafe = repairRoot !== path.parse(repairRoot).root
  try {
    const dotGit = path.join(wt, ".git")
    const st = lstatSync(dotGit)
    let gitDir: string | undefined
    if (st.isDirectory()) {
      gitDir = dotGit
    } else if (st.isFile()) {
      const content = readFileSync(dotGit, "utf-8")
      const match = content.match(/^gitdir:\s*(.+?)\s*$/m)
      if (match?.[1]) gitDir = resolveReal(path.resolve(wt, match[1]))
    }
    if (gitDir) {
      let commonDir = gitDir
      try {
        const rel = readFileSync(path.join(gitDir, "commondir"), "utf-8").trim()
        if (rel) commonDir = resolveReal(path.resolve(gitDir, rel))
      } catch {
        // A normal clone has no commondir file; gitDir is the common dir.
      }
      const gitDirInside = isInsideRoot(gitDir, wt) || (repairRootIsSafe && isInsideRoot(gitDir, repairRoot))
      const commonInside =
        isInsideRoot(commonDir, wt) || (repairRootIsSafe && isInsideRoot(commonDir, repairRoot))
      // Only accept git metadata that belongs to this clone/worktree layout.
      if (path.basename(commonDir) === ".git" && gitDirInside && commonInside) {
        addReadRoot(roots, gitDir)
        addReadRoot(roots, commonDir)
      }
    }
  } catch {
    // No git metadata in this workspace; nothing extra to read.
  }
  if (repo) {
    const objects = path.join(resolveReal(repo), ".git", "objects")
    try {
      if (lstatSync(objects).isDirectory()) addReadRoot(roots, objects)
    } catch {
      // No shared object store; nothing to add.
    }
  }
}

export function repairSandboxProfile(
  worktree: string,
  opts?: { tempDir?: string; env?: NodeJS.ProcessEnv; repo?: string },
): string {
  const env = opts?.env ?? repairShellEnv(process.env)
  const readable = new Set<string>(runtimeReadRoots(env))
  const worktreeReal = resolveReal(worktree)
  addReadRoot(readable, worktreeReal)
  if (opts?.tempDir) addReadRoot(readable, opts.tempDir)
  addGitMetadataReadRoots(readable, worktree, opts?.repo)
  const writable: string[] = [worktreeReal]
  if (opts?.tempDir) writable.push(resolveReal(opts.tempDir))
  return sandboxProfile({ readableRoots: [...readable], writableRoots: writable, env })
}

/**
 * Build the sandbox-exec profile for a sandboxed shell.
 *
 * - Repair mode: reads are confined to the isolated repair worktree (plus the
 *   private temp dir, explicit system/runtime read roots and read-only git
 *   metadata/object stores); writes are allowed only inside the repair worktree
 *   (which holds its own `.git`, because the workspace is a separate clone) and
 *   the dedicated per-repair temp directory. The original repository is never
 *   writable.
 * - Verify mode: reads are confined to the detached candidate checkout (plus
 *   the private temp dir, explicit system/runtime read roots and read-only git
 *   metadata/object stores); only the dedicated temp directory is writable.
 *
 * The sandbox is default-deny and network is denied in both modes, so an
 * integrating/publishing command or inline interpreter code cannot leave the
 * machine or read an arbitrary outside file even if the command-string check
 * were evaded. A symlinked path is resolved by the OS sandbox at access time,
 * so a link pointing outside is neither readable nor writable.
 */
export function verifySandboxProfile(opts: {
  tempDir: string
  worktree: string
  env?: NodeJS.ProcessEnv
  repo?: string
}): string {
  const env = opts.env ?? repairShellEnv(process.env)
  const readable = new Set<string>(runtimeReadRoots(env))
  addReadRoot(readable, opts.worktree)
  addReadRoot(readable, opts.tempDir)
  addGitMetadataReadRoots(readable, opts.worktree, opts.repo)
  return sandboxProfile({
    readableRoots: [...readable],
    writableRoots: [resolveReal(opts.tempDir)],
    env,
  })
}

/**
 * Minimal explicit environment for repair and verifier shells. The host
 * process environment is never inherited wholesale: a parent process may hold
 * provider keys, cloud credentials, database URLs, GitHub tokens or SSH agent
 * settings, and the sandbox denies writes and network but not reads, so an
 * inherited variable would be readable by `env` and printed into the agent
 * conversation. Only operational variables genuinely needed to run a shell and
 * tests survive.
 */
const REPAIR_ENV_ALLOWLIST: ReadonlySet<string> = new Set([
  "PATH",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "TERM",
  "TZ",
  "SHELL",
  "USER",
  "LOGNAME",
  "TMPDIR",
  "TEMP",
  "TMP",
  "HOME",
  "XDG_CONFIG_HOME",
  "XDG_CACHE_HOME",
  "XDG_DATA_HOME",
  "BUN_INSTALL",
  "BUN_INSTALL_CACHE_DIR",
  "BUN_FORCE_COLOR",
  "FORCE_COLOR",
  "NO_COLOR",
  "CI",
  "NODE_ENV",
  "GIT_AUTHOR_NAME",
  "GIT_AUTHOR_EMAIL",
  "GIT_COMMITTER_NAME",
  "GIT_COMMITTER_EMAIL",
  "GIT_TERMINAL_PROMPT",
  "GIT_OPTIONAL_LOCKS",
])

export function repairShellEnv(source: NodeJS.ProcessEnv, overrides?: Record<string, string>): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {}
  for (const key of Object.keys(source)) {
    if (REPAIR_ENV_ALLOWLIST.has(key)) out[key] = source[key]
  }
  if (overrides) {
    for (const [key, value] of Object.entries(overrides)) {
      if (REPAIR_ENV_ALLOWLIST.has(key)) out[key] = value
    }
  }
  // No credential prompt, no opportunistic git index refresh.
  out.GIT_TERMINAL_PROMPT = "0"
  return out
}

/** Paths a repair or verifier shell must not read: credential stores. */
const SENSITIVE_READ_PATHS = [
  ".ssh",
  ".aws",
  ".config/opencode",
  ".local/share/opencode/auth.json",
  ".config/gh",
  ".netrc",
  ".npmrc",
  ".git-credentials",
  ".kube",
  ".docker",
  ".config/gcloud",
]

function sensitiveReadDenies(env: NodeJS.ProcessEnv): string[] {
  const esc = (value: string) => value.replace(/"/g, '\\"')
  const paths = new Set<string>()
  const add = (value: string) => {
    const real = resolveReal(value)
    if (real) paths.add(real)
  }
  // Read the roots used by the actual effective sanitized environment (custom
  // HOME/XDG directories included), and keep the host process roots as a
  // fallback so overriding HOME cannot expose the real user's credential stores.
  const envRoots = (key: string) => {
    const roots: string[] = []
    for (const source of [env, process.env]) {
      const value = source[key]?.trim()
      if (!value) continue
      const real = resolveReal(value)
      if (!roots.includes(real)) roots.push(real)
    }
    return roots
  }
  for (const home of new Set([...envRoots("HOME"), ...envRoots("USERPROFILE")])) {
    for (const rel of SENSITIVE_READ_PATHS) add(path.join(home, rel))
  }
  for (const xdg of envRoots("XDG_CONFIG_HOME")) {
    add(path.join(xdg, "opencode"))
    add(path.join(xdg, "gh"))
    add(path.join(xdg, "gcloud"))
  }
  for (const xdg of envRoots("XDG_DATA_HOME")) {
    add(path.join(xdg, "opencode"))
    add(path.join(xdg, "opencode", "auth.json"))
  }
  return [...paths].map((value) => `(deny file-read* (subpath "${esc(value)}"))`)
}

function sandboxProfile(opts: {
  readableRoots: string[]
  writableRoots: string[]
  env: NodeJS.ProcessEnv
}): string {
  const esc = (value: string) => value.replace(/"/g, '\\"')
  const readable = [...new Set(opts.readableRoots)].filter(
    (root) => root && root !== path.parse(root).root,
  )
  const writable = [...new Set(opts.writableRoots)].filter(
    (root) => root && root !== path.parse(root).root,
  )
  return [
    "(version 1)",
    // Default deny: reads outside the explicit roots below fail at the OS level,
    // including paths hidden inside inline interpreter code (python3 -c, node -e).
    "(deny default)",
    "(allow process*)",
    "(allow sysctl-read)",
    "(allow mach-lookup)",
    "(allow ipc-posix-shm)",
    "(allow file-read-metadata)",
    '(allow file-read* (literal "/"))',
    ...readable.map((root) => `(allow file-read* (subpath "${esc(root)}"))`),
    "(deny network*)",
    "(deny file-write*)",
    ...writable.map((root) => `(allow file-write* (subpath "${esc(root)}"))`),
    '(allow file-write* (literal "/dev/null"))',
    '(allow file-write* (literal "/dev/stdout"))',
    '(allow file-write* (literal "/dev/stderr"))',
    '(allow file-write* (literal "/dev/dtracehelper"))',
    '(allow file-write* (literal "/dev/tty"))',
    // Credential deny rules come last so they override any broader read root.
    ...sensitiveReadDenies(opts.env),
  ].join(" ")
}

/**
 * Effect wrapper used by tools: read the session, apply the boundary and fail
 * the tool call before the prohibited action runs. Fail closed: when the
 * session record cannot be read, the call is refused rather than treated as an
 * ordinary session.
 */
export interface BoundarySessionReader {
  get(id: SessionID): Effect.Effect<{ metadata?: Record<string, unknown> }, unknown>
}

export function enforceRepairBoundary(
  sessions: BoundarySessionReader,
  sessionID: SessionID,
  tool: string,
  args: Record<string, unknown>,
): Effect.Effect<void, Error> {
  return Effect.gen(function* () {
    const session = yield* sessions
      .get(sessionID)
      .pipe(Effect.catchCause(() => Effect.succeed(undefined as { metadata?: Record<string, unknown> } | undefined)))
    if (!session) {
      return yield* Effect.fail(
        new Error(
          `[repair-boundary:session_unavailable] cannot confirm session ${sessionID} is an ordinary session; refusing ${tool}`,
        ),
      )
    }
    const violation = checkRepairToolCall(session.metadata, tool, args)
    if (violation) {
      return yield* Effect.fail(new Error(`[repair-boundary:${violation.code}] ${violation.message}`))
    }
  })
}
