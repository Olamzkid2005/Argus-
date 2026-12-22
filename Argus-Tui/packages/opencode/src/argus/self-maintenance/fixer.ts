/**
 * Repair fixer engine.
 *
 * Runs out-of-process (see fixer-worker.ts) so no source edit, git operation or
 * test execution ever happens on the TUI/engagement event loop. The engine is
 * deliberately conservative:
 *
 *   investigate → reproduce → establish root cause → classify risk →
 *   (high risk ⇒ stop + escalate) → isolated worktree → apply correction →
 *   add regression test → verify (fail before, pass after, existing checks) →
 *   commit on the repair branch → leave the patch for authorized integration.
 *
 * The engine never merges, never restarts the TUI, and never touches the
 * engagement target or the original source tree (it only reads it and adds a
 * worktree entry to its .git metadata via `git worktree add`).
 */

import { spawn } from "child_process"
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "fs"
import { basename, dirname, isAbsolute, relative, resolve } from "path"

import { classifyRepairRisk } from "./risk"
import { isInside } from "./source"
import { redactSecrets } from "./redaction"
import type {
  EscalationFinding,
  FailureEvent,
  FixerProgress,
  FixerResult,
  RepairProposal,
  RepairStrategy,
  RiskClass,
} from "./types"

export interface CommandResult {
  exitCode: number
  stdout: string
  stderr: string
}

export interface FixerRequest {
  repairId: string
  failure: FailureEvent
  /** Trusted Argus source root (validated before dispatch). */
  sourceRepo: string
  baseSha: string
  /** Directory under which the isolated repair worktree is created. */
  workRoot: string
  branchName?: string
  /** Overall execution budget for the fixer. */
  timeoutMs?: number
  signal?: AbortSignal
  strategy: RepairStrategy
  onProgress?: (progress: FixerProgress) => void
}

export interface FixerDeps {
  runCommand?: (command: string[], options: { cwd: string; timeoutMs: number; env: NodeJS.ProcessEnv; signal?: AbortSignal }) => Promise<CommandResult>
  now?: () => number
  fileExists?: (path: string) => boolean
  readFile?: (path: string) => string
  writeFile?: (path: string, content: string) => void
  mkdir?: (path: string) => void
}

const DEFAULT_TIMEOUT_MS = 10 * 60 * 1000
const MAX_OUTPUT_BYTES = 256 * 1024
const REPAIR_BRANCH_PATTERN = /^repair\/self-maintenance-[A-Za-z0-9._-]+$/

/**
 * Exact environment for repair commands: an allowlist, never a copy of the
 * operator/engagement environment (no provider keys, tokens or engagement ids).
 */
export function repairCommandEnv(base: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const allow = [
    "PATH",
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "SYSTEMROOT",
    "COMSPEC",
    "BUN_INSTALL",
  ]
  const env: NodeJS.ProcessEnv = {}
  for (const key of allow) {
    const value = base[key]
    if (typeof value === "string" && value.length > 0) env[key] = value
  }
  env.NODE_ENV = "production"
  env.ARGUS_SELF_REPAIR_WORKER = "1"
  env.GIT_CONFIG_GLOBAL = "/dev/null"
  env.GIT_CONFIG_SYSTEM = "/dev/null"
  return env
}

/** Git options that prevent repository hooks/attributes from running. */
const GIT_ISOLATION_ARGS = ["-c", "core.hooksPath=/dev/null", "-c", "core.attributesFile=/dev/null", "-c", "core.autocrlf=false"]

const BLOCKED_SHELLS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "fish",
  "csh",
  "tcsh",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
  "eval",
])
const EVAL_FLAGS = new Set(["-e", "--eval", "-p", "--print", "-c", "--exec"])
const EVAL_RUNTIMES = new Set(["node", "nodejs", "bun", "deno", "python", "python2", "python3", "ruby", "perl", "php"])

/**
 * Reject verification commands that run a shell or inline code (e.g. `node -e`).
 * Verification must invoke a real runner over repository files, not an opaque
 * snippet that could write anywhere with the operator's privileges.
 */
export function validateVerificationCommand(command: string[]): string | null {
  if (!Array.isArray(command) || command.length === 0) return "empty verification command"
  if (typeof command[0] !== "string" || command[0].length === 0) return "invalid verification command"
  const first = basename(command[0]).toLowerCase()
  if (BLOCKED_SHELLS.has(first)) return `shell command is not allowed: ${first}`
  if (EVAL_RUNTIMES.has(first)) {
    for (const arg of command.slice(1)) {
      if (EVAL_FLAGS.has(arg) || arg.startsWith("--eval=") || arg.startsWith("--print=")) {
        return `inline evaluation flag is not allowed: ${arg}`
      }
    }
  }
  return null
}

function defaultRunCommand(
  command: string[],
  options: { cwd: string; timeoutMs: number; env: NodeJS.ProcessEnv; signal?: AbortSignal },
): Promise<CommandResult> {
  return new Promise((resolvePromise) => {
    if (command.length === 0) {
      resolvePromise({ exitCode: 127, stdout: "", stderr: "empty command" })
      return
    }
    if (options.signal?.aborted) {
      resolvePromise({ exitCode: 143, stdout: "", stderr: "cancelled" })
      return
    }
    let child: ReturnType<typeof spawn>
    try {
      child = spawn(command[0], command.slice(1), {
        cwd: options.cwd,
        env: options.env,
        stdio: ["ignore", "pipe", "pipe"],
        detached: true,
      })
    } catch (error) {
      resolvePromise({ exitCode: 127, stdout: "", stderr: String(error) })
      return
    }
    let stdout = ""
    let stderr = ""
    let settled = false
    let killedByTimeoutOrAbort = false
    const finish = (result: CommandResult) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      options.signal?.removeEventListener("abort", onAbort)
      resolvePromise(result)
    }
    const killGroup = () => {
      killedByTimeoutOrAbort = true
      try {
        if (child.pid) process.kill(-child.pid, "SIGKILL")
        else child.kill("SIGKILL")
      } catch {
        try { child.kill("SIGKILL") } catch { /* already gone */ }
      }
    }
    const onAbort = () => killGroup()
    const timer = setTimeout(() => killGroup(), Math.max(1, options.timeoutMs))
    options.signal?.addEventListener("abort", onAbort, { once: true })
    child.stdout?.on("data", (chunk: Buffer) => {
      if (stdout.length < MAX_OUTPUT_BYTES) stdout += chunk.toString("utf-8")
    })
    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderr.length < MAX_OUTPUT_BYTES) stderr += chunk.toString("utf-8")
    })
    child.on("error", (error) => finish({ exitCode: 127, stdout, stderr: `${stderr}${String(error)}` }))
    child.on("close", (code) => finish({ exitCode: code ?? (killedByTimeoutOrAbort || options.signal?.aborted ? 143 : 1), stdout, stderr }))
  })
}

/** Extract Argus repo-relative source paths from a failure stack (read-only investigate). */
export function candidateFilesFromFailure(failure: FailureEvent, sourceRepo: string): string[] {
  const out = new Set<string>()
  for (const line of (failure.stack ?? "").split("\n")) {
    const match = line.match(/((?:Argus-Tui|argus-workers)[\\/][^\s():]+?\.[a-z]+)/i)
    if (!match) continue
    const rel = match[1].replace(/\\/g, "/")
    const abs = resolve(sourceRepo, rel)
    if (isInside(abs, sourceRepo) && existsSync(abs)) out.add(rel)
    if (out.size >= 5) break
  }
  return [...out]
}

function deriveRootCause(failure: FailureEvent): string {
  const location = failure.sourceLocation ? ` at ${failure.sourceLocation}` : ""
  return `${failure.component}: ${failure.errorType} — ${failure.message}${location}`
}

function normalizeRelative(path: string): string | null {
  const normalized = path.replace(/\\/g, "/").replace(/^\.\//, "")
  if (normalized.length === 0 || isAbsolute(normalized)) return null
  if (normalized.split("/").some((part) => part === "..")) return null
  return normalized
}

/**
 * Write a file strictly inside the repair worktree. Lexical containment is not
 * enough: a symlink already present in the base tree could otherwise redirect
 * the write outside the worktree. Every path component is checked with lstat
 * and the resolved parent directory is verified against the real worktree root.
 */
function writeFileGuarded(
  worktreePath: string,
  rel: string,
  content: string,
  writeFile: (path: string, content: string) => void,
  mkdir: (path: string) => void,
): string | null {
  let realRoot: string
  try {
    realRoot = realpathSync(worktreePath)
  } catch {
    return `repair worktree not available: ${worktreePath}`
  }
  const segments = rel.split("/")
  let current = realRoot
  for (let i = 0; i < segments.length - 1; i++) {
    current = resolve(current, segments[i])
    if (!existsSync(current)) {
      mkdir(current)
      continue
    }
    try {
      if (lstatSync(current).isSymbolicLink()) {
        return `path component is a symlink: ${segments.slice(0, i + 1).join("/")}`
      }
      if (!isInside(realpathSync(current), realRoot)) {
        return `path escapes the repair worktree: ${rel}`
      }
    } catch {
      return `could not validate path component: ${segments.slice(0, i + 1).join("/")}`
    }
  }
  const target = resolve(realRoot, rel)
  if (existsSync(target)) {
    try {
      if (lstatSync(target).isSymbolicLink()) return `target is a symlink: ${rel}`
    } catch {
      return `could not validate target path: ${rel}`
    }
  }
  mkdir(dirname(target))
  try {
    if (!isInside(realpathSync(dirname(target)), realRoot)) {
      return `path escapes the repair worktree: ${rel}`
    }
  } catch {
    return `could not validate target directory: ${rel}`
  }
  writeFile(target, content)
  return null
}

export function buildEscalation(params: {
  findingId: string
  failure: FailureEvent
  rootCause: string
  riskReasons: string[]
  files: string[]
  proposedCorrection: string
  reproductionEvidence: string
  impact?: string
  severity?: EscalationFinding["severity"]
}): EscalationFinding {
  return {
    findingId: params.findingId,
    failureId: params.failure.failureId,
    rootCause: params.rootCause,
    affectedComponent: params.failure.component,
    impact: params.impact ?? `Argus-side defect in ${params.failure.component} may produce incorrect behaviour until corrected.`,
    severity: params.severity ?? "high",
    diagnosticEvidence: {
      errorType: params.failure.errorType,
      message: params.failure.message,
      stack: params.failure.stack,
      sourceLocation: params.failure.sourceLocation,
      engagementId: params.failure.engagementId,
      runId: params.failure.runId,
      tool: params.failure.tool,
      operation: params.failure.operation,
      evidence: params.failure.evidence,
    },
    proposedCorrection: params.proposedCorrection,
    riskClassification: "high",
    filesOrInterfaces: params.files,
    reasonForEscalation:
      params.riskReasons.length > 0
        ? params.riskReasons.join("; ")
        : "autonomous correction safety could not be established",
    reproductionEvidence: params.reproductionEvidence,
    recommendedNextAction:
      "Authority Coordinator review: confirm the root cause, approve or reject the proposed correction, and route any implementation through the existing governance path.",
  }
}

export async function runFixer(request: FixerRequest, deps: FixerDeps = {}): Promise<FixerResult> {
  const runCommand = deps.runCommand ?? defaultRunCommand
  const fileExists = deps.fileExists ?? existsSync
  const readFile = deps.readFile ?? ((path: string) => readFileSync(path, "utf-8"))
  const writeFile = deps.writeFile ?? ((path: string, content: string) => writeFileSync(path, content, "utf-8"))
  const mkdir = deps.mkdir ?? ((path: string) => mkdirSync(path, { recursive: true }))
  const now = deps.now ?? (() => Date.now())
  const timeoutMs = request.timeoutMs ?? DEFAULT_TIMEOUT_MS
  const deadline = now() + timeoutMs
  const env = repairCommandEnv()
  const progress = (status: FixerProgress["status"], detail?: string) => {
    try { request.onProgress?.({ status, detail }) } catch { /* progress is best-effort */ }
  }
  const remaining = () => Math.max(1, deadline - now())
  const expired = () => deadline - now() <= 0
  const cancelled = () => Boolean(request.signal?.aborted)
  const git = (args: string[], cwd: string, timeoutMsOverride?: number) =>
    runCommand(["git", ...GIT_ISOLATION_ARGS, ...args], {
      cwd,
      timeoutMs: Math.min(remaining(), timeoutMsOverride ?? 60_000),
      env,
      signal: request.signal,
    })
  // Cleanup must still work after the request was cancelled/aborted, so it
  // deliberately runs without the abort signal.
  const gitCleanup = (args: string[], cwd: string, timeoutMsOverride?: number) =>
    runCommand(["git", ...GIT_ISOLATION_ARGS, ...args], {
      cwd,
      timeoutMs: timeoutMsOverride ?? 30_000,
      env,
      signal: undefined,
    })

  let worktreePath: string | undefined
  let branch: string | undefined
  let worktreeCreated = false
  const cleanupWorktree = async () => {
    if (!worktreeCreated || !worktreePath) return
    try {
      await gitCleanup(["worktree", "remove", "--force", worktreePath], request.sourceRepo, 30_000)
    } catch { /* best-effort */ }
    if (branch) {
      try {
        await gitCleanup(["branch", "-D", branch], request.sourceRepo, 30_000)
      } catch { /* best-effort */ }
    }
    worktreeCreated = false
  }

  try {
    // ── Step 1: understand the failure ────────────────────────────────────
    progress("INVESTIGATING")
    const rootCause = deriveRootCause(request.failure)
    const collisionSafeId = request.repairId.replace(/[^A-Za-z0-9._-]/g, "-") || "repair"
    if (request.branchName !== undefined && !REPAIR_BRANCH_PATTERN.test(request.branchName)) {
      return {
        outcome: "failed",
        error: `invalid repair branch name: ${redactSecrets(request.branchName, 200)} (must match repair/self-maintenance-<id>)`,
        rootCause,
      }
    }
    branch = request.branchName ?? `repair/self-maintenance-${collisionSafeId}`
    const baseSha = request.baseSha
    const sourceRepo = request.sourceRepo
    const expiredResult = async (): Promise<FixerResult> => {
      await cleanupWorktree()
      return {
        outcome: cancelled() ? "cancelled" : "failed",
        error: "fixer deadline exceeded",
        rootCause,
        sourceRepo,
        baseSha,
        repairBranch: branch,
        worktreePath,
      }
    }
    if (expired()) return await expiredResult()

    // Validate the trusted source and base revision without touching it.
    if (!fileExists(sourceRepo)) {
      return { outcome: "failed", error: `trusted source checkout not available at ${sourceRepo}`, rootCause }
    }
    const head = await git(["rev-parse", "--is-inside-work-tree"], sourceRepo, 10_000)
    if (head.exitCode !== 0 || head.stdout.trim() !== "true") {
      return { outcome: "failed", error: `trusted source is not a git work tree: ${sourceRepo}`, rootCause }
    }
    const commit = await git(["cat-file", "-e", `${baseSha}^{commit}`], sourceRepo, 10_000)
    if (commit.exitCode !== 0) {
      return { outcome: "failed", error: `base revision ${baseSha} is not available in ${sourceRepo}`, rootCause }
    }
    const candidateFiles = candidateFilesFromFailure(request.failure, sourceRepo)

    // ── Step 5 (isolation) + Step 2 (reproduce) ───────────────────────────
    // The worktree is created before the strategy runs so the strategy sees
    // the exact base revision in isolation. No source file in the original
    // tree is ever modified.
    if (expired()) return await expiredResult()
    mkdir(request.workRoot)
    let path = resolve(request.workRoot, collisionSafeId)
    let suffix = 1
    while (fileExists(path)) path = resolve(request.workRoot, `${collisionSafeId}-${++suffix}`)
    const add = await git(["worktree", "add", "-b", branch, path, baseSha], sourceRepo, 60_000)
    if (add.exitCode !== 0) {
      return {
        outcome: "failed",
        error: `git worktree creation failed: ${redactSecrets(add.stderr || add.stdout, 500)}`,
        rootCause,
        sourceRepo,
        baseSha,
        repairBranch: branch,
      }
    }
    worktreePath = path
    worktreeCreated = true

    progress("REPRODUCING")
    const proposal: RepairProposal = await request.strategy.propose({
      failure: request.failure,
      rootCause,
      sourceRepo,
      baseSha,
      worktreePath,
      candidateFiles,
    })
    if (cancelled()) {
      await cleanupWorktree()
      return { outcome: "cancelled", rootCause, sourceRepo, baseSha, repairBranch: branch, worktreePath }
    }

    if (proposal.kind === "unconfirmed") {
      await cleanupWorktree()
      return {
        outcome: "unconfirmed",
        rootCause,
        sourceRepo,
        baseSha,
        repairBranch: branch,
        worktreePath,
        error: redactSecrets(proposal.reason, 500),
      }
    }

    if (proposal.kind === "escalate") {
      await cleanupWorktree()
      const finding = buildEscalation({
        findingId: `${request.repairId}-escalation`,
        failure: request.failure,
        rootCause,
        riskReasons: [redactSecrets(proposal.reason, 500)],
        files: [...candidateFiles],
        proposedCorrection: proposal.proposedCorrection ?? "Unspecified — requires Authority Coordinator review.",
        reproductionEvidence: "Not reproduced in isolation; the proposed change is outside autonomous repair authority.",
        impact: proposal.impact,
        severity: proposal.severity,
      })
      return {
        outcome: "escalated",
        rootCause: finding.rootCause,
        riskClass: "high",
        riskReasons: [redactSecrets(proposal.reason, 500)],
        escalation: finding,
        sourceRepo,
        baseSha,
        repairBranch: branch,
      }
    }

    // ── Step 4: assess repair risk before editing anything ────────────────
    const fixFiles = Object.keys(proposal.files)
    const declaredFiles = [...fixFiles, proposal.regressionTest.path]
    const invalid = declaredFiles.filter((file) => normalizeRelative(file) === null)
    const risk = classifyRepairRisk({
      files: [...declaredFiles, ...candidateFiles],
      component: request.failure.component,
      operation: request.failure.operation,
      description: proposal.rootCause ?? rootCause,
    })
    if (invalid.length > 0) risk.reasons.push(`invalid target path outside worktree: ${invalid.join(", ")}`)
    // The fixer may add a new regression test, but it must never weaken the
    // existing verification surface or overwrite an existing test file.
    const testLike = (file: string) =>
      /(^|\/)tests?\//.test(file) || /\.(test|spec)\.[cm]?[jt]sx?$/.test(file) || /(^|\/)test_[^/]+\.py$/.test(file)
    const regressionRel = normalizeRelative(proposal.regressionTest.path)
    for (const file of fixFiles) {
      const rel = normalizeRelative(file)
      if (rel && testLike(rel) && fileExists(resolve(worktreePath, rel))) {
        risk.reasons.push(`modifies an existing test file: ${rel}`)
      }
      if (rel && regressionRel && rel === regressionRel) {
        risk.reasons.push(`regression test path is also listed as a correction file: ${rel}`)
      }
    }
    if (!regressionRel || !testLike(regressionRel)) {
      risk.reasons.push(`regression test must live in a test location: ${proposal.regressionTest.path}`)
    }
    if (regressionRel && fileExists(resolve(worktreePath, regressionRel))) {
      risk.reasons.push(`regression test path already exists in the base tree: ${regressionRel}`)
    }
    const commandError = validateVerificationCommand(proposal.testCommand)
    if (commandError) risk.reasons.push(`invalid test command: ${commandError}`)
    if (regressionRel) {
      const regressionBase = basename(regressionRel)
      const referencesTest = proposal.testCommand.slice(1).some(
        (arg) =>
          arg === regressionRel ||
          arg === regressionBase ||
          arg === `./${regressionRel}` ||
          arg.endsWith(`/${regressionRel}`) ||
          arg.endsWith(`/${regressionBase}`),
      )
      if (!referencesTest) risk.reasons.push("test command does not reference the regression test")
    }
    if (!proposal.existingChecks || proposal.existingChecks.length === 0) {
      risk.reasons.push("no existing behaviour checks declared; relevant existing tests must be verified")
    } else {
      for (const check of proposal.existingChecks) {
        const checkError = validateVerificationCommand(check.command)
        if (checkError) risk.reasons.push(`invalid existing check command (${check.name}): ${checkError}`)
      }
    }
    if (risk.reasons.length > 0) {
      // High risk or unsafe: stop before applying the modification, leave the
      // original source unchanged, and hand a structured finding to the
      // Authority Coordinator.
      await cleanupWorktree()
      const finding = buildEscalation({
        findingId: `${request.repairId}-escalation`,
        failure: request.failure,
        rootCause: proposal.rootCause ?? rootCause,
        riskReasons: risk.reasons,
        files: [...new Set([...declaredFiles, ...candidateFiles])],
        proposedCorrection: proposal.rootCause
          ? `Correction proposed for ${fixFiles.join(", ") || "no files"}: ${proposal.rootCause}`
          : `Correction proposed for ${fixFiles.join(", ") || "no files"}`,
        reproductionEvidence: "Regression test defined but not executed: autonomous modification is not authorized for this surface.",
      })
      return {
        outcome: "escalated",
        rootCause: finding.rootCause,
        riskClass: "high",
        riskReasons: risk.reasons,
        escalation: finding,
        sourceRepo,
        baseSha,
        repairBranch: branch,
      }
    }
    const riskClass: RiskClass = risk.riskClass

    // ── Step 2/5/6: reproduce against base, then implement in isolation ──
    progress("REPAIRING")
    const testPath = normalizeRelative(proposal.regressionTest.path)
    if (!testPath) {
      await cleanupWorktree()
      return { outcome: "failed", error: `invalid regression test path: ${proposal.regressionTest.path}`, rootCause, sourceRepo, baseSha, repairBranch: branch }
    }
    const absTest = resolve(worktreePath, testPath)
    if (!isInside(absTest, worktreePath)) {
      await cleanupWorktree()
      return { outcome: "failed", error: `regression test escapes the repair worktree: ${testPath}`, rootCause, sourceRepo, baseSha, repairBranch: branch }
    }
    const testWriteError = writeFileGuarded(worktreePath, testPath, proposal.regressionTest.content, writeFile, mkdir)
    if (testWriteError) {
      await cleanupWorktree()
      return { outcome: "failed", error: testWriteError, rootCause, sourceRepo, baseSha, repairBranch: branch }
    }

    // Baseline: the regression test must FAIL against the unfixed base tree.
    progress("VERIFYING")
    const reproCommandText = redactSecrets(proposal.testCommand.join(" "), 300)
    if (expired()) return await expiredResult()
    const repro = await runCommand(proposal.testCommand, {
      cwd: worktreePath,
      timeoutMs: Math.min(remaining(), 120_000),
      env,
      signal: request.signal,
    })
    if ([126, 127, 143].includes(repro.exitCode)) {
      // Command missing / not executable / killed: this is an infrastructure
      // problem, not a reproduced defect.
      await cleanupWorktree()
      return {
        outcome: "failed",
        rootCause,
        riskClass,
        sourceRepo,
        baseSha,
        repairBranch: branch,
        error: `could not run the regression test (exit ${repro.exitCode})`,
      }
    }
    if (repro.exitCode === 0) {
      // The defect did not reproduce: the test does not prove anything, so the
      // patch must be rejected, not accepted.
      await cleanupWorktree()
      return {
        outcome: "rejected",
        rootCause,
        riskClass,
        changedFiles: declaredFiles,
        regressionTests: [testPath],
        verification: {
          reproduced: false,
          reproduction: { command: reproCommandText, failedBefore: false, passedAfter: false },
          checks: [],
          rejectedReason: "regression test passed before the correction — defect not reproduced",
        },
        sourceRepo,
        baseSha,
        repairBranch: branch,
        error: "regression test passed before the correction — defect not reproduced",
      }
    }

    return await applyFixAndVerify({
      request,
      proposal,
      worktreePath,
      branch: branch!,
      rootCause,
      riskClass,
      testPath,
      declaredFiles,
      reproCommand: reproCommandText,
      runCommand,
      env,
      remaining,
      expired,
      git,
      cleanupWorktree,
      progress,
      sourceRepo,
      baseSha,
      writeFile,
      mkdir,
    })
  } catch (error) {
    // The fixer must never propagate an exception to its supervisor.
    try { await cleanupWorktree() } catch { /* best-effort */ }
    return {
      outcome: "failed",
      error: redactSecrets(error instanceof Error ? error.message : String(error), 500),
      rootCause: deriveRootCause(request.failure),
    }
  }
}

type RepairVerificationCheck = { name: string; command: string; exitCode: number; passed: boolean }

async function applyFixAndVerify(params: {
  request: FixerRequest
  proposal: Extract<RepairProposal, { kind: "patch" }>
  worktreePath: string
  branch: string
  rootCause: string
  riskClass: RiskClass
  testPath: string
  declaredFiles: string[]
  reproCommand: string
  runCommand: NonNullable<FixerDeps["runCommand"]>
  env: NodeJS.ProcessEnv
  remaining: () => number
  expired: () => boolean
  git: (args: string[], cwd: string, timeoutMs?: number) => Promise<CommandResult>
  cleanupWorktree: () => Promise<void>
  progress: (status: FixerProgress["status"], detail?: string) => void
  sourceRepo: string
  baseSha: string
  writeFile: (path: string, content: string) => void
  mkdir: (path: string) => void
}): Promise<FixerResult> {
  const { request, proposal, worktreePath, branch, rootCause, riskClass, testPath, declaredFiles, reproCommand, runCommand, env, remaining, expired, git, cleanupWorktree, progress, sourceRepo, baseSha, writeFile, mkdir } = params
  const cancelled = () => Boolean(request.signal?.aborted)
  const reproCommandText = redactSecrets(reproCommand, 300)
  const expiredResult = async (): Promise<FixerResult> => {
    await cleanupWorktree()
    return {
      outcome: cancelled() ? "cancelled" : "failed",
      error: "fixer deadline exceeded",
      rootCause,
      riskClass,
      sourceRepo,
      baseSha,
      repairBranch: branch,
      worktreePath,
    }
  }

  if (cancelled()) {
    await cleanupWorktree()
    return { outcome: "cancelled", rootCause, sourceRepo, baseSha, repairBranch: branch, worktreePath }
  }
  if (expired()) return await expiredResult()

  // Apply the correction now (baseline reproduction already ran against base).
  for (const file of Object.keys(proposal.files)) {
    const rel = normalizeRelative(file)!
    const error = writeFileGuarded(worktreePath, rel, proposal.files[file], writeFile, mkdir)
    if (error) {
      await cleanupWorktree()
      return { outcome: "failed", error, rootCause, sourceRepo, baseSha, repairBranch: branch }
    }
  }

  if (expired()) return await expiredResult()
  const passAfter = await runCommand(proposal.testCommand, {
    cwd: worktreePath,
    timeoutMs: Math.min(remaining(), 120_000),
    env,
    signal: request.signal,
  })
  const afterPassed = passAfter.exitCode === 0
  const checks: RepairVerificationCheck[] = [
    { name: "regression-test", command: reproCommandText, exitCode: passAfter.exitCode, passed: afterPassed },
  ]

  if (!afterPassed) {
    await cleanupWorktree()
    return {
      outcome: "failed",
      rootCause,
      riskClass,
      changedFiles: declaredFiles,
      regressionTests: [testPath],
      verification: {
        reproduced: true,
        reproduction: { command: reproCommandText, failedBefore: true, passedAfter: false },
        checks,
        rejectedReason: "regression test still fails after the correction",
      },
      sourceRepo,
      baseSha,
      repairBranch: branch,
      error: `verification failed: regression test still fails after correction (exit ${passAfter.exitCode})`,
    }
  }

  // Existing behaviour checks must keep passing.
  for (const check of proposal.existingChecks ?? []) {
    if (expired()) return await expiredResult()
    const result = await runCommand(check.command, {
      cwd: worktreePath,
      timeoutMs: Math.min(remaining(), 180_000),
      env,
      signal: request.signal,
    })
    checks.push({ name: check.name, command: redactSecrets(check.command.join(" "), 300), exitCode: result.exitCode, passed: result.exitCode === 0 })
    if (result.exitCode !== 0) {
      await cleanupWorktree()
      return {
        outcome: "failed",
        rootCause,
        riskClass,
        changedFiles: declaredFiles,
        regressionTests: [testPath],
        verification: {
          reproduced: true,
          reproduction: { command: reproCommandText, failedBefore: true, passedAfter: true },
          checks,
          rejectedReason: `existing check failed: ${check.name}`,
        },
        sourceRepo,
        baseSha,
        repairBranch: branch,
        error: `verification failed: existing check "${check.name}" exited ${result.exitCode}`,
      }
    }
  }

  // Stage only the declared correction and regression test. A verification
  // command is arbitrary code: if it created or modified any other file in the
  // worktree, the repair is rejected rather than silently committed.
  const declaredSet = [...new Set(declaredFiles.map((file) => normalizeRelative(file)!))]
  if (expired()) return await expiredResult()
  const statusResult = await git(
    ["status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames"],
    worktreePath,
  )
  if (statusResult.exitCode !== 0) {
    await cleanupWorktree()
    return {
      outcome: "failed",
      error: `could not inspect the repair worktree: ${redactSecrets(statusResult.stderr || statusResult.stdout, 300)}`,
      rootCause,
      sourceRepo,
      baseSha,
      repairBranch: branch,
    }
  }
  const changedPaths = statusResult.stdout
    .split("\0")
    .filter((entry) => entry.length > 3)
    .map((entry) => entry.slice(3))
  const unexpected = changedPaths.filter((file) => !declaredSet.includes(file))
  if (unexpected.length > 0) {
    await cleanupWorktree()
    return {
      outcome: "rejected",
      rootCause,
      riskClass,
      changedFiles: declaredFiles,
      regressionTests: [testPath],
      verification: {
        reproduced: true,
        reproduction: { command: reproCommandText, failedBefore: true, passedAfter: true },
        checks,
        rejectedReason: `verification modified files outside the declared correction: ${unexpected.slice(0, 5).join(", ")}`,
      },
      sourceRepo,
      baseSha,
      repairBranch: branch,
      error: `verification modified undeclared files: ${unexpected.slice(0, 5).join(", ")}`,
    }
  }
  if (expired()) return await expiredResult()
  const add = await git(["add", "--", ...declaredSet.map((file) => `:(literal)${file}`)], worktreePath)
  if (add.exitCode !== 0) {
    await cleanupWorktree()
    return {
      outcome: "failed",
      error: `could not stage the declared correction: ${redactSecrets(add.stderr || add.stdout, 300)}`,
      rootCause,
      sourceRepo,
      baseSha,
      repairBranch: branch,
    }
  }
  if (expired()) return await expiredResult()
  const staged = await git(["diff", "--cached", "--name-only", "-z"], worktreePath)
  const stagedFiles = staged.stdout.split("\0").filter(Boolean).sort()
  if (staged.exitCode !== 0 || JSON.stringify(stagedFiles) !== JSON.stringify([...declaredSet].sort())) {
    await cleanupWorktree()
    return {
      outcome: "failed",
      error: "staged files do not match the declared correction",
      rootCause,
      sourceRepo,
      baseSha,
      repairBranch: branch,
    }
  }
  const commitMessage = `fix(self-repair): ${redactSecrets(rootCause, 100)}`.slice(0, 120)
  if (expired()) return await expiredResult()
  const commit = await git(
    [
      "-c",
      "user.name=Argus Self-Repair",
      "-c",
      "user.email=self-repair@argus.local",
      "commit",
      "--no-verify",
      "-m",
      commitMessage,
    ],
    worktreePath,
    60_000,
  )
  if (commit.exitCode !== 0) {
    // Leave nothing half-applied that would block the retry budget: the
    // worktree and its uncommitted branch are removed like any other failure.
    await cleanupWorktree()
    return {
      outcome: "failed",
      rootCause,
      riskClass,
      changedFiles: declaredFiles,
      regressionTests: [testPath],
      verification: {
        reproduced: true,
        reproduction: { command: reproCommandText, failedBefore: true, passedAfter: true },
        checks,
        rejectedReason: "could not commit the verified correction",
      },
      repairBranch: branch,
      sourceRepo,
      baseSha,
      error: `git commit failed: ${redactSecrets(commit.stderr || commit.stdout, 400)}`,
    }
  }
  // A git hook/filter must not be able to add undeclared files after staging.
  const committed = await git(["show", "--name-only", "--pretty=format:", "-z", "HEAD"], worktreePath, 10_000)
  const committedFiles = committed.stdout.split("\0").filter(Boolean).sort()
  if (committed.exitCode !== 0 || JSON.stringify(committedFiles) !== JSON.stringify([...declaredSet].sort())) {
    await cleanupWorktree()
    return {
      outcome: "failed",
      rootCause,
      riskClass,
      changedFiles: declaredFiles,
      regressionTests: [testPath],
      verification: {
        reproduced: true,
        reproduction: { command: reproCommandText, failedBefore: true, passedAfter: true },
        checks,
        rejectedReason: "committed files do not match the declared correction",
      },
      sourceRepo,
      baseSha,
      repairBranch: branch,
      error: "committed files do not match the declared correction",
    }
  }
  const sha = (await git(["rev-parse", "HEAD"], worktreePath, 10_000)).stdout.trim()
  if (!sha) {
    await cleanupWorktree()
    return { outcome: "failed", error: "could not resolve the repair commit", rootCause, sourceRepo, baseSha, repairBranch: branch }
  }

  progress("VERIFIED")
  return {
    outcome: "verified",
    rootCause: proposal.rootCause ?? rootCause,
    riskClass,
    changedFiles: declaredFiles,
    regressionTests: [testPath],
    verification: {
      reproduced: true,
      reproduction: { command: reproCommandText, failedBefore: true, passedAfter: true },
      checks,
    },
    commitSha: sha,
    repairBranch: branch,
    worktreePath,
    sourceRepo,
    baseSha,
  }
}
