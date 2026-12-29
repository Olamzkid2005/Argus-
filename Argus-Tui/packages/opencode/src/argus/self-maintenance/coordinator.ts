/**
 * Repair coordinator — automatic, non-blocking self-repair dispatch.
 *
 * `observe()` is called from failure hooks in the running process. It is
 * best-effort and synchronous: it classifies, deduplicates, persists and
 * schedules the fixer asynchronously. It never awaits the fixer, never blocks
 * the event loop, and never throws into the caller.
 *
 * Isolation: the fixer itself runs in a separate OS process (the out-of-process
 * dispatcher below) with its own git worktree; nothing here edits source, runs
 * tests or performs blocking git operations on the TUI/engagement loop.
 */

import { randomUUID } from "node:crypto"
import { execFile, spawn as spawnChild } from "node:child_process"
import { mkdirSync, readFileSync, readdirSync, unlinkSync, writeFileSync } from "node:fs"
import { hostname } from "node:os"
import { join } from "node:path"

import { StoragePaths } from "../storage/paths"
import { currentRunContext } from "../engagement/run-context"
import { captureError, classifyFailure } from "./classification"
import { fingerprintFailure } from "./fingerprint"
import { redactSecrets, redactStack, redactValue, firstSourceLocation } from "./redaction"
import { MemoryRepairPersistence, getRepairPersistence, SafeRepairPersistence, type RepairPersistence } from "./persistence"
import { buildEscalation } from "./fixer"
import { resolveTrustedSourceAsync, type TrustedSource, type TrustedSourceResult } from "./source"
import { buildNotice, notifyRepair, type RepairNotice } from "./notify"
import { submitEscalation } from "./authority"
import { recordRepairLesson } from "./knowledge"
import {
  isTerminalRepairStatus,
  type FailureClassification,
  type FailureEvent,
  type FixerProgress,
  type FixerResult,
  type RawFailure,
  type RepairRecord,
  type RepairStatus,
} from "./types"

const ACTIVE_STATUSES: readonly RepairStatus[] = [
  "DETECTED",
  "CLASSIFIED",
  "DISPATCHED",
  "INVESTIGATING",
  "REPRODUCING",
  "REPAIRING",
  "VERIFYING",
]

export interface ObserveResult {
  repairId: string | null
  ignored?: boolean
  deduplicated?: boolean
  suppressed?: boolean
  queued?: boolean
  category?: FailureClassification["category"]
  reason?: string
}

export interface DispatchRequest {
  repair: RepairRecord
  failure: FailureEvent
  source: TrustedSource
  workRoot: string
  strategyModule?: string
  timeoutMs: number
  signal: AbortSignal
  onProgress: (progress: FixerProgress) => void
}

export interface DispatcherHandle {
  promise: Promise<FixerResult>
  cancel(): void
}

export interface FixerDispatcher {
  dispatch(request: DispatchRequest): DispatcherHandle
}

/**
 * Exact environment for repair child processes. This is an allowlist, not a
 * copy of process.env: provider keys, tokens, engagement identifiers and
 * target details never reach the worker or the commands it runs.
 */
export function repairProcessEnv(): NodeJS.ProcessEnv {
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
    const value = process.env[key]
    if (typeof value === "string" && value.length > 0) env[key] = value
  }
  env.NODE_ENV = "production"
  env.ARGUS_SELF_REPAIR_WORKER = "1"
  env.GIT_CONFIG_GLOBAL = "/dev/null"
  env.GIT_CONFIG_SYSTEM = "/dev/null"
  return env
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM"
  }
}

/** Spawns `fixer-worker.ts` as a separate OS process via the canonical helper. */
export class OutOfProcessFixerDispatcher implements FixerDispatcher {
  constructor(
    private readonly options: {
      entryPath?: string
      bunPath?: string
      requestDir?: string
      basePath?: string
    } = {},
  ) {}

  dispatch(request: DispatchRequest): DispatcherHandle {
    const controller = new AbortController()
    const onAbort = () => controller.abort()
    request.signal.addEventListener("abort", onAbort, { once: true })
    if (request.signal.aborted) controller.abort()

    const bunPath = this.options.bunPath ?? process.execPath
    const entryPath = this.options.entryPath ?? join(import.meta.dir, "fixer-worker.ts")
    const requestDir = this.options.requestDir ?? join(StoragePaths.basePath, "self-maintenance", "requests")
    const attempt = Math.max(1, Math.floor(request.repair.attempts ?? 1))
    const fileBase = `${request.repair.id}-a${attempt}`
    const requestPath = join(requestDir, `${fileBase}.json`)
    const resultPath = join(requestDir, `${fileBase}.result.json`)
    const attemptToken = "tok-" + randomUUID()

    const cleanupArtifacts = () => {
      try { unlinkSync(requestPath) } catch { /* already gone */ }
      try { unlinkSync(resultPath) } catch { /* already gone */ }
    }
    const gitExec = (args: string[]) =>
      new Promise<{ ok: boolean; stdout: string }>((done) => {
        try {
          execFile(
            "git",
            ["-C", request.source.root, "-c", "core.hooksPath=/dev/null", "-c", "core.attributesFile=/dev/null", ...args],
            { timeout: 20_000, env: repairProcessEnv(), maxBuffer: 4 * 1024 * 1024 },
            (error, stdout) => done({ ok: !error, stdout: String(stdout ?? "") }),
          )
        } catch {
          done({ ok: false, stdout: "" })
        }
      })
    const pruneAttempt = () => {
      const branch = request.repair.repairBranch
      const safeId = request.repair.id.replace(/[^A-Za-z0-9._-]/g, "-")
      const escaped = safeId.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
      const candidatePattern = new RegExp(`^${escaped}(-\\d+)?$`)
      const run = async () => {
        // A worker killed after `git worktree add` leaves a directory that
        // `git worktree prune` alone cannot remove: force-remove candidates
        // first, then prune and delete the attempt branch.
        try {
          for (const entry of readdirSync(request.workRoot)) {
            if (candidatePattern.test(entry)) {
              await gitExec(["worktree", "remove", "--force", join(request.workRoot, entry)])
            }
          }
        } catch {
          /* workRoot may not exist */
        }
        await gitExec(["worktree", "prune"])
        if (branch) await gitExec(["branch", "-D", branch])
      }
      void run().catch(() => {})
    }
    const validateVerified = async (result: FixerResult): Promise<FixerResult> => {
      if (result.outcome !== "verified" && result.outcome !== "awaiting_integration") return result
      const sha = result.commitSha
      const branch = result.repairBranch ?? request.repair.repairBranch
      if (!sha || !branch) {
        return { outcome: "failed", error: "verified result is missing a commit SHA or repair branch" }
      }
      const commit = await gitExec(["cat-file", "-e", `${sha}^{commit}`])
      if (!commit.ok) {
        return { outcome: "failed", error: "verified result references a commit that does not exist in the source repository" }
      }
      const ancestor = await gitExec(["merge-base", "--is-ancestor", sha, `refs/heads/${branch}`])
      if (!ancestor.ok) {
        return { outcome: "failed", error: "verified commit is not on the repair branch" }
      }
      const files = await gitExec(["show", "--name-only", "--pretty=format:", "-z", sha])
      if (!files.ok) return { outcome: "failed", error: "could not inspect the verified commit" }
      const committed = files.stdout
        .split("\0")
        .map((line) => line.trim())
        .filter(Boolean)
        .sort()
      const declared = [...new Set([...(result.changedFiles ?? []), ...(result.regressionTests ?? [])])].sort()
      if (JSON.stringify(committed) !== JSON.stringify(declared)) {
        return { outcome: "failed", error: "verified commit contents do not match the declared correction" }
      }
      return result
    }

    let killTimer: ReturnType<typeof setTimeout> | undefined
    let child: ReturnType<typeof spawnChild> | undefined
    const signalChild = (signal: NodeJS.Signals) => {
      try {
        if (child?.pid) process.kill(-child.pid, signal)
        else child?.kill(signal)
      } catch {
        try { child?.kill(signal) } catch { /* already gone */ }
      }
    }
    const onAbortSignal = () => {
      controller.abort()
      signalChild("SIGTERM")
      killTimer = setTimeout(() => signalChild("SIGKILL"), 5_000)
      if (typeof killTimer.unref === "function") killTimer.unref()
    }
    request.signal.addEventListener("abort", onAbortSignal, { once: true })

    const promise = new Promise<FixerResult>((resolve) => {
      let settled = false
      const settle = (result: FixerResult) => {
        if (settled) return
        settled = true
        request.signal.removeEventListener("abort", onAbortSignal)
        cleanupArtifacts()
        resolve(result)
      }
      if (controller.signal.aborted) {
        settle({ outcome: "cancelled", error: "fixer cancelled before start" })
        return
      }
      try {
        mkdirSync(requestDir, { recursive: true })
        try { unlinkSync(resultPath) } catch { /* none */ }
        writeFileSync(
          requestPath,
          JSON.stringify({
            repairId: request.repair.id,
            attempt,
            attemptToken,
            failure: request.failure,
            sourceRepo: request.source.root,
            baseSha: request.source.headSha,
            workRoot: request.workRoot,
            branchName: request.repair.repairBranch,
            timeoutMs: request.timeoutMs,
            strategyModule: request.strategyModule,
          }),
          "utf-8",
        )
      } catch (error) {
        settle({ outcome: "failed", error: `could not write repair request: ${redactSecrets(error, 300)}` })
        return
      }

      let stderrTail = ""
      try {
        child = spawnChild(bunPath, ["run", entryPath, requestPath, resultPath], {
          cwd: this.options.basePath ?? request.source.root,
          env: repairProcessEnv(),
          stdio: ["ignore", "pipe", "pipe"],
          detached: true,
        })
      } catch (error) {
        settle({ outcome: "failed", error: `could not spawn fixer worker: ${redactSecrets(error, 300)}` })
        return
      }
      child.stderr?.on("data", (chunk: Buffer) => {
        stderrTail = (stderrTail + chunk.toString("utf-8")).slice(-2_000)
      })
      child.stdout?.on("data", () => undefined)

      const finish = async (exitCode: number | null) => {
        if (killTimer) clearTimeout(killTimer)
        if (controller.signal.aborted) {
          pruneAttempt()
          settle({ outcome: "cancelled", error: "fixer cancelled or timed out" })
          return
        }
        if (exitCode === null) {
          pruneAttempt()
          settle({
            outcome: "failed",
            error: `fixer worker terminated without a result (no exit code)${stderrTail ? `: ${redactSecrets(stderrTail, 400)}` : ""}`,
          })
          return
        }
        let parsed: FixerResult
        try {
          parsed = JSON.parse(readFileSync(resultPath, "utf-8")) as FixerResult
        } catch {
          pruneAttempt()
          settle({
            outcome: "failed",
            error: `fixer worker exited ${exitCode} without a valid result${stderrTail ? `: ${redactSecrets(stderrTail, 400)}` : ""}`,
          })
          return
        }
        if (parsed.attemptToken !== attemptToken) {
          pruneAttempt()
          settle({ outcome: "failed", error: "fixer result failed integrity validation (attempt token mismatch)" })
          return
        }
        if (exitCode !== 0 && (parsed.outcome === "verified" || parsed.outcome === "awaiting_integration")) {
          pruneAttempt()
          settle({ outcome: "failed", error: `fixer worker exited ${exitCode} but reported a verified result` })
          return
        }
        const validated = await validateVerified(parsed)
        if (validated !== parsed) {
          pruneAttempt()
          settle({ outcome: "failed", error: validated.error ?? "verified result failed integrity validation" })
          return
        }
        if (validated.outcome !== "verified" && validated.outcome !== "awaiting_integration") pruneAttempt()
        settle(validated)
      }
      child.once("exit", (code) => { void finish(code).catch(() => settle({ outcome: "failed", error: "fixer result validation failed" })) })
      child.once("error", (error) => settle({ outcome: "failed", error: `fixer worker failed: ${redactSecrets(error, 300)}` }))
    })

    return {
      promise,
      cancel: () => {
        onAbortSignal()
        controller.abort()
      },
    }
  }
}

export interface RepairCoordinatorOptions {
  persistence?: RepairPersistence
  dispatcher?: FixerDispatcher
  sourceResolver?: (options?: { engagementTarget?: string }) => TrustedSourceResult | Promise<TrustedSourceResult>
  workRoot?: string
  strategyModule?: string
  maxConcurrent?: number
  maxAttempts?: number
  cooldownMs?: number
  fixerTimeoutMs?: number
  maxPending?: number
  enabled?: boolean
  now?: () => number
  idFactory?: () => string
  notify?: (notice: RepairNotice) => void
  /** Best-effort hook run after a verified repair (SPEC/II knowledge reuse). */
  knowledgeRecorder?: (record: RepairRecord) => void | Promise<void>
}

function envFlag(name: string, fallback: boolean): boolean {
  const raw = (process.env[name] ?? "").trim().toLowerCase()
  if (raw.length === 0) return fallback
  if (["0", "false", "off", "no", "disabled"].includes(raw)) return false
  if (["1", "true", "on", "yes", "enabled"].includes(raw)) return true
  return fallback
}

function envNumber(name: string, fallback: number): number {
  const raw = Number(process.env[name] ?? "")
  return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : fallback
}

export class RepairCoordinator {
  private readonly dispatcher: FixerDispatcher
  private readonly sourceResolver: (options?: { engagementTarget?: string }) => TrustedSourceResult | Promise<TrustedSourceResult>
  private readonly workRoot: string
  private readonly strategyModule?: string
  private readonly maxConcurrent: number
  private readonly maxAttempts: number
  private readonly cooldownMs: number
  private readonly fixerTimeoutMs: number
  private readonly maxPending: number
  private readonly now: () => number
  private readonly idFactory: () => string
  private readonly notify: (notice: RepairNotice) => void
  private readonly knowledgeRecorder: (record: RepairRecord) => void | Promise<void>
  private readonly enabled: boolean

  private readonly explicitPersistence?: RepairPersistence
  private readonly bootstrap = new MemoryRepairPersistence()
  private persistence: RepairPersistence
  private persistenceInitialised: boolean
  private recoveryDone = false
  private persistenceTimer?: ReturnType<typeof setTimeout>

  private readonly records = new Map<string, RepairRecord>()
  private readonly failures = new Map<string, FailureEvent>()
  private readonly controllers = new Map<string, AbortController>()
  private readonly scheduled = new Set<string>()
  private readonly pending: string[] = []
  private readonly notBefore = new Map<string, number>()
  private activeCount = 0
  private observerErrors = 0
  private disposed = false

  constructor(options: RepairCoordinatorOptions = {}) {
    this.explicitPersistence = options.persistence
    this.persistence = options.persistence ?? this.bootstrap
    this.persistenceInitialised = Boolean(options.persistence)
    this.dispatcher =
      options.dispatcher ??
      new OutOfProcessFixerDispatcher({
        requestDir: join(StoragePaths.basePath, "self-maintenance", "requests"),
      })
    this.sourceResolver =
      options.sourceResolver ?? ((opts) => resolveTrustedSourceAsync({ engagementTarget: opts?.engagementTarget }))
    this.workRoot = options.workRoot ?? join(StoragePaths.basePath, "self-maintenance", "worktrees")
    this.strategyModule = options.strategyModule ?? (process.env.ARGUS_REPAIR_STRATEGY || undefined)
    this.maxConcurrent = options.maxConcurrent ?? envNumber("ARGUS_SELF_REPAIR_MAX_CONCURRENT", 1)
    this.maxAttempts = options.maxAttempts ?? envNumber("ARGUS_SELF_REPAIR_MAX_ATTEMPTS", 2)
    this.cooldownMs = options.cooldownMs ?? envNumber("ARGUS_SELF_REPAIR_COOLDOWN_MS", 5 * 60 * 1000)
    this.fixerTimeoutMs = options.fixerTimeoutMs ?? envNumber("ARGUS_SELF_REPAIR_TIMEOUT_MS", 10 * 60 * 1000)
    this.maxPending = options.maxPending ?? envNumber("ARGUS_SELF_REPAIR_MAX_PENDING", 20)
    // Enabled by default outside automated test runs and repair workers;
    // ARGUS_SELF_REPAIR=off disables it everywhere (safe degradation).
    // A disabled coordinator never opens the repair store or runs recovery.
    this.enabled =
      options.enabled ??
      envFlag("ARGUS_SELF_REPAIR", process.env.NODE_ENV !== "test" && process.env.ARGUS_SELF_REPAIR_WORKER !== "1")
    this.now = options.now ?? (() => Date.now())
    this.idFactory = options.idFactory ?? (() => `rep-${Date.now().toString(36)}-${randomUUID().slice(0, 8)}`)
    this.notify = options.notify ?? notifyRepair
    this.knowledgeRecorder =
      options.knowledgeRecorder ??
      ((record) => {
        // Opt-in: only record lessons when SPEC repair learning is explicitly
        // enabled for this installation; otherwise degrade silently.
        const mode = (process.env.ARGUS_REPAIR_SPEC ?? "").trim().toLowerCase()
        if (!["1", "true", "on", "enabled"].includes(mode)) return
        void recordRepairLesson(record).catch(() => {})
      })
    // Explicit persistence (tests) initializes immediately; the default store
    // is opened lazily off the failure hook path.
    if (this.enabled && this.persistenceInitialised) {
      try {
        this.recoverStale()
      } catch {
        // Recovery is best-effort; the coordinator still works.
      }
    }
  }

  /** Open the durable store lazily and replay any buffered record/events. */
  private initPersistence(): void {
    if (!this.persistenceInitialised) {
      this.persistenceInitialised = true
      try {
        this.persistence = this.explicitPersistence ?? getRepairPersistence()
      } catch {
        this.persistence = this.bootstrap
      }
      if (this.persistence !== this.bootstrap) {
        const buffered = this.bootstrap.listRecords({ limit: 500 })
        for (const record of buffered) {
          try { this.persistence.saveRecord(record) } catch { /* best-effort */ }
          for (const event of this.bootstrap.getEvents(record.id)) {
            try { this.persistence.appendEvent(event.repairId, event.kind, event.detail, event.metadata) } catch { /* best-effort */ }
          }
        }
      }
    }
    if (!this.recoveryDone) {
      this.recoveryDone = true
      try {
        this.recoverStale()
      } catch {
        // Recovery is best-effort.
      }
    }
  }

  private schedulePersistenceInit(): void {
    if (this.persistenceInitialised || this.persistenceTimer) return
    this.persistenceTimer = setTimeout(() => {
      this.persistenceTimer = undefined
      try { this.initPersistence() } catch { /* best-effort */ }
    }, 0)
    if (typeof this.persistenceTimer.unref === "function") this.persistenceTimer.unref()
  }

  /**
   * Mark repairs left active by a dead owner process as interrupted. A record
   * owned by a live process (this one or another Argus process on the same
   * host) is left alone.
   */
  private recoverStale(): void {
    if (!this.enabled) return
    const host = hostname()
    const seen = new Map<string, RepairRecord>()
    for (const status of ACTIVE_STATUSES) {
      for (const record of this.persistence.listRecords({ status, limit: 500 })) seen.set(record.id, record)
    }
    for (const record of seen.values()) {
      if (isTerminalRepairStatus(record.status)) continue
      if (this.records.has(record.id)) continue
      const sameHost = !record.ownerHost || record.ownerHost === host
      if (sameHost && typeof record.ownerPid === "number" && record.ownerPid > 0) {
        if (record.ownerPid === process.pid) continue
        if (isPidAlive(record.ownerPid)) continue
      }
      const recovered: RepairRecord = {
        ...record,
        status: "CANCELLED",
        lastError: "interrupted by process exit before completion",
        finalOutcome: "cancelled_interrupted",
        completedAt: this.now(),
        updatedAt: this.now(),
      }
      this.safePersistRecord(recovered)
      this.safeAppendEvent(record.id, "recovered", "repair was interrupted by process exit")
      this.records.set(record.id, recovered)
    }
  }

  private safePersistRecord(record: RepairRecord): void {
    try {
      this.persistence.saveRecord(record)
    } catch {
      /* persistence is best-effort */
    }
  }

  private safeAppendEvent(repairId: string, kind: string, detail: string, metadata?: Record<string, unknown>): void {
    try {
      this.persistence.appendEvent(repairId, kind, redactSecrets(detail, 500), metadata ? (redactValue(metadata) as Record<string, unknown>) : undefined)
    } catch {
      /* persistence is best-effort */
    }
  }

  private save(record: RepairRecord, event?: { kind: string; detail: string; metadata?: Record<string, unknown> }): void {
    record.updatedAt = this.now()
    this.records.set(record.id, record)
    this.safePersistRecord(record)
    if (event) this.safeAppendEvent(record.id, event.kind, event.detail, event.metadata)
  }

  private isActiveStatus(status: RepairStatus): boolean {
    return ACTIVE_STATUSES.includes(status)
  }

  private activeRecordForFingerprint(fingerprint: string): RepairRecord | undefined {
    for (const record of this.records.values()) {
      if (record.fingerprint === fingerprint && this.isActiveStatus(record.status)) return record
    }
    return undefined
  }

  /**
   * Observe a runtime failure. Never throws, never blocks on the fixer.
   */
  observe(raw: RawFailure): ObserveResult {
    try {
      return this.observeInner(raw)
    } catch {
      this.observerErrors++
      return { repairId: null, ignored: true, reason: "observer-error" }
    }
  }

  private observeInner(raw: RawFailure): ObserveResult {
    if (!this.enabled || this.disposed) return { repairId: null, ignored: true, reason: "self-repair disabled" }
    if (typeof raw.component !== "string" || raw.component.trim().length === 0) {
      return { repairId: null, ignored: true, reason: "missing component" }
    }
    // Never recursively repair the repair system itself.
    if (raw.component.startsWith("self-maintenance")) {
      return { repairId: null, ignored: true, reason: "self-maintenance failure excluded" }
    }

    const captured = captureError(raw.error)
    const message = redactSecrets(captured.message)
    const stack = redactStack(captured.stack)
    const classification = classifyFailure({ errorType: captured.errorType, message, stack })
    if (!classification.isArgusDefect) {
      return { repairId: null, ignored: true, category: classification.category, reason: classification.reason }
    }
    // Open the durable store lazily, off the failure hook's synchronous stack.
    this.schedulePersistenceInit()

    const timestamp = raw.timestamp ?? this.now()
    const failureId = raw.failureId?.trim() || `fail-${randomUUID().slice(0, 12)}`
    const fingerprint = fingerprintFailure({
      component: raw.component,
      errorType: captured.errorType,
      message,
      stack,
      operation: raw.operation,
      tool: raw.tool,
    })
    const engagementId = raw.engagementId?.trim() || currentRunContext()?.engagementId
    const evidence = redactValue({
      ...(raw.evidence ?? {}),
      ...(raw.sessionId ? { sessionId: raw.sessionId } : {}),
      ...(raw.parentTaskId ? { parentTaskId: raw.parentTaskId } : {}),
      ...(raw.childTaskId ? { childTaskId: raw.childTaskId } : {}),
      ...(raw.failureCategory ? { failureCategory: raw.failureCategory } : {}),
      ...(raw.input !== undefined ? { input: raw.input } : {}),
      ...(raw.output !== undefined ? { output: raw.output } : {}),
      ...(raw.reproductionSteps ? { reproductionSteps: raw.reproductionSteps } : {}),
      ...(raw.expected ? { expected: raw.expected } : {}),
      ...(raw.actual ? { actual: raw.actual } : {}),
      ...(raw.logs ? { logs: raw.logs } : {}),
      ...(raw.blocking !== undefined ? { blocking: raw.blocking } : {}),
    }) as Record<string, unknown>
    // `sessionId` is an identity link, not a secret; preserve it even though the
    // redaction key pattern treats generic session-id fields as sensitive.
    const rawEvidenceSessionId =
      raw.evidence && typeof raw.evidence.sessionId === "string" ? raw.evidence.sessionId.trim() : ""
    const sessionId = raw.sessionId?.trim() || rawEvidenceSessionId
    if (sessionId) evidence.sessionId = sessionId
    const failure: FailureEvent = {
      failureId,
      timestamp,
      component: raw.component,
      errorType: captured.errorType,
      message,
      stack,
      engagementId,
      runId: raw.runId,
      tool: raw.tool,
      worker: raw.worker,
      agent: raw.agent,
      phase: raw.phase,
      operation: raw.operation,
      sourceLocation: raw.sourceLocation?.trim() || firstSourceLocation(stack),
      evidence,
      classification,
    }

    // Deduplicate against an in-flight repair for the same defect.
    const active = this.activeRecordForFingerprint(fingerprint)
    if (active) {
      active.occurrences++
      failure.failureId = active.failureId
      this.failures.set(active.id, active.failureId === failure.failureId ? failure : (this.failures.get(active.id) ?? failure))
      this.save(active, {
        kind: "occurrence",
        detail: `recurrence #${active.occurrences}: ${failure.errorType} ${failure.message.slice(0, 120)}`,
      })
      return { repairId: active.id, deduplicated: true, category: classification.category }
    }

    // Cooldown after a failed/exhausted repair for the same fingerprint.
    const blockedUntil = this.notBefore.get(fingerprint)
    if (blockedUntil !== undefined && this.now() < blockedUntil) {
      return { repairId: null, suppressed: true, category: classification.category, reason: "repair cooldown active" }
    }

    const createdAt = this.now()
    const record: RepairRecord = {
      id: this.idFactory(),
      failureId,
      fingerprint,
      engagementId,
      runId: raw.runId,
      component: raw.component,
      errorType: captured.errorType,
      status: "DETECTED",
      changedFiles: [],
      regressionTests: [],
      occurrences: 1,
      attempts: 0,
      ownerPid: process.pid,
      ownerHost: hostname(),
      createdAt,
      updatedAt: createdAt,
    }
    this.failures.set(record.id, failure)
    this.save(record, { kind: "detected", detail: `${failure.errorType}: ${failure.message.slice(0, 200)}` })

    record.status = "CLASSIFIED"
    this.save(record, { kind: "classified", detail: `internal_defect: ${classification.reason}` })

    // When the production repair workflow is enabled it owns dispatch for this
    // record; the coordinator still classifies, deduplicates and persists it so
    // the workflow can update the same record without running a second fixer.
    if (process.env.ARGUS_AUTONOMOUS_REPAIR === "1" && process.env.ARGUS_SELF_REPAIR_WORKER !== "1") {
      return { repairId: record.id, category: classification.category }
    }

    if (this.activeCount >= this.maxConcurrent || this.pending.length > 0) {
      if (this.pending.length >= this.maxPending) {
        record.status = "CANCELLED"
        record.finalOutcome = "dispatch_backpressure"
        record.completedAt = this.now()
        record.lastError = "repair dispatch backpressure limit reached"
        this.notBefore.set(record.fingerprint, this.now() + this.cooldownMs)
        this.save(record, { kind: "cancelled", detail: record.lastError })
        this.cleanupFailure(record)
        return { repairId: record.id, suppressed: true, category: classification.category, reason: "backpressure" }
      }
      this.pending.push(record.id)
      this.save(record, { kind: "queued", detail: "waiting for a repair concurrency slot" })
      return { repairId: record.id, queued: true, category: classification.category }
    }

    this.scheduleDispatch(record.id)
    return { repairId: record.id, category: classification.category }
  }

  /**
   * Reserve a concurrency slot synchronously and queue the dispatch
   * asynchronously: the caller never waits for the fixer, and two synchronous
   * observations cannot both slip past the concurrency limit.
   */
  private scheduleDispatch(repairId: string): void {
    this.activeCount++
    this.scheduled.add(repairId)
    const run = () => {
      void this.dispatch(repairId).catch(() => {
        this.scheduled.delete(repairId)
        this.observerErrors++
      })
    }
    if (typeof queueMicrotask === "function") queueMicrotask(run)
    else void Promise.resolve().then(run)
  }

  private releaseSlot(): void {
    this.activeCount = Math.max(0, this.activeCount - 1)
    this.drain()
  }

  private drain(): void {
    while (!this.disposed && this.activeCount < this.maxConcurrent && this.pending.length > 0) {
      const next = this.pending.shift()
      if (!next) break
      const record = this.records.get(next)
      if (!record || isTerminalRepairStatus(record.status)) continue
      this.scheduleDispatch(next)
    }
  }

  private onProgress(repairId: string, progress: FixerProgress): void {
    try {
      const record = this.records.get(repairId)
      if (!record || isTerminalRepairStatus(record.status)) return
      if (record.status === progress.status) return
      record.status = progress.status
      this.save(record, { kind: "status", detail: progress.detail ? `${progress.status}: ${progress.detail}` : progress.status })
    } catch {
      /* progress is best-effort */
    }
  }

  private escalateWithoutSource(record: RepairRecord, failure: FailureEvent, reason: string): void {
    const finding = buildEscalation({
      findingId: `${record.id}-escalation`,
      failure,
      rootCause: `trusted Argus source checkout is unavailable: ${reason}`,
      riskReasons: [`trusted source unavailable: ${reason}`],
      files: [],
      proposedCorrection: "None — an authorized source checkout is required before any correction can be proposed.",
      reproductionEvidence: "Not attempted: the isolated repair environment could not be established.",
      impact: "Internal defect remains unrepaired until the source checkout can be located safely.",
      severity: "high",
    })
    record.escalation = finding
    record.escalationStatus = "submitted"
    record.coordinatorDecision = "pending"
    record.riskClass = "high"
    record.status = "ESCALATED"
    record.completedAt = this.now()
    record.finalOutcome = "escalated_source_unavailable"
    this.save(record, { kind: "escalated", detail: reason })
    const submission = submitEscalation(this.persistence, finding, record.engagementId)
    this.safeAppendEvent(record.id, "authority_submitted", `submitted via ${submission.channel}`, {
      channel: submission.channel,
      coordinatorDecision: "pending",
    })
    if (submission.channel === "repair_record") {
      record.finalOutcome = "escalated_repair_record_only"
      this.save(record)
    }
    this.notBefore.set(record.fingerprint, this.now() + this.cooldownMs)
    this.cleanupFailure(record)
    this.notifyRepairSafe("repair_escalated", record.id, reason)
  }

  private notifyRepairSafe(kind: Parameters<typeof buildNotice>[0], repairId: string, detail: string): void {
    try {
      this.notify(buildNotice(kind, repairId, detail))
    } catch {
      /* notification is best-effort */
    }
  }

  private async dispatch(repairId: string): Promise<void> {
    const wasScheduled = this.scheduled.delete(repairId)
    const record = this.records.get(repairId)
    const failure = this.failures.get(repairId)
    if (this.disposed || !record || !failure || isTerminalRepairStatus(record.status)) {
      // Only release a slot this dispatch actually reserved.
      if (wasScheduled) this.releaseSlot()
      return
    }
    // Make sure the durable store is open before persisting the dispatch (the
    // default store is opened here rather than on the failure hook's stack).
    try { this.initPersistence() } catch { /* best-effort */ }

    const controller = new AbortController()
    this.controllers.set(repairId, controller)
    let timedOut = false
    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      let source: TrustedSourceResult
      try {
        // Awaited: the default resolver runs git asynchronously, so the
        // dispatch never blocks the TUI/engagement event loop.
        source = await this.sourceResolver({ engagementTarget: currentRunContext()?.target })
      } catch (error) {
        source = { ok: false, reason: redactSecrets(error, 200) }
      }
      if (!source.ok) {
        this.escalateWithoutSource(record, failure, source.reason)
        return
      }

      record.status = "DISPATCHED"
      record.dispatchedAt = this.now()
      record.attempts += 1
      record.ownerPid = process.pid
      record.ownerHost = hostname()
      record.sourceRepo = source.root
      record.baseSha = source.headSha
      record.fixerIdentity = this.strategyModule ? `self-repair-worker:${this.strategyModule}` : "self-repair-worker"
      // Attempt-scoped branch so a crashed attempt never blocks a retry.
      record.repairBranch = `repair/self-maintenance-${record.id}-a${record.attempts}`
      this.save(record, { kind: "dispatched", detail: `attempt ${record.attempts} at ${source.root}@${source.headSha.slice(0, 12)}` })
      this.notifyRepairSafe("repair_started", record.id, `${failure.component}: ${failure.message.slice(0, 120)}`)

      const handle = this.dispatcher.dispatch({
        repair: { ...record },
        failure,
        source,
        workRoot: this.workRoot,
        strategyModule: this.strategyModule,
        timeoutMs: this.fixerTimeoutMs,
        signal: controller.signal,
        onProgress: (progress) => this.onProgress(repairId, progress),
      })

      const timeoutPromise = new Promise<FixerResult>((resolve) => {
        timer = setTimeout(() => {
          timedOut = true
          controller.abort()
          resolve({ outcome: "failed", error: `fixer timed out after ${this.fixerTimeoutMs}ms` })
        }, this.fixerTimeoutMs)
        if (typeof timer.unref === "function") timer.unref()
      })

      const result = await Promise.race([
        handle.promise.catch((error): FixerResult => ({
          outcome: "failed",
          error: redactSecrets(error instanceof Error ? error.message : String(error), 400),
        })),
        timeoutPromise,
      ])
      if (timedOut && result.outcome === "failed") {
        this.safeAppendEvent(record.id, "timeout", `fixer exceeded ${this.fixerTimeoutMs}ms budget`)
      }
      this.applyResult(record, result)
    } catch (error) {
      // A coordinator-side failure must never propagate; record it and move on.
      record.lastError = redactSecrets(error instanceof Error ? error.message : String(error), 400)
      record.status = "FAILED"
      record.finalOutcome = "coordinator_error"
      record.completedAt = this.now()
      this.save(record, { kind: "failed", detail: record.lastError })
      this.notBefore.set(record.fingerprint, this.now() + this.cooldownMs)
      this.notifyRepairSafe("repair_failed", record.id, record.lastError)
    } finally {
      if (timer) clearTimeout(timer)
      this.controllers.delete(repairId)
      this.releaseSlot()
    }
  }

  private applyResult(record: RepairRecord, result: FixerResult): void {
    // After shutdown every in-flight repair is already recorded as cancelled;
    // late results must not rewrite that terminal state.
    if (this.disposed) return
    // Never accept a "verified" outcome without the required verification
    // evidence, even if a worker reports it.
    if (result.outcome === "verified" || result.outcome === "awaiting_integration") {
      const v = result.verification
      const valid =
        Boolean(result.commitSha) &&
        result.riskClass !== "high" &&
        Boolean(v && v.reproduced && v.reproduction?.failedBefore && v.reproduction?.passedAfter) &&
        Boolean(v && v.checks.length > 0 && v.checks.every((check) => check.passed))
      if (!valid) {
        result = {
          outcome: "failed",
          error: "fixer reported a verified repair without valid verification evidence",
          rootCause: result.rootCause,
          riskClass: result.riskClass,
        }
      }
    }
    if (typeof result.rootCause === "string" && result.rootCause.length > 0) record.rootCause = redactSecrets(result.rootCause, 1_000)
    if (result.riskClass) record.riskClass = result.riskClass
    if (result.changedFiles) record.changedFiles = result.changedFiles.map((file) => redactSecrets(file, 300))
    if (result.regressionTests) record.regressionTests = result.regressionTests.map((file) => redactSecrets(file, 300))
    if (result.verification) record.verification = redactValue(result.verification) as typeof record.verification
    if (result.commitSha) record.commitSha = result.commitSha
    if (result.repairBranch) record.repairBranch = result.repairBranch
    if (result.worktreePath) record.worktreePath = result.worktreePath
    if (result.baseSha) record.baseSha = result.baseSha
    if (result.sourceRepo) record.sourceRepo = result.sourceRepo
    if (result.error) record.lastError = redactSecrets(result.error, 500)

    switch (result.outcome) {
      case "verified":
      case "awaiting_integration": {
        this.notBefore.delete(record.fingerprint)
        record.status = "VERIFIED"
        record.finalOutcome = "verified"
        this.save(record, {
          kind: "verified",
          detail: `verified correction ${result.commitSha?.slice(0, 12) ?? ""} on ${result.repairBranch ?? "repair branch"}`,
          metadata: { changedFiles: record.changedFiles, regressionTests: record.regressionTests },
        })
        record.status = "AWAITING_INTEGRATION"
        record.finalOutcome = "verified_patch_awaiting_integration"
        record.completedAt = this.now()
        this.save(record, { kind: "awaiting_integration", detail: "verified patch left on the isolated repair branch for authorized integration" })
        this.notifyRepairSafe("repair_verified", record.id, `${record.rootCause ?? ""} (${record.commitSha?.slice(0, 12) ?? ""})`)
        try {
          // Knowledge reuse is best-effort and never blocks the repair outcome.
          void Promise.resolve(this.knowledgeRecorder({ ...record })).catch(() => {})
        } catch {
          /* knowledge recording is best-effort */
        }
        this.cleanupFailure(record)
        return
      }
      case "escalated": {
        const finding = result.escalation
        if (finding) {
          record.escalation = redactValue(finding) as typeof finding
          record.escalationStatus = "submitted"
          record.coordinatorDecision = "pending"
          record.status = "ESCALATED"
          record.completedAt = this.now()
          record.finalOutcome = "escalated_to_authority_coordinator"
          this.notBefore.set(record.fingerprint, this.now() + this.cooldownMs)
          this.save(record, { kind: "escalated", detail: finding.reasonForEscalation })
          const submission = submitEscalation(this.persistence, finding, record.engagementId)
          this.safeAppendEvent(record.id, "authority_submitted", `submitted via ${submission.channel}`, {
            channel: submission.channel,
            coordinatorDecision: "pending",
          })
          this.notifyRepairSafe("repair_escalated", record.id, finding.reasonForEscalation)
        } else {
          record.status = "ESCALATED"
          record.completedAt = this.now()
          record.finalOutcome = "escalated_without_finding"
          this.notBefore.set(record.fingerprint, this.now() + this.cooldownMs)
          this.save(record, { kind: "escalated", detail: "fixer escalated without a structured finding" })
          this.notifyRepairSafe("repair_escalated", record.id, "escalated")
        }
        this.cleanupFailure(record)
        return
      }
      case "unconfirmed": {
        record.status = "UNCONFIRMED"
        record.finalOutcome = "unconfirmed"
        record.completedAt = this.now()
        // A confirmed-unreproducible defect still cools down so a recurring
        // failure does not spawn an unbounded number of fixer processes.
        this.notBefore.set(record.fingerprint, this.now() + this.cooldownMs)
        this.save(record, { kind: "unconfirmed", detail: record.lastError ?? "defect could not be confirmed" })
        this.cleanupFailure(record)
        return
      }
      case "rejected": {
        record.status = "REJECTED"
        record.finalOutcome = "rejected_by_verification"
        record.completedAt = this.now()
        this.notBefore.set(record.fingerprint, this.now() + this.cooldownMs)
        this.save(record, { kind: "rejected", detail: record.verification?.rejectedReason ?? record.lastError ?? "patch rejected by verification" })
        this.cleanupFailure(record)
        return
      }
      case "cancelled": {
        record.status = "CANCELLED"
        record.finalOutcome = "cancelled"
        record.completedAt = this.now()
        this.save(record, { kind: "cancelled", detail: record.lastError ?? "fixer cancelled" })
        this.cleanupFailure(record)
        return
      }
      default: {
        // failed → retry within attempt budget (queued; the slot is released
        // right after this method returns), otherwise cooldown + failed.
        if (record.attempts < this.maxAttempts && !this.disposed && this.pending.length < this.maxPending) {
          record.status = "CLASSIFIED"
          this.pending.unshift(record.id)
          this.save(record, { kind: "retry", detail: `attempt ${record.attempts} failed (${record.lastError ?? "unknown"}); retrying` })
          return
        }
        record.status = "FAILED"
        record.finalOutcome = record.attempts < this.maxAttempts ? "dispatch_backpressure" : "failed"
        record.completedAt = this.now()
        if (record.finalOutcome === "dispatch_backpressure") record.lastError = "repair dispatch backpressure limit reached"
        this.save(record, { kind: "failed", detail: record.lastError ?? "fixer failed" })
        this.notBefore.set(record.fingerprint, this.now() + this.cooldownMs)
        this.notifyRepairSafe("repair_failed", record.id, record.lastError ?? "fixer failed")
        this.cleanupFailure(record)
      }
    }
  }

  private cleanupFailure(record: RepairRecord): void {
    this.failures.delete(record.id)
  }

  /** Cancel all in-flight, scheduled and queued repairs and refuse further dispatch. */
  shutdown(): void {
    this.disposed = true
    if (this.persistenceTimer) {
      clearTimeout(this.persistenceTimer)
      this.persistenceTimer = undefined
    }
    for (const scheduledId of Array.from(this.scheduled)) {
      this.scheduled.delete(scheduledId)
      const record = this.records.get(scheduledId)
      if (record && !isTerminalRepairStatus(record.status)) {
        record.status = "CANCELLED"
        record.finalOutcome = "cancelled_shutdown"
        record.completedAt = this.now()
        this.save(record, { kind: "cancelled", detail: "cancelled during shutdown" })
        this.cleanupFailure(record)
      }
    }
    this.scheduled.clear()
    for (const queuedId of this.pending.splice(0, this.pending.length)) {
      const record = this.records.get(queuedId)
      if (record && !isTerminalRepairStatus(record.status)) {
        record.status = "CANCELLED"
        record.finalOutcome = "cancelled_shutdown"
        record.completedAt = this.now()
        this.save(record, { kind: "cancelled", detail: "cancelled during shutdown" })
        this.cleanupFailure(record)
      }
    }
    for (const [repairId, controller] of this.controllers) {
      try {
        controller.abort()
      } catch { /* ignore */ }
      const record = this.records.get(repairId)
      if (record && !isTerminalRepairStatus(record.status)) {
        record.status = "CANCELLED"
        record.finalOutcome = "cancelled_shutdown"
        record.completedAt = this.now()
        this.save(record, { kind: "cancelled", detail: "cancelled during shutdown" })
        this.cleanupFailure(record)
      }
    }
    this.controllers.clear()
  }

  /** Cancel one in-flight, scheduled or queued repair by id. */
  cancel(repairId: string): boolean {
    const controller = this.controllers.get(repairId)
    if (controller) {
      controller.abort()
      return true
    }
    const pendingIndex = this.pending.indexOf(repairId)
    if (pendingIndex >= 0) {
      this.pending.splice(pendingIndex, 1)
      const record = this.records.get(repairId)
      if (record && !isTerminalRepairStatus(record.status)) {
        record.status = "CANCELLED"
        record.finalOutcome = "cancelled"
        record.completedAt = this.now()
        this.save(record, { kind: "cancelled", detail: "cancelled before dispatch" })
        this.cleanupFailure(record)
      }
      return true
    }
    if (this.scheduled.delete(repairId)) {
      const record = this.records.get(repairId)
      if (record && !isTerminalRepairStatus(record.status)) {
        record.status = "CANCELLED"
        record.finalOutcome = "cancelled"
        record.completedAt = this.now()
        this.save(record, { kind: "cancelled", detail: "cancelled before dispatch" })
        this.cleanupFailure(record)
      }
      this.releaseSlot()
      return true
    }
    return false
  }

  status(): { enabled: boolean; active: number; pending: number; tracked: number; observerErrors: number; persistenceFailures: number } {
    if (this.enabled && !this.persistenceInitialised) {
      try { this.initPersistence() } catch { /* best-effort */ }
    }
    return {
      enabled: this.enabled,
      active: this.activeCount,
      pending: this.pending.length,
      tracked: this.records.size,
      observerErrors: this.observerErrors,
      persistenceFailures: this.persistence instanceof SafeRepairPersistence ? this.persistence.failures : 0,
    }
  }

  getRecord(repairId: string): RepairRecord | null {
    if (this.enabled && !this.persistenceInitialised && !this.records.has(repairId)) {
      try { this.initPersistence() } catch { /* best-effort */ }
    }
    try {
      return this.records.get(repairId) ?? this.persistence.getRecord(repairId)
    } catch {
      return this.records.get(repairId) ?? null
    }
  }

  listRecords(filter?: { status?: string; fingerprint?: string; engagementId?: string; limit?: number }): RepairRecord[] {
    if (this.enabled && !this.persistenceInitialised) {
      try { this.initPersistence() } catch { /* best-effort */ }
    }
    return this.persistence.listRecords(filter)
  }
}

let _coordinator: RepairCoordinator | null = null

/** Process-wide coordinator (lazily created on the first observed failure). */
export function getRepairCoordinator(): RepairCoordinator {
  if (!_coordinator) _coordinator = new RepairCoordinator()
  return _coordinator
}

/** Shut down and forget the process-wide coordinator if one was created. */
export function shutdownRepairCoordinator(): void {
  const coordinator = _coordinator
  if (!coordinator) return
  _coordinator = null
  try {
    coordinator.shutdown()
  } catch {
    // Best-effort during process exit.
  }
}

/** Test seam. */
export function resetRepairCoordinator(): void {
  _coordinator = null
}
