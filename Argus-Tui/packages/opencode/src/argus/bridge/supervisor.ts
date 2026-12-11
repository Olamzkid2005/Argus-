/**
 * Authoritative worker lifecycle supervisor.
 *
 * Before this module, worker lifecycle was split across three owners:
 *
 *   1. `WorkerSupervisor` (this file) held the restart *policy* — attempt
 *      counting, exponential backoff, degraded mode and the recovery cooldown.
 *   2. `WorkersBridge` (mcp-client.ts) held the process *mechanics* and two of
 *      the three restart *triggers* (child exit, failed health probe) plus its
 *      own single-flight guard and a fire-and-forget SIGKILL timer.
 *   3. `shared-worker.ts` kept a process-wide cache with its own registration,
 *      its own kill path and its own exit hook.
 *
 * That split is what produced the class of bug documented at length in
 * `handleChildExit`: two components racing to restart the same worker, where
 * the loser's kill landed on the winner's freshly spawned child.
 *
 * This file is now the only place that decides *whether* a worker restarts,
 * is shut down or is considered dead. It owns:
 *
 *   - registration (one live entry per key; duplicate registration throws)
 *   - lifecycle state per worker
 *   - restart policy (bounded attempts, backoff, degraded, cooldown recovery)
 *   - restart single-flight (a second request joins the first)
 *   - graceful shutdown with a bounded grace period, then forced termination
 *   - reaping verification (a worker that will not die is reported, never hidden)
 *   - cooperative cancellation (no timer or restart survives `cancel()`)
 *   - error propagation to an observer
 *
 * It deliberately does *not* own the process itself: spawning, signalling and
 * liveness are supplied as a `WorkerHandle` by the bridge that owns the child.
 * That keeps process isolation exactly as it was — one worker process per
 * bridge/engagement — while giving the lifecycle a single owner.
 *
 * Security: this module never authorises anything. It cannot grant, widen or
 * bypass an engagement policy, scope or approval decision, and it holds no
 * engagement state. Tool calls continue to pass through the existing Python
 * policy and scope enforcement.
 */

export type WorkerState =
  | "idle"
  | "starting"
  | "ready"
  | "restarting"
  | "degraded"
  | "stopping"
  | "stopped"
  | "failed"

/**
 * The mechanics a supervisor needs from whatever owns the real process.
 * Implementations must be cheap and must never throw on a already-dead process.
 */
export interface WorkerHandle {
  /** Stable identity. Two live workers may not share one. */
  readonly key: string
  /** Engagement this worker serves, for isolation assertions in tests. */
  readonly engagementId?: string
  /** Spawn the process. Must not resolve until the child exists. */
  spawn(): Promise<void>
  /** True while the process can still be signalled. */
  isAlive(): boolean
  /**
   * Ask the worker to stop and wait up to `graceMs`.
   * Resolves true when the process is gone, false when the grace expired.
   */
  terminate(graceMs: number): Promise<boolean>
  /** Last resort. Must not return before the process is gone or the attempt failed. */
  forceTerminate(): Promise<void>
}

export class DuplicateWorkerRegistration extends Error {
  constructor(key: string) {
    super(`Worker "${key}" is already registered and alive`)
    this.name = "DuplicateWorkerRegistration"
  }
}

export class WorkerShutdownError extends Error {
  constructor(key: string, reason: string) {
    super(`Worker "${key}" did not shut down cleanly: ${reason}`)
    this.name = "WorkerShutdownError"
  }
}

type Entry = {
  handle: WorkerHandle
  state: WorkerState
  /** Consecutive restart attempts since the last successful connect. */
  attempts: number
  /** Restart in flight for this key, shared by every caller. */
  restart?: Promise<void>
  /** Shutdown in flight for this key, shared by every caller. */
  shutdown?: Promise<void>
  /** Set when the last probe/exit was classified as an unexpected failure. */
  lastExitCode?: number | null
}

export interface SupervisorOptions {
  killChild: () => void
  connect: () => Promise<void>
  isHealthy: () => Promise<boolean>
}

export interface Snapshot {
  readonly key: string
  readonly state: WorkerState
  readonly engagementId?: string
  readonly attempts: number
  readonly degraded: boolean
  readonly alive: boolean
}

const DEFAULT_MAX_RESTARTS = 3
const DEFAULT_SHUTDOWN_GRACE_MS = 3_000
const DEFAULT_FORCE_WAIT_MS = 5_000

export class WorkerSupervisor {
  /** Registered workers, one live entry per key. */
  private readonly entries = new Map<string, Entry>()
  /** Degraded bookkeeping kept per key so two workers cannot share a verdict. */
  private readonly degradedKeys = new Set<string>()
  /** Pending recovery timers, per key, so `cancel()` can clear every one. */
  private readonly recoveryTimers = new Map<string, ReturnType<typeof setTimeout>>()

  private readonly maxRestarts: number
  private readonly degradedRecoveryCooldownMs: number
  private readonly shutdownGraceMs: number
  private readonly forceWaitMs: number

  /** Set by `cancel()`: no new restart, recovery or respawn may start. */
  private _cancelled = false
  /** Observer for lifecycle errors that no caller is awaiting. */
  private _onError?: (error: unknown, context: { key: string; phase: string }) => void
  /** Counts workers that refused to die; surfaced in `stats()` and never silenced. */
  private _unreaped = 0

  constructor(
    private callbacks: SupervisorOptions,
    private backoffMs: number = 1000,
    options?: { maxRestarts?: number; shutdownGraceMs?: number; forceWaitMs?: number },
  ) {
    this.maxRestarts = options?.maxRestarts ?? DEFAULT_MAX_RESTARTS
    this.shutdownGraceMs = options?.shutdownGraceMs ?? DEFAULT_SHUTDOWN_GRACE_MS
    this.forceWaitMs = options?.forceWaitMs ?? DEFAULT_FORCE_WAIT_MS
    this.degradedRecoveryCooldownMs = (() => {
      const raw = process.env.ARGUS_DEGRADED_RECOVERY_COOLDOWN_MS
      if (raw === undefined || raw === "") return 60_000
      const n = Number(raw)
      // A sub-second configured value is a test/debug override, not an invalid
      // production cooldown. Clamp it to a real timer-safe minimum instead of
      // discarding it and surprising callers with a 60s recovery delay.
      return Number.isFinite(n) && n >= 0 ? Math.max(1, n) : 60_000
    })()
  }

  // ---------------------------------------------------------------- registry

  /** Observe lifecycle errors the supervisor cannot attribute to a caller. */
  onError(handler: (error: unknown, context: { key: string; phase: string }) => void): void {
    this._onError = handler
  }

  /**
   * Register a worker. A key may only have one live worker: a second
   * registration for the same key while the first is alive throws rather than
   * silently replacing it (which is how two workers ended up owned by one
   * bridge). Dead entries are reaped first so ordinary restarts are not
   * mistaken for duplicates.
   */
  register(handle: WorkerHandle, options?: { replaceDead?: boolean }): void {
    const existing = this.entries.get(handle.key)
    if (existing) {
      // Liveness is the handle's answer, not a stale state label: a worker that
      // died without notifying (SIGKILL, OOM) is still labelled "ready".
      const alive =
        existing.handle.isAlive() || existing.state === "starting" || existing.state === "restarting"
      if (alive) throw new DuplicateWorkerRegistration(handle.key)
      // Dead but still registered: reap it unless the caller asked us not to.
      if (options?.replaceDead === false) throw new DuplicateWorkerRegistration(handle.key)
      this.entries.delete(handle.key)
    }
    this.entries.set(handle.key, { handle, state: "idle", attempts: 0 })
  }

  /** Register and immediately start, cleaning up a partially initialised process. */
  async start(key: string): Promise<void> {
    const entry = this.require(key)
    if (this._cancelled) throw new WorkerShutdownError(key, "supervisor cancelled")
    entry.state = "starting"
    try {
      await entry.handle.spawn()
      entry.state = "ready"
      entry.attempts = 0
    } catch (error) {
      // Partially initialised workers must not survive a failed start.
      entry.state = "failed"
      await this.forceStop(key).catch((cleanupError) => {
        this._onError?.(cleanupError, { key, phase: "startup-cleanup" })
      })
      entry.state = "failed"
      throw error
    }
  }

  /** Remove a worker from the registry. Idempotent. */
  unregister(key: string): void {
    this.clearRecovery(key)
    this.degradedKeys.delete(key)
    this.entries.delete(key)
  }

  has(key: string): boolean {
    return this.entries.has(key)
  }

  state(key: string): WorkerState | undefined {
    return this.entries.get(key)?.state
  }

  snapshot(): Snapshot[] {
    return [...this.entries.values()].map((entry) => ({
      key: entry.handle.key,
      state: entry.state,
      engagementId: entry.handle.engagementId,
      attempts: entry.attempts,
      degraded: this.degradedKeys.has(entry.handle.key),
      alive: entry.handle.isAlive(),
    }))
  }

  get size(): number {
    return this.entries.size
  }

  /** Cancellation, unreaped workers, and degraded keys — for tests and diagnostics. */
  stats(): { registered: number; cancelled: boolean; unreaped: number; degraded: string[] } {
    return {
      registered: this.entries.size,
      cancelled: this._cancelled,
      unreaped: this._unreaped,
      degraded: [...this.degradedKeys],
    }
  }

  // ------------------------------------------------------------ restart path

  /**
   * An unexpected exit. The only entry point the bridge uses for exit-driven
   * recovery, so attempts are counted in one place.
   */
  async notifyExit(key: string, code: number | null): Promise<void> {
    const entry = this.entries.get(key)
    if (!entry) return
    entry.lastExitCode = code
    if (this._cancelled) return
    if (entry.state === "stopping" || entry.state === "stopped") return
    await this.requestRestart(key)
  }

  /**
   * A health probe concluded the worker is dead (not merely busy). Callers
   * classify; the supervisor decides and counts.
   */
  async notifyUnhealthy(key: string): Promise<void> {
    if (this._cancelled) return
    const entry = this.entries.get(key)
    if (!entry || entry.state === "stopping" || entry.state === "stopped") return
    await this.requestRestart(key)
  }

  /**
   * Restart with single-flight semantics: concurrent requests for one key share
   * one attempt, so two triggers cannot kill each other's replacement worker.
   */
  async requestRestart(key: string): Promise<void> {
    const entry = this.entries.get(key)
    if (!entry) return
    if (entry.restart) return entry.restart
    entry.restart = this.restart(key, entry).finally(() => {
      const current = this.entries.get(key)
      if (current) current.restart = undefined
    })
    return entry.restart
  }

  private async restart(key: string, entry: Entry): Promise<void> {
    if (this._cancelled) return
    if (entry.attempts >= this.maxRestarts) {
      // Bounded: no unbounded restart loop. Degraded callers fall back to
      // cached data, and one cooldown recovery is scheduled below.
      this.enterDegraded(key)
      return
    }
    entry.attempts++
    entry.state = "restarting"
    this.callbacks.killChild()
    // Exponential backoff: base, base*2, base*4
    await new Promise((resolve) => setTimeout(resolve, this.backoffMs * Math.pow(2, entry.attempts - 1)))
    if (this._cancelled) return
    try {
      await this.callbacks.connect()
      entry.attempts = 0
      entry.state = "ready"
      // Master fix (479c6f3c / c77fe7bb): a successful reconnect supersedes any
      // already-scheduled degraded-mode recovery from an earlier failure
      // sequence, so a stale timer cannot fire after a healthy restart.
      this.cancelRecovery()
    } catch (error) {
      entry.state = "failed"
      // Attempts already incremented, so the next request uses the next tier.
      throw error
    }
  }

  private enterDegraded(key: string): void {
    if (this.degradedKeys.has(key)) return
    this.degradedKeys.add(key)
    const entry = this.entries.get(key)
    if (entry) entry.state = "degraded"
    this.scheduleRecovery(key)
  }

  /** One recovery timer per key; nothing survives `cancel()`. */
  private scheduleRecovery(key: string): void {
    if (this._cancelled) return
    if (this.recoveryTimers.has(key)) return
    const timer = setTimeout(() => {
      this.recoveryTimers.delete(key)
      if (this._cancelled) return
      if (!this.degradedKeys.has(key)) return
      this.attemptRecovery(key).catch(() => {
        if (this._cancelled) return
        this.scheduleRecovery(key)
      })
    }, this.degradedRecoveryCooldownMs)
    const handle = timer as unknown as { unref?: () => void }
    if (typeof handle.unref === "function") handle.unref()
    this.recoveryTimers.set(key, timer)
  }

  private async attemptRecovery(key: string): Promise<void> {
    if (this._cancelled) return
    this.callbacks.killChild()
    // Fixed delay: recovery is infrequent, so escalating backoff adds nothing.
    await new Promise((resolve) => setTimeout(resolve, 2_000))
    if (this._cancelled) return
    try {
      await this.callbacks.connect()
      const entry = this.entries.get(key)
      if (entry) {
        entry.attempts = 0
        entry.state = "ready"
      }
      this.degradedKeys.delete(key)
    } catch {
      throw new Error("recovery connect failed")
    }
  }

  // ----------------------------------------------------------- shutdown path

  /**
   * Shut a worker down. Idempotent and single-flight: every concurrent and
   * repeated caller awaits the same promise and sees the same outcome.
   */
  async shutdown(key: string): Promise<void> {
    const entry = this.entries.get(key)
    if (!entry) return
    if (entry.shutdown) return entry.shutdown
    entry.shutdown = this.doShutdown(key, entry).finally(() => {
      const current = this.entries.get(key)
      if (current) current.shutdown = undefined
    })
    return entry.shutdown
  }

  private async doShutdown(key: string, entry: Entry): Promise<void> {
    this.clearRecovery(key)
    this.degradedKeys.delete(key)
    const wasStopped = entry.state === "stopped"
    entry.state = "stopping"
    if (!wasStopped && entry.handle.isAlive()) {
      const exited = await entry.handle.terminate(this.shutdownGraceMs).catch(() => false)
      if (!exited) {
        await entry.handle.forceTerminate().catch((error) => {
          this._onError?.(error, { key, phase: "force-terminate" })
        })
        if (!(await this.waitForDeath(entry.handle, this.forceWaitMs))) {
          // Reported, never hidden: an unreaped worker is an orphan.
          this._unreaped++
          entry.state = "failed"
          throw new WorkerShutdownError(key, `still alive after ${this.forceWaitMs}ms`)
        }
      }
    } else if (entry.handle.isAlive()) {
      await entry.handle.forceTerminate().catch(() => {})
    }
    entry.state = "stopped"
  }

  /** Shut every registered worker down, in registration order. */
  async shutdownAll(): Promise<void> {
    const keys = [...this.entries.keys()]
    const results = await Promise.allSettled(keys.map((key) => this.shutdown(key)))
    const failures = results.filter((r): r is PromiseRejectedResult => r.status === "rejected")
    if (failures.length > 0) {
      this._onError?.(failures[0].reason, { key: "*", phase: "shutdown-all" })
    }
  }

  /**
   * Cooperative cancellation: no restart, recovery or respawn starts after this
   * call. In-flight awaits observe `_cancelled` before touching the process again.
   */
  cancel(): void {
    this._cancelled = true
    for (const key of [...this.recoveryTimers.keys()]) this.clearRecovery(key)
  }

  /** Lift a `cancel()`. A bridge reconnected after `disconnect()` needs this. */
  resume(): void {
    this._cancelled = false
  }

  private async forceStop(key: string): Promise<void> {
    const entry = this.entries.get(key)
    if (!entry) return
    if (!entry.handle.isAlive()) {
      entry.state = "stopped"
      return
    }
    await entry.handle.forceTerminate().catch(() => {})
    if (!(await this.waitForDeath(entry.handle, this.forceWaitMs))) {
      this._unreaped++
      throw new WorkerShutdownError(key, "did not exit during startup cleanup")
    }
    entry.state = "stopped"
  }

  private async waitForDeath(handle: WorkerHandle, timeoutMs: number): Promise<boolean> {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      if (!handle.isAlive()) return true
      await new Promise((resolve) => setTimeout(resolve, 25))
    }
    return !handle.isAlive()
  }

  // ------------------------------------------------------- legacy accessors

  /** Whether the default (single-worker bridge) is degraded. */
  get degraded(): boolean {
    return this.degradedKeys.has("default")
  }

  isHealthy(): Promise<boolean> {
    return this.callbacks.isHealthy()
  }

  /**
   * Legacy entry point kept for existing callers: performs one restart using
   * the same bounded policy as `requestRestart`, keyed to "default".
   */
  async restartWorker(): Promise<void> {
    const entry = this.entries.get("default")
    if (!entry) {
      // No handle registered: behave exactly as before, without registration.
      if (this._cancelled) return
      if (this.degradedKeys.size > 0) return
      return this.restartLegacy()
    }
    return this.requestRestart("default")
  }

  private legacyAttempts = 0

  private async restartLegacy(): Promise<void> {
    if (this.legacyAttempts >= this.maxRestarts) {
      if (!this.degradedKeys.has("default")) {
        this.degradedKeys.add("default")
        this.scheduleRecovery("default")
      }
      return
    }
    this.legacyAttempts++
    this.callbacks.killChild()
    await new Promise((resolve) => setTimeout(resolve, this.backoffMs * Math.pow(2, this.legacyAttempts - 1)))
    if (this._cancelled) return
    try {
      await this.callbacks.connect()
      this.legacyAttempts = 0
    } catch (error) {
      throw error
    }
  }

  resetAttempts(): void {
    this.legacyAttempts = 0
    this.degradedKeys.delete("default")
    const entry = this.entries.get("default")
    if (entry) entry.attempts = 0
    this.clearRecovery("default")
  }

  attemptsRemaining(): number {
    return this.maxRestarts - this.legacyAttempts
  }

  cancelRecovery(): void {
    this.clearRecovery("default")
  }

  private clearRecovery(key: string): void {
    const timer = this.recoveryTimers.get(key)
    if (timer !== undefined) {
      clearTimeout(timer)
      this.recoveryTimers.delete(key)
    }
  }

  private require(key: string): Entry {
    const entry = this.entries.get(key)
    if (!entry) throw new WorkerShutdownError(key, "not registered")
    return entry
  }
}
