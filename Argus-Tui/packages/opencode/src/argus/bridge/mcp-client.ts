import { spawn, ChildProcess } from "child_process"
import { createInterface } from "readline"
import { accessSync, constants } from "fs"
import { join } from "path"
import type { ToolDefinition, ToolResult, MCPError, DriftReport, CacheMode } from "./types"
import { LLMUnavailableError } from "./types"
import * as Log from "@opencode-ai/core/util/log"
import { WorkerSupervisor } from "./supervisor"
import { ToolListingCache, toolListingKey } from "./tool-listing-cache"
import { PROJECT_ROOT } from "../shared/path"
import { scopeEnvironment } from "../shared/target-validator"
import { workerFeatureEnvironment } from "../config/worker-env"
import { StderrLineSplitter, stderrLevel } from "../shared/stderr-lines"
import { browserProofPayload, type BrowserProof } from "../browser/proof"
import { parseVerificationResult } from "./verification-contract"

interface PendingRequest {
  resolve: (value: unknown) => void
  reject: (reason: unknown) => void
  timer: ReturnType<typeof setTimeout>
  method: string
  params?: unknown
  timeoutMs: number
  state: "queued" | "running"
  signal?: AbortSignal
  onAbort?: () => void
}

interface RPCRequest {
  jsonrpc: "2.0"
  id: string
  method: string
  params?: unknown
}

interface RPCResponse {
  jsonrpc: "2.0"
  id: string
  result?: unknown
  error?: MCPError
}

const LLM_STATUS = ["AVAILABLE", "DEGRADED", "UNAVAILABLE"] as const
type LLMStatus = (typeof LLM_STATUS)[number]

/**
 * Timeout for the `agent_*` RPCs. They are not plain tool dispatches: the
 * worker's engine does the thinking in them.
 *
 * `agent_init` has the engine choose the phase's tools, which is one LLM call
 * per planned tool, and `agent_next`/`agent_observe` can re-plan off a stuck or
 * failed tool. The 30s default cut `agent_init` off mid-planning and failed the
 * whole `llm_driven` phase — no tool choice was ever recorded for it. Measured
 * against the free gateway this run's demo uses, one planning call took 145s.
 *
 * Ten minutes is the same ceiling `callTool` gives a security tool, and it
 * clears the worker's own `ARGUS_PLAN_BUDGET_SECONDS` (90s) plus the slowest
 * call that budget can still be waiting on.
 */
/**
 * How long the client waits for an `agent_*` RPC.
 *
 * The worker bounds this work itself: `ARGUS_PLAN_BUDGET_SECONDS` (90s) caps the
 * whole planning loop and `ARGUS_PLAN_CALL_TIMEOUT_SECONDS` (20s) caps a single
 * LLM call, and it abandons a wedged call rather than joining it. Waiting ten
 * minutes for an answer the worker is designed to produce within 90 seconds
 * adds nothing but latency: in ENG-mx4emgog-27 a response that never arrived
 * cost 600s, then the retry cost another 600s.
 *
 * The deadline is therefore the worker's own budget plus a margin, overridable
 * with `ARGUS_AGENT_PLANNING_TIMEOUT_MS` when a deployment raises the worker's
 * budget.
 */
export function resolveAgentPlanningTimeoutMs(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env.ARGUS_AGENT_PLANNING_TIMEOUT_MS
  if (raw !== undefined && raw !== "") {
    const n = Number(raw)
    if (Number.isFinite(n) && n > 0) return n
  }
  const budget = Number(env.ARGUS_PLAN_BUDGET_SECONDS ?? 90)
  const seconds = Number.isFinite(budget) && budget > 0 ? budget : 90
  return seconds * 1000 + 60_000
}

/**
 * Timeout for the RPCs whose work is one long call to the worker's LLM — and
 * for the graph requests queued behind them.
 *
 * `phase_complete` asks the model what to do next with every finding so far,
 * and the worker's transport answers one request at a time, so a following
 * `get_attack_graph` waits for that call to finish. Both were being cut off at
 * the generic 30s while still working, logged as non-blocking, so runs quietly
 * continued without their output. Five minutes clears the slowest call measured
 * on the same free gateway (145s) with margin, without parking a genuinely
 * stuck request for the ten minutes a security tool is allowed.
 */
const ENGINE_ANALYSIS_TIMEOUT_MS = 300_000

/** Result of submitting a browser proof to the Python verification ledger. */
export interface VerificationRecordResult {
  persisted: boolean
  verification_result_id?: string
  proof_status?: string
  contract_id?: string
  contract_version?: string
  verifier_id?: string
  verifier_version?: string
  error?: string
}

/** Authoritative worker execution ledger for one engagement. */
export interface WorkerBudgetStatus {
  engagementId: string
  toolCalls: number
  executedTools: string[]
  identities: string[]
  sessions: number
}

/** Validate the worker ledger before it enters a checkpoint or report. */
export function normalizeWorkerBudgetStatus(input: unknown): WorkerBudgetStatus {
  const record = (input ?? {}) as Partial<Record<keyof WorkerBudgetStatus, unknown>>
  const isText = (value: unknown): value is string => typeof value === "string" && value.length > 0
  const engagementId = typeof record.engagementId === "string" ? record.engagementId : ""
  const toolCalls = typeof record.toolCalls === "number" ? record.toolCalls : Number.NaN
  const sessions = typeof record.sessions === "number" ? record.sessions : Number.NaN
  const executedTools = Array.isArray(record.executedTools) ? record.executedTools.filter(isText) : undefined
  const identities = Array.isArray(record.identities) ? record.identities.filter(isText) : undefined
  if (engagementId.length === 0 || !Number.isInteger(toolCalls) || toolCalls < 0 || executedTools === undefined || identities === undefined || !Number.isInteger(sessions) || sessions < 0) {
    throw new Error("Worker returned a malformed agent_budget ledger")
  }
  return {
    engagementId,
    toolCalls,
    executedTools: [...new Set(executedTools)].sort(),
    identities: [...new Set(identities)].sort(),
    sessions,
  }
}

/**
 * Resolve the interpreter used to spawn the Python worker.
 *
 * Order: `ARGUS_PYTHON` → the repo virtualenvs (`argus-workers/venv`, then
 * `argus-workers/.venv`) → bare `python3`.
 *
 * The venv matters for reproducibility: defaulting to bare `python3` means a
 * run depends on the worker's dependencies (psycopg2 included) happening to be
 * installed on the system interpreter, which is environmental luck rather than
 * a configuration. Checkout tooling creates either `venv` or `.venv`, so both
 * are accepted.
 */
export function resolveDefaultPython(): string {
  const explicit = process.env.ARGUS_PYTHON?.trim()
  if (explicit) return explicit

  const workers = join(PROJECT_ROOT, "argus-workers")
  const candidates = [
    join(workers, "venv", "bin", "python"),
    join(workers, "venv", "Scripts", "python.exe"),
    join(workers, ".venv", "bin", "python"),
    join(workers, ".venv", "Scripts", "python.exe"),
  ]
  for (const candidate of candidates) {
    try {
      accessSync(candidate, constants.X_OK)
      return candidate
    } catch {
      // try next candidate
    }
  }

  return "python3"
}

/** Registry key for this bridge's single worker. `default` keeps the legacy
 * `bridge.supervisor.degraded` contract used by the workflow runner. */
const WORKER_KEY = "default"
/** Bounded grace before a graceful stop escalates to SIGKILL. */
const WORKER_SIGTERM_GRACE_MS = 3_000

export class WorkersBridge {
  private process: ChildProcess | null = null
  private target: string | undefined
  /** Set when the worker exits before it ever answered — surfaced by waitForReady. */
  private startupExit?: { code: number | null; stderr: string }
  private rl: ReturnType<typeof createInterface> | null = null
  private pending = new Map<string, PendingRequest>()
  /** FIFO of queued request ids; the worker executes one request at a time. */
  private dispatchQueue: string[] = []
  private runningRequestId: string | null = null
  private requestId = 0
  public supervisor: WorkerSupervisor
  private toolsCache: ToolDefinition[] = []     // Registry tools (set by setRegistryTools)
  private _mcpToolsCache: ToolDefinition[] = []  // Last MCP listing (for drift/fallback)
  private _toolsEverFetched = false
  /**
   * Bounded `list_tools` cache. Entries are keyed by server identity, config
   * fingerprint, engagement scope and connection generation, so a restart or a
   * different engagement can never be served another connection's listing.
   * It holds listing metadata only: never an authorization decision. A hit is
   * used to *reject* a tool that is no longer listed, never to approve one.
   */
  private readonly _toolListingCache = new ToolListingCache<ToolDefinition>()
  /** Bumped on every spawn and teardown; part of the cache key. */
  private _connectionGeneration = 0
  /** Engagement scope for this bridge's listings. */
  private readonly _engagementScope: string
  /**
   * Set when the worker answered that a tool is unknown: the listing it was
   * resolved against is out of date, so the next invocation must refresh it
   * before relying on it. Cleared only by a successful refresh.
   */
  private _listingRefreshRequired = false
  /** True when the last listing access fell back to an older listing. */
  private _lastListingStale = false
  /** Last listing failure, for diagnostics. */
  private _lastListingError?: string
  private _llmStatus: LLMStatus = "AVAILABLE"
  private statusListeners: Array<(status: string) => void> = []

  /** Phase 4.2.2: Cache of recent tool results used when the worker is in degraded mode.
   *  Keyed by tool name, stores the last successful result so non-critical operations
   *  can return cached data instead of failing when the MCP worker is unavailable.
   *  Each entry tracks hit count to prevent stale data from being served
   *  indefinitely (blocker 7). */
  private degradedToolCache = new Map<string, {
    result: ToolResult
    timestamp: number
    /** Number of times this cached result has been served. Reset on each fresh cache write. */
    hitCount: number
  }>()
  /** Max age for cached results in degraded mode (5 minutes by default, configurable via ARGUS_DEGRADED_CACHE_TTL_MS). */
  private static get DEGRADED_CACHE_TTL_MS(): number {
    const raw = process.env.ARGUS_DEGRADED_CACHE_TTL_MS
    if (raw === undefined || raw === "") return 5 * 60 * 1000
    const n = Number(raw)
    return Number.isFinite(n) && n > 0 ? n : 5 * 60 * 1000
  }
  /** Max cache hits before a cached result transitions to stale (default 3). */
  private static readonly DEGRADED_CACHE_MAX_HITS = 3

  private pendingCount = 0
  private readonly maxPending: number
  /** How long a request may wait for the worker before it starts executing. */
  private readonly queueTimeoutMs: number = (() => {
    const raw = process.env.ARGUS_MCP_QUEUE_TIMEOUT_MS
    if (raw === undefined || raw === "") return 60_000
    const n = Number(raw)
    return Number.isFinite(n) && n > 0 ? n : 60_000
  })()

  // Circuit breaker state (Gap 9.2: must track failures across calls)
  private circuitFailures = 0
  private readonly circuitThreshold: number = (() => {
    const raw = process.env.ARGUS_LLM_CIRCUIT_THRESHOLD
    // Must equal Python's max_retries + 1 (default: max_retries=2 → threshold=3)
    if (raw === undefined || raw === "") return 3
    const n = Number(raw)
    return Number.isFinite(n) && n > 0 ? n : 3
  })()
  private circuitOpenUntil = 0
  private readonly circuitCooldown: number = (() => {
    const raw = process.env.ARGUS_LLM_CIRCUIT_COOLDOWN_MS
    // Aligned with Python _circuit_cooldown=30s (default)
    if (raw === undefined || raw === "") return 30_000
    const n = Number(raw)
    return Number.isFinite(n) && n > 0 ? n : 30_000
  })()
  private readonly llmToolNames = new Set(["finding_verifier", "llm_detector", "llm_payload_generator"])

  // Signal forwarding state
  private signalHandlers: Array<{ signal: NodeJS.Signals; handler: () => void }> = []
  private forwardingEnabled = false
  /** Flag to prevent restart races when disconnect is intentional */
  private _disconnecting = false
  /** Periodic health probe interval handle (blocker 15). */
  private _healthProbeTimer: ReturnType<typeof setInterval> | null = null
  /** Default health probe interval in ms (30s). */
  private static readonly HEALTH_PROBE_INTERVAL_MS = 30_000
  /** Consecutive failed probes required before a restart is justified. */
  private static readonly HEALTH_PROBE_FAILURE_THRESHOLD = 3
  /** Failed probes in a row; reset by any successful probe. */
  private _consecutiveProbeFailures = 0
  /**
   * What the worker is doing, as observed from this side.
   *
   * `pendingCount` answered "is the client waiting?", which is not the same
   * question: a worker can be busy on work nobody is blocked on (serialising a
   * response, persisting findings) and look idle. This state distinguishes
   * alive / busy / idle / unresponsive independently, and `lastOutputAt` is the
   * evidence behind it — any line the worker writes proves it is alive, whoever
   * is (or is not) waiting for it.
   */
  private _activity: "stopped" | "starting" | "idle" | "busy" = "stopped"
  /** RPC in flight, for the "busy" reason (does not include worker-internal work). */
  private _activeOperation: string | null = null
  /** Last time the worker wrote anything at all, in ms since epoch. */
  private _lastWorkerOutputAt = 0
  /** Last time the worker answered a health probe. */
  private _lastHeartbeatAt = 0
  /** Probes currently awaiting an answer (excluded from the busy check). */
  private _probesInFlight = 0

  constructor(
    private workersPath: string,
    private pythonPath: string = resolveDefaultPython(),
    options?: { maxPending?: number; target?: string; engagementId?: string },
  ) {
    this.maxPending = options?.maxPending ?? 10
    this.target = options?.target
    // Tool listings are engagement-scoped by default: two workers serving
    // different engagements never share a cached capability set. The explicit
    // engagement id wins; otherwise the target is the scope this worker serves.
    this._engagementScope = options?.engagementId ?? options?.target ?? "default"
    this.supervisor = new WorkerSupervisor({
      killChild: () => this.killChild(),
      // Raw connect: the supervisor's own restart path must not re-enter
      // `connect()` (which starts the supervisor again) or a restart would
      // recurse through the state machine.
      connect: () => this.connectRaw(),
      isHealthy: () => this.isHealthy(),
    })
    // Register the mechanics the supervisor drives. The supervisor owns the
    // lifecycle; this class keeps only the process handle. Process isolation is
    // unchanged: one bridge still owns exactly one worker process.
    this.supervisor.register({
      key: WORKER_KEY,
      spawn: () => this.connectRaw(),
      isAlive: () => this.workerAlive(),
      terminate: (graceMs: number) => this.terminateWorker(graceMs),
      forceTerminate: async () => {
        this.killChildNow("SIGKILL")
      },
    })
  }

  private validatePaths(): void {
    const VALID_PYTHON = new Set(["python3", "python", "python3.12"])
    // ARGUS_PYTHON (and the default venv path) may be an absolute executable;
    // those are validated by the accessSync check below.
    if (!VALID_PYTHON.has(this.pythonPath)) {
      try {
        accessSync(this.pythonPath, constants.X_OK)
      } catch {
        throw new Error(
          `Invalid pythonPath: "${this.pythonPath}" is not "python3", "python", or a resolvable executable`
        )
      }
    }
    if (!this.workersPath.endsWith("mcp_server.py")) {
      throw new Error(
        `Invalid workersPath: "${this.workersPath}" must end with "mcp_server.py"`
      )
    }
    try {
      accessSync(this.workersPath, constants.R_OK)
    } catch {
      throw new Error(
        `Invalid workersPath: "${this.workersPath}" does not exist or is not readable`
      )
    }
  }

  /** Register signal forwarding from parent to child process */
  enableSignalForwarding(): void {
    if (this.forwardingEnabled) return
    this.forwardingEnabled = true

    const forward = (signal: NodeJS.Signals) => {
      if (this.process && !this.process.killed) {
        try {
          this.process.kill(signal)
        } catch { /* process may already be dead */ }
      }
      // Don't prevent default — let the signal propagate
    }

    for (const signal of ["SIGTERM", "SIGINT"] as NodeJS.Signals[]) {
      const handler = () => forward(signal)
      process.on(signal, handler)
      this.signalHandlers.push({ signal, handler })
    }
  }

  /** Remove signal forwarding handlers */
  private disableSignalForwarding(): void {
    for (const { signal, handler } of this.signalHandlers) {
      process.removeListener(signal, handler)
    }
    this.signalHandlers = []
    this.forwardingEnabled = false
  }

  on(event: "llm-status-changed", handler: (status: string) => void): void {
    if (event === "llm-status-changed") {
      this.statusListeners.push(handler)
    }
  }

  llmStatus(): LLMStatus {
    return this._llmStatus
  }

  private setLLMStatus(status: LLMStatus): void {
    this._llmStatus = status
    for (const handler of this.statusListeners) {
      handler(status)
    }
  }

  async connect(): Promise<void> {
    this.validatePaths()
    // A bridge may be reconnected after `disconnect()` cancelled it.
    this.supervisor.resume()
    // Delegated so a failed start cleans up any partially spawned process and
    // so the lifecycle state is owned in one place.
    await this.supervisor.start(WORKER_KEY)
  }

  /** Spawn and wire the process. Mechanics only — no lifecycle decisions. */
  private async connectRaw(): Promise<void> {
    this.cleanup()
    // New process, new connection: any listing fetched before this point
    // belongs to a worker that no longer exists.
    this._connectionGeneration++
    await this.spawnChild()
    this.enableSignalForwarding()
    this._startHealthProbes()
  }

  private cleanup(): void {
    this._stopHealthProbes()
    this.supervisor.cancelRecovery()
    this.disableSignalForwarding()
    if (this.rl) {
      this.rl.removeAllListeners()
      this.rl.close()
      this.rl = null
    }
    if (this.process) {
      this.process.removeAllListeners()
    }
    for (const pending of this.pending.values()) {
      clearTimeout(pending.timer)
      if (pending.signal && pending.onAbort) {
        pending.signal.removeEventListener("abort", pending.onAbort)
      }
    }
    this.pending.clear()
    this.dispatchQueue = []
    this.runningRequestId = null
    this.pendingCount = 0
    this._activeOperation = null
    this.process = null
  }

  private async spawnChild(): Promise<void> {
    // Hold the child in a local for this spawn: the exit handler must know
    // which worker it belongs to, because a restart may have replaced it in
    // `this.process` before the exit event is delivered.
    const child = spawn(this.pythonPath, [this.workersPath], {
      stdio: ["pipe", "pipe", "pipe"],
      // Anchor the worker to the project root so it can resolve config files
      // and tool definitions relative to a known location regardless of where
      // the parent process was launched from.
      cwd: PROJECT_ROOT,
      // The worker enforces the engagement scope itself, and an engagement
      // created here lives in this process's SQLite store rather than the
      // worker's table. Forward the operator's allowlist so a correctly scoped
      // run is not rejected tool-by-tool with "no authorized_scope configured".
      // Feature toggles saved from /config (e.g. SPEC self-learning) are
      // resolved to the worker's own ARGUS_FF_* variables here so the spawn
      // honours the file even when the parent shell exported a different value.
      env: { ...process.env, ...scopeEnvironment(this.target), ...workerFeatureEnvironment() },
    })
    this.process = child
    Log.Default.info("worker started", { pid: child.pid, python: this.pythonPath, target: this.target })
    // The worker imports the whole tool stack before it answers anything; a
    // probe during that window says "starting", never "dead".
    this._activity = "starting"

    this.rl = createInterface({
      input: child.stdout!,
    })

    // The worker may die at any moment (missing Python deps on CI, crash,
    // OOM). Writes to its closed stdin pipe emit an EPIPE 'error' event on
    // the Writable stream; without a handler bun raises it as an uncaught
    // exception that takes down the whole process. Swallow it — pending
    // requests are rejected by the process 'exit' handler instead.
    child.stdin?.on("error", (err: Error) => {
      if ((err as NodeJS.ErrnoException).code === "EPIPE") {
        // Expected when the worker exits — pending RPCs get rejected on exit.
        return
      }
      console.warn(`[MCP] stdin error: ${err.message}`)
    })

    let malformedLineCount = 0
    this.rl.on("line", (line: string) => {
      // Any output is proof of life, independent of who is waiting for it.
      if (line.trim().length > 0) this._lastWorkerOutputAt = Date.now()
      try {
        const response: RPCResponse = JSON.parse(line)
        const pending = this.pending.get(response.id)
        if (pending) {
          clearTimeout(pending.timer)
          this.pending.delete(response.id)
          if (pending.signal && pending.onAbort) {
            pending.signal.removeEventListener("abort", pending.onAbort)
          }
          this.finishPendingRequest(response.id)
          if (response.error) {
            const err = new Error(response.error.message) as Error & { code?: number; data?: unknown }
            err.code = response.error.code
            err.data = response.error.data
            pending.reject(err)
          } else {
            pending.resolve(response.result)
          }
        } else {
          // Late response for a timed-out/cancelled request: discard safely.
          Log.Default.debug("mcp", { lateResponseId: response.id })
        }
      } catch {
        malformedLineCount++
        if (malformedLineCount <= 5) {
          console.warn(`[MCP] Skipped malformed JSON line #${malformedLineCount} (first 200 chars): ${line.slice(0, 200)}`)
        }
      }
    })

    const stderrBuffer: string[] = []
    // The assessment engine is a Python child: planner decisions, approval
    // gates, tool traces and tracebacks all come out of its stderr. This used
    // to be buffered and printed only if the worker died, so a healthy run left
    // nothing behind. Stream it into the log as it arrives, and keep the tail
    // for the exit message.
    const stderrSplitter = new StderrLineSplitter()
    const logStderr = (line: string) => {
      const level = stderrLevel(line)
      if (level === "error") Log.Default.error("worker", { stream: "stderr", line })
      else if (level === "warn") Log.Default.warn("worker", { stream: "stderr", line })
      else Log.Default.info("worker", { stream: "stderr", line })
    }
    child.stderr?.on("data", (data: Buffer) => {
      const text = data.toString()
      stderrBuffer.push(text)
      if (stderrBuffer.length > 400) stderrBuffer.splice(0, stderrBuffer.length - 400)
      // Chunks split lines and can split a UTF-8 character; the splitter keeps
      // the partial line and only returns lines once their newline arrives.
      for (const line of stderrSplitter.push(data)) logStderr(line)
    })

    // The child process's `exit` can arrive before its stdio closes, so a final
    // stderr chunk may still be in flight. Flush the unterminated tail when the
    // stream itself ends, not when the process does.
    const flushStderr = () => {
      for (const line of stderrSplitter.flush()) logStderr(line)
    }
    child.stderr?.on("end", flushStderr)
    child.stderr?.on("close", flushStderr)

    child.on("exit", (code, signal) => {
      Log.Default.info("worker exited", { pid: child.pid, code, signal })
      this.handleChildExit(child, code, stderrBuffer)
    })

    await this.waitForReady()
    await this.getTools()
    // A worker that just answered ``ping`` and listed its tools is healthy by
    // definition; a stale failure streak from the previous worker must not
    // count toward the next restart decision.
    this._consecutiveProbeFailures = 0
    this._activity = "idle"
    this._lastHeartbeatAt = Date.now()
    this._lastWorkerOutputAt = Date.now()
  }

  /**
   * Handle a worker exiting.
   *
   * The exit event is bound to the child that produced it, because a restart
   * replaces `this.process` before the old worker's exit is delivered. Acting on
   * a stale exit is what used to kill the replacement worker: `this.rl` was by
   * then the new worker's reader (so it was detached and the worker looked
   * "unresponsive"), pending calls to the new worker were rejected, and the
   * exit-triggered restart called killChild() — which acts on `this.process`,
   * i.e. the fresh worker. Every subsequent tool call then failed with
   * "Process not running" and the assessment finished with zero findings.
   */
  private handleChildExit(child: ChildProcess, code: number | null, stderrBuffer: string[]): void {
    if (!this._toolsEverFetched) {
      this.startupExit = { code, stderr: stderrBuffer.join("") }
    }
    if (this.process !== child) return

    // Reject all pending and queued requests — process is gone.
    for (const [id, pending] of this.pending) {
      clearTimeout(pending.timer)
      if (pending.signal && pending.onAbort) {
        pending.signal.removeEventListener("abort", pending.onAbort)
      }
      pending.reject(new Error(`Process exited with code ${code}`))
      this.pending.delete(id)
    }
    this.dispatchQueue = []
    this.runningRequestId = null
    this.pendingCount = 0
    this._activeOperation = null
    this._activity = "stopped"
    this.rl?.removeAllListeners()
    this.rl?.close()
    child.stderr?.removeAllListeners()
    // Stop tracking the dead child so killChild() cannot act on it and a
    // later exit check sees "no worker", not "this worker".
    this.process = null
    if (stderrBuffer.length > 0 && !this._disconnecting) {
      console.error(`[MCP Worker stderr]:\n${stderrBuffer.join("")}`)
    }
    // F-15: an unexpected exit is unhealthy even when the exit code is zero.
    // Restart in every unexpected case; skip only an intentional shutdown.
    if (!this._disconnecting) {
      console.warn(`[MCP] Worker exited unexpectedly with code ${code} — setting UNAVAILABLE`)
      this.setLLMStatus("UNAVAILABLE")
      // One recovery entry point: the supervisor counts attempts, bounds them
      // and never starts a second restart for this worker.
      this.supervisor.notifyExit(WORKER_KEY, code).catch((err) => {
        console.error(`[MCP] Worker restart failed after exit code ${code}:`, err)
      })
    }
  }

  /**
   * Fire-and-forget stop, kept for callers that cannot await (the process
   * `exit` hook in shared-worker.ts). The *decision* to stop belongs to the
   * supervisor; this is only the mechanism it drives.
   */
  killChild(): void {
    void this.terminateWorker(WORKER_SIGTERM_GRACE_MS).then((exited) => {
      if (!exited) this.killChildNow("SIGKILL")
    })
  }

  /**
   * Signal the worker's whole process group, falling back to the child alone.
   * Group kill keeps grandchildren (nuclei, nmap, sqlmap) from being orphaned.
   */
  private signalWorker(signal: NodeJS.Signals): void {
    const proc = this.process
    if (!proc || proc.pid === undefined || proc.exitCode !== null || proc.killed) return
    try {
      process.kill(-proc.pid, signal)
    } catch {
      try {
        proc.kill(signal)
      } catch {
        // already gone
      }
    }
  }

  /** Forced termination, used only after the graceful grace period expires. */
  killChildNow(signal: NodeJS.Signals = "SIGKILL"): void {
    this.signalWorker(signal)
  }

  /** True while the spawned worker can still be signalled. */
  private workerAlive(): boolean {
    return this.process !== null && this.process.exitCode === null && !this.process.killed
  }

  /** Graceful stop: SIGTERM, then wait up to `graceMs` for the worker to exit. */
  private async terminateWorker(graceMs: number): Promise<boolean> {
    if (!this.workerAlive()) return true
    const proc = this.process
    this.signalWorker("SIGTERM")
    const deadline = Date.now() + Math.max(0, graceMs)
    while (Date.now() < deadline) {
      if (this.process !== proc || !this.workerAlive()) return true
      await new Promise((resolve) => setTimeout(resolve, 25))
    }
    return !this.workerAlive()
  }

  /** Ask the supervisor to restart the worker (single-flight lives there now). */
  async restartWorker(): Promise<void> {
    await this.supervisor.notifyUnhealthy(WORKER_KEY)
  }

  async isHealthy(timeoutMs?: number): Promise<boolean> {
    try {
      const result = await this.sendRequest("ping", {}, timeoutMs)
      // The Python worker answers `ping` with {"pong": true, "timestamp": ...}
      // (mcp_transport.create_ping_handler), which MCPTransport._process_request
      // wraps as the JSON-RPC `result`. Older/alternative transports answer with
      // the bare string "pong". Accept both — requiring only the string made
      // every readiness check fail, so spawnChild() always timed out and no tool
      // could ever execute.
      if (result === "pong") return true
      return (
        typeof result === "object" &&
        result !== null &&
        (result as { pong?: unknown }).pong === true
      )
    } catch {
      return false
    }
  }

  private async waitForReady(timeoutMs?: number): Promise<void> {
    // The worker imports the whole tool stack and probes every tool's version
    // before it answers, which takes tens of seconds on a loaded machine — 10s
    // was tight enough that engagements failed with "worker failed to become
    // ready" while the worker was still starting up perfectly well.
    const defaultTimeout = 45000
    const effectiveTimeout = timeoutMs ?? (() => {
      const raw = process.env.ARGUS_MCP_READY_TIMEOUT_MS
      if (raw === undefined || raw === "") return defaultTimeout
      const n = Number(raw)
      return Number.isFinite(n) && n > 0 ? n : defaultTimeout
    })()
    const start = Date.now()
    let delay = 200
    while (Date.now() - start < effectiveTimeout) {
      if (await this.isHealthy()) return
      // A worker that already exited will never answer. Waiting out the whole
      // budget hides the reason (a missing module, a bad import) behind
      // "failed to become ready", so fail now and say what the worker said.
      const crash = this.startupExit
      if (crash) {
        this.startupExit = undefined
        const answer = crash.stderr.trim().split("\n").slice(-6).join("\n")
        throw new Error(
          `MCP worker exited (code ${crash.code}) during startup` +
            (answer ? `:\n${answer}` : ""),
        )
      }
      await new Promise((r) => setTimeout(r, delay))
      delay = Math.min(delay * 2, 1600)
    }
    throw new Error(`MCP worker failed to become ready after ${effectiveTimeout}ms`)
  }

  /** Periodic health probe — returns true if worker is responsive. */
  async probeHealth(): Promise<boolean> {
    this._probesInFlight++
    try {
      return await this.isHealthy(WorkersBridge.HEALTH_PROBE_TIMEOUT_MS)
    } catch {
      return false
    } finally {
      this._probesInFlight--
    }
  }

  /** Probe ping timeout.
   *
   * The worker is a single-threaded in-process server: a `ping` waits behind
   * whatever it is already doing, including serialising a phase's findings.
   * Measured on the recon phase of ENG-mx4emgog-27: one tool result carried
   * 27,132 findings as a 4.66 MB JSON line (TypeScript parse 37ms, merge 53ms),
   * so the client is not the slow side — the worker can legitimately be busy
   * for seconds while it writes that response. A 5s ping then reads as death:
   * it killed a worker that was alive and served requests for another 70
   * minutes. The probe must outlast real work, and a single miss must never
   * restart anything. */
  private static readonly HEALTH_PROBE_TIMEOUT_MS = 30_000

  /**
   * Whether a failed probe justifies restarting the worker.
   *
   * A busy worker is not a dead worker: the worker executes tools in-process,
   * one request at a time, so a long scan (nikto and nuclei run for minutes)
   * blocks its `ping` until the scan returns. Restarting on that timeout used to
   * SIGTERM the worker mid-scan — the in-flight call came back as "Process
   * exited with code null" and every later tool failed with "Process not
   * running". A worker that actually died is handled by its exit event, which
   * restarts it regardless of this probe.
   */
  /**
   * A snapshot of worker activity for logs, diagnostics and the restart policy.
   *
   * `state` is `unresponsive` only when repeated probes failed *and* the worker
   * has produced no output for longer than the probe timeout — being busy is not
   * being dead, and neither is being quiet while our own call is in flight.
   */
  activityState(): {
    state: "stopped" | "starting" | "idle" | "busy" | "unresponsive"
    activeOperation: string | null
    lastOutputAt: number
    lastHeartbeatAt: number
    pending: number
    failedProbes: number
  } {
    const stalled = this._consecutiveProbeFailures >= WorkersBridge.HEALTH_PROBE_FAILURE_THRESHOLD
    const silentFor = Date.now() - this._lastWorkerOutputAt
    const state =
      this.process === null
        ? "stopped"
        : this._activity === "starting"
          ? "starting"
          : this.pendingCount > 0 || this._activeOperation !== null
            ? "busy"
            : stalled && silentFor > WorkersBridge.HEALTH_PROBE_TIMEOUT_MS
              ? "unresponsive"
              : "idle"
    return {
      state,
      activeOperation: this._activeOperation,
      lastOutputAt: this._lastWorkerOutputAt,
      lastHeartbeatAt: this._lastHeartbeatAt,
      pending: this.pendingCount,
      failedProbes: this._consecutiveProbeFailures,
    }
  }

  private shouldRestartAfterFailedProbe(): boolean {
    if (this._disconnecting) return false
    // Supervisor is handling recovery autonomously via _scheduleRecovery after
    // the degraded cooldown — no need to trigger restarts from here.
    if (this.supervisor.degraded) return false
    // Busy: a real call of ours is in flight. A queued ping proves nothing
    // about health while the worker is working — but the probe's own request
    // must not count, or it can never conclude anything.
    if (this._activeOperation !== null) return false
    if (this.pendingCount - this._probesInFlight > 0) return false
    // Alive: the worker produced output within the probe window. A worker that
    // is talking is not a worker to kill, even if our pings are backing up
    // behind its work.
    if (Date.now() - this._lastWorkerOutputAt < WorkersBridge.HEALTH_PROBE_TIMEOUT_MS) return false
    // One slow ping is not a dead worker. Require a sustained outage — three
    // consecutive misses, each up to HEALTH_PROBE_TIMEOUT_MS long — before
    // killing a worker that may simply be finishing a large response.
    if (this._consecutiveProbeFailures < WorkersBridge.HEALTH_PROBE_FAILURE_THRESHOLD) return false
    return true
  }

  /** Start periodic health probes every 30s while connected (blocker 15).
   *  If probeHealth() returns false, logs a warning and kicks off worker
   *  restart via the supervisor, unless the worker is busy or already
   *  degraded. Uses unref() so the timer doesn't keep the process alive. */
  private _startHealthProbes(): void {
    this._stopHealthProbes()
    this._healthProbeTimer = setInterval(async () => {
      const healthy = await this.probeHealth()
      if (healthy) {
        this._consecutiveProbeFailures = 0
        this._lastHeartbeatAt = Date.now()
        return
      }
      this._consecutiveProbeFailures++
      if (!this.shouldRestartAfterFailedProbe()) {
        const activity = this.activityState()
        if (this._consecutiveProbeFailures === WorkersBridge.HEALTH_PROBE_FAILURE_THRESHOLD) {
          console.warn(
            `[MCP] Health probe missed ${this._consecutiveProbeFailures}x — worker still ${activity.state}` +
              (activity.activeOperation ? ` (${activity.activeOperation})` : "") +
              `, last output ${Math.round((Date.now() - activity.lastOutputAt) / 1000)}s ago; not restarting`,
          )
        }
        return
      }
      console.warn(
        `[MCP] Health probe failed ${this._consecutiveProbeFailures}x in a row and the worker has been silent for ` +
          `${Math.round((Date.now() - this._lastWorkerOutputAt) / 1000)}s — restarting`,
      )
      this.setLLMStatus("UNAVAILABLE")
      this.supervisor.notifyUnhealthy(WORKER_KEY).catch((err) => {
        console.error(`[MCP] Worker restart from health probe failed:`, err)
      })
    }, WorkersBridge.HEALTH_PROBE_INTERVAL_MS)
    this._healthProbeTimer.unref()
  }

  private _stopHealthProbes(): void {
    if (this._healthProbeTimer !== null) {
      clearInterval(this._healthProbeTimer)
      this._healthProbeTimer = null
    }
  }

  /** Decrement the in-flight count and start the next queued request. */
  private finishPendingRequest(id: string): void {
    this.pendingCount = Math.max(0, this.pendingCount - 1)
    if (this.runningRequestId === id) {
      this.runningRequestId = null
    }
    if (this.pendingCount === 0) this._activeOperation = null
    this.dispatchNextQueued()
  }

  /** Reject and remove one request (queued or running). */
  private rejectPendingRequest(id: string, error: Error): void {
    const pending = this.pending.get(id)
    if (!pending) return
    clearTimeout(pending.timer)
    if (pending.signal && pending.onAbort) {
      pending.signal.removeEventListener("abort", pending.onAbort)
    }
    this.pending.delete(id)
    this.dispatchQueue = this.dispatchQueue.filter((queuedId) => queuedId !== id)
    this.finishPendingRequest(id)
    pending.reject(error)
  }

  private canDispatchToWorker(): boolean {
    return !!this.process && this.process.exitCode === null && !this.process.killed
  }

  /** Send the oldest queued request when the worker is free (capacity = 1). */
  private dispatchNextQueued(): void {
    if (this.runningRequestId !== null) return
    while (this.dispatchQueue.length > 0) {
      const id = this.dispatchQueue.shift()!
      const pending = this.pending.get(id)
      if (!pending || pending.state !== "queued") continue
      if (!this.canDispatchToWorker()) {
        this.rejectPendingRequest(id, new Error("Process not running"))
        continue
      }
      clearTimeout(pending.timer)
      pending.state = "running"
      this.runningRequestId = id
      if (pending.method !== "ping") this._activeOperation = pending.method
      // F-12: the execution deadline starts only now, when the worker starts
      // the request — queued wait has its own deadline below.
      pending.timer = setTimeout(() => {
        const err = new Error(`Request ${pending.method} timed out after ${pending.timeoutMs}ms`)
        ;(err as any).code = "EXECUTION_TIMEOUT"
        this.rejectPendingRequest(id, err)
      }, pending.timeoutMs)
      const request: RPCRequest = {
        jsonrpc: "2.0",
        id,
        method: pending.method,
        params: pending.params,
      }
      try {
        this.process!.stdin!.write(JSON.stringify(request) + "\n")
      } catch (err) {
        this.rejectPendingRequest(
          id,
          new Error(`Failed to write to process stdin: ${err}`),
        )
      }
      return
    }
  }

  private async sendRequest(
    method: string,
    params?: unknown,
    timeoutMs = 30000,
    signal?: AbortSignal,
  ): Promise<unknown> {
    if (this.pendingCount >= this.maxPending) {
      throw new Error(`Too many pending requests (max ${this.maxPending})`)
    }
    if (!this.canDispatchToWorker()) {
      throw new Error("Process not running")
    }
    if (signal?.aborted) {
      const error = new Error(`Request ${method} cancelled`) as Error & { code?: string }
      error.code = "CANCELLED"
      throw error
    }
    this.pendingCount++
    // A health probe is our own liveness question, not evidence that the worker
    // is doing work: counting it as "busy" made every probe evaluate its own
    // in-flight request and conclude the worker was occupied (observed live:
    // "worker still busy (ping)"), so the busy check could never clear.
    if (method !== "ping") this._activeOperation = method

    const id = String(++this.requestId)
    try {
      return await new Promise((resolve, reject) => {
        const pending: PendingRequest = {
          resolve,
          reject,
          // Replaced by the execution deadline once dispatch begins.
          timer: setTimeout(() => undefined, 0),
          method,
          params,
          timeoutMs,
          state: "queued",
          signal,
        }
        clearTimeout(pending.timer)
        const onAbort = () => {
          const error = new Error(`Request ${method} cancelled`) as Error & { code?: string }
          error.code = "CANCELLED"
          // Notify the worker so it can stop work for this id, without naming
          // any other request (one cancellation never cancels unrelated calls).
          if (this.canDispatchToWorker()) {
            try {
              this.process!.stdin!.write(
                JSON.stringify({
                  jsonrpc: "2.0",
                  method: "notifications/cancelled",
                  params: { requestId: id },
                }) + "\n",
              )
            } catch {
              // process likely closing; local cleanup still runs
            }
          }
          this.rejectPendingRequest(id, error)
        }
        pending.onAbort = onAbort
        if (signal) {
          signal.addEventListener("abort", onAbort, { once: true })
        }
        // Queue deadline is separate from the execution deadline. If the
        // request cannot start before this, it fails with a queue timeout.
        pending.timer = setTimeout(() => {
          const error = new Error(
            `Request ${method} timed out after ${this.queueTimeoutMs}ms in queue (worker busy)`,
          ) as Error & { code?: string }
          error.code = "QUEUE_TIMEOUT"
          this.rejectPendingRequest(id, error)
        }, this.queueTimeoutMs)
        this.pending.set(id, pending)
        // Always enqueue before dispatching: dispatchNextQueued() shifts from
        // this queue, so a fast-path call that skipped the push would leave the
        // request pending (and stuck on the queue timeout) forever.
        this.dispatchQueue.push(id)
        if (this.runningRequestId === null) {
          // Fast path: open slot. dispatchNextQueued clears the queue timer and
          // starts the execution deadline before writing.
          this.dispatchNextQueued()
        }
      })
    } catch (error) {
      // Pre-dispatch failures (dead process, aborted signal) already cleaned
      // up; guard against a double decrement.
      if (!this.pending.has(id)) {
        // count was decremented in rejectPendingRequest
      }
      throw error
    }
  }

  async callTool(
    name: string,
    args: unknown,
    timeoutMs?: number,
    cacheMode?: CacheMode,
    engagementId?: string,
    /**
     * Stage 3 dispatch correlation. `actionId` is the id `agent_next` issued, so
     * the worker records "this action actually started" against the same
     * identity the driver will later acknowledge. `continuityId` keeps that
     * record on the run's stable logical session across worker restarts.
     */
    actionContext?: {
      actionId?: string
      continuityId?: string
      /** Deterministic phase context: the objective the call was planned for. */
      phase?: string
      capability?: string
    },
  ): Promise<ToolResult> {
    const now = Date.now()
    // Circuit breaker check — only for LLM-related tools (Gap 9.2 fix)
    // Non-LLM tools (nmap, nuclei, gau, etc.) bypass this check entirely
    // so a period of LLM failures doesn't block unrelated scanning tools.
    if (this.llmToolNames.has(name) && this.circuitOpenUntil > now) {
      const retryAfter = Math.ceil((this.circuitOpenUntil - now) / 1000)
      throw new LLMUnavailableError("UNAVAILABLE", retryAfter)
    }

    // Call-time revalidation against the current listing. This can only
    // *reject* a tool the worker no longer publishes: a cache hit is never
    // authorization to run one. The live worker still validates the call.
    await this.revalidateToolBeforeCall(name)

    try {
      // The engagement is carried on every tool call so the worker can build the
      // run's scope validator from the same record the initial run used: a
      // resumed run has no alternate authorization path.
      const raw = await this.sendRequest(
        "call_tool",
        {
          name,
          arguments: args,
          cache_mode: cacheMode,
          ...(engagementId ? { engagement_id: engagementId } : {}),
          ...(actionContext?.actionId ? { action_id: actionContext.actionId } : {}),
          ...(actionContext?.continuityId ? { continuity_id: actionContext.continuityId } : {}),
          ...(actionContext?.phase ? { phase: actionContext.phase } : {}),
          ...(actionContext?.capability ? { capability: actionContext.capability } : {}),
        },
        timeoutMs ?? 600000,
      ) // default 10min for security tools
      // Success — reset circuit breaker
      if (this.circuitFailures > 0) {
        this.circuitFailures = 0
        this.setLLMStatus("AVAILABLE")
      }

      // Transform MCP response format to ToolResult format
      // Python MCP server returns: { content: [...], isError: bool, meta: { success, duration_ms, tool, signal_quality } }
      // Executor expects:        { success: bool, data: unknown, error?: string, durationMs: number, signalQuality?: string }
      const mcpResponse = raw as {
        content?: Array<{ type: string; text: string }>
        isError?: boolean
        structuredContent?: { structured?: unknown; verification?: unknown; error_type?: string }
        meta?: {
          success?: boolean
          duration_ms?: number
          tool?: string
          signal_quality?: string
          data?: { structured?: unknown; verification?: unknown; error_type?: string }
        }
      }
      const text = mcpResponse.content?.[0]?.text ?? ""
      // The worker parses the tool's output with its own parser and returns the
      // findings under meta.data.structured. They — not the raw text — are the
      // findings: the text is stdout/stderr and is often just a CLI error
      // (e.g. "unknown flag: --json"), which must never be promoted downstream.
      const structuredRaw = mcpResponse.meta?.data?.structured ?? mcpResponse.structuredContent?.structured
      const structured = Array.isArray(structuredRaw)
        ? structuredRaw.filter((f): f is Record<string, unknown> => !!f && typeof f === "object")
        : []
      // F-10: verification results come from the typed field, with a strict
      // text-only JSON fallback when a worker omits the structured field.
      let verification: ToolResult["verification"]
      if (name === "finding_verifier") {
        const argsRecord = (args && typeof args === "object" ? args : {}) as Record<string, unknown>
        const expected = {
          findingId: typeof argsRecord.finding_id === "string" ? argsRecord.finding_id : undefined,
          engagementId,
        }
        const typed =
          mcpResponse.meta?.data?.verification ??
          mcpResponse.structuredContent?.verification
        if (typed !== undefined) {
          verification = parseVerificationResult(typed, expected)
        } else if (
          structured.length > 0 &&
          ("state" in structured[0] || "contract_version" in structured[0] || "verified" in structured[0] || "data" in structured[0])
        ) {
          verification = parseVerificationResult(structured[0], expected)
        } else {
          verification = parseVerificationResult(text, expected)
        }
        if (verification.state === "malformed") {
          Log.Default.warn("mcp", {
            event: "verification_result_malformed",
            tool: name,
            findingId: expected.findingId,
            engagementId,
            reason: verification.reason,
          })
        }
      }
      const result: ToolResult = {
        success: mcpResponse.meta?.success ?? (mcpResponse.isError !== undefined ? !mcpResponse.isError : false),
        data: text,
        structured: structured.length > 0 ? structured : undefined,
        verification,
        errorType:
          mcpResponse.meta?.data?.error_type ??
          mcpResponse.structuredContent?.error_type,
        error: mcpResponse.isError
          ? (text || verification?.reason || verification?.error || "tool execution failed")
          : undefined,
        durationMs: mcpResponse.meta?.duration_ms ?? 0,
        signalQuality: mcpResponse.meta?.signal_quality as ToolResult["signalQuality"],
      }
      // Phase 4.2.2: Cache successful results for degraded-mode fallback
      this.cacheToolResult(name, result)
      // The worker answered that this tool is unknown: the listing it was
      // resolved against is out of date. Mark it for a bounded refresh on the
      // next invocation. The call is NOT replayed (it may have had side
      // effects), and only this specific answer invalidates, never a generic
      // tool failure.
      if (mcpResponse.isError && this.isUnknownToolMessage(name, text)) {
        this.invalidateToolListing()
        this._listingRefreshRequired = true
        console.warn(`[MCP] Worker reported tool "${name}" as unknown — listing refresh required`)
      }
      return result
    } catch (error) {
      // Python mcp_transport now includes structured error_type in error.data
      // (e.g. "llm_error") for known error categories. When available, use it
      // for detection instead of fragile string matching. Fall back to keyword
      // regex for older transport versions that don't send error_type.
      // WARNING: keep the regex list tight — callTool() is called for ALL tools
      // (incl. nuclei, nmap, etc.), not just LLM tools. Broad terms like "model"
      // or "api key" would cause cross-contamination from non-LLM tool errors.
      const errData = (error as any)?.data as { error_type?: string } | undefined
      const errType = errData?.error_type
      const errMsg = ((error as any)?.message ?? "").toLowerCase()
      const isLLMError = errType === "llm_error"
        || /\b(llm|openai|anthropic)\b/i.test(errMsg)
        || /\bai (provider|model)\b/i.test(errMsg)
        || errMsg.includes("llm is not available")

      if (isLLMError) {
        this.circuitFailures++
        if (this.circuitFailures >= this.circuitThreshold) {
          const cooldownSec = Math.ceil(this.circuitCooldown / 1000)
          console.warn(
            `[LLM Circuit Breaker] ${this.circuitFailures} consecutive LLM failures — ` +
            `circuit OPEN for ${cooldownSec}s. Subsequent LLM tool calls will fail fast until cooldown expires.`
          )
          this.circuitOpenUntil = now + this.circuitCooldown
          this.setLLMStatus("UNAVAILABLE")
          throw new LLMUnavailableError("UNAVAILABLE", cooldownSec)
        }
        console.warn(
          `[LLM Circuit Breaker] LLM failure ${this.circuitFailures}/${this.circuitThreshold} — ` +
          `circuit DEGRADED. ${this.circuitThreshold - this.circuitFailures} more failure(s) before circuit opens.`
        )
        this.setLLMStatus("DEGRADED")
        throw new LLMUnavailableError("DEGRADED", 30)
      }
      throw error
    }
  }

  /**
   * List the worker's tools, through the listing cache.
   *
   * Ordinary access (no `refresh`) may fall back to the last known listing
   * when the worker cannot answer, as it always has; `listingStale()` and
   * `listingError()` make that fallback observable.
   *
   * An explicit `refresh` requires a fresh listing: it bypasses the entry and
   * throws when the worker cannot produce one, so a caller can never mistake
   * an old listing for a live one.
   */
  async getTools(options?: { refresh?: boolean }): Promise<ToolDefinition[]> {
    const key = this.toolListingCacheKey()
    const generation = this._connectionGeneration
    if (options?.refresh) this._toolListingCache.invalidate(key)
    try {
      const { tools } = await this._toolListingCache.getOrFetch(
        key,
        generation,
        async () => {
          const result = await this.sendRequest("list_tools", {}) as { tools: ToolDefinition[] }
          return result.tools ?? []
        },
        // A listing fetched while a restart happened must not be stored: it
        // describes a worker that is already gone.
        () => this._connectionGeneration === generation,
      )
      this._mcpToolsCache = tools
      this._toolsEverFetched = true
      this._lastListingStale = false
      this._lastListingError = undefined
      if (options?.refresh) this._listingRefreshRequired = false
      return tools
    } catch (error) {
      const message = (error as Error)?.message ?? String(error)
      this._lastListingError = message
      // Whatever listing is retained is now older than the failure: label it,
      // for explicit refreshes too (the caller also gets the thrown error).
      if (this._toolsEverFetched) this._lastListingStale = true
      if (options?.refresh) throw error
      if (!this._toolsEverFetched) {
        throw new Error("MCP worker tools never successfully fetched")
      }
      // Ordinary access: the stale fallback is returned, but it is labelled.
      console.warn(`[MCP] list_tools failed (${message}); using the last known listing`)
      return this._mcpToolsCache
    }
  }
  /** Phase 4.2.2: Check if degraded mode is active (worker unavailable). */
  isDegraded(): boolean {
    return this.supervisor.degraded
  }

  /** Phase 4.2.2: Get a cached tool result from the degraded cache.
   *  Uses freshness tracking (blocker 7):
   *  - Hit count tracks how many times the cached result has been served
   *  - Warning logged at DEGRADED_CACHE_MAX_HITS (3) to indicate staleness
   *  - TTL expiry removes entry entirely
   *
   *  Returns undefined if no recent cache entry exists for the tool. */
  getCachedToolResult(toolName: string): ToolResult | undefined {
    const entry = this.degradedToolCache.get(toolName)
    if (!entry) return undefined

    // Check TTL expiry
    if (Date.now() - entry.timestamp > WorkersBridge.DEGRADED_CACHE_TTL_MS) {
      this.degradedToolCache.delete(toolName)
      return undefined
    }

    // Track hit count; warn when stale threshold is crossed
    entry.hitCount++
    if (entry.hitCount === WorkersBridge.DEGRADED_CACHE_MAX_HITS) {
      console.warn(
        `[MCP] Degraded cache stale for tool '${toolName}': served ${entry.hitCount} times since last write. ` +
        `Consider refreshing or switching to alternative tools.`
      )
    }

    return entry.result
  }

  /** Phase 4.2.2: Store a successful tool result in the degraded cache.
   *  Called automatically by callTool on success. Resets hit count on
   *  each fresh write (blocker 7). */
  private cacheToolResult(toolName: string, result: ToolResult): void {
    if (result.success) {
      this.degradedToolCache.set(toolName, {
        result,
        timestamp: Date.now(),
        hitCount: 0,
      })
    }
  }

  /** Reset circuit breaker — called after cooldown or manual recovery */
  resetCircuitBreaker(): void {
    this.circuitFailures = 0
    this.circuitOpenUntil = 0
    this.setLLMStatus("AVAILABLE")
  }

  /** Set the local tool registry snapshot for drift comparison.
   *  Without this, quickDriftCheck would compare MCP against itself. */
  setRegistryTools(tools: ToolDefinition[]): void {
    this.toolsCache = tools
  }

  /** Lightweight drift check: compares a hash of (tool names + capability sets).
   *  Returns true if MCP and registry are in sync. Returns false on mismatch,
   *  at which point callers should run the full detectDrift() for details.
   *  Hash includes capability sets so a tool that changes capabilities without
   *  changing its name is still detected.
   */
  async quickDriftCheck(): Promise<boolean> {
    const { createHash } = await import("crypto")
    // Use the separate MCP tools cache so setRegistryTools() is not overwritten.
    // getTools() is cache-backed: a drift check no longer pays for an RPC.
    const mcpTools = this._toolsEverFetched ? this._mcpToolsCache : await this.getTools()
    const regTools = this.toolsCache

    const nameAndCaps = (t: ToolDefinition): string =>
      `${t.name}:${[...(t.capabilities ?? [])].sort().join(",")}`

    // Compare only dispatchable tools, on both sides. A tool the worker reports
    // as unrunnable is not something the registry needs to agree about, so it
    // is excluded from the MCP list *and* from the registry list — otherwise
    // this check never returned true and every fifth phase paid for a full
    // detectDrift().
    const mcpBlocked = new Set(
      mcpTools.filter((t) => t.disabled || t.available === false || t.pipeline_step === true).map((t) => t.name),
    )
    // Collaboration tools are agent capabilities advertised for discovery;
    // they have no planner registry entry, so they are not drift.
    const isPlannerTool = (t: ToolDefinition) => !(t.capabilities ?? []).includes("collaboration")
    const mcpKey = mcpTools
      .filter((t) => isPlannerTool(t) && !mcpBlocked.has(t.name))
      .map(nameAndCaps)
      .sort()
      .join("|")
    const regKey = regTools
      .filter((t) => isPlannerTool(t) && !mcpBlocked.has(t.name))
      .map(nameAndCaps)
      .sort()
      .join("|")

    const mcpHash = createHash("sha256").update(mcpKey).digest("hex")
    const regHash = createHash("sha256").update(regKey).digest("hex")

    return mcpHash === regHash
  }

  async detectDrift(): Promise<DriftReport> {
    // Deliberately a live listing, and a failure is propagated: a report built
    // from a stale listing would describe a worker state that may not exist.
    const mcpTools = await this.getTools({ refresh: true })
    const mcpNames = new Set(mcpTools.map((t) => t.name))
    const registryNames = new Set(this.toolsCache.map((t) => t.name))

    // A tool the worker reports as disabled is not drift: it is a tool the
    // worker itself refuses to run, so there is nothing for the planner to
    // agree with. Without this the report permanently listed every in-process
    // pipeline step (attack-graph, report-generator, the post-exploitation
    // trio) as "missing from the registry", burying the real mismatches.
    // Collaboration tools are agent capabilities (advertised for discovery),
    // not planner-scheduled scanners, so they have no registry entry.
    const dispatchable = mcpTools.filter(
      (t) => !t.disabled && t.available !== false && t.pipeline_step !== true && !(t.capabilities ?? []).includes("collaboration"),
    )

    // Detect capability gaps: tools that exist in both but have different capability sets
    const capabilityGaps: string[] = []
    for (const mcpTool of dispatchable) {
      const regTool = this.toolsCache.find((t) => t.name === mcpTool.name)
      if (regTool && JSON.stringify([...(mcpTool.capabilities ?? [])].sort()) !== JSON.stringify([...(regTool.capabilities ?? [])].sort())) {
        capabilityGaps.push(`${mcpTool.name}: MCP=${JSON.stringify(mcpTool.capabilities)} vs registry=${JSON.stringify(regTool.capabilities)}`)
      }
    }

    return {
      missing_from_registry: dispatchable.filter((t) => !registryNames.has(t.name)).map((t) => t.name),
      missing_from_mcp: this.toolsCache.filter((t) => !mcpNames.has(t.name)).map((t) => t.name),
      capability_gaps: capabilityGaps,
    }
  }

  async agentInit(params: {
    target: string
    phase: string
    techStack?: string[]
    pipeline?: any[]
    /**
     * Every tool the registry considers eligible for this phase, computed with
     * the same target-type and activation gates as the deterministic path.
     * The worker may choose among these instead of only the pre-resolved
     * pipeline; eligibility itself is decided here, never in the worker.
     */
    selectionTools?: Array<{ tool: string; capabilities: string[] }>
    context?: Record<string, any>
    engagementId?: string
    /**
     * Stable logical ReAct execution id (from the engagement checkpoint). Omitted
     * only by callers that predate it; the worker then derives a deterministic id
     * from the engagement, so a restart still resumes the same run.
     */
    continuityId?: string
    /**
     * The model the Python worker should use. Supplied by the planner so one
     * run uses one model — the worker has no provider registry of its own.
     *
     * `openai-compatible` is called directly by the worker with `apiKey`;
     * `opencode-server` asks the local OpenCode server to make the call, which
     * is the only way to reach `opencode*` gateways (blocker B9).
     *
     * Never logged: the direct form carries an API key.
     */
    llm?:
      | {
          provider: "openai-compatible"
          providerID: string
          model: string
          apiKey: string
          baseUrl: string
        }
      | {
          provider: "opencode-server"
          providerID: string
          modelID: string
          baseUrl: string
          directory: string
        }
  }): Promise<{
    session_id: string
    plan: string[]
    reasoning: string
    phase: string
    hypotheses?: Array<{ id: string; description: string; confidence: number; status: string }>
    /** Stage 3 recovery state: whether this worker resumed a recorded execution. */
    continuity_id?: string
    recovered?: boolean
    restored_plan?: boolean
    plan_step?: number
    authorization_changed?: boolean
    continuity_unavailable?: boolean
    outstanding_action?: {
      action_id: string
      tool: string
      arguments?: Record<string, string>
      status?: string
      plan_id?: string
      step_index?: number
    } | null
  }> {
    return this.sendRequest("agent_init", params, resolveAgentPlanningTimeoutMs()) as Promise<{
      session_id: string
      plan: string[]
      reasoning: string
      phase: string
      hypotheses?: Array<{ id: string; description: string; confidence: number; status: string }>
      continuity_id?: string
      recovered?: boolean
      restored_plan?: boolean
      plan_step?: number
      authorization_changed?: boolean
      continuity_unavailable?: boolean
      outstanding_action?: {
        action_id: string
        tool: string
        arguments?: Record<string, string>
        status?: string
        plan_id?: string
        step_index?: number
      } | null
    }>
  }

  async agentNext(params: {
    session_id: string
    trigger?: "stuck" | "new_finding" | "phase_complete"
    /** Max iterations for this agent session — TS caps the Python loop (blocker 32). */
    max_iterations?: number
    /**
     * The action the driver last received. Sending it on a retry makes the worker
     * return that same action instead of consuming another plan step.
     */
    last_action_id?: string
    /**
     * Bounded skill documents discovered from observations seen during this
     * phase. The worker merges them into session guidance and uses them only
     * if it replans.
     */
    skill_updates?: unknown[]
  }): Promise<{
    action_id?: string
    tool?: string
    arguments?: Record<string, string>
    session_id: string
    engagement_id?: string
    reasoning: string
    provenance?: string
    done: boolean
    iteration?: number
    step_index?: number
    plan_id?: string
    continuity_id?: string
    /** "ambiguous" when a previous action was dispatched and never observed. */
    status?: string
    requires_reconciliation?: boolean
    replayed?: boolean
    error?: string
  }> {
    return this.sendRequest("agent_next", params, resolveAgentPlanningTimeoutMs()) as Promise<{
      action_id?: string
      tool?: string
      arguments?: Record<string, string>
      session_id: string
      engagement_id?: string
      reasoning: string
      provenance?: string
      done: boolean
      iteration?: number
      step_index?: number
      plan_id?: string
      continuity_id?: string
      status?: string
      requires_reconciliation?: boolean
      replayed?: boolean
      error?: string
    }>
  }

  async agentObserve(params: {
    session_id: string
    action_id?: string
    tool: string
    arguments?: Record<string, string>
    reasoning?: string
    identity?: string
    success: boolean
    durationMs?: number
    findingCount?: number
    summary?: string
    /**
     * Structured tool output. The worker extracts endpoint/finding observations
     * from it, so without this the continuity journal only records a summary.
     */
    result?: unknown
    /**
     * The action ran but its outcome was never recorded (worker restarted mid
     * dispatch). Recorded as ambiguous rather than failed: nothing about the
     * target was proven, and the action stays unresolved until reconciled.
     */
    ambiguous?: boolean
  }): Promise<{
    recorded?: boolean
    ambiguous?: boolean
    reconciled?: boolean
    continuity_sequence?: number
    session_id: string
    engagement_id?: string
    action_id?: string
    iteration?: number
    done: boolean
    error?: string
  }> {
    return this.sendRequest("agent_observe", params, resolveAgentPlanningTimeoutMs()) as Promise<{
      recorded?: boolean
      ambiguous?: boolean
      reconciled?: boolean
      continuity_sequence?: number
      session_id: string
      engagement_id?: string
      action_id?: string
      iteration?: number
      done: boolean
      error?: string
    }>
  }

  /**
   * Fetch the worker's engagement-scoped execution ledger.
   *
   * The response covers hybrid agent sessions only: deterministic or direct
   * tool calls do not appear there. Callers reconcile—not replace—their
   * local usage count with this ledger.
   */
  /**
   * Submit a contract-shaped browser proof to the authoritative Python ledger.
   *
   * Python validates the contract/provenance and writes the
   * ``verification_results`` row; only a returned row id proves persistence.
   */
  async recordVerification(proof: BrowserProof | Record<string, unknown>): Promise<VerificationRecordResult> {
    const payload =
      typeof (proof as BrowserProof).result === "object" && (proof as BrowserProof).evidence
        ? browserProofPayload(proof as BrowserProof)
        : (proof as Record<string, unknown>)
    return this.sendRequest("verification_record", payload) as Promise<VerificationRecordResult>
  }

  async budgetStatus(engagementId: string): Promise<WorkerBudgetStatus> {
    const status = await this.sendRequest("agent_budget", { engagement_id: engagementId }, ENGINE_ANALYSIS_TIMEOUT_MS) as Partial<WorkerBudgetStatus> & { error?: string }
    if (status?.error) throw new Error(status.error)
    return normalizeWorkerBudgetStatus(status)
  }

  /**
   * Fetch the attack graph for an engagement from the Python MCP worker.
   * Returns detected chains, highest-risk paths, and chain-derived phase plans
   * that the TypeScript planner can use to insert exploitation phases.
   */
  async getAttackGraph(params: {
    engagement_id: string
    findings?: any[]
  }): Promise<{
    chains: Array<{
      chain_id: string
      name: string
      severity: string
      correlation_factor: number
      prerequisite_type: string
      chain_type: string
      description: string
    }>
    paths: any[]
    chain_plans: Array<{
      chain_id: string
      name: string
      severity: string
      risk_score: number
      prerequisite_finding_types: string[]
      suggested_capabilities: string[]
      description: string
    }>
  }> {
    return this.sendRequest("get_attack_graph", params, ENGINE_ANALYSIS_TIMEOUT_MS) as Promise<any>
  }

  /**
   * Fetch the full attack graph snapshot for frontend visualization.
   *
   * Returns the complete `to_snapshot_dict()` output enriched with chain
   * metadata (chain_id, chain_name per path) and summary statistics.
   * Designed for the AttackGraphVisualizer component.
   */
  async getAttackGraphSnapshot(params: {
    engagement_id: string
    findings?: any[]
  }): Promise<{
    paths: Array<{
      risk_score: number
      nodes: Array<{
        id: string
        type: "vulnerability" | "endpoint"
        data: Record<string, any>
        cvss: number | null
        confidence: number | null
        prerequisites: string[]
        downstream_impacts: string[]
      }>
      edges: Array<{
        from_node: string
        to_node: string
        type: string
        correlation_factor: number
        relationship_type: string
      }>
      chain_id?: string
      chain_name?: string
    }>
    metadata: {
      totalPaths: number
      totalFindings: number
      highestRiskScore: number
      chainsDetected: number
    }
  }> {
    return this.sendRequest("get_attack_graph_snapshot", params, ENGINE_ANALYSIS_TIMEOUT_MS) as Promise<any>
  }

  /** Phase 4.1.4: Get completed tool list for a given phase (for checkpoint resume). */
  async getCheckpoint(engagementId: string, phase: string): Promise<{ completed_tools: string[] }> {
    return this.sendRequest("get_checkpoint", { engagement_id: engagementId, phase }) as Promise<{ completed_tools: string[] }>
  }

  /** Phase 4.4.1: Acquire a distributed lock for an engagement via MCP. */
  async acquireEngagementLock(engagementId: string): Promise<{ acquired: boolean }> {
    return this.sendRequest("acquire_lock", { engagement_id: engagementId }) as Promise<{ acquired: boolean }>
  }

  /** Phase 4.4.1: Release a distributed lock for an engagement via MCP. */
  async releaseEngagementLock(engagementId: string): Promise<{ released: boolean }> {
    return this.sendRequest("release_lock", { engagement_id: engagementId }) as Promise<{ released: boolean }>
  }

  /**
   * Cancel the current ReActAgent session for an engagement (blocker 38).
   * This propagates the stop signal from TypeScript to the Python agent
   * so it stops mid-execution instead of continuing until the next iteration.
   */
  async cancelAgent(engagementId: string, sessionId?: string): Promise<{ cancelled: boolean; error?: string }> {
    return this.sendRequest("cancel", { engagement_id: engagementId, session_id: sessionId }) as Promise<{ cancelled: boolean; error?: string }>
  }

  /**
   * Signal phase completion to the Python MCP worker (Phase 1.2 — LLM-Driven Replanning).
   *
   * After each phase completes, the workflow-runner sends all accumulated findings
   * so the LLM can analyze them and suggest the next capabilities to run. This
   * closes the feedback loop from findings to tool selection.
   *
   * @param params.engagement_id - The engagement UUID.
   * @param params.phase - The phase that just completed.
   * @param params.target - The assessment target.
   * @param params.findings - All findings accumulated so far.
   * @returns Suggested next capabilities and whether to stop the assessment.
   */
  async phaseComplete(params: {
    engagement_id: string
    phase: string
    target: string
    findings: any[]
  }): Promise<{
    next_capabilities: string[]
    reasoning: string
    stop: boolean
    fallback?: boolean  // true when LLM was unavailable (blocker 16)
  }> {
    return this.sendRequest("phase_complete", params, ENGINE_ANALYSIS_TIMEOUT_MS) as Promise<{
      next_capabilities: string[]
      reasoning: string
      stop: boolean
      fallback?: boolean
    }>
  }

  /**
   * Run one assessment phase through the adaptive Blitz supervisor.
   *
   * The worker asks the LLM how the phase should be delegated, validates the
   * plan, runs the requested subagents (possibly across several waves) and
   * returns their reports plus a synthesis. `activated: false` or
   * `degraded: true` means adaptive orchestration did not run; the caller must
   * fall back to the ordinary phase and report the degradation.
   */
  async blitzPhase(
    params: {
      engagement_id: string
      phase: string
      target: string
      capabilities?: string[]
      allowed_tools?: string[]
      phase_index?: number
      phase_total?: number
      cache_mode?: string
      run_id?: string
      llm?: unknown
      findings?: Array<Record<string, unknown>>
      recon?: Record<string, unknown>
      notes?: string[]
    },
    timeoutMs = 2_100_000,
  ): Promise<any> {
    return this.sendRequest("blitz_phase", params, timeoutMs)
  }

  async disconnect(): Promise<void> {
    this._disconnecting = true
    // Cooperative cancellation first, so no restart or recovery timer can
    // respawn the worker while it is being shut down.
    this.supervisor.cancel()
    // Graceful stop with a bounded grace period, then forced termination, then
    // reaping verification — owned by the supervisor and idempotent.
    await this.supervisor.shutdown(WORKER_KEY).catch((error) => {
      console.error(`[MCP] Worker shutdown did not complete cleanly:`, error)
    })
    this.supervisor.resetAttempts()
    // The process is gone; its listing must not outlive it. Invalidate the
    // generation that was actually live, then move to the next one.
    const previousGeneration = this._connectionGeneration
    this._connectionGeneration++
    this._toolListingCache.invalidate(this.toolListingCacheKeyFor(previousGeneration))
    this._listingRefreshRequired = false
    this.cleanup()
  }

  // ------------------------------------------------------ tool-listing cache

  /** Identity of the MCP server this bridge talks to. */
  private serverIdentity(): string {
    return `${this.pythonPath}\0${this.workersPath}`
  }

  /**
   * Fingerprint of everything that shapes a listing. The worker reports tool
   * availability per engagement scope, so the scope is part of the config.
   */
  private listingConfigFingerprint(): string {
    return `scope:${this._engagementScope}`
  }

  private toolListingCacheKeyFor(generation: number): string {
    return toolListingKey({
      server: this.serverIdentity(),
      config: this.listingConfigFingerprint(),
      engagement: this._engagementScope,
      generation,
    })
  }

  private toolListingCacheKey(): string {
    return this.toolListingCacheKeyFor(this._connectionGeneration)
  }

  /**
   * Drop the cached listing for the current connection.
   *
   * The last known listing is kept as a fallback: a restart whose listing
   * fetch fails must degrade to the previous listing (as it always did), not
   * report that tools were never fetched. An in-flight request for the key is
   * prevented from repopulating the cache.
   */
  invalidateToolListing(): void {
    this._toolListingCache.invalidate(this.toolListingCacheKey())
  }

  /** Whether the last listing access fell back to an older listing. */
  listingStale(): boolean {
    return this._lastListingStale
  }

  /** Why the last listing access failed, if it did. */
  listingError(): string | undefined {
    return this._lastListingError
  }

  /**
   * Reject a tool that the current listing no longer contains.
   *
   * Only a *known* listing can reject: before the first successful fetch there
   * is nothing to compare against, and the worker stays authoritative. A miss
   * triggers one bounded refresh first, so "published since the listing" is
   * distinguished from "gone". If that refresh fails, the tool is NOT
   * rejected: a stale listing cannot prove a tool invalid, so the call goes
   * to the worker, which is the authority. A tool the worker reports as
   * unavailable is likewise left to the worker.
   */
  private async revalidateToolBeforeCall(name: string): Promise<void> {
    const needsRefresh = this._listingRefreshRequired
    this._listingRefreshRequired = false
    if (!needsRefresh && !this._toolsEverFetched) return
    if (!needsRefresh && this._mcpToolsCache.length === 0) return
    if (!needsRefresh && this._mcpToolsCache.some((tool) => tool.name === name)) return
    let refreshed: ToolDefinition[]
    try {
      refreshed = await this.getTools({ refresh: true })
    } catch {
      // Worker unavailable: keep the refresh pending so the next invocation
      // retries it, and let the real call surface the real error instead of
      // masking it with a listing complaint.
      this._listingRefreshRequired = true
      return
    }
    if (refreshed.some((tool) => tool.name === name)) return
    throw new Error(`Tool "${name}" is not in the current MCP listing`)
  }

  /**
   * Classify a worker answer as a genuine unknown/stale-tool response.
   *
   * The Python server answers an unknown tool with an ordinary MCP result:
   * `{"content": [{"text": "Unknown tool: <name>"}], "isError": true, ...}`
   * (`MCPToolResult(...).to_dict()`), not a thrown JSON-RPC error. So the test
   * is the specific text, never `isError` alone: an ordinary tool failure
   * (timeout, binary error) also sets `isError` and must not invalidate the
   * listing.
   */
  private isUnknownToolMessage(name: string, text: string): boolean {
    const message = text.toLowerCase()
    const tool = name.toLowerCase()
    return (
      message.includes(`unknown tool: ${tool}`) ||
      message.includes(`tool '${tool}' not found`) ||
      message.includes(`tool "${tool}" not found`)
    )
  }

  /** Diagnostics for the listing cache. */
  toolListingCacheStats(): ReturnType<ToolListingCache<ToolDefinition>["stats"]> {
    return this._toolListingCache.stats()
  }
}
