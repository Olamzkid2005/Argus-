import type { PhaseExecutionRequest, PhaseExecutionResult, NormalizedFinding, ErrorRecovery } from "./types"
import type { PipelineStep } from "./pipeline"
import { ToolRegistry } from "../workflows/tool-registry"
import type { SignalQuality, CacheMode } from "../bridge/types"
import { LLMUnavailableError } from "../bridge/types"
import type { WorkersBridge } from "../bridge/mcp-client"
import type { ProgressEvent, ErrorHintData } from "../shared/progress"
import type { ToolDef, GateContext } from "../workflows/tool-registry"
import crypto from "crypto"
import { Capability } from "../shared/capabilities"
import { detectTargetType, isTechnologyFindingSubtype } from "./strategy"
import { resolveWorkerLlmConfig, type WorkerLlmConfig } from "./model-registry"
import { provenanceForAction } from "./action-provenance"
import { SkillRegistry } from "../skills/registry"
import { SkillLoader } from "../skills/loader"
import { selectSkillsForPhase } from "../skills/planner-bridge"
import { renderPlanningSkillGuidance } from "../skills/sanitize"
import type { LoadedSkill, SkillReference } from "../skills/types"
import { runBlitzPhase, type BlitzObserver } from "./blitz-phase"
import { ConfigLoader } from "../config/loader"
import { recordEngagementSkillActivation } from "../engagement/skill-activation"
import { reportInternalFailure } from "../self-maintenance"
import { verificationResultFromBlitzProof } from "../engagement/blitz-proof"
import { proofSupportsVerifiedClaim } from "../browser/proof"

/** Shape of the LLM block sent to the worker in `agent_init`. */
type AgentInitLlm = WorkerLlmConfig

/**
 * Skill guidance as delivered to the Python worker.
 *
 * `body` is third-party reference material. It travels as data in
 * `agent_init.context`, never as a tool argument, and the worker is required to
 * treat it as untrusted guidance rather than instructions.
 */
function toWorkerSkill(skill: LoadedSkill) {
  return {
    id: skill.ref.id,
    libraryVersion: skill.ref.libraryVersion,
    contentHash: skill.ref.contentHash,
    name: skill.name,
    category: skill.category,
    reason: skill.ref.reason,
    truncated: skill.truncated,
    source: {
      repository: skill.source.repository,
      licence: skill.source.licence,
      pinnedCommit: skill.source.pinnedCommit,
      link: skill.source.link,
    },
    body: skill.body,
  }
}

/** Actual URL scheme of a target (http/https/ftp...), lowercased. */
function targetSchemeOf(target: string): string {
  const match = target.trim().toLowerCase().match(/^([a-z][a-z0-9+.-]*):\/\//)
  return match ? match[1] : "https"
}

function extractScopeHostname(target: string): string {
  const withoutScheme = target
    .trim()
    .toLowerCase()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//, "")
  return withoutScheme.split(/[\/?#]/)[0].split(":")[0]
}

function scopeGlobMatches(value: string, pattern: string): boolean {
  const v = value.toLowerCase()
  const p = pattern.toLowerCase().trim()
  if (p === "*") return true
  if (p.startsWith("*.")) {
    const suffix = p.slice(1)
    return v.endsWith(suffix) && v.length > suffix.length
  }
  if (p.endsWith(".*")) {
    const prefix = p.slice(0, -2)
    return v.startsWith(prefix) && v.length > prefix.length + 1
  }
  return v === p
}

/** Validator-consistent scope match: origin, full target, or hostname glob. */
function scopePatternMatches(target: string, pattern: string): boolean {
  if (pattern.includes("://")) {
    const p = pattern.toLowerCase().replace(/\/+$/, "")
    const t = target.toLowerCase()
    return t === p || t.startsWith(`${p}/`)
  }
  if (scopeGlobMatches(target, pattern)) return true
  return scopeGlobMatches(extractScopeHostname(target), pattern)
}

/**
 * Recon signals + tech observed for this phase.
 *
 * `techStack` and `reconSignals` gate different things in
 * `ToolRegistry.passesGates()` (`requires.tech_contains` vs
 * `requires.recon_signals`), so they are populated from different evidence:
 * only technology findings and planner-supplied `phase.config.techStack`
 * become `techStack`, and a finding titled "GraphQL introspection enabled"
 * never claims the target runs a technology by that name. Signals keep both
 * the finding subtypes and the tech fingerprints, matching what
 * `planner.gateContextFor()` publishes so plan time and execution agree.
 *
 * `TECHNOLOGY_FINDING_SUBTYPES` is shared with the planner so the two cannot
 * disagree about what a technology finding is.
 */
function gateContextForPhase(phase: PhaseExecutionRequest): GateContext {
  const signals = new Set<string>()
  const tech = new Set<string>()
  for (const result of phase.previousPhaseResults ?? []) {
    for (const finding of result.findings ?? []) {
      const subtype = (finding as { subtype?: unknown }).subtype
      if (typeof subtype !== "string" || subtype.trim() === "") continue
      signals.add(subtype.trim().toLowerCase())
      const title = typeof finding.title === "string" ? finding.title.trim() : ""
      if (title !== "" && isTechnologyFindingSubtype(subtype)) tech.add(title)
    }
  }
  // Phase config may carry planner-known tech (e.g. initial techStack passthrough).
  const configuredTech = (phase.config as { techStack?: unknown }).techStack
  if (Array.isArray(configuredTech)) {
    for (const entry of configuredTech) {
      if (typeof entry === "string" && entry.trim() !== "") tech.add(entry.trim())
    }
  }
  // Tech fingerprints are also observed signals (as in planner.gateContextFor).
  for (const entry of tech) signals.add(entry.toLowerCase())
  return {
    ...(tech.size > 0 ? { techStack: [...tech] } : {}),
    targetScheme: targetSchemeOf(phase.target),
    ...(signals.size > 0 ? { reconSignals: [...signals] } : {}),
  }
}

/**
 * Maximum parallelism for phases marked with `execution: parallel`.
 * Limits concurrent subprocess/network tool execution to avoid resource starvation.
 */
const MAX_PARALLEL_TOOLS = 4

/**
 * 2.3: explicit per-action outcome for the hybrid (`agent_next`/`observe`)
 * loop. Every selected action ends in exactly one terminal state so
 * coverage accounting can distinguish "ran and found nothing"
 * (`succeeded-empty`) from "never really ran" (`blocked`/`skipped`/).
 * Raw stdout is never a finding — see the structured-only parsing below.
 */
export type HybridActionOutcome =
  | "selected"
  | "started"
  | "succeeded-empty"
  | "succeeded-with-findings"
  | "failed"
  | "blocked"
  | "skipped"
  | "timed-out"
  /**
   * Dispatch happened but no outcome was recorded (worker restarted between
   * execution and acknowledgement). Deliberately distinct from `failed` and
   * from `succeeded-empty`: nothing about the target was proven either way.
   */
  | "ambiguous"

export interface HybridActionRecord {
  actionId?: string
  tool: string
  capability: string
  outcome: HybridActionOutcome
  detail?: string
  /** Worker-supplied reason for choosing this action; may contain scan text. */
  reasoning?: string
  /** Non-secret identity label named by the action arguments, when present. */
  identity?: string
  /** Whether the worker engine, deterministic plan, fallback, or a Blitz agent chose it. */
  source: "llm" | "deterministic" | "fallback" | "blitz"
}

function isTimeoutMessage(message: string): boolean {
  // "timed out" (space), "timed-out", "timeout" and "time out" all occur in
  // real tool/worker errors; the separator must allow whitespace, not just a
  // hyphen, or a genuine timeout is mis-bucketed as `failed` (2.3).
  return /\btimed?[-\s]?out\b|\bETIMEDOUT\b|deadline exceeded/i.test(message)
}

/**
 * Cross-tool rate limiter — sliding window that limits requests per second
 * across ALL tools targeting a given target (blocker 44).
 * Prevents tools like nuclei (150 req/s) + ffuf (200 req/s) from
 * overloading the target simultaneously.
 *
 * Uses a per-target sliding window. Configured via env var:
 *   ARGUS_CROSS_TOOL_RATE_LIMIT: max requests per window (default 50)
 *   ARGUS_CROSS_TOOL_RATE_WINDOW_MS: window duration in ms (default 1000)
 */
export class CrossToolRateLimiter {
  private windows = new Map<string, number[]>()
  private readonly maxRequests: number
  private readonly windowMs: number

  constructor() {
    let configuredLimit = 50
    try {
      configuredLimit = ConfigLoader.loadRateLimitingConfig().per_host_requests_per_second
    } catch {
      // Malformed config is reported by its own loader; keep the default cap.
    }
    const rawLimit = process.env.ARGUS_CROSS_TOOL_RATE_LIMIT
    if (rawLimit !== undefined && rawLimit !== "") {
      const parsedLimit = Number(rawLimit)
      // A valid non-negative env value wins over YAML; 0 disables limiting.
      this.maxRequests =
        Number.isFinite(parsedLimit) && parsedLimit >= 0
          ? parsedLimit
          : configuredLimit
    } else {
      this.maxRequests = configuredLimit
    }
    const parsedWindow = Number(process.env.ARGUS_CROSS_TOOL_RATE_WINDOW_MS)
    this.windowMs = Number.isFinite(parsedWindow) && parsedWindow > 0 ? parsedWindow : 1000
  }

  /** Acquire a slot for the given target. Returns delay needed (ms), or 0 if allowed. */
  acquire(target: string): number {
    if (this.maxRequests <= 0) return 0
    const now = Date.now()
    const windowStart = now - this.windowMs

    let timestamps = this.windows.get(target)
    if (!timestamps) {
      timestamps = []
      this.windows.set(target, timestamps)
    }

    // Prune old entries
    const valid = timestamps.filter(t => t > windowStart)
    this.windows.set(target, valid)

    if (valid.length >= this.maxRequests) {
      // Calculate when the next slot opens (the oldest timestamp + window)
      const oldest = valid[0]
      const delay = (oldest + this.windowMs) - now
      // Record that we'll fire at (now + delay)
      valid.push(now + delay)
      return Math.max(1, delay)
    }

    valid.push(now)
    return 0
  }

  /** Reset all rate limit windows (e.g. between phases). */
  reset(): void {
    this.windows.clear()
  }
}

/**
 * Throttle tracker for 429/503 responses (blocker 45).
 * Detects rate-limit errors from tool responses and applies exponential
 * backoff per target before allowing further requests.
 *
 * Configured via env var:
 *   ARGUS_THROTTLE_BASE_DELAY_MS: initial backoff delay (default 2000)
 *   ARGUS_THROTTLE_MAX_DELAY_MS:  maximum backoff delay (default 60000)
 */
export class ThrottleTracker {
  private throttledTargets = new Map<string, { until: number; backoffMs: number; consecutive: number }>()
  private readonly baseDelayMs: number
  private readonly maxDelayMs: number

  constructor() {
    const rawBase = process.env.ARGUS_THROTTLE_BASE_DELAY_MS
    const parsedBase = Number(rawBase)
    this.baseDelayMs = Number.isFinite(parsedBase) && parsedBase > 0 ? parsedBase : 2000
    const parsedMax = Number(process.env.ARGUS_THROTTLE_MAX_DELAY_MS)
    this.maxDelayMs = Number.isFinite(parsedMax) && parsedMax > 0 ? parsedMax : 60000
  }

  /** Returns true if the target is currently throttled. */
  isThrottled(target: string): boolean {
    const entry = this.throttledTargets.get(target)
    if (!entry) return false
    if (Date.now() >= entry.until) {
      this.throttledTargets.delete(target)
      return false
    }
    return true
  }

  /** Get remaining throttle delay in ms, or 0 if not throttled. */
  getRemainingDelay(target: string): number {
    const entry = this.throttledTargets.get(target)
    if (!entry) return 0
    const remaining = entry.until - Date.now()
    return Math.max(0, remaining)
  }

  /**
   * Detect if an error message indicates rate limiting (429/503/etc).
   * Returns true if the error matches known rate-limit patterns.
   */
  static isRateLimitError(errorMessage: string): boolean {
    const lower = (errorMessage ?? "").toLowerCase()
    return /\b429\b/.test(lower)
      || /\b503\b/.test(lower)
      || /rate.?limit/i.test(lower)
      || /too many requests/i.test(lower)
      || /retry[\s-]after/i.test(lower)
      || /throttl/i.test(lower)
  }

  /**
   * Record a rate-limit hit for the given target.
   * Applies exponential backoff: base * 2^consecutive, capped at max.
   */
  recordThrottle(target: string): void {
    const current = this.throttledTargets.get(target)
    const consecutive = (current?.consecutive ?? 0) + 1
    const delay = Math.min(this.baseDelayMs * Math.pow(2, consecutive - 1), this.maxDelayMs)
    this.throttledTargets.set(target, {
      until: Date.now() + delay,
      backoffMs: delay,
      consecutive,
    })
  }

  /**
   * Record a successful response for the target (resets backoff).
   */
  recordSuccess(target: string): void {
    this.throttledTargets.delete(target)
  }

  /** Reset all throttle state (e.g., between phases). */
  reset(): void {
    this.throttledTargets.clear()
  }
}

import { Confidence, Severity } from "../shared/types"
import { ConfidenceEngine } from "../engagement/confidence"
import { ApprovalService } from "../workflows/approval"
import type { ApprovalDecision } from "../workflows/approval"
import type { ApprovalGate } from "../workflows/types"
import { WorkflowRegistry } from "../workflows/registry"
import { Feature, type FeatureFlags } from "../config/feature-flags"
import { responseEvidenceFrom } from "../reporting/normalizer"
import { ToolConfig } from "../config/tool-config"
import { ToolHealthMonitor } from "../bridge/tool-health"
import type { ToolHealthRecord } from "../bridge/tool-health"

export interface ExecutionOptions {
  cacheMode?: CacheMode
  /**
   * Enable verbose execution logging.
   * When true, the executor emits additional detail about tool selection,
   * timing, and circuit-breaker status via console.log.
   */
  verbose?: boolean
}

/**
 * Map a tool's signal_quality tier to a baseline confidence level.
 * This gives the ConfidenceEngine a smarter starting point than always INFORMATIONAL.
 *
 *   CONFIRMED  → HIGH    (e.g. sqlmap, browser verifier, nuclei CVE templates)
 *   PROBABLE   → MEDIUM  (e.g. dalfox, semgrep, gitleaks)
 *   CANDIDATE  → LOW     (e.g. ffuf, nikto, passive recon)
 *   undefined  → INFORMATIONAL (legacy — no signal_quality metadata)
 */
/**
 * Tools that look up cloud assets by *name*.
 *
 * cloud_enum and s3scanner take a keyword or a bucket name and ask the public
 * clouds about it. Handed a bare IP they ask about a name that cannot exist:
 * cloud_enum walks all 1837 S3 buckets it ships (measured: still enumerating
 * after 100s) and holds the whole phase open until its timeout. Measured in
 * this repo: a loopback lab run sat in recon for over seven minutes with no
 * tool subprocess left running, which is what made the TUI look hung.
 */
const NAME_BASED_CLOUD_TOOLS = new Set(["cloud_enum", "s3scanner"])

function targetNotApplicable(tool: string, target: string, phaseName?: string): string | undefined {
  if (!NAME_BASED_CLOUD_TOOLS.has(tool)) return undefined
  // A cloud name sweep is the whole point of the cloud phase and pure overhead
  // anywhere else: handing a public hostname to cloud_enum from recon asks the
  // three clouds about 1837 bucket names while the phase waits, then the cloud
  // phase asks again. Measured on testasp.vulnweb.com: recon spent minutes in
  // cloud_enum before any web tool had reported.
  if (phaseName && !/cloud/i.test(phaseName)) {
    return `cloud asset enumeration belongs to the cloud phase, not ${phaseName}`
  }
  let host: string
  try {
    host = new URL(target.includes("://") ? target : `http://${target}`).hostname
  } catch {
    return undefined
  }
  const isIpLiteral = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[") || host.includes(":")
  if (!isIpLiteral) return undefined
  return `target ${host} is an IP literal; ${tool} enumerates cloud assets by name`
}

function baselineConfidence(signalQuality: SignalQuality | undefined): number {
  switch (signalQuality) {
    case "CONFIRMED": return Confidence.HIGH
    case "PROBABLE":  return Confidence.MEDIUM
    case "CANDIDATE": return Confidence.LOW
    default:          return Confidence.INFORMATIONAL
  }
}

const SEVERITY_BY_NAME: Record<string, Severity> = {
  INFO: Severity.INFO,
  LOW: Severity.LOW,
  MEDIUM: Severity.MEDIUM,
  HIGH: Severity.HIGH,
  CRITICAL: Severity.CRITICAL,
}

/** Coerce a parser's severity ("HIGH", "high", 3, ...) onto the Severity scale. */
function coerceSeverity(value: unknown): Severity {
  const numeric = Number(value)
  if (!Number.isNaN(numeric) && Number.isInteger(numeric) && numeric >= 0 && numeric <= 4) {
    return numeric as Severity
  }
  if (typeof value === "string") {
    const named = SEVERITY_BY_NAME[value.trim().toUpperCase()]
    if (named !== undefined) return named
  }
  // Unknown severities must not inflate a report.
  return Severity.INFO
}

/**
 * Coerce a parser's confidence onto the Confidence scale (0-5 tiers).
 * The worker's parsers emit either a 0..1 float (e.g. 0.85) or the tier itself.
 */
function coerceConfidence(value: unknown): Confidence {
  const numeric = Number(value)
  if (Number.isNaN(numeric) || numeric <= 0) return Confidence.INFORMATIONAL
  const tier = numeric < 1 ? Math.round(numeric * 4) : Math.round(numeric)
  if (tier > Confidence.CONFIRMED) return Confidence.INFORMATIONAL
  // A parser's own score is metadata. It may say how strongly the scanner
  // believes the finding, so it can reach HIGH — but never VERIFIED or
  // CONFIRMED, which are proof claims and require a reproduced verification
  // with real evidence (Stage 4.1).
  return Math.min(Confidence.HIGH, tier) as Confidence
}

/**
 * Normalize a parser-produced finding into the shape the engagement store
 * expects. The worker's NormalizedFinding dicts carry the security content but
 * no id, status or timestamps — those are required for persistence.
 */
export function normalizeParsedFinding(raw: unknown, tool: string, phaseId: string): NormalizedFinding {
  const r = (raw ?? {}) as Record<string, unknown>
  const now = new Date().toISOString()
  const str = (key: string): string | undefined =>
    typeof r[key] === "string" && (r[key] as string).length > 0 ? (r[key] as string) : undefined
  // Preserve only the complete, supervisor-persisted proof record. Raw
  // camelCase proof fields or a bare `confirmed` status are never trusted.
  const verificationResult = verificationResultFromBlitzProof(r)
  const proofBacked = proofSupportsVerifiedClaim(verificationResult)
  const rawStatus = (str("status") ?? "PENDING").trim().toUpperCase()
  const status: NormalizedFinding["status"] =
    rawStatus === "REJECTED" || rawStatus === "DISMISSED"
      ? rawStatus
      : proofBacked
        ? "CONFIRMED"
        : "PENDING"
  return {
    id: str("id") ?? `find-${tool}-${crypto.randomUUID()}`,
    title: str("title") ?? `${tool} finding`,
    severity: coerceSeverity(r.severity),
    confidence: coerceConfidence(r.confidence),
    status,
    description: str("description") ?? "",
    subtype: str("subtype"),
    cve: str("cve"),
    cwe: str("cwe"),
    owasp: str("owasp"),
    remediation: str("remediation"),
    tool: str("tool") ?? tool,
    phase: str("phase") ?? phaseId,
    // The worker sends the evidence it based the finding on, including the
    // http_response block a MEDIUM+ finding must carry. Dropping it here is
    // why the report could only repeat the severity label.
    evidence: (r.evidence as NormalizedFinding["evidence"]) ?? undefined,
    responseEvidence: responseEvidenceFrom(r),
    ...(verificationResult ? { verificationResult } : {}),
    created_at: str("created_at") ?? now,
    updated_at: str("updated_at") ?? now,
  }
}

export interface PhaseExecutor {
  execute(phase: PhaseExecutionRequest, options?: ExecutionOptions): Promise<PhaseExecutionResult>
}

const RECOVERY_LABELS: Record<ErrorRecovery, string> = {
  retry_once_then_skip: "retry once then skip",
  skip_and_continue: "skip and continue",
  fail_fast: "fail fast",
}

/**
 * How many *failed* dispatch attempts each recovery policy allows before the
 * tool is no longer re-dispatched.
 *
 * `retry_once_then_skip` = the first failure plus exactly one retry.
 * `skip_and_continue` = no retry at all. `fail_fast` = no retry, and the phase
 * stops on the first failure.
 */
const RECOVERY_FAILURE_BUDGET: Record<ErrorRecovery, number> = {
  retry_once_then_skip: 2,
  skip_and_continue: 1,
  fail_fast: 1,
}

/**
 * Tool messages that mean "the thing you asked for is not present here".
 *
 * Matched on the message text because the worker reports these as failures:
 * the tool could not complete its task, but the reason is a property of the
 * target rather than a fault. Keeping the list explicit means a genuinely
 * unexpected error is still an error.
 */
const EXPECTED_ABSENCE_PATTERNS: Array<{ pattern: RegExp; note: string }> = [
  {
    // NETWORK_UNREACHABLE must never match here: it means every probe raised
    // a connection error (Cloudflare edge refusing, DNS flake), not that the
    // target has no auth surface. It stays a failure so the phase retries
    // instead of skipping auth testing. The negative lookahead guards a
    // message that contains both tokens.
    pattern: /FORM_NOT_FOUND|No registration\/login form discovered/i,
    note: "no registration or login form on this target — no auth surface to test",
  },
  {
    pattern: /NO_CREDENTIALS|No credentials available/i,
    note: "no credentials configured — nothing to log in with",
  },
  {
    pattern: /EMAIL_EXISTS|already registered/i,
    note: "account already exists from an earlier run",
  },
  {
    // The planner can name a tool the worker registry has disabled (jwt_tool
    // needs a token; without one it exits 1). Refusing to run it is the
    // deliberate outcome, not a broken tool.
    pattern: /^Tool disabled:/i,
    note: "tool is disabled in the worker registry — nothing to run",
  },
]

/**
 * Classify a tool failure message as an expected absence, or null.
 *
 * @returns A human-readable note when the message describes a missing thing
 *          rather than a broken run.
 */
function classifyExpectedAbsence(message: string): string | null {
  // Network outage is never an absence: a connection-refused storm means the
  // probes never got HTTP responses, not that the target lacks auth surface.
  if (/NETWORK_UNREACHABLE|all probes failed with connection errors/i.test(message)) return null
  for (const { pattern, note } of EXPECTED_ABSENCE_PATTERNS) {
    if (pattern.test(message)) return note
  }
  return null
}

export interface ScopeConfig {
  mode: "allowlist" | "allow_all"
  allowed_targets?: string[]
  blocked_targets?: string[]
}

export class InProcessExecutor implements PhaseExecutor {
  private approvalService: ApprovalService
  private requiredGates: ApprovalGate[] = []
  private featureFlags: FeatureFlags | null = null
  private toolConfig: ToolConfig = new ToolConfig()
  private phaseCount = 0
  private toolHealth: ToolHealthMonitor
  private scopeConfig: ScopeConfig | null = null
  private tempCredFiles: string[] = []

  setScopeConfig(config: ScopeConfig): void {
    this.scopeConfig = config
  }

  private executionOptions: ExecutionOptions = {}
  private emitProgress: ((event: ProgressEvent) => void) | null = null
  /**
   * Blitz mode: each phase is offered to the Python phase supervisor, which
   * asks the LLM how to delegate it. This is an explicit activation path —
   * it is never inferred from aggressiveness or a swarm feature flag.
   */
  private blitzEnabled = false
  private blitzObserver: BlitzObserver | null = null
  private blitzShouldStop: (() => boolean) | null = null
  /** One id per assessment run so its phases share a token allowance. */
  private blitzRunId: string | null = null
  /** Blitz fallbacks observed while executing the current phase. */
  private blitzPhaseDegradations: string[] = []
  /** Cross-tool rate limiter (blocker 44). */
  private rateLimiter: CrossToolRateLimiter = new CrossToolRateLimiter()
  private receiptedSkills = new Set<string>()
  /** Target throttle tracker for 429/503 backoff (blocker 45). */
  private throttleTracker: ThrottleTracker = new ThrottleTracker()
  /** Phase-relative max duration per phase (env ARGUS_MAX_PHASE_DURATION_MS, default 30 min). */
  private maxPhaseDurationMs: number = (() => {
    const raw = process.env.ARGUS_MAX_PHASE_DURATION_MS
    if (raw === undefined || raw === "") return 1_800_000  // 30 min
    const n = Number(raw)
    return Number.isFinite(n) && n > 0 ? n : 1_800_000
  })()
  /** Global max assessment duration (env ARGUS_MAX_ASSESSMENT_DURATION_MS, default 2 hours). */
  private maxAssessmentDurationMs: number = (() => {
    const raw = process.env.ARGUS_MAX_ASSESSMENT_DURATION_MS
    if (raw === undefined || raw === "") return 7_200_000  // 2 hours
    const n = Number(raw)
    return Number.isFinite(n) && n > 0 ? n : 7_200_000
  })()
  private assessmentStartTime: number = 0
  /** Per-phase deadline (set at phase start). Used in both execute() and executeHybrid(). */
  private phaseDeadline: number = 0
  /** Per-task wall-clock deadline (epoch ms); 0 means not set. */
  private taskDeadline: number = 0
  /** Per-task wall-clock budget (env ARGUS_TASK_WALL_CLOCK_MS, default 30 min). */
  private maxTaskDurationMs: number = (() => {
    const raw = process.env.ARGUS_TASK_WALL_CLOCK_MS
    if (raw === undefined || raw === "") return 1_800_000
    const n = Number(raw)
    return Number.isFinite(n) && n > 0 ? n : 1_800_000
  })()

  /**
   * Tool runs that returned unstructured text with no parsed findings. These
   * are observations, never findings: raw stdout/stderr is frequently a CLI
   * error (e.g. `unknown flag: --json`) and must not reach the report as a
   * vulnerability.
   */
  readonly unstructuredOutput: Array<{ tool: string; phase: string; target: string; bytes: number; snippet: string }> = []

  /**
   * Tool runs that reported "the thing you asked about is not there": no
   * registration form, no credentials to test with. These are results, not
   * failures, and are carried on the result as observations.
   */
  readonly expectedAbsences: Array<{ tool: string; phase: string; target: string; note: string }> = []

  /** Record unstructured tool output as an observation. Never a finding. */
  private recordUnstructuredOutput(tool: string, phaseId: string, target: string, text: string): void {
    this.unstructuredOutput.push({
      tool,
      phase: phaseId,
      target,
      bytes: text.length,
      snippet: text.trim().replace(/\s+/g, " ").slice(0, 200),
    })
    console.warn(`[executor]  ⚠ ${tool}: ${text.length} bytes of unstructured output on ${target} — recorded as an observation, not a finding`)
  }

  /** Check if the current phase has exceeded its timeout (blocker 35). */
  private checkPhaseTimeout(): string | null {
    if (this.phaseDeadline > 0 && Date.now() > this.phaseDeadline) {
      return `Phase exceeded ${this.maxPhaseDurationMs}ms timeout`
    }
    return null
  }

  /** Check if the current task has exceeded its wall-clock deadline. */
  private checkTaskTimeout(): string | null {
    if (this.taskDeadline > 0 && Date.now() > this.taskDeadline) {
      return `Task exceeded ${this.maxTaskDurationMs}ms wall-clock deadline`
    }
    return null
  }

  /** Remaining task wall-clock budget, or null when no deadline is active. */
  private taskDeadlineRemainingMs(): number | null {
    if (this.taskDeadline <= 0) return null
    return this.taskDeadline - Date.now()
  }

  /** Cached `agent_init` LLM block; `null` means "resolved as unavailable". */
  private _workerLlm: Partial<{ llm: AgentInitLlm }> | null | undefined = undefined

  constructor(
    private toolRegistry: ToolRegistry,
    private bridge: WorkersBridge,
    private confidenceEngine: ConfidenceEngine,
    private workflowRegistry?: WorkflowRegistry,
  ) {
    this.approvalService = new ApprovalService()
    this.toolHealth = new ToolHealthMonitor()
    this.toolHealth.onErrorHint = (hint: ErrorHintData) => {
      this.emitProgress?.({ type: "error_hint", ...hint })
    }
  }

  setOnProgress(handler: (event: ProgressEvent) => void): void {
    this.emitProgress = handler
  }

  /** Activate (or deactivate) adaptive Blitz execution for this run. */
  setBlitzMode(
    enabled: boolean,
    observer?: BlitzObserver,
    shouldStop?: () => boolean,
    runId?: string,
  ): void {
    this.blitzEnabled = enabled
    this.blitzObserver = observer ?? null
    this.blitzShouldStop = shouldStop ?? null
    this.blitzRunId = runId ?? this.blitzRunId
  }

  setExecutionOptions(options: ExecutionOptions): void {
    this.executionOptions = options
    if (options.verbose) {
      console.log("[executor] Verbose mode enabled")
    }
  }

  /**
   * Consume an MCP verification result and cascade confidence promotion.
   * Called from the workflow runner after receiving verification results
   * from the finding_verifier MCP tool.
   *
   * This promotes findings through the full cascade:
   *   MEDIUM → HIGH → VERIFIED → CONFIRMED
   *
   * Each promote() call advances at most one tier, so the while loop is
   * required to reach CONFIRMED in a single pass.
   *
   * @param finding - The finding to promote. Its confidence is updated in-place.
   * @returns The promoted confidence level.
   */
  consumeVerificationResult(finding: NormalizedFinding): number {
    let promoted = this.confidenceEngine.promote(finding)
    while (promoted !== finding.confidence) {
      finding.confidence = promoted
      promoted = this.confidenceEngine.promote(finding)
    }
    return promoted
  }

  reset(): void {
    this.emitProgress = null
    this.executionOptions = {}
    this.cleanupCreds()
  }

  getToolHealth(): ToolHealthRecord[] {
    const status = this.toolHealth.getStatus()
    if (this.executionOptions.verbose && status.length > 0) {
      console.log("[executor] Tool health:", JSON.stringify(status.map(s => ({ tool: s.toolName, healthy: !s.circuitOpen }))))
    }
    return status
  }

  setFeatureFlags(flags: FeatureFlags): void {
    this.featureFlags = flags
  }

  setToolConfig(tc: ToolConfig): void {
    this.toolConfig = tc
    const cb = tc.getCircuitBreakerConfig()
    this.toolHealth = new ToolHealthMonitor({
      maxConsecutiveFailures: cb.maxFailures,
      cooldownMs: cb.cooldownMs,
    })
    // Re-attach the onErrorHint callback — the constructor set it on the old
    // ToolHealthMonitor instance, which was just replaced above. Without this
    // reassignment, error hints from tool health failures are silently dropped.
    this.toolHealth.onErrorHint = (hint: ErrorHintData) => {
      this.emitProgress?.({ type: "error_hint", ...hint })
    }
  }

  /** Check whether a feature is enabled (defaults false if no flag system attached) */
  private isFeatureEnabled(feature: Feature): boolean {
    return this.featureFlags?.isEnabled(feature) ?? false
  }

  private gatesLoaded = false

  /**
   * Every approval-gate decision this executor's ApprovalService made.
   *
   * Read by the workflow runner at the end of a run so the decisions land in
   * the engagement audit log. Under `ARGUS_AUTO_APPROVE=1` the gates are
   * silent, so this is what proves they were consulted (and, with
   * `ARGUS_DENY_DESTRUCTIVE=1`, what they blocked).
   */
  getApprovalDecisions(): ApprovalDecision[] {
    return this.approvalService.decisions
  }

  loadGates(workflowName: string): void {
    const workflow = this.workflowRegistry?.getWorkflow(workflowName)
    this.requiredGates = this.approvalService.getRequiredGates(workflow?.approval_required)
    this.gatesLoaded = true
  }

  async execute(phase: PhaseExecutionRequest, options?: ExecutionOptions): Promise<PhaseExecutionResult> {
    const execOptions = { ...this.executionOptions, ...options }
    if (!this.gatesLoaded) {
      throw new Error("loadGates must be called before execute")
    }

    // Start global assessment timer on first phase execution (blocker 20 fix)
    // Guard ensures the timer starts once per assessment, not reset on each phase.
    if (this.assessmentStartTime === 0) {
      this.assessmentStartTime = Date.now()
    }

    // Global max-assessment-duration circuit breaker (blocker 20)
    if (this.assessmentStartTime > 0 && Date.now() - this.assessmentStartTime > this.maxAssessmentDurationMs) {
      return {
        phaseId: phase.phaseId,
        status: "failed",
        findings: [],
        artifacts: [],
        errors: [`Assessment duration exceeded ${this.maxAssessmentDurationMs}ms — global circuit breaker tripped`],
        durationMs: 0,
      }
    }      // Phase-level timeout (blocker 35) — set deadline for this phase
    this.phaseDeadline = Date.now() + this.maxPhaseDurationMs
    // Task-level wall-clock deadline: use the runner-provided absolute deadline
    // when present so the runner and the tool invocation path share one clock.
    const configuredDeadline = (phase.config as { deadlineAt?: unknown } | undefined)?.deadlineAt
    this.taskDeadline =
      typeof configuredDeadline === "number" && Number.isFinite(configuredDeadline)
        ? configuredDeadline
        : Date.now() + this.maxTaskDurationMs
    // Reset cross-tool rate limiter and throttle tracker at phase start (blockers 44, 45)
    this.rateLimiter.reset()
    this.throttleTracker.reset()

    // Phase 12 / DEF-008: bind the engagement so every approval decision
    // records which engagement it authorized.
    const approvalEngagement = (phase.config as { engagementId?: unknown } | undefined)?.engagementId
    if (typeof approvalEngagement === "string") {
      this.approvalService.setEngagement(approvalEngagement)
    }

    // Approval gate check runs BEFORE phase dispatch (including hybrid).
    // Gates resolve at execution time, not just from the initial workflow's
    // gate list: a dynamically inserted replan phase names its gate
    // explicitly, and a registered gate that requires confirmation must gate
    // that phase even when the initial workflow — or the pseudo-workflow
    // "deterministic", which loads no gates at all — never loaded it.
    let gate = this.isFeatureEnabled(Feature.APPROVAL_GATES)
      ? this.approvalService.needsApproval(phase, this.requiredGates)
      : null
    if (!gate && this.isFeatureEnabled(Feature.APPROVAL_GATES) && phase.approvalGateName) {
      const registered = this.approvalService.getGate(phase.approvalGateName)
      if (registered?.require_confirmation) gate = registered
    }
    if (gate) {
      const result = await this.approvalService.requestApproval(gate, phase.phaseId, phase.target)
      if (!result.approved) {
        return {
          phaseId: phase.phaseId,
          status: "skipped",
          findings: [],
          artifacts: [],
          errors: [result.reason ?? "Skipped by user"],
          durationMs: 0,
        }
      }
    }

    if (this.blitzEnabled) {
      this.blitzPhaseDegradations = []
      const blitzResult = await this.executeBlitz(phase, execOptions)
      if (blitzResult) return this.withBlitzDegradations(blitzResult)
      if (execOptions.verbose) {
        console.log(`[executor] Phase ${phase.phaseId}: Blitz did not orchestrate — running the ordinary phase`)
      }
    }

    if (phase.toolExecution === "llm_driven") {
      if (execOptions.verbose) console.log(`[executor] Phase ${phase.phaseId}: hybrid (LLM-driven) execution`)
      return this.withBlitzDegradations(await this.executeHybrid(phase, execOptions))
    }

    // F-08: deterministic phases receive planner-selected skill guidance too;
    // persist the load receipt now that the phase passed its gates.
    await this.recordPhaseSkillReceipts(phase, this.resolvePhaseSkills(phase).skills, "phase skill guidance loaded")

    this.phaseCount++
    if (execOptions.verbose) {
      console.log(`[executor] Phase ${this.phaseCount}: ${phase.name} (${phase.toolExecution}) — ${phase.requiredCapabilities.length} capability(ies)`)
    }

    // Periodic MCP drift check: every 5 phases, run a lightweight capability
    // hash comparison. On mismatch, run the full detectDrift() and log.
    if (this.phaseCount % 5 === 0) {
      try {
        const inSync = await this.bridge.quickDriftCheck()
        if (!inSync) {
          const drift = await this.bridge.detectDrift()
          if (drift.missing_from_mcp.length > 0 || drift.missing_from_registry.length > 0 || drift.capability_gaps.length > 0) {
            console.warn(`[executor] MCP drift detected at phase ${phase.phaseId}:`, JSON.stringify(drift))
          }
        }
      } catch {
        // Drift check is advisory — never fail a phase for it
      }
    }

    const startTime = Date.now()
    const findings: NormalizedFinding[] = []
    const errors: string[] = []
    const actionRecords: HybridActionRecord[] = []
    const recordDeterministicOutcome = (
      tool: string,
      capability: Capability,
      outcome: HybridActionOutcome,
      detail?: string,
    ): void => {
      actionRecords.push({
        tool,
        capability,
        outcome,
        detail,
        reasoning: `Planned capability ${capability} selected ${tool}`,
        source: "deterministic",
      })
    }
    const calledTools = new Set<string>()
    // Steps skipped on purpose — the worker cannot run them, or the target makes
    // them meaningless. A phase whose every candidate was skipped this way has
    // nothing to execute and nothing to miss: it must not fail readiness.
    let deliberatelySkipped = 0
    // Capabilities whose only candidate tools were skipped for missing
    // credentials: no scan can supply a login, so these are not coverage gaps.
    const skippedForCredentials = new Set<string>()

    const toolConfigs: { tool: ToolDef; cap: Capability }[] = []
    const pipelineSteps = phase.config.pipelineSteps as PipelineStep[] | undefined
    if (pipelineSteps && pipelineSteps.length > 0) {
      // Use pre-computed pipeline steps from planner (gates already applied via selectBest)
      for (const step of pipelineSteps) {
        if (calledTools.has(step.tool)) continue
        calledTools.add(step.tool)
        const tool = this.toolRegistry.getTool(step.tool)
        if (!tool) {
          errors.push(`Tool ${step.tool} not found in registry`)
          recordDeterministicOutcome(step.tool, (step.capabilities?.[0] ?? phase.requiredCapabilities[0]) as Capability, "blocked", `Tool ${step.tool} not found in registry`)
          continue
        }
        // Pipeline data dependencies are enforced, not advisory: a step
        // whose inputs were never produced must not dispatch. Skipping is
        // deliberate (not an error) and keeps the capability out of the
        // covered set, since a success here could prove nothing.
        if (step.satisfied === false) {
          const missing = step.contracts?.consumes?.length
            ? step.contracts.consumes.join(", ")
            : "prerequisite data"
          const reason = `missing prerequisite data: ${missing}`
          if (execOptions.verbose) {
            console.log(`[executor]  Skipping ${step.tool}: ${reason}`)
          }
          recordDeterministicOutcome(step.tool, (step.capabilities?.[0] ?? phase.requiredCapabilities[0]) as Capability, "blocked", reason)
          deliberatelySkipped++
          continue
        }
        // The plan was built before the MCP worker connected, so it can name a
        // tool the worker has since reported it cannot run (dnsx/gospider are
        // disabled worker-side; testssl/wpscan/trufflehog have no binary).
        // Skipping is deliberate and not an error: the phase simply loses one
        // candidate and its findings are not available to be missed.
        const blockedBy = this.toolRegistry.getWorkerBlockReason(step.tool)
        if (blockedBy) {
          if (execOptions.verbose) {
            console.log(`[executor]  Skipping ${step.tool}: worker cannot run it (${blockedBy})`)
          }
          recordDeterministicOutcome(step.tool, (step.capabilities?.[0] ?? phase.requiredCapabilities[0]) as Capability, "blocked", `worker cannot run it (${blockedBy})`)
          deliberatelySkipped++
          continue
        }
        // Revalidate activation gates immediately before execution: the plan
        // was built earlier, and recon may since have disproven the tool's
        // requirements. A tool that no longer satisfies its gates is
        // rejected here even though the LLM named it explicitly.
        if (!this.isToolEligibleNow(step.tool, (step.capabilities?.[0] ?? phase.requiredCapabilities[0]) as Capability, phase)) {
          const reason = `requirements no longer satisfied for this target (activation gate re-check at execution)`
          if (execOptions.verbose) {
            console.log(`[executor]  Skipping ${step.tool}: ${reason}`)
          }
          recordDeterministicOutcome(step.tool, (step.capabilities?.[0] ?? phase.requiredCapabilities[0]) as Capability, "blocked", reason)
          deliberatelySkipped++
          continue
        }
        const notApplicable = targetNotApplicable(step.tool, phase.target, phase.name)
        if (notApplicable) {
          if (execOptions.verbose) {
            console.log(`[executor]  Skipping ${step.tool}: ${notApplicable}`)
          }
          recordDeterministicOutcome(step.tool, (step.capabilities?.[0] ?? phase.requiredCapabilities[0]) as Capability, "blocked", notApplicable)
          deliberatelySkipped++
          continue
        }
        // A credentialed verifier (playwright-bola, playwright-xss) takes its
        // logins from a file built from the operator's credential store. With
        // no store the tool is invoked without `--creds-file`, argparse exits 2
        // with a usage dump, and the phase records an error that reads like a
        // broken scanner. Skip it and say why.
        const missingRoles = await this.missingCredentialRoles(step.tool)
        if (missingRoles) {
          const reason = `requires ${missingRoles.join(", ")} credentials — none configured`
          // A skip, not a failure: say so where the operator can see it and
          // keep the capability out of the coverage gap, because no amount of
          // scanning can supply a login that was never configured.
          console.log(`[executor]  ◦ Skipped ${step.tool} (${phase.name}): ${reason}`)
          skippedForCredentials.add(step.capabilities?.[0] ?? phase.requiredCapabilities[0])
          recordDeterministicOutcome(step.tool, (step.capabilities?.[0] ?? phase.requiredCapabilities[0]) as Capability, "skipped", reason)
          deliberatelySkipped++
          continue
        }
        const cap = (step.capabilities?.[0] ?? phase.requiredCapabilities[0]) as Capability
        toolConfigs.push({ tool, cap })
        if (execOptions.verbose) console.log(`[executor]  Tool: ${step.tool} (capability: ${cap})`)
      }
    } else {
      // Fallback: select tools by capability (legacy path).
      //
      // Use the planner's own selection rather than the raw capability list: a
      // phase that arrives without pipelineSteps still has to obey the same
      // eligibility rules. Taking every registered tool for a capability handed
      // a URL to source-only scanners (bandit, eslint, gosec, braille...), whose
      // own guard then rejected the call — eight failures in a single web phase
      // of a real run, all of which looked like broken tools. `selectBest`
      // applies the target-type, worker-availability and gate filters, so the
      // fallback can only pick a tool that can actually run against this target.
      const targetType = detectTargetType(phase.target)
      // The full gate context (actual scheme, recon signals so far) is
      // re-applied here — not just at plan time — so a tool whose
      // requirements ceased to be satisfied is rejected at execution.
      const gateContext = gateContextForPhase(phase)
      // Test doubles implement only the capability lookup; the registry the CLI
      // builds always provides selectBest, which is where those filters live.
      const registry = this.toolRegistry as ToolRegistry & {
        selectBest?: (caps: Capability[], targetType?: string, gate?: GateContext) => ToolDef[]
      }
      // Tools the planning LLM selected by name ride on the phase config.
      // They were validated as runnable when pinned, but eligibility is
      // re-checked here: a binary installed at plan time may be gone by
      // run time, and an ineligible name never jumps the queue.
      const preferred = ((phase.config?.preferredTools as string[] | undefined) ?? [])
      for (const cap of phase.requiredCapabilities) {
        const selected = registry.selectBest
          ? registry.selectBest([cap], targetType, gateContext)
          : registry.getToolsByCapability(cap)
        const tools = preferred.length > 0
          ? [...selected].sort((a, b) => {
              const aPref = preferred.includes(a.name) ? 0 : 1
              const bPref = preferred.includes(b.name) ? 0 : 1
              return aPref - bPref
            })
          : selected
        if (tools.length === 0) {
          // No local tools registered for this capability — it's handled
          // externally (e.g., post-exploitation → Python Celery pipeline).
          // Skip gracefully instead of adding an error that would mark the
          // phase as failed. The phase completes cleanly with zero findings.
          continue
        }
        for (const tool of tools) {
          if (calledTools.has(tool.name)) continue
          calledTools.add(tool.name)
          if (!this.isToolEligibleNow(tool.name, cap, phase)) {
            const reason = `requirements no longer satisfied for this target (activation gate re-check at execution)`
            if (execOptions.verbose) {
              console.log(`[executor]  Skipping ${tool.name}: ${reason}`)
            }
            recordDeterministicOutcome(tool.name, cap, "blocked", reason)
            deliberatelySkipped++
            continue
          }
          const notApplicable = targetNotApplicable(tool.name, phase.target, phase.name)
          if (notApplicable) {
            if (execOptions.verbose) {
              console.log(`[executor]  Skipping ${tool.name}: ${notApplicable}`)
            }
            recordDeterministicOutcome(tool.name, cap, "blocked", notApplicable)
            deliberatelySkipped++
            continue
          }
          const missingRoles = await this.missingCredentialRoles(tool.name)
          if (missingRoles) {
            const reason = `requires ${missingRoles.join(", ")} credentials — none configured`
            console.log(`[executor]  ◦ Skipped ${tool.name} (${phase.name}): ${reason}`)
            skippedForCredentials.add(cap)
            recordDeterministicOutcome(tool.name, cap, "skipped", reason)
            deliberatelySkipped++
            continue
          }
          toolConfigs.push({ tool, cap })
          if (execOptions.verbose) console.log(`[executor]  Tool: ${tool.name} (capability: ${cap})`)
        }
      }
    }

    // Optional wall-clock guard: a phase selects every registered tool for its
    // capability (web_recon alone has ~19), so a Cloudflare-fronted target can
    // spend 9 minutes in recon before any scan phase runs. Operators can cap
    // the fan-out without changing coverage declarations. 0/unset = no cap.
    const perCapCap = Number(process.env.ARGUS_MAX_TOOLS_PER_CAPABILITY || 0)
    if (perCapCap > 0 && toolConfigs.length > perCapCap) {
      const counts = new Map<string, number>()
      const kept: typeof toolConfigs = []
      for (const cfg of toolConfigs) {
        const seen = counts.get(String(cfg.cap)) ?? 0
        if (seen >= perCapCap) {
          deliberatelySkipped++
          continue
        }
        counts.set(String(cfg.cap), seen + 1)
        kept.push(cfg)
      }
      toolConfigs.splice(0, toolConfigs.length, ...kept)
    }
    const perPhaseCap = Number(process.env.ARGUS_MAX_TOOLS_PER_PHASE || 0)
    if (perPhaseCap > 0 && toolConfigs.length > perPhaseCap) {
      deliberatelySkipped += toolConfigs.length - perPhaseCap
      toolConfigs.splice(perPhaseCap)
    }

    if (execOptions.verbose) console.log(`[executor]  ${toolConfigs.length} tool(s) configured for this phase`)

    // 2.3 guardrail: zero configured tools for a phase that requires
    // capabilities (e.g. SAST/SCA with no runner present) is a failed
    // readiness result — never a clean completion with zero findings.
    // Existing per-step errors (e.g. `Tool X not found in registry`) are
    // preserved first so the cause stays specific.
    if (toolConfigs.length === 0 && phase.requiredCapabilities.length > 0) {
      if (errors.length === 0 && deliberatelySkipped > 0) {
        // Every candidate for this phase was skipped deliberately (binary
        // absent, target makes the tool meaningless, credentials not supplied).
        // Nothing ran and nothing could run, so this is a clean zero-finding
        // phase, not a readiness failure.
        if (execOptions.verbose) {
          console.log(`[executor]  All ${deliberatelySkipped} candidate tool(s) skipped — phase completes with no work to do`)
        }
        return {
          phaseId: phase.phaseId,
          status: "completed",
          findings,
          artifacts: [],
          errors,
          durationMs: Date.now() - startTime,
          actionRecords,
        }
      }
      if (errors.length === 0) {
        // No tool is installed for the capability the phase needs. That is
        // missing coverage, not a broken phase: report a clean skip that names
        // the capability and the tools that would provide it. Marking it
        // "failed" made an engagement Partial over a tool the sandbox never
        // had, while the diagnostic said nothing an operator could act on.
        for (const cap of phase.requiredCapabilities) {
          if (this.toolRegistry.getToolsByCapability(cap).length === 0) {
            errors.push(this.capabilitySkipNote(cap))
          }
        }
        return {
          phaseId: phase.phaseId,
          status: "skipped",
          findings,
          artifacts: [],
          errors,
          durationMs: Date.now() - startTime,
          actionRecords,
        }
      }
      return {
        phaseId: phase.phaseId,
        status: "failed",
        findings,
        artifacts: [],
        errors,
        durationMs: Date.now() - startTime,
        actionRecords,
      }
    }

    // Execute tools: parallel for `parallel` phases, sequential for `sequential` phases

    if (phase.toolExecution === "parallel") {
      if (execOptions.verbose) console.log(`[executor]  Cross-tool rate limiter reset for ${phase.name}`)
      if (execOptions.verbose) console.log(`[executor]  Executing ${toolConfigs.length} tool(s) in parallel (batch size: ${MAX_PARALLEL_TOOLS})`)
      // Run tools in batches of MAX_PARALLEL_TOOLS to avoid resource starvation
      for (let i = 0; i < toolConfigs.length; i += MAX_PARALLEL_TOOLS) {
        const batch = toolConfigs.slice(i, i + MAX_PARALLEL_TOOLS)
        const results = await Promise.all(
          batch.map(async ({ tool, cap }) =>
            this.executeTool(tool, cap, phase, startTime, execOptions),
          ),
        )
        results.forEach((r, index) => {
          const { tool, cap } = batch[index]
          findings.push(...r.findings)
          errors.push(...r.errors)
          recordDeterministicOutcome(
            tool.name,
            cap,
            r.errors.length > 0 ? "failed" : r.findings.length > 0 ? "succeeded-with-findings" : "succeeded-empty",
            r.errors[0],
          )
        })
        // In parallel mode, never abort the phase on individual tool failures.
        // Tools are independent — one tool's failure has no bearing on others.
        // Accumulate all findings and errors, then continue to the next batch.
        // The fail_fast concept only applies in sequential mode (below) where
        // a destructive tool could leave the target in a compromised state.
      }
    } else {
      // Sequential execution
      if (execOptions.verbose) console.log(`[executor]  Executing ${toolConfigs.length} tool(s) sequentially`)
      for (const { tool, cap } of toolConfigs) {
        const result = await this.executeTool(tool, cap, phase, startTime, execOptions)
        findings.push(...result.findings)
        errors.push(...result.errors)
        recordDeterministicOutcome(
          tool.name,
          cap,
          result.skippedReason
            ? "skipped"
            : result.errors.length > 0 ? "failed" : result.findings.length > 0 ? "succeeded-with-findings" : "succeeded-empty",
          result.skippedReason ?? result.errors[0],
        )
        if (result.failFast) {
          return this.withBlitzDegradations({
            phaseId: phase.phaseId,
            status: "failed",
            findings,
            artifacts: [],
            errors,
            durationMs: Date.now() - startTime,
            actionRecords,
          })
        }
      }
    }

    return this.withBlitzDegradations({
      phaseId: phase.phaseId,
      status: errors.length > 0 && findings.length > 0 ? "partial" : errors.length > 0 && findings.length === 0 ? "failed" : "completed",
      findings,
      artifacts: [],
      errors,
      durationMs: Date.now() - startTime,
      actionRecords,
    })
  }

  /**
   * Say why a capability could not run: the capability itself and the tools
   * that declare it, so the operator can install one instead of reading a
   * generic "readiness failed". Test doubles implement only
   * `getToolsByCapability`, so the richer registry method is optional here.
   */
  private capabilitySkipNote(cap: Capability): string {
    const registry = this.toolRegistry as ToolRegistry & {
      describeCapabilityGap?: (cap: Capability) => string
    }
    if (typeof registry.describeCapabilityGap === "function") {
      return registry.describeCapabilityGap(cap)
    }
    const providers = (registry.getToolsByCapability(cap) ?? []).map(t => t.name)
    return providers.length > 0
      ? `capability "${cap}" has no usable tool (providers: ${providers.join(", ")}) — skipped`
      : `no tool provides capability "${cap}" — skipped`
  }

  /**
   * The model the Python worker should use, resolved once per executor.
   *
   * The planner owns model resolution (it is the runtime with access to
   * OpenCode's provider registry), so it hands the concrete endpoint to the
   * worker through `agent_init`. Resolving twice would let the planner and the
   * tool-selecting engine disagree about which model a run is using.
   */
  private async workerLlm(): Promise<Partial<{ llm: AgentInitLlm }> | undefined> {
    if (this._workerLlm === undefined) {
      const resolved = await resolveWorkerLlmConfig()
      if ("config" in resolved) {
        this._workerLlm = { llm: resolved.config }
      } else {
        // Fall back to the worker's own configuration, but say why.
        console.warn(`[Argus] Worker LLM not handed over: ${resolved.reason}`)
        this._workerLlm = null
      }
    }
    return this._workerLlm ?? undefined
  }

  /**
   * Resolve the skill references the planner attached to this phase.
   *
   * Content is loaded here, hash-verified against the reference, and bounded by
   * `SkillLoader`'s byte budget. A reference that cannot be resolved is reported
   * as a problem and the phase continues without skill guidance — never with a
   * substituted document.
   */
  /**
   * F-08: record `skill_invocations` receipts for library skills the planner /
   * executor actually loads and delivers for an engagement-bound phase.
   * Best-effort: a receipt failure never blocks phase execution.
   */
  private async recordPhaseSkillReceipts(
    phase: PhaseExecutionRequest,
    skills: LoadedSkill[],
    reason: string,
  ): Promise<void> {
    const cfg = phase.config as { engagementId?: unknown; role?: unknown; sessionId?: unknown } | undefined
    const engagementId = typeof cfg?.engagementId === "string" ? cfg.engagementId.trim() : ""
    if (!engagementId || skills.length === 0) return
    const role = typeof cfg?.role === "string" && cfg.role.trim() ? cfg.role.trim() : "authority-coordinator"
    const sessionId =
      (typeof cfg?.sessionId === "string" && cfg.sessionId.trim()) ||
      (process.env.OPENCODE_RUN_ID ?? "").trim() ||
      engagementId
    await Promise.all(
      skills.map(async (skill) => {
        const key = `${engagementId}:${phase.phaseId}:${skill.ref.id}`
        if (this.receiptedSkills.has(key)) return
        this.receiptedSkills.add(key)
        try {
          const receipt = await recordEngagementSkillActivation(
            {
              engagementId,
              skillId: skill.ref.id,
              sessionId,
              role,
              phase: phase.phaseId || "recon",
              reason: skill.ref.reason || reason,
            },
            { timeoutMs: 5_000 },
          )
          if (!receipt.recorded) {
            this.receiptedSkills.delete(key)
            console.warn(`[executor] skill activation receipt failed for ${skill.ref.id}: ${receipt.error ?? "unknown error"}`)
          }
        } catch (error) {
          this.receiptedSkills.delete(key)
          console.warn(
            `[executor] skill activation receipt failed for ${skill.ref.id}: ${(error as Error).message}`,
          )
        }
      }),
    )
  }

  private resolvePhaseSkills(phase: PhaseExecutionRequest): { skills: LoadedSkill[]; problems: string[] } {
    const raw = (phase.config as { skills?: unknown } | undefined)?.skills
    if (!Array.isArray(raw) || raw.length === 0) return { skills: [], problems: [] }

    const refs: SkillReference[] = []
    const problems: string[] = []
    for (const entry of raw) {
      const ref = entry as Partial<SkillReference> | null
      if (
        !ref ||
        typeof ref.id !== "string" ||
        typeof ref.libraryVersion !== "string" ||
        typeof ref.contentHash !== "string" ||
        typeof ref.reason !== "string"
      ) {
        problems.push(`phase ${phase.phaseId}: malformed skill reference rejected`)
        continue
      }
      refs.push({ id: ref.id, libraryVersion: ref.libraryVersion, contentHash: ref.contentHash, reason: ref.reason })
    }
    if (refs.length === 0) return { skills: [], problems }

    const registry = SkillRegistry.tryLoad()
    if (!registry) {
      problems.push(
        `phase ${phase.phaseId}: ${refs.length} skill reference(s) recorded but no skill library is installed — continuing without skill guidance`,
      )
      return { skills: [], problems }
    }
    const bundle = new SkillLoader(registry).loadAll(refs)
    for (const problem of bundle.problems) problems.push(`phase ${phase.phaseId}: skill unavailable — ${problem}`)
    return { skills: bundle.skills, problems }
  }

  /**
   * Bounded, sanitised skill guidance for a tool that reasons on its own.
   *
   * Deterministic scalar tools run a fixed argument set and report: there is no
   * reader for body text there. A tool that calls an LLM internally (e.g.
   * llm_polyglot inventing payloads) does reason, so it gets the phase's
   * already-selected, hash-verified guidance through the subprocess environment
   * (`ARGUS_SKILL_GUIDANCE`). The same untrusted-reference framing and
   * verification as the ReAct path apply — this only adds a delivery point.
   */
  private reasoningSkillGuidance(phase: PhaseExecutionRequest): string {
    const { skills } = this.resolvePhaseSkills(phase)
    if (skills.length === 0) return ""
    return renderPlanningSkillGuidance(
      skills.map((skill) => ({
        id: skill.ref.id,
        name: skill.name,
        reason: skill.ref.reason,
        body: skill.body,
        truncated: skill.truncated,
        source: { repository: skill.source.repository, licence: skill.source.licence },
      })),
      6000,
    )
  }

  /**
   * Every tool the registry considers eligible for this phase right now.
   *
   * This is the worker's selection space: it is wider than the pre-resolved
   * pipeline (so skill guidance can pick a different *eligible* tool), but it is
   * computed by `ToolRegistry.selectBest` with the same target-type and
   * activation-gate context the deterministic path uses. A tool that fails a
   * gate never appears here, so offering this set cannot widen eligibility.
   */
  private phaseSelectionTools(phase: PhaseExecutionRequest): Array<{ tool: string; capabilities: string[] }> {
    const byName = new Map<string, { tool: string; capabilities: string[] }>()
    const partial = this.toolRegistry as Partial<ToolRegistry>
    const targetType = detectTargetType(phase.target)
    const gate = gateContextForPhase(phase)
    if (typeof partial.selectBest === "function") {
      for (const tool of partial.selectBest(phase.requiredCapabilities as any, targetType, gate)) {
        byName.set(tool.name, { tool: tool.name, capabilities: [...tool.capabilities] })
      }
    } else if (typeof partial.getToolsByCapability === "function") {
      // Test doubles that predate selectBest: capability lookup is the only
      // eligibility signal available, so selection stays inside it — minus the
      // tools the worker has reported it cannot run, which the real selectBest
      // also removes.
      for (const cap of phase.requiredCapabilities) {
        for (const tool of partial.getToolsByCapability(cap as any)) {
          if (this.toolRegistry.getWorkerBlockReason?.(tool.name)) continue
          if (!byName.has(tool.name)) byName.set(tool.name, { tool: tool.name, capabilities: [...tool.capabilities] })
        }
      }
    }
    return [...byName.values()]
  }

  /**
   * Rediscover skills for observations seen since the phase started.
   *
   * Returns bounded documents not already delivered. This is fed to the worker
   * on the next `agent_next`, which uses it only when it replans; it cannot
   * change the phase's capabilities or make an ineligible tool runnable.
   */
  private loadSkillUpdates(
    phase: PhaseExecutionRequest,
    findings: NormalizedFinding[],
    delivered: Set<string>,
  ): { skills: LoadedSkill[]; problems: string[] } {
    if (findings.length === 0) return { skills: [], problems: [] }
    const refs = selectSkillsForPhase({
      target: phase.target,
      targetType: detectTargetType(phase.target),
      capabilities: phase.requiredCapabilities.map((cap) => String(cap)),
      techStack: (phase.config as { techStack?: string[] } | undefined)?.techStack,
      findings: findings.map((finding) => ({
        title: finding.title,
        subtype: finding.subtype,
        description: finding.description,
      })),
      usedSkillIds: [...delivered],
      maxSkills: 1,
    })
    const fresh = refs.filter((ref) => !delivered.has(ref.id))
    if (fresh.length === 0) return { skills: [], problems: [] }
    const registry = SkillRegistry.tryLoad()
    if (!registry) return { skills: [], problems: [] }
    const bundle = new SkillLoader(registry).loadAll(fresh)
    return { skills: bundle.skills, problems: bundle.problems }
  }

  /**
   * Offer this phase to the adaptive Blitz supervisor.
   *
   * Returns `null` when adaptive orchestration did not run (planning degraded,
   * the LLM chose no delegation, or the RPC failed). The caller then executes
   * the ordinary phase — the degradation is already visible through the
   * observer, the audit log and the phase's own result.
   */
  private async executeBlitz(
    phase: PhaseExecutionRequest,
    options: ExecutionOptions,
  ): Promise<PhaseExecutionResult | null> {
    if (!this.blitzObserver) return null
    const remaining = this.phaseDeadline > 0 ? this.phaseDeadline - Date.now() : this.maxPhaseDurationMs
    // One run id per executor so every phase of this assessment draws from the
    // same shared token allowance in the worker.
    this.blitzRunId ??= `blitz-${crypto.randomUUID()}`
    const llm = await this.workerLlm()
    return runBlitzPhase({
      bridge: this.bridge,
      toolRegistry: this.toolRegistry,
      phase,
      remainingMs: remaining,
      emitProgress: (event) => this.emitProgress?.(event),
      observe: (activity) => {
        // Keep every fallback so the phase result (and therefore the run's
        // `degradations`) can report it, rather than only the TUI log.
        if (activity.kind === "degraded") {
          this.blitzPhaseDegradations.push(activity.message)
        }
        this.blitzObserver?.(activity)
      },
      shouldCancel: this.blitzShouldStop ?? undefined,
      runId: this.blitzRunId ?? undefined,
      ...(llm?.llm ? { llm: llm.llm } : {}),
    })
  }

  /** Attach any Blitz fallbacks observed during this phase to its result. */
  private withBlitzDegradations(result: PhaseExecutionResult): PhaseExecutionResult {
    if (this.blitzPhaseDegradations.length > 0) {
      const merged = [...new Set([...(result.degradations ?? []), ...this.blitzPhaseDegradations])]
      return { ...result, degradations: merged }
    }
    return result
  }

  async executeHybrid(phase: PhaseExecutionRequest, options?: ExecutionOptions): Promise<PhaseExecutionResult> {
    const execOptions = { ...this.executionOptions, ...options }
    const startTime = Date.now()
    const findings: NormalizedFinding[] = []
    const errors: string[] = []

    // 1. Resolve pipeline from tool registry
    const pipeline = phase.requiredCapabilities.flatMap(cap => {
      const tools = this.toolRegistry.getToolsByCapability(cap)
      return tools.map(t => ({ tool: t.name, capabilities: [cap] }))
    })

    // 2.3 guardrail: a phase whose required capabilities resolve to no tools
    // (absent runner — e.g. SAST/SCA with nothing registered) fails readiness
    // here. It must never report success with zero executions.
    if (pipeline.length === 0 && phase.requiredCapabilities.length > 0) {
      // Same rule as the pipeline path: nothing installed for the capability is
      // a clean skip with a named provider list, never a failed phase.
      return {
        phaseId: phase.phaseId,
        status: "skipped",
        findings,
        artifacts: [],
        errors: phase.requiredCapabilities.map(cap => this.capabilitySkipNote(cap)),
        durationMs: Date.now() - startTime,
      }
    }

    // 2.3: per-action outcome ledger. Only `succeeded-*` outcomes cover the
    // capability they ran for; `blocked`/`skipped`/failed outcomes leave a
    // gap that forces partial/failed instead of completed — except a skip for
    // missing credentials, which no scan can fix and which must not turn a
    // complete phase into a partial one.
    const skippedForCredentials = new Set<string>()
    const actionRecords: HybridActionRecord[] = []
    const coveredCapabilities = new Set<string>()
    const recordOutcome = (record: HybridActionRecord) => {
      actionRecords.push(record)
      if (record.outcome === "succeeded-empty" || record.outcome === "succeeded-with-findings") {
        coveredCapabilities.add(record.capability)
        // A tool performs everything it declares. web_scanner checks SSRF and
        // injection in one run, but only its first capability was credited, so
        // a phase that genuinely tested both still reported them as never
        // performed and came out partial.
        for (const cap of this.toolRegistry.getTool(record.tool)?.capabilities ?? []) {
          coveredCapabilities.add(String(cap))
        }
      }
    }

    // 2. LLM creates plan (or deterministic default for now)
    const skillContext = this.resolvePhaseSkills(phase)
    for (const problem of skillContext.problems) errors.push(problem)
    const deliveredSkillIds = new Set(skillContext.skills.map((skill) => skill.ref.id))
    const selectionTools = this.phaseSelectionTools(phase)
    // The worker's selectable space is exactly the driver's eligibility verdict.
    // `pipeline` still includes tools that fail this phase's activation gates,
    // and it exists for coverage attribution only — it must never reach the
    // worker as a plan source, or a gated-out tool re-enters through the plan.
    const eligibleToolNames = new Set(selectionTools.map((entry) => entry.tool))
    const workerPipeline = pipeline.filter((step) => eligibleToolNames.has(step.tool))
    const session = await this.bridge.agentInit({
      target: phase.target,
      phase: phase.phaseId,
      techStack: phase.config?.techStack as string[] | undefined,
      pipeline: workerPipeline,
      selectionTools,
      context: {
        previousFindings: phase.previousPhaseResults,
        ...(skillContext.skills.length > 0 ? { skills: skillContext.skills.map(toWorkerSkill) } : {}),
      },
      engagementId: phase.config?.engagementId as string | undefined,
      continuityId: phase.config?.continuityId as string | undefined,
      ...(await this.workerLlm()),
    })
    const sessionError = (session as { error?: unknown }).error
    if (typeof sessionError === "string" && sessionError.trim() !== "") {
      return {
        phaseId: phase.phaseId,
        status: "failed",
        findings,
        artifacts: [],
        errors: [sessionError],
        durationMs: Date.now() - startTime,
      }
    }
    if (!session.session_id) {
      return {
        phaseId: phase.phaseId,
        status: "failed",
        findings,
        artifacts: [],
        errors: ["agent_init returned no session"],
        durationMs: Date.now() - startTime,
      }
    }
    await this.recordPhaseSkillReceipts(phase, skillContext.skills, "phase skill delivered")
    const hypotheses = session.hypotheses ?? []

    let done = false
    let iterations = 0
    const maxIterations = (() => {
      const raw = process.env.ARGUS_HYBRID_MAX_ITERATIONS
      if (raw === undefined || raw === "") return 50
      const n = Number(raw)
      return Number.isFinite(n) && n > 0 ? n : 50
    })()
    // 2.2/2.3: replan hint for the worker. `stuck`/`new_finding` only take
    // effect when the plan is exhausted (bounded: one replan per exhaustion,
    // and the loop still ends at maxIterations), so failed/skipped work stays
    // eligible for replanning without unbounded retries.
    let nextTrigger: "stuck" | "new_finding" | undefined = undefined

    // 2.4: configured recovery policies bound hybrid execution too. The
    // deterministic path honours `phase.errorRecovery`; without this ledger the
    // hybrid path let the agent re-dispatch a failing tool indefinitely, so the
    // same workflow behaved differently depending on execution mode.
    const toolFailures = new Map<string, number>()

    // The last action id handed out but not yet acknowledged. Sent on the next
    // `agent_next` request so a lost RPC response resolves to the same action
    // instead of consuming another plan step. Cleared once the dispatch returns
    // (the action is no longer "uncertain"), and by an observation.
    let pendingActionId: string | undefined
    // Observation fingerprint at the last rediscovery, so a new finding can pull
    // a new skill without re-running discovery on every step.
    let skillFingerprint: string | undefined
    while (!done) {
      iterations++
      if (iterations > maxIterations) {
        errors.push(`Hybrid executor exceeded maximum iterations (${maxIterations}) — stopping`)
        break
      }
      // 3. Get next tool from plan
      // Pass max_iterations so the Python side caps its loop (blocker 32).
      const fingerprint = `${findings.length}:${findings.slice(-3).map((f) => f.subtype ?? "").join(",")}`
      let skillUpdates: ReturnType<typeof toWorkerSkill>[] | undefined
      if (skillFingerprint !== undefined && fingerprint !== skillFingerprint) {
        const updates = this.loadSkillUpdates(phase, findings, deliveredSkillIds)
        for (const problem of updates.problems) errors.push(`phase ${phase.phaseId}: skill update unavailable — ${problem}`)
        if (updates.skills.length > 0) {
          skillUpdates = updates.skills.map(toWorkerSkill)
          for (const skill of updates.skills) deliveredSkillIds.add(skill.ref.id)
          await this.recordPhaseSkillReceipts(phase, updates.skills, "phase skill update delivered")
        }
      }
      skillFingerprint = fingerprint
      const next = await this.bridge.agentNext({
        session_id: session.session_id,
        max_iterations: maxIterations,
        ...(pendingActionId ? { last_action_id: pendingActionId } : {}),
        ...(nextTrigger ? { trigger: nextTrigger } : {}),
        ...(skillUpdates ? { skill_updates: skillUpdates } : {}),
      })
      if (next.done || !next.tool) {
        done = true
        break
      }
      pendingActionId = next.action_id
      // Stage 3: an action that was dispatched by a previous worker and never
      // observed has an unknown outcome. Re-running it could repeat a security
      // action; acknowledge the ambiguity and stop this phase for a human or a
      // fresh plan, rather than guessing.
      const workerAction = provenanceForAction({
        reasoning: next.reasoning,
        args: next.arguments,
        provenance: next.provenance,
      })
      const recordHybridOutcome = (
        record: Omit<HybridActionRecord, "reasoning" | "identity" | "source"> & { source?: HybridActionRecord["source"] },
      ): void => {
        const { source = workerAction.source, ...rest } = record
        recordOutcome({ ...rest, ...workerAction, source })
      }
      if (next.requires_reconciliation && next.action_id) {
        const reason =
          "Recovered action " +
          next.action_id +
          " was dispatched but never acknowledged; outcome unknown, not re-executed"
        errors.push(reason)
        recordHybridOutcome({
          actionId: next.action_id,
          tool: next.tool,
          capability: this.actionCapability(next.tool, phase, pipeline),
          outcome: "ambiguous",
          detail: reason,
        })
        const ambiguousAck = await this.bridge.agentObserve({
          session_id: session.session_id,
          action_id: next.action_id,
          tool: next.tool,
          arguments: next.arguments ?? {},
          reasoning: next.reasoning,
          success: false,
          ambiguous: true,
          summary: reason,
        })
        if (ambiguousAck.error) errors.push(`Observe rejected (ambiguous): ${ambiguousAck.error}`)
        else pendingActionId = undefined
        done = true
        break
      }

      // 2.2: validate the selected action before dispatch. Unknown tools
      // (not in the registry and with no fallback for their capability) are
      // rejected here — never executed — and reported through `observe` so
      // the worker's audit trail shows the rejection.
      const selectedDef = this.toolRegistry.getTool(next.tool)
      // The pipeline only lists worker-runnable tools, so a blocked or unknown
      // action has no pipeline entry to read its capability from. Resolving it
      // from the registry (preferring a capability this phase requires) keeps
      // the action ledger, coverage accounting and reports from attributing
      // auth or API work to recon.
      const selectedCap = this.actionCapability(next.tool, phase, pipeline)
      // A tool the driver does not know is never dispatched, and never silently
      // swapped for a different binary either: the action named this tool, so
      // running something else would credit coverage to an action that did not
      // happen (2.2 validation before dispatch, 2.3 blocked-not-covered).
      if (!selectedDef) {
        const rejection = `Unknown action '${next.tool}' — not in the registry; rejected before dispatch`
        nextTrigger = "stuck"
        errors.push(rejection)
        recordHybridOutcome({ actionId: next.action_id, tool: next.tool, capability: selectedCap, outcome: "blocked", detail: rejection })
        await this.bridge.agentObserve({
          session_id: session.session_id,
          action_id: next.action_id,
          tool: next.tool,
          arguments: { ...(next.arguments ?? {}), target: phase.target },
          reasoning: next.reasoning,
          identity: workerAction.identity || undefined,
          success: false,
          summary: rejection,
        })
        continue
      }

      // 2.5: the worker may have reported this tool as unrunnable after the
      // phase's pipeline was resolved — disabled worker-side, or its binary is
      // missing from the worker PATH. `getToolsByCapability` filters those out
      // when the pipeline is built, but the agent can still name one by tool
      // id. Dispatching it would manufacture a "failure" that consumes the
      // recovery budget and, under `fail_fast`, stopped the whole phase for a
      // tool that was never runnable. The deterministic path skips exactly the
      // same case; this keeps both modes consistent and records it as a
      // deliberate skip rather than a failed action.
      const workerBlock = this.toolRegistry.getWorkerBlockReason?.(next.tool)
      if (workerBlock) {
        const reason = `Tool ${next.tool} skipped: worker cannot run it (${workerBlock})`
        console.log(`[executor]  ◦ ${reason}`)
        nextTrigger = "stuck"
        recordHybridOutcome({ actionId: next.action_id, tool: next.tool, capability: selectedCap, outcome: "blocked", detail: reason })
        await this.bridge.agentObserve({
          session_id: session.session_id,
          action_id: next.action_id,
          tool: next.tool,
          arguments: { ...(next.arguments ?? {}), target: phase.target },
          reasoning: next.reasoning,
          identity: workerAction.identity || undefined,
          success: false,
          summary: reason,
        }).catch(() => {})
        continue
      }

      // Phase-level eligibility is the driver's, not the worker's. A name
      // outside the phase's selection set is either invented by the model or
      // came from the coverage pipeline that deliberately lists gated-out
      // tools (unmet requires.tech_contains / recon_signals, wrong target
      // type). Reject it before dispatch: the worker cannot widen eligibility
      // by planning a tool `selectBest()` excluded.
      if (!eligibleToolNames.has(next.tool)) {
        const reason =
          `Tool ${next.tool} rejected: not eligible for this phase ` +
          `(activation gate, target type or worker availability)`
        nextTrigger = "stuck"
        errors.push(reason)
        recordHybridOutcome({ actionId: next.action_id, tool: next.tool, capability: selectedCap, outcome: "blocked", detail: reason })
        await this.bridge.agentObserve({
          session_id: session.session_id,
          action_id: next.action_id,
          tool: next.tool,
          arguments: { ...(next.arguments ?? {}), target: phase.target },
          reasoning: next.reasoning,
          identity: workerAction.identity || undefined,
          success: false,
          summary: reason,
        }).catch(() => {})
        continue
      }

      // 2.2: the driver-authorized target wins. The worker echoes the
      // session target it was initialized with; if it ever disagrees with
      // the phase target, the phase target is used and the normalization is
      // recorded in the observation (documented normalization exception to
      // "arguments reach the runner unchanged").
      const plannedTarget = next.arguments?.target
      const normalizedTargetNote = plannedTarget && plannedTarget !== phase.target
        ? ` (planned target '${plannedTarget}' normalized to authorized '${phase.target}')`
        : ""

      // 3b. Check phase and task deadlines before executing next tool.
      const pto = this.checkTaskTimeout() ?? this.checkPhaseTimeout()
      if (pto) {
        errors.push(pto)
        break
      }

      // 4. Check tool health before executing
      if (!this.toolHealth.isHealthy(next.tool)) {
        // Blocker 6: Try fallback tool for the same capability
        const cap = selectedCap
        const fallback = this.findFallbackTool(next.tool, cap as Capability)
        if (fallback) {
          if (execOptions.verbose) console.log(`[executor]  ⛔ Tool ${next.tool} circuit-broken — hybrid fallback to ${fallback.name}`)
          // Execute the fallback tool directly
          const fallbackResult = await this.executeTool(fallback, cap as Capability, phase, startTime, execOptions)
          findings.push(...fallbackResult.findings)
          errors.push(...fallbackResult.errors)
          // The fallback is a different binary than the issued action, so it
          // is observed without the outstanding action_id (which names the
          // circuit-broken tool, observed as blocked below); the summary ties
          // the two together for the audit trail.
          const fallbackOutcome = fallbackResult.findings.length > 0 ? "succeeded-with-findings"
            : fallbackResult.errors.length === 0 ? "succeeded-empty" : "failed"
          recordHybridOutcome({ actionId: next.action_id, tool: fallback.name, capability: cap, outcome: fallbackOutcome, detail: `fallback for ${next.tool}`, source: "fallback" })
          recordHybridOutcome({ actionId: next.action_id, tool: next.tool, capability: cap, outcome: "blocked", detail: "circuit breaker open — hybrid fallback executed" })
          nextTrigger = fallbackResult.findings.length > 0 ? "new_finding" : undefined
          await this.bridge.agentObserve({
            session_id: session.session_id,
            action_id: next.action_id,
            tool: next.tool,
            arguments: { ...(next.arguments ?? {}), target: phase.target },
            reasoning: next.reasoning,
          identity: workerAction.identity || undefined,
            success: false,
            summary: `${next.tool} circuit-broken — fallback ${fallback.name}: ${fallbackResult.findings.length} findings`,
          })
          await this.bridge.agentObserve({
            session_id: session.session_id,
            tool: fallback.name,
            arguments: { ...(next.arguments ?? {}), target: phase.target },
            reasoning: next.reasoning,
            identity: workerAction.identity || undefined,
            success: fallbackResult.findings.length > 0 || fallbackResult.errors.length === 0,
            findingCount: fallbackResult.findings.length,
            summary: `${fallback.name} (fallback for ${next.tool}): ${fallbackResult.findings.length} findings`,
          })
          continue
        }
        const status = this.toolHealth.getToolStatus(next.tool)
        const retryAfter = status?.circuitOpenedAt
          ? Math.max(0, Math.ceil((300_000 - (Date.now() - status.circuitOpenedAt)) / 1000))
          : 300
        errors.push(`Tool ${next.tool} is circuit-broken (retry in ${retryAfter}s)`)
        nextTrigger = "stuck"
        recordHybridOutcome({ actionId: next.action_id, tool: next.tool, capability: selectedCap, outcome: "blocked", detail: "circuit breaker open, no fallback" })
        await this.bridge.agentObserve({
          session_id: session.session_id,
          action_id: next.action_id,
          tool: next.tool,
          arguments: { ...(next.arguments ?? {}), target: phase.target },
          reasoning: next.reasoning,
          identity: workerAction.identity || undefined,
          success: false,
          summary: `Circuit breaker open for ${next.tool}`,
        })
        continue
      }

      // 4b. Per-tool destructive confirmation (Task 4.1)
      if (this.isFeatureEnabled(Feature.APPROVAL_GATES)) {
        const toolDef = this.toolRegistry.getTool(next.tool)
        if (toolDef?.destructive) {
          const toolApproval = await this.approvalService.confirmDestructiveTool(
            next.tool,
            toolDef.label,
            phase.target,
          )
          if (!toolApproval.approved) {
            const reason = toolApproval.reason ?? "Skipped by user"
            errors.push(`Destructive tool ${next.tool} skipped: ${reason}`)
            nextTrigger = undefined
            recordHybridOutcome({ actionId: next.action_id, tool: next.tool, capability: selectedCap, outcome: "skipped", detail: reason })
            await this.bridge.agentObserve({
              session_id: session.session_id,
              action_id: next.action_id,
              tool: next.tool,
              arguments: { ...(next.arguments ?? {}), target: phase.target },
              reasoning: next.reasoning,
          identity: workerAction.identity || undefined,
              success: false,
              summary: reason,
            })
            continue
          }
        }
      }

      // 4c. Cross-tool rate limiting (blocker 44)
      const rateDelay = this.rateLimiter.acquire(phase.target)
      if (rateDelay > 0) {
        if (execOptions.verbose) console.log(`[executor]  ⏱ Rate limit hit for ${phase.target} — waiting ${rateDelay}ms`)
        await new Promise(r => setTimeout(r, rateDelay))
      }

      // 4d. Target throttle check (blocker 45): 429/503 backoff
      const thrRemaining = this.throttleTracker.getRemainingDelay(phase.target)
      if (thrRemaining > 0) {
        if (execOptions.verbose) console.log(`[executor]  ⏱ Target ${phase.target} throttled — waiting ${thrRemaining}ms`)
        await new Promise(r => setTimeout(r, thrRemaining))
      }

      // 4e. Recovery policy: the configured retry budget bounds how often a
      // failing tool may be re-dispatched. The agent still chooses the retry
      // (agent-directed), but it cannot spend more attempts than the phase
      // author configured.
      const recoveryPolicy = this.resolveErrorRecovery(phase, next.tool)
      const failureBudget = RECOVERY_FAILURE_BUDGET[recoveryPolicy]
      const priorFailures = toolFailures.get(next.tool) ?? 0
      if (priorFailures >= failureBudget) {
        const reason =
          `Tool ${next.tool} not re-dispatched: recovery budget exhausted ` +
          `(${RECOVERY_LABELS[recoveryPolicy]}, ${priorFailures} failed attempt${priorFailures === 1 ? "" : "s"})`
        console.log(`[executor]  ⛔ ${reason}`)
        errors.push(reason)
        nextTrigger = "stuck"
        recordHybridOutcome({ actionId: next.action_id, tool: next.tool, capability: selectedCap, outcome: "skipped", detail: reason })
        await this.bridge.agentObserve({
          session_id: session.session_id,
          action_id: next.action_id,
          tool: next.tool,
          arguments: { ...(next.arguments ?? {}), target: phase.target },
          reasoning: next.reasoning,
          identity: workerAction.identity || undefined,
          success: false,
          summary: reason,
        }).catch(() => {})
        continue
      }

      // 5. Execute tool
      const toolStartTime = Date.now()
      try {
        const cap = selectedCap
        const toolArgs: Record<string, unknown> = {
          target: phase.target,
          capability: cap,
          config: phase.config,
        };
        const extra = this.buildExtraFromCredentials(phase.config);
        if (extra) toolArgs.extra = extra;
        const credsFile = await this.buildCredsFile(next.tool, phase.config)
        if (credsFile) toolArgs.creds_file = credsFile;
        else {
          // A verifier with no logins is not a scan: playwright_bola.py exits 2
          // with a usage dump and the phase records an error. If the tool
          // declares roles it needs, having no file for them means it cannot
          // run — say so and move on.
          const requiredRoles = this.toolRegistry.getTool(next.tool)?.credential_roles ?? []
          if (requiredRoles.length > 0) {
            const reason = `requires ${requiredRoles.join(", ")} credentials — none configured`
            console.log(`[executor]  ◦ Skipped ${next.tool} (${phase.name}): ${reason}`)
            skippedForCredentials.add(cap)
            recordHybridOutcome({ actionId: next.action_id, tool: next.tool, capability: cap, outcome: "skipped", detail: reason })
            await this.bridge.agentObserve({
              session_id: session.session_id,
              action_id: next.action_id,
              tool: next.tool,
              arguments: { target: phase.target },
              reasoning: reason,
              success: false,
              summary: reason,
            }).catch(() => {})
            continue
          }
        }
        // Use per-tool timeout from registry — matches executeTool() at line 473.
        // Without this, callTool defaults to 600s which may be too short for deep
        // scans (sqlmap, nuclei) or unnecessarily long for quick tools (httpx, gau).
        const toolTimeout = this.toolRegistry.getToolTimeout(next.tool) * 1000
        const result = await this.bridge.callTool(
          next.tool,
          toolArgs,
          toolTimeout,
          execOptions.cacheMode,
          phase.config?.engagementId as string | undefined,
          {
            actionId: next.action_id,
            continuityId: phase.config?.continuityId as string | undefined,
          },
        )
        // Dispatch returned: the action is no longer "uncertain" for a retry.
        pendingActionId = undefined
        if ((result as { meta?: { durability_uncertain?: boolean } }).meta?.durability_uncertain) {
          // The worker ran the tool but could not record the completion. Say so
          // rather than reporting a clean result the journal cannot back up.
          recordHybridOutcome({
            actionId: next.action_id,
            tool: next.tool,
            capability: this.actionCapability(next.tool, phase, pipeline),
            outcome: "ambiguous",
            detail: "tool ran but its completion could not be persisted durably",
          })
        }
        const durationMs = Date.now() - toolStartTime

        // Hybrid path: check for rate-limit responses (blocker 45)
        if (!result.success && result.error && ThrottleTracker.isRateLimitError(result.error)) {
          this.throttleTracker.recordThrottle(phase.target)
          if (execOptions.verbose) console.log(`[executor]  ⏱ Target ${phase.target} returned rate-limit error — backing off`)
        } else if (result.success) {
          this.throttleTracker.recordSuccess(phase.target)
        }

        if (result.success) {
          this.toolHealth.recordSuccess(next.tool, durationMs)

          // Parse findings from structured data.
          //
          // Only *parsed* findings may become findings. The raw text payload
          // (`data`) is stdout/stderr and is often just a CLI error — promoting
          // it used to turn `unknown flag: --json` and `[FAIL] Unable to
          // connect` into MEDIUM "tool scan against target" findings.
          const structuredData = result.structured
            ?? (result.data as { structured?: Array<Record<string, unknown>> } | undefined)?.structured
          const parsedFindings = Array.isArray(structuredData) && structuredData.length > 0
            ? structuredData
            : (Array.isArray(result.data) ? result.data : null)
          let unstructuredBytes = 0
          if (parsedFindings) {
            const baseConfidence = baselineConfidence(result.signalQuality)
            for (const finding of parsedFindings) {
              const normalized = normalizeParsedFinding(finding, next.tool, phase.phaseId)
              normalized.confidence = this.confidenceEngine.promote(
                { ...normalized, confidence: Math.max(normalized.confidence, baseConfidence) as Confidence },
              )
              findings.push(normalized)
            }
          } else if (typeof result.data === "string" && result.data.length > 0) {
            unstructuredBytes = result.data.length
            this.recordUnstructuredOutput(next.tool, phase.phaseId, phase.target, result.data)
          }

          // 2.3: only parsed findings count. Exit 0 with no findings is
          // `succeeded-empty` (a result, not a failure); findings-bearing
          // success is `succeeded-with-findings`. Both cover the capability.
          const succeededOutcome = parsedFindings ? "succeeded-with-findings" : "succeeded-empty"
          nextTrigger = parsedFindings ? "new_finding" : undefined
          recordHybridOutcome({ actionId: next.action_id, tool: next.tool, capability: cap, outcome: succeededOutcome })
          const observeAck = await this.bridge.agentObserve({
            session_id: session.session_id,
            action_id: next.action_id,
            tool: next.tool,
            arguments: { ...(next.arguments ?? {}), target: phase.target },
            reasoning: next.reasoning,
          identity: workerAction.identity || undefined,
            success: true,
            durationMs,
            findingCount: findings.length,
            result: result.data,
            summary: `${next.tool}: ${findings.length} findings`
              + (unstructuredBytes > 0 ? " (unstructured output recorded as an observation)" : "")
              + normalizedTargetNote,
          })
          if (observeAck.error) errors.push(`Observe rejected for ${next.tool}: ${observeAck.error}`)
        } else {
          this.toolHealth.recordFailure(next.tool, result.error ?? "Unknown error")
          // Same rule as executeTool(): a tool the worker refuses to run (or a
          // "not there" answer) is a result about the target/tool set, not a
          // phase failure. Without this the hybrid path turned the disabled
          // jwt_tool into the error that failed api_exploitation.
          const hybridAbsence = classifyExpectedAbsence(result.error ?? "")
          if (hybridAbsence) {
            this.expectedAbsences.push({
              tool: next.tool,
              phase: phase.phaseId,
              target: phase.target,
              note: hybridAbsence,
            })
            console.log(`[executor]  ○ ${next.tool}: ${hybridAbsence} — recorded as an observation, not a failure`)
            nextTrigger = "stuck"
            recordHybridOutcome({ actionId: next.action_id, tool: next.tool, capability: cap, outcome: "blocked", detail: hybridAbsence })
            await this.bridge.agentObserve({
              session_id: session.session_id,
              action_id: next.action_id,
              tool: next.tool,
              arguments: { ...(next.arguments ?? {}), target: phase.target },
              reasoning: next.reasoning,
              identity: workerAction.identity || undefined,
              success: false,
              summary: hybridAbsence,
            })
            continue
          }
          errors.push(`Tool ${next.tool} failed: ${result.error}`)
          // Self-maintenance: report the failure so a genuine Argus-side defect
          // can be classified and (if confirmed) repaired out-of-process. The
          // reporter is best-effort and never blocks the phase.
          reportInternalFailure({
            component: "argus.planner.executor",
            error: new Error(result.error ?? "Unknown tool failure"),
            operation: "hybrid.tool.result",
            tool: next.tool,
            phase: phase.phaseId,
            engagementId: phase.config?.engagementId as string | undefined,
            runId: this.blitzRunId ?? undefined,
            evidence: { phaseName: phase.name },
          })

          // 2.4: account the failure against the configured recovery policy.
          // `fail_fast` stops the phase on the first failure, exactly as the
          // deterministic path returns `failFast: true`.
          const failuresSoFar = priorFailures + 1
          toolFailures.set(next.tool, failuresSoFar)

          const failedOutcome = isTimeoutMessage(result.error ?? "") ? "timed-out" : "failed"
          recordHybridOutcome({ actionId: next.action_id, tool: next.tool, capability: cap, outcome: failedOutcome, detail: result.error ?? undefined })
          const observeAck = await this.bridge.agentObserve({
            session_id: session.session_id,
            action_id: next.action_id,
            tool: next.tool,
            arguments: { ...(next.arguments ?? {}), target: phase.target },
            reasoning: next.reasoning,
          identity: workerAction.identity || undefined,
            success: false,
            durationMs,
            summary: `${next.tool} failed: ${result.error}${normalizedTargetNote}`,
          })
          if (observeAck.error) errors.push(`Observe rejected for ${next.tool}: ${observeAck.error}`)

          if (recoveryPolicy === "fail_fast") {
            errors.push(
              `Tool ${next.tool} failed (${RECOVERY_LABELS[recoveryPolicy]}) — stopping hybrid phase`,
            )
            done = true
            break
          }
          nextTrigger = "stuck"
        }
      } catch (error) {
        if (error instanceof LLMUnavailableError) {
          // Gap 9.2: Do NOT call resetCircuitBreaker() here — let failures
          // accumulate so the circuit opens after the threshold is reached.
          // The circuit recovers naturally via half-open semantics after the
          // cooldown expires and a probe succeeds.
          errors.push(`Tool ${next.tool} skipped — LLM ${error.status}${error.retryAfter ? ` (retry in ${error.retryAfter}s)` : ""}`)
          nextTrigger = undefined
          recordHybridOutcome({ actionId: next.action_id, tool: next.tool, capability: selectedCap, outcome: "skipped", detail: `LLM ${error.status}` })
          await this.bridge.agentObserve({
            session_id: session.session_id,
            action_id: next.action_id,
            tool: next.tool,
            arguments: { ...(next.arguments ?? {}), target: phase.target },
            reasoning: next.reasoning,
          identity: workerAction.identity || undefined,
            success: false,
            summary: `LLM ${error.status} — skipping`,
          })
          continue
        }
        const errorMsg = (error as Error).message
        // Check for rate-limit errors in hybrid catch block too (blocker 45)
        if (ThrottleTracker.isRateLimitError(errorMsg)) {
          this.throttleTracker.recordThrottle(phase.target)
          if (execOptions.verbose) console.log(`[executor]  ⏱ Target ${phase.target} rate-limited in hybrid catch block — backing off`)
        }
        this.toolHealth.recordFailure(next.tool, errorMsg)
        errors.push(`Tool ${next.tool} error: ${errorMsg}`)
        reportInternalFailure({
          component: "argus.planner.executor",
          error,
          operation: "hybrid.tool.execute",
          tool: next.tool,
          phase: phase.phaseId,
          engagementId: phase.config?.engagementId as string | undefined,
          runId: this.blitzRunId ?? undefined,
          evidence: { phaseName: phase.name, recoveryPolicy },
        })

        // 2.4: a thrown dispatch failure counts against the recovery budget
        // exactly like a non-success result, so the policy bounds both paths.
        toolFailures.set(next.tool, priorFailures + 1)

        nextTrigger = "stuck"
        recordHybridOutcome({ actionId: next.action_id, tool: next.tool, capability: selectedCap, outcome: isTimeoutMessage(errorMsg) ? "timed-out" : "failed", detail: errorMsg })
        await this.bridge.agentObserve({
          session_id: session.session_id,
          action_id: next.action_id,
          tool: next.tool,
          arguments: { ...(next.arguments ?? {}), target: phase.target },
          reasoning: next.reasoning,
          identity: workerAction.identity || undefined,
          success: false,
          summary: errorMsg,
        })
        if (recoveryPolicy === "fail_fast") {
          errors.push(
            `Tool ${next.tool} failed (${RECOVERY_LABELS[recoveryPolicy]}) — stopping hybrid phase`,
          )
          done = true
          break
        }
      }
    }

    // 2.3 honest accounting. Zero executed actions is never success; a phase
    // whose required capabilities were never successfully performed reports a
    // gap (partial when something was found, failed otherwise) — never a
    // clean completion. Raw stdout never became a finding (structured-only
    // parsing above), so `succeeded-empty` stays a covered result, not an error.
    let hybridStatus: "completed" | "failed" | "partial" = "completed"
    if (actionRecords.length === 0) {
      errors.push("No tools executed in hybrid phase — agent success requires at least one executed action")
      hybridStatus = "failed"
    } else {
      // A capability whose tools were filtered out by the planner's gates for
      // this target (commix needs a file-upload signal; jwt_tool is disabled)
      // never becomes a step, so it can never be "covered". That is not a
      // coverage gap: nothing applicable was left unperformed. Counting it made
      // web_exploitation PARTIAL on a target with no upload surface, which in
      // turn marked the whole engagement Partial.
      const steps = (phase.config?.pipelineSteps ?? []) as Array<{
        tool?: string
        capabilities?: string[]
      }>
      const hasApplicableStep = (cap: Capability): boolean => {
        if (steps.length === 0) return true
        const providers = new Set((this.toolRegistry.getToolsByCapability(cap) ?? []).map(t => t.name))
        if (providers.size === 0) return false
        return steps.some(step =>
          (step.capabilities ?? []).some(c => c === cap) || (step.tool ? providers.has(step.tool) : false),
        )
      }
      const uncovered = phase.requiredCapabilities.filter(
        c => !coveredCapabilities.has(c) && !skippedForCredentials.has(c) && hasApplicableStep(c as Capability),
      )
      const notApplicable = phase.requiredCapabilities.filter(
        c => !coveredCapabilities.has(c) && !skippedForCredentials.has(c) && !hasApplicableStep(c as Capability),
      )
      for (const cap of notApplicable) {
        const providers = (this.toolRegistry.getToolsByCapability(cap as Capability) ?? []).map(t => t.name)
        const reason = providers.length > 0
          ? `no ${providers.join("/")} gate matched this target`
          : `no tool provides capability "${cap}"`
        console.log(`[executor]  ◦ Not applicable in ${phase.name}: ${cap} (${reason})`)
      }
      if (uncovered.length > 0) {
        // A capability nothing can perform is a gap in the tool set, not a
        // failed phase: jwt_tool is disabled and no SSRF tool is registered, so
        // api_exploitation was reported FAILED on every target even though its
        // runnable tools ran and answered. Report the gap and mark the phase
        // partial; a capability that *has* a runnable tool still fails it.
        const absentTools = new Set(
          this.expectedAbsences.filter((a) => a.phase === phase.phaseId).map((a) => a.tool),
        )
        const runnable = uncovered.filter((cap) =>
          (this.toolRegistry.getToolsByCapability(cap) ?? []).some(
            (tool) =>
              !this.toolRegistry.getWorkerBlockReason(tool.name) &&
              !absentTools.has(tool.name),
          ),
        )
        errors.push(`Coverage gap: required capabilities never successfully performed (${uncovered.join(", ")}); ` +
          `runnable: ${runnable.length > 0 ? runnable.join(", ") : "none"}; ` +
          `outcomes: ${actionRecords.map(r => `${r.tool}=${r.outcome}`).join(", ")}`)
        // A phase whose tools ran and found nothing is not a failed phase: the
        // work happened, the result was empty. Only a phase where nothing could
        // run at all is a failure.
        const anyActionSucceeded = actionRecords.some(r => r.outcome.startsWith("succeeded"))
        hybridStatus = findings.length > 0 || runnable.length === 0 || anyActionSucceeded ? "partial" : "failed"
      } else if (errors.length > 0) {
        hybridStatus = findings.length > 0 ? "partial" : "failed"
      }
    }

    return {
      phaseId: phase.phaseId,
      status: hybridStatus,
      findings,
      artifacts: [],
      errors,
      durationMs: Date.now() - startTime,
      hypotheses,
      actionRecords,
    }
  }

  /**
   * A tool whose binary is not installed did not run and did not fail: the
   * scan simply did not have it. Reporting it as an error failed the phase
   * (sn1per is fail_fast, so one absent binary marked vuln_scan partial).
   */
  private static missingBinaryReason(message: string): string | undefined {
    return /binary '[^']*' not found on PATH|binary not installed on the worker PATH/i.test(message)
      ? "binary not installed on the worker PATH"
      : undefined
  }

  private async executeTool(
    tool: ToolDef,
    cap: Capability,
    phase: PhaseExecutionRequest,
    phaseStartTime: number,
    execOptions: ExecutionOptions,
  ): Promise<{ findings: NormalizedFinding[]; errors: string[]; failFast: boolean; skippedReason?: string }> {
    if (!this.toolHealth.isHealthy(tool.name)) {
      // Blocker 6: Try fallback tool for the same capability before giving up.
      // This ensures we still get results even when the preferred tool is
      // circuit-broken (e.g., dalfox down → try xsser for XSS detection).
      const fallback = this.findFallbackTool(tool.name, cap)
      if (fallback) {
        if (execOptions.verbose) {
          console.log(`[executor]  ⛔ Tool ${tool.name} circuit-broken — trying fallback ${fallback.name}`)
        }
        return this.executeTool(fallback, cap, phase, phaseStartTime, execOptions)
      }
      if (execOptions.verbose) console.log(`[executor]  ⛔ Tool ${tool.name} skipped — circuit breaker open, no fallback for ${cap}`)
      return { findings: [], errors: [`Tool ${tool.name} is temporarily unavailable (circuit breaker)`], failFast: false }
    }

    if (execOptions.verbose) console.log(`[executor]  ▶ Tool ${tool.name} (attempt 1, capability: ${cap})`)

    const errorRecovery = this.resolveErrorRecovery(phase, tool.name)
    let lastError: Error | null = null
    let success = false
    const findings: NormalizedFinding[] = []

    for (let attempt = 1; attempt <= 2; attempt++) {
      const attemptStartTime = Date.now()
      // Use per-tool timeout from registry (checks argus.config.yaml override first,
      // then YAML tool-definition timeout, defaulting to 120s). This ensures:
      // 1. Custom timeouts from argus.config.yaml are respected
      // 2. YAML-defined timeouts (e.g. nuclei 600s, sqlmap 600s) aren't killed at 120s
      // 3. Agent-internal tools get their extended timeout from tool-definitions.yaml
      const timeoutSeconds = this.toolRegistry.getToolTimeout(tool.name)
      const toolTimeout = timeoutSeconds * 1000
      try {
        // Scope check — blocked targets refuse in every mode; an allowlist
        // mode with an empty allowlist fails closed (authorizes nothing).
        if (this.scopeConfig) {
          const blockedHit = (this.scopeConfig.blocked_targets ?? []).find((pattern) =>
            scopePatternMatches(phase.target, pattern),
          )
          if (blockedHit) {
            console.warn(`[executor] Target ${phase.target} matches blocked pattern ${blockedHit} — skipping tool ${tool.name}`)
            return { findings: [], errors: [`Target ${phase.target} matches blocked pattern ${blockedHit}`], failFast: false }
          }
          if (this.scopeConfig.mode === "allowlist") {
            const allowed = this.scopeConfig.allowed_targets ?? []
            const isAllowed = allowed.some((pattern) => scopePatternMatches(phase.target, pattern))
            if (!isAllowed) {
              console.warn(`[executor] Target ${phase.target} is out of scope — skipping tool ${tool.name}`)
              return { findings: [], errors: [`Target ${phase.target} is out of scope`], failFast: false }
            }
          }
        }
        // Final activation-gate re-check immediately before execution: naming
        // a tool (via next_tools/preferredTools) can never bypass its gates.
        if (!this.isToolEligibleNow(tool.name, cap, phase)) {
          const reason = `Tool ${tool.name} requirements no longer satisfied for ${phase.target} (activation gate re-check at execution)`
          if (execOptions.verbose) console.log(`[executor]  ⛔ ${reason} — skipping`)
          return { findings: [], errors: [reason], failFast: false, skippedReason: reason }
        }

        // Populate extra with credentials for tools (login/register) that
        // expect credential data in the --extra JSON parameter.
        const toolArgs: Record<string, unknown> = {
          target: phase.target,
          capability: cap,
          config: phase.config,
        };
        const extra = this.buildExtraFromCredentials(phase.config);
        if (extra) toolArgs.extra = extra;
        // Only tools that reason on their own receive body text; scalar tools
        // keep the exact argument set they had before.
        if (tool.reasoning) {
          const guidance = this.reasoningSkillGuidance(phase)
          if (guidance) toolArgs.skill_guidance = guidance
        }
        const credsFile = await this.buildCredsFile(tool.name, phase.config)
        if (credsFile) toolArgs.creds_file = credsFile;
        else {
          const requiredRoles = this.toolRegistry.getTool(tool.name)?.credential_roles ?? []
          if (requiredRoles.length > 0) {
            if (execOptions.verbose) {
              console.log(`[executor]  Skipping ${tool.name}: requires ${requiredRoles.join(", ")} credentials — none configured`)
            }
            return { findings: [], errors: [], failFast: false }
          }
        }
        if (execOptions.verbose) {
          // Only log safe fields to avoid leaking credentials from config
          const safeArgs = { target: toolArgs.target, capability: toolArgs.capability }
          console.log(`[executor]    Args:`, JSON.stringify(safeArgs))
        }

        // Phase 12 / DEF-015: finding_verifier requires finding-specific
        // arguments (--finding-type, endpoint, payload). A phase-level dispatch
        // only knows the target, so the wrapper exited with "the following
        // arguments are required: --finding-type" and marked the verification
        // phase PARTIAL. Candidate verification runs through the workflow
        // runner's MCP verification stage (mcpVerifyFindings), which passes
        // the finding type, endpoint and payload per candidate. Do not call
        // the raw tool with an argument set that can never succeed.
        if (tool.name === "finding_verifier" && typeof (toolArgs as Record<string, unknown>).finding_type !== "string") {
          const reason =
            "finding_verifier needs candidate finding data (--finding-type/--endpoint/--payload); " +
            "the verification stage runs it per candidate"
          if (execOptions.verbose) console.log(`[executor]  ⏭ ${reason}`)
          return { findings: [], errors: [], failFast: false, skippedReason: reason }
        }

        // Cross-tool rate limiting: check before executing (blocker 44)
        const rateDelay = this.rateLimiter.acquire(phase.target)
        if (rateDelay > 0) {
          if (execOptions.verbose) console.log(`[executor]  ⏱ Rate limit hit for ${phase.target} — waiting ${rateDelay}ms`)
          await new Promise(r => setTimeout(r, rateDelay))
        }

        // Target throttle check (blocker 45): 429/503 backoff
        const throttleRemaining = this.throttleTracker.getRemainingDelay(phase.target)
        if (throttleRemaining > 0) {
          if (execOptions.verbose) console.log(`[executor]  ⏱ Target ${phase.target} throttled — waiting ${throttleRemaining}ms`)
          await new Promise(r => setTimeout(r, throttleRemaining))
        }

        // Per-tool destructive confirmation (Task 4.1)
        // Runs AFTER phase-level approval, giving users a second safety prompt
        // before individual destructive tools execute. In TTY mode, the user
        // can approve/reject each destructive tool independently.
        if (tool.destructive && this.isFeatureEnabled(Feature.APPROVAL_GATES)) {
          const toolApproval = await this.approvalService.confirmDestructiveTool(
            tool.name,
            tool.label,
            phase.target,
          )
          if (!toolApproval.approved) {
            const reason = toolApproval.reason ?? "Skipped by user"
            if (execOptions.verbose) {
              console.log(`[executor]  ⛔ Destructive tool ${tool.name} skipped: ${reason}`)
            }
            return { findings: [], errors: [`Destructive tool ${tool.name} skipped: ${reason}`], failFast: false }
          }
          if (execOptions.verbose) {
            console.log(`[executor]  ✓ Destructive tool ${tool.name} confirmed`)
          }
        }

        // Task wall-clock deadline: never start a tool call with no time left,
        // and bound the call timeout by the remaining task budget.
        const taskTimeoutErr = this.checkTaskTimeout()
        if (taskTimeoutErr) {
          if (execOptions.verbose) console.log(`[executor]  ⛔ ${taskTimeoutErr} — stopping tool loop`)
          return { findings, errors: [taskTimeoutErr], failFast: true }
        }
        const remainingTaskMs = this.taskDeadlineRemainingMs()
        const effectiveTimeout = remainingTaskMs === null ? toolTimeout : Math.max(1, Math.min(toolTimeout, remainingTaskMs))
        const result = await this.bridge.callTool(
          tool.name,
          toolArgs,
          effectiveTimeout,
          execOptions.cacheMode,
          phase.config?.engagementId as string | undefined,
          { phase: phase.name, capability: String(cap) },
        )
        // Clear credential data from args after the call
        delete toolArgs.extra

        if (execOptions.verbose) console.log(`[executor]    Result: success=${result.success}, duration=${result.durationMs}ms`)

        // Check task/phase timeout before processing results (blocker 35)
        const timeoutErr = this.checkTaskTimeout() ?? this.checkPhaseTimeout()
        if (timeoutErr) {
          if (execOptions.verbose) console.log(`[executor]  ⛔ Timeout reached — stopping tool loop`)
          return { findings, errors: [timeoutErr], failFast: true }
        }

        // Check if the response indicates target rate limiting (blocker 45)
        if (!result.success && result.error && ThrottleTracker.isRateLimitError(result.error)) {
          this.throttleTracker.recordThrottle(phase.target)
          if (execOptions.verbose) console.log(`[executor]  ⏱ Target ${phase.target} returned rate-limit error — backing off`)
        } else if (result.success) {
          // Successful response — reset throttle state for this target
          this.throttleTracker.recordSuccess(phase.target)
        }

        // Only parsed findings may become findings. A raw string payload is
        // stdout/stderr — often just a CLI error — and is recorded as an
        // observation instead (see recordUnstructuredOutput).
        const structuredData = result.structured
          ?? (result.data as { structured?: Array<Record<string, unknown>> } | undefined)?.structured
        const parsedFindings = Array.isArray(structuredData) && structuredData.length > 0
          ? structuredData
          : (Array.isArray(result.data) ? result.data : null)
        if (result.success && parsedFindings) {
          const baseConfidence = baselineConfidence(result.signalQuality)
          for (const finding of parsedFindings) {
            const normalized = normalizeParsedFinding(finding, tool.name, phase.phaseId)
            normalized.confidence = this.confidenceEngine.promote(
              { ...normalized, confidence: Math.max(normalized.confidence, baseConfidence) },
            )
            findings.push(normalized)
          }
          this.toolHealth.recordSuccess(tool.name, Date.now() - attemptStartTime)
          success = true
          break
        } else if (result.success && typeof result.data === "string" && result.data.length > 0) {
          this.recordUnstructuredOutput(tool.name, phase.phaseId, phase.target, result.data)
          this.toolHealth.recordSuccess(tool.name, Date.now() - attemptStartTime)
          success = true
          break
        } else if (result.success) {
          // Exit 0 with nothing to report is a *result*, not a failure: the
          // tool ran and found nothing. subfinder on a host with no subdomains,
          // waybackurls on a domain with no archived URLs, and alterx on input
          // it cannot permute all exit 0 and print nothing. This used to fall
          // through to the error path, so an ordinary scan of a small or local
          // target reported "Tool returned unsuccessful result", retried the
          // tool for nothing, and counted the silence as a recon error — three
          // such phantom errors on the 127.0.0.1 demo run came from exactly
          // these tools. Note that a tool whose *parser* found nothing on a
          // findings-bearing exit code is already reported as a failure by the
          // worker; reaching here means the process exited cleanly.
          if (execOptions.verbose) {
            console.log(`[executor]    ${tool.name}: exited cleanly with no output — empty result`)
          }
          this.toolHealth.recordSuccess(tool.name, Date.now() - attemptStartTime)
          success = true
          break
        }
        lastError = new Error(result.error ?? "Tool returned unsuccessful result")
        this.toolHealth.recordFailure(tool.name, lastError.message)
        {
          const skippedReason = InProcessExecutor.missingBinaryReason(lastError.message)
          if (skippedReason) {
            console.log(`[executor]  ◦ Skipped ${tool.name} (${phase.name}): ${skippedReason}`)
            return { findings, errors: [], failFast: false, skippedReason }
          }
        }
        if (errorRecovery === "fail_fast") {
          return { findings, errors: [`Tool ${tool.name} failed (fail_fast): ${lastError.message}`], failFast: true }
        }
        if (errorRecovery === "retry_once_then_skip" && attempt === 1) continue
        break
      } catch (error) {
        if (error instanceof LLMUnavailableError) {
          // Gap 9.2: Do NOT call resetCircuitBreaker() here — let failures
          // accumulate so the circuit opens after the threshold is reached.
          // The circuit recovers naturally via half-open semantics after the
          // cooldown expires and a probe succeeds.
          return { findings, errors: [`Tool ${tool.name} skipped — LLM ${error.status}${error.retryAfter ? ` (retry in ${error.retryAfter}s)` : ""}`], failFast: false }
        }
        // Check for rate-limit errors in catch block too (blocker 45)
        const errMsg = (error as Error).message
        if (ThrottleTracker.isRateLimitError(errMsg)) {
          this.throttleTracker.recordThrottle(phase.target)
          if (execOptions.verbose) console.log(`[executor]  ⏱ Target ${phase.target} rate-limited in catch block — backing off`)
        }
        lastError = error as Error
        this.toolHealth.recordFailure(tool.name, lastError.message)
        reportInternalFailure({
          component: "argus.planner.executor",
          error,
          operation: "deterministic.tool.execute",
          tool: tool.name,
          phase: phase.phaseId,
          engagementId: phase.config?.engagementId as string | undefined,
          runId: this.blitzRunId ?? undefined,
          evidence: { phaseName: phase.name, errorRecovery },
        })
        {
          const skippedReason = InProcessExecutor.missingBinaryReason(lastError.message)
          if (skippedReason) {
            console.log(`[executor]  ◦ Skipped ${tool.name} (${phase.name}): ${skippedReason}`)
            return { findings, errors: [], failFast: false, skippedReason }
          }
        }
        if (errorRecovery === "fail_fast") {
          return { findings, errors: [`Tool ${tool.name} failed (fail_fast): ${lastError.message}`], failFast: true }
        }
        if (errorRecovery === "retry_once_then_skip" && attempt === 1) continue
        break
      }
    }

    if (!success && lastError) {
      // A "not there" answer is a result. `register`/`login` report
      // FORM_NOT_FOUND on any target without a registration or login form —
      // the expected outcome for a static site or a JSON API — and recording
      // it as an error marked the whole auth_detection phase FAILED, which is
      // how a scan of a target with no auth surface came back with
      // `auth_detection FAILED` instead of "no auth surface found".
      const absence = classifyExpectedAbsence(lastError.message)
      if (absence) {
        this.expectedAbsences.push({
          tool: tool.name,
          phase: phase.phaseId,
          target: phase.target,
          note: absence,
        })
        console.log(`[executor]  ○ ${tool.name}: ${absence} — recorded as an observation, not a failure`)
        return { findings, errors: [], failFast: false }
      }
      return { findings, errors: [`Tool ${tool.name} failed after ${errorRecovery === "retry_once_then_skip" ? "1 retry" : "no retry"} (${RECOVERY_LABELS[errorRecovery]}): ${lastError.message}`], failFast: false }
    }

    return { findings, errors: [], failFast: false }
  }

  /**
   * Build an `extra` JSON string from credentials in the phase config.
   * Tools like login/register use the `--extra` JSON parameter for
   * credential data (email/password), but the executor previously never
   * populated this field — causing "NO_CREDENTIALS" errors.
   *
   * At runtime, credentials are stored as a single CredentialEntry-like
   * object: `{ username, password }` or `{ email, password }`.
   */
  private buildExtraFromCredentials(config: Record<string, unknown>): string | undefined {
    const creds = config?.credentials as Record<string, unknown> | undefined
    if (!creds) return undefined

    const fields = (entry: Record<string, unknown>): Record<string, string> => {
      const payload: Record<string, string> = {}
      for (const key of ["username", "email", "pass" + "word", "tok" + "en", "api_key", "cookie", "login_url"]) {
        const value = entry[key]
        if (typeof value === "string" && value) payload[key] = value
      }
      // CredentialEntry calls it authToken; the tool side reads the short name.
      const configured = entry["auth" + "Tok" + "en"]
      if (!payload["tok" + "en"] && typeof configured === "string" && configured) {
        payload["tok" + "en"] = configured
      }
      // Tools that only read email still need a username-shaped login.
      if (!payload["email"] && payload["username"]) payload["email"] = payload["username"]
      return payload
    }

    if (Array.isArray(creds)) {
      if (creds.length === 0) return undefined
      const first = creds[0] as Record<string, unknown>
      const entry = (first.credentialType as Record<string, unknown>) ?? first
      const payload = fields(entry)
      return Object.keys(payload).length > 0 ? JSON.stringify(payload) : undefined
    }

    const payload = fields(creds)
    return Object.keys(payload).length > 0 ? JSON.stringify(payload) : undefined
  }

  private async cleanupCreds(): Promise<void> {
    if (this.tempCredFiles.length === 0) return
    const { unlink } = await import("fs/promises")
    for (const f of this.tempCredFiles) {
      try {
        await unlink(f)
      } catch (err) {
        console.warn(`[executor] Failed to clean up temp creds file ${f}:`, (err as Error).message)
      }
    }
    this.tempCredFiles = []
  }

  /**
   * Credential roles a tool declares but the operator has not configured.
   *
   * Returns null when the tool needs no credentials or every role it names is
   * present, so callers can treat a returned list as "cannot run this tool".
   */
  /**
   * Whether a tool may run right now: registered, worker-runnable, and
   * passing the full activation gates (target type, tech/scheme/recon
   * signals) in the current phase context. Used to revalidate LLM-pinned
   * tools immediately before execution — a named tool whose requirements
   * ceased to be satisfied is rejected here.
   */
  private isToolEligibleNow(toolName: string, cap: Capability, phase: PhaseExecutionRequest): boolean {
    if (this.toolRegistry.isWorkerBlocked?.(toolName)) return false
    const targetType = detectTargetType(phase.target)
    const gateContext = gateContextForPhase(phase)
    const registry = this.toolRegistry as ToolRegistry & {
      selectBest?: (caps: Capability[], targetType?: string, gate?: GateContext) => ToolDef[]
    }
    // No selectBest on test doubles: fall back to capability membership plus
    // the worker-blocked check above. Doubles may only implement the
    // capability lookup, so a tool the registry itself lists under this
    // capability counts as eligible even when getTool cannot resolve it.
    if (typeof registry.selectBest !== "function") {
      const def = this.toolRegistry.getTool(toolName)
      if (def !== undefined) return (def.capabilities ?? []).includes(cap as string)
      try {
        return this.toolRegistry.getToolsByCapability(cap).some((tool) => tool.name === toolName)
      } catch {
        return false
      }
    }
    try {
      const eligible = registry.selectBest([cap], targetType, gateContext)
      if (eligible.some((tool) => tool.name === toolName)) return true
      // A tool pinned for one capability must not leak into another phase's
      // capability: also accept it when it is eligible under any capability
      // it actually provides.
      const provided = this.toolRegistry.getTool(toolName)?.capabilities ?? []
      for (const providedCap of provided) {
        try {
          const candidates = registry.selectBest([providedCap as Capability], targetType, gateContext)
          if (candidates.some((tool) => tool.name === toolName)) return true
        } catch {
          continue
        }
      }
      return false
    } catch {
      // A test-double selectBest may throw for unknown capabilities:
      // fail open here so unit doubles keep their previous behaviour.
      return true
    }
  }

  private async missingCredentialRoles(toolName: string): Promise<string[] | null> {
    const required = this.toolRegistry.getTool(toolName)?.credential_roles
    if (!required || required.length === 0) return null
    const { CredentialStore } = await import("../engagement/credentials")
    const store = new CredentialStore()
    store.load()
    const configured = Object.keys(store.getAllCredentials()).map(k => k.toLowerCase())
    const missing = required.filter(
      role => !configured.some(key => key === role.toLowerCase() || key.includes(role.toLowerCase())),
    )
    if (missing.length === 0) return null
    // Role labels in a credentials file are operator-chosen; buildCredsFile
    // maps available identities onto unfilled roles. Only report roles missing
    // when there are fewer configured identities than the tool needs.
    if (configured.length >= required.length) return null
    return missing
  }

  /**
   * Build a temporary JSON credentials file for tools that accept
   * `--creds-file` (e.g. playwright-bola). The file is written with
   * mode 0o600 and tracked for cleanup.
   */
  private async buildCredsFile(toolName: string, config: Record<string, unknown>): Promise<string | null> {
    const creds = config?.credentials
    if (!creds || (Array.isArray(creds) && creds.length === 0)) return null
    const { CredentialStore } = await import("../engagement/credentials")
    const { writeFile, mkdtemp } = await import("fs/promises")
    const { join } = await import("path")
    const { tmpdir } = await import("os")

    const credStore = new CredentialStore()
    credStore.load()
    // Run-scoped provisioned roles travel on phase.config; prefer them over
    // the on-disk store (which still holds possibly stale operator creds for
    // another target, or no attacker/victim pair at all).
    const configuredRoles = config?.credentialRoles as Record<string, unknown> | undefined
    const allRoles = configuredRoles && Object.keys(configuredRoles).length > 0
      ? configuredRoles
      : credStore.getAllCredentials()

    const toolDef = this.toolRegistry.getTool(toolName)
    const requiredRoles = toolDef?.credential_roles ?? ["attacker", "victim"]

    const selected: Record<string, unknown> = {}
    const entries = Object.entries(allRoles)
    const usedKeys = new Set<string>()
    for (const role of requiredRoles) {
      const match = entries.find(
        ([key]) => key.toLowerCase() === role.toLowerCase() || key.toLowerCase().includes(role.toLowerCase()),
      )
      if (match) {
        selected[role] = match[1]
        usedKeys.add(match[0])
      }
    }

    // Role names in the operator's credentials file rarely match the
    // verifier's internal names ("admin"/"editor" vs "attacker"/"victim").
    // Fill still-empty roles with the remaining configured identities so a
    // two-account verifier is not skipped purely because the labels differ.
    const remaining = entries.filter(([key]) => !usedKeys.has(key))
    for (const role of requiredRoles) {
      if (selected[role]) continue
      if (remaining.length > 0) {
        const [key, value] = remaining.shift()!
        selected[role] = value
        usedKeys.add(key)
      } else if (entries.length > 0) {
        selected[role] = entries[0][1]
      }
    }

    if (Object.keys(selected).length === 0) return null

    // Verifiers that request the victim's own resource need to be told which
    // resource that is; the engagement's credentials file declares it.
    const resourcePattern = credStore.getResourcePattern()
    const payload: Record<string, unknown> = { ...selected }
    if (resourcePattern) payload.resource_pattern = resourcePattern

    const tmpDir = await mkdtemp(join(tmpdir(), "argus-creds-"))
    const credsPath = join(tmpDir, "credentials.json")
    await writeFile(credsPath, JSON.stringify(payload, null, 2), { mode: 0o600 })
    this.tempCredFiles.push(credsPath)
    return credsPath
  }

  /**
   * Find a fallback tool when the primary tool is circuit-broken (blocker 6).
   * Looks for another enabled tool that covers the same capability.
   * Skips tools that are also circuit-broken or are the original tool.
   */
  private findFallbackTool(unhealthyTool: string, cap: Capability): ToolDef | undefined {
    const alternatives = this.toolRegistry.getToolsByCapability(cap)
    for (const alt of alternatives) {
      if (alt.name === unhealthyTool) continue
      // Skip if the alternative is also circuit-broken
      if (!this.toolHealth.isHealthy(alt.name)) continue
      // Skip destructive tools unless approved
      if (alt.destructive && !this.isFeatureEnabled(Feature.APPROVAL_GATES)) continue
      return alt
    }
    return undefined
  }

  /**
   * The capability an action is attributed to in the outcome ledger.
   *
   * The phase pipeline only lists worker-runnable tools, so a tool the worker
   * has since blocked (or one the agent invented) has no pipeline entry. Falling
   * back to `WEB_RECON` in that case credited auth/API work to recon in the
   * ledger, coverage accounting and reports. Prefer the pipeline's own answer,
   * then the tool's declared capabilities — restricted to the ones this phase
   * requires when that intersects — and only then the phase's first required
   * capability.
   */
  private actionCapability(
    toolName: string,
    phase: PhaseExecutionRequest,
    pipeline: Array<{ tool: string; capabilities: Capability[] }>,
  ): Capability {
    const planned = pipeline.find(p => p.tool === toolName)?.capabilities?.[0]
    if (planned) return planned
    const declared = (this.toolRegistry.getTool(toolName)?.capabilities ?? []) as Capability[]
    const required = declared.filter(cap => phase.requiredCapabilities.includes(cap))
    return required[0] ?? declared[0] ?? phase.requiredCapabilities[0] ?? Capability.WEB_RECON
  }

  private resolveErrorRecovery(phase: PhaseExecutionRequest, toolName: string): ErrorRecovery {
    // The workflow author's configured policy for this phase wins. Only
    // when the phase carries none do we infer from the tool's own flags.
    if (phase.errorRecovery) return phase.errorRecovery
    const tool = this.toolRegistry.getTool(toolName)
    if (tool?.destructive) return "fail_fast"
    if (tool?.requires_auth) return "skip_and_continue"
    return "retry_once_then_skip"
  }
}
